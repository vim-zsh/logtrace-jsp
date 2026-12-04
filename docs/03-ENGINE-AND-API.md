# 03. 분석 엔진, 외부 Open API 클라이언트 및 서비스 계층 명세

이 문서는 스트리밍 로그 파서(`AccessLogParser`), 비동기 외부 Open API 클라이언트 4 종(`com.logtrace.client`), 위협 정보 캐싱·보강 서비스(`ThreatEnrichmentService`), 위험도 산출 엔진(`RiskScoringService`), 점검 분석·내보내기·안내 서비스(`CaseAnalysisService`, `CaseExportService`, `ThreatGuide`), 그리고 JUnit 5 테스트 스위트 7 종(53 건)을 설명합니다.

관련 문서: [README.md](../README.md) | [01. 아키텍처 및 인프라](01-ARCHITECTURE-AND-INFRA.md) | [02. 데이터베이스 및 DAO](02-DATABASE-AND-DAO.md) | [04. 웹 컨트롤러 및 뷰](04-WEB-CONTROLLERS-AND-VIEWS.md) | [AI 활용 및 검증 기록](AI_VERIFICATION.md)

---

## 1. 점검 분석 파이프라인 흐름

파일 업로드 시 `CaseCreateServlet`이 멀티파트 `InputStream`을 그대로 넘기면 `CaseAnalysisService`가 단일 패스 스트리밍 파싱과 원본 바이트 SHA-256 계산, 제한 시간 병렬 IP 보강, 위험도 점수 산출, 단일 JDBC 트랜잭션 저장을 순서대로 수행합니다. 외부 네트워크 호출을 DB 트랜잭션 시작 전에 완료하므로 외부 API 지연 동안 DB 커넥션을 점유하지 않습니다.

```mermaid
sequenceDiagram
    participant C as CaseCreateServlet
    participant S as CaseAnalysisService
    participant P as AccessLogParser
    participant E as ThreatEnrichmentService
    participant API as 외부 Open API 4 종
    participant R as RiskScoringService
    participant TX as MySQL Transaction

    C->>S: analyzeAndSaveCase(title, "AUTO", filename, memo, InputStream)
    S->>P: parseAndHash(InputStream) (DigestInputStream + BufferedReader)
    P-->>S: StreamParseResult (ParseResult + 원본 바이트 SHA-256)

    S->>S: 의심 요청 수 내림차순 정렬, 비IP·사설·공인 IP 분리 (최대 25 개 공인 IP)

    par 공유 데몬 풀(최대 4 스레드) + 일괄 상한 10 초 (CompletableFuture.allOf)
        S->>E: resolveForBatch(canonicalIp, allowExternal=true)
        alt 24 시간 TTL 이내 정상 캐시 적중
            E-->>S: EnrichmentResolution(cachedIntel, persistToCache=false)
        else 캐시 미스 또는 만료
            E->>API: lookupAsync (InternetDB, RDAP, 선택 시 KISA·AbuseIPDB)
            API-->>E: 응답 병합 (전체 실패 시 기존 캐시 보존 또는 API_UNAVAILABLE)
            E-->>S: EnrichmentResolution(intel, persistToCache=true/false)
        end
    end

    loop IP별 위험도 계산 및 스냅숏 복사
        S->>R: score(summary, intel)
        R-->>S: RiskResult (score, level, sLog, sAbuse, sInfra)
    end

    S->>TX: setAutoCommit(false)
    TX->>TX: analysis_cases INSERT (suspicious_events_count + matched_rules_count)
    TX->>TX: 새로 외부 조회한 IpIntel만 ip_intel_cache UPSERT
    TX->>TX: case_ip_findings 스냅숏 배치 INSERT (500 건 단위)
    TX->>TX: log_events 배치 INSERT (500 건 단위)
    TX-->>S: commit() 및 만료 캐시 정리
```

---

## 2. `AccessLogParser` 스트리밍 파서 및 8 종 탐지 규칙

### 2.1 스트리밍 파싱, 정규화 및 원본 바이트 해시

- **단일 패스 스트리밍(`parse(Reader)`, `parseAndHash(InputStream)`)**: 업로드 파일 전체를 하나의 거대 문자열로 메모리에 올리지 않고 `DigestInputStream`과 `BufferedReader`로 한 줄씩 읽으면서 원본 바이트 그대로 SHA-256 해시(`HexFormat.of().formatHex`)를 계산합니다. 덕분에 UTF-8이 아닌 바이트가 섞인 파일도 운영체제 `shasum -a 256` 결과와 정확히 일치합니다.
- **첫 줄 BOM 제거 및 KST 시간 정규화**: UTF-8 BOM(`\uFEFF`) 검사는 첫 번째 줄에만 수행하며 로그 시각(`dd/MMM/yyyy:HH:mm:ss Z`)은 `DateTimeUtil.APP_ZONE`(`Asia/Seoul`)으로 변환해 서로 다른 시간대 오프셋(`+0000`, `+0900`)이 섞여 있어도 시간순 정렬과 슬라이딩 윈도 계산이 어긋나지 않습니다.
- **이중 URL 디코딩과 SQL 주석 제거**: `safeUrlDecode`는 `%`나 `+`가 포함된 문자열만 최대 2 회 디코딩하며 비정상 `%` 시퀀스(`%ZZ` 등)는 `%(?![0-9a-fA-F]{2})`로 안전하게 치환해 예외 없이 복원합니다. SQLi 검사 전에는 선형 시간(`O(n)`) 헬퍼인 `stripSqlComments`로 인라인 블록 주석(`/*...*/`)을 공백 하나로 치환해 정규식 백트래킹 위험 없이 주석 우회 페이로드를 잡아냅니다.
- **고유 의심 줄 수와 규칙 매치 건수 분리**: 한 줄이 여러 규칙(예: `SQLI`와 `SCANNER_UA`)에 동시에 걸려도 IP별 `suspiciousLineIndices` 집합에는 줄 번호가 한 번만 기록됩니다. 따라서 `ParseResult.getSuspiciousLineCount()`는 실제 의심 HTTP 요청 줄 수를, `getSuspiciousEvents().size()`는 전체 규칙 매치 행 수를 정확히 나타냅니다. 샘플 로그(95 줄) 기준 고유 의심 요청은 **58 건**, 규칙 매치 행은 **75 건**입니다.

### 2.2 8 종 공격 탐지 규칙 명세

| 규칙 코드 | 분류 | 탐지 조건 (정규식·토큰·임계값) | 오탐·우회 방지 설계 |
| :--- | :--- | :--- | :--- |
| `SQLI` | 직접 공격 (URI) | `union [all] select`, 불리언 항진식(`or`/`and` + `a=a`·`''=''`), 다중 구문(`; drop/alter/truncate/insert/update/delete`), `information_schema`, `sleep(`/ `benchmark(`, `waitfor delay` | `/*...*/` 주석 제거 후 매칭하여 `1/**/UNION/**/SELECT`를 탐지하고 단순 부분 문자열 `1=1`을 제거해 `/docs/page?a=1=1` 오탐을 차단함 |
| `PATH_TRAVERSAL` | 직접 공격 (URI) | `../`, `..\`, `/etc/passwd`, `/etc/shadow`, `/proc/self`, `win.ini`, `boot.ini` | 이중 인코딩(`%252e%252e%252f`) 디코딩 결과와 원문을 모두 대조 |
| `XSS` | 직접 공격 (URI) | `<script`, `javascript:`, `onerror=`, `onload=`, `<svg`, `<iframe` | 큰따옴표(`"`)가 포함된 공격 URI도 비탐욕 정규식으로 누락 없이 추출 |
| `CMD_RCE` | 직접 공격 (URI·UA) | `${jndi:`(Log4Shell), `() {`(Shellshock), `/bin/sh`, `/bin/bash`, `` `id` ``, `` `whoami` ``, `$(id)`, `$(whoami)` 및 셸 연결자(`;`, `\|`, `&&`, `\|\|`) 뒤 `wget`·`curl`·`sh`·`bash`·`nc`·`ncat`·`id`·`whoami`·`uname` | URI뿐 아니라 User-Agent 헤더까지 함께 검사해 Shellshock와 헤더 기반 JNDI 주입을 탐지 |
| `SCANNER_UA` | 탐색·도구 (UA) | User-Agent 내 `sqlmap`, `nikto`, `nmap`, `masscan`, `dirbuster`, `gobuster`, `nuclei`, `zgrab` | 대소문자 무시 및 URL 디코딩된 User-Agent 대조 |
| `SENSITIVE_FILE_SCAN` | 탐색·도구 (URI) | 경로 토큰(`/wp-admin`, `/wp-login.php`, `/phpmyadmin`, `/manager/html`, `/actuator`) 및 경계 정규식 `(?:^\|/)\.git(?:/\|[?#;]\|$)`, `(?:^\|/)\.env(?:[./?#;]\|$)`, `\.(?:bak\|sql)(?:[?#;]\|$` | 경계 조건을 두어 `/.github/workflows/ci.yml`이나 `/.gitignore`, `/environment` 같은 정상 경로 오탐을 배제함 |
| `BRUTE_FORCE_AUTH` | 시간 창 임계값 | 동일 IP에서 **10 분 이내** `401` 응답 또는 인증 경로(`/login`, `/signin`, `/auth`, `/admin`, `/wp-login`, `/manager`, `/oauth`, `/token`)의 `403` 응답이 **5 건 이상** 집중 (`matched_rule` 예: `401/auth-403 burst=6/10m (>=5)`) | 일반 경로의 WAF 차단 `403`과 여러 날에 걸쳐 흩어진 정상 로그인 실수를 제외함(시각 없는 로그는 누적 건수로 폴백, IP당 최대 50 건 이벤트 저장) |
| `EXCESSIVE_404` | 시간 창 임계값 | 동일 IP에서 **10 분 이내** `404` 응답이 **10 건 이상** 집중 (`matched_rule` 예: `404 burst=12/10m (>=10)`) | 장시간에 걸친 자연스러운 깨진 링크 요청이 공격으로 분류되지 않도록 10 분 슬라이딩 윈도 적용 |

또한 직접 공격 4 종(`SQLI`, `PATH_TRAVERSAL`, `XSS`, `CMD_RCE`)이 서버에서 `2xx` 성공 상태 코드로 응답된 적이 있으면 `IpLogSummary.has2xxDirectPayload = true`로 기록해 위험도 산출에 반영합니다.

---

## 3. 비동기 외부 Open API 클라이언트 4 종 (`com.logtrace.client`)

사용하지 않던 동기 호출 메서드를 모두 제거하고 `ApiClientSupport.getJsonBodyAsync` 기반 비동기 호출(`lookupAsync`)과 오프라인 테스트용 순수 파서(`parseResponse`)로 일원화했습니다. 오류 로그를 남길 때는 `ApiClientSupport.sanitizeUrlForLog`가 `serviceKey`, `apiKey`, `key`, `token` 쿼리 값을 `***`로 가립니다.

| 클라이언트 | 요청 엔드포인트 (HTTPS) | 인증 | 주요 파싱 필드 및 특징 |
| :--- | :--- | :--- | :--- |
| `InternetDbClient` | `https://internetdb.shodan.io/{ip}` | 무인증 | `ports`(오름차순 정렬 CSV), `vulns` 개수, `hostnames` 추출. 포트 정보가 없는 IP의 HTTP `404`는 경고 로그 없이 빈 결과로 처리 |
| `RdapClient` | `https://rdap.org/ip/{ip}` | 무인증 | `country`, `entities[].vcardArray`(`fn`·`org`) 또는 최상위 `name`, `startAddress - endAddress` 또는 `cidr0_cidrs` 추출 |
| `KisaWhoisClient` | `https://apis.data.go.kr/B551505/whois/ip_address?serviceKey={key}&query={ip}&answer=json` | 선택 서비스 키 | 공공데이터포털 공식 HTTPS 주소 사용. 이미 퍼센트 인코딩된 인증키(`%2B` 등)를 감지해 이중 인코딩을 막고 포털 래퍼 구조(`response.result` + `response.whois`)와 기존 `whois` 구조를 모두 파싱 |
| `AbuseIpDbClient` | `https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90` | 선택 API 키 (`Key` 헤더) | `data.abuseConfidenceScore`(0∼100), `data.totalReports`, `data.countryCode`, `data.isp`, `data.usageType` 추출 |

---

## 4. `ThreatEnrichmentService` 캐싱·정규화 및 장애 보호

- **IPv6 주소 정규화(`canonicalizeIp`)**: DNS 역조회를 일으키지 않는 바이트 배열 변환으로 `2001:db8::1`, `2001:0db8:0:0:0:0:0:1`, `2001:DB8::1`을 하나의 소문자 표준 문자열로 통일하고 `::ffff:8.8.8.8`은 `8.8.8.8`로 풀어 중복 캐시 적재를 막습니다.
- **예약·문서 대역 판별(`isPrivateOrReservedIp`)**: RFC 1918 사설망, 루프백, 링크로컬, CGNAT(`100.64.0.0/10`)뿐 아니라 RFC 5737 문서용 테스트 대역(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 2544 벤치마크 대역(`198.18.0.0/15`), IPv6 고유 로컬(`fc00::/7`) 및 문서 대역(`2001:db8::/32`)을 모두 로컬(`LOCAL`, 국가 코드 `LO`)로 분류해 불필요한 외부 호출을 차단합니다.
- **비IP 호스트명 분리(`INVALID_IP`)**: 표준 IP 리터럴이 아닌 문자열은 `privateIp = false`, `countryCode = null`(나미비아 국가 코드 `NA`와 혼동 방지), `sourceApis = "INVALID_IP"`로 표시하고 DB 캐시에 쓰지 않습니다.
- **읽기 전용 조회와 장애 시 캐시 보존**:
  - `getCachedIntel(ip)`: `GET /ips?selectedIp=...` 요청을 위한 읽기 전용 메서드로 외부 API 호출이나 DB 쓰기를 전혀 수행하지 않습니다.
  - `resolveForBatch` / `fallbackToCacheOrUnavailable`: 강제 새로고침이나 일괄 조회 시간 초과로 외부 API가 모두 실패했을 때 기존에 유효한 캐시 행이 있으면 `API_UNAVAILABLE`로 덮어쓰지 않고 기존 캐시를 그대로 유지합니다.
  - `EnrichmentResolution(intel, persistToCache)`: 새로 외부 API에서 받아 온 결과만 `persistToCache = true`로 표시해 트랜잭션 안에서 캐시 적중 행을 중복 Upsert하지 않습니다.

---

## 5. `RiskScoringService` 단조 위험도 공식

총점은 `min(100, S_log + S_abuse + S_infra)`로 계산하며 `HIGH`(70∼100), `MEDIUM`(35∼69), `LOW`(0∼34) 등급을 부여합니다.

| 구성 요소 | 상한 | 계산 규칙 |
| :--- | :---: | :--- |
| `S_log` (로그 행위) | 50 점 | `min(50, 기본 점수 + 빈도 가산 + 2xx 응답 가산)`<br>- 기본 점수: 직접 공격(`SQLI`, `PATH_TRAVERSAL`, `XSS`, `CMD_RCE`) 존재 시 **25 점**, 탐색·대입(`SCANNER_UA`, `SENSITIVE_FILE_SCAN`, `BRUTE_FORCE_AUTH`, `EXCESSIVE_404`)만 존재 시 **15 점**<br>- 빈도 가산: `suspiciousRequests > 0`일 때 `min(25, suspiciousRequests * 2)`<br>- 성공 응답 가산: 직접 공격 요청에 `2xx` 응답이 1 건 이상 있으면 **+5 점** |
| `S_abuse` (외부 평판 및 복합 공격) | 40 점 | `min(40, abuseApiScore + diversityScore)`<br>- `abuseApiScore`: `sourceApis`에 `ABUSEIPDB`가 있을 때 `round(abuseConfidenceScore * 0.4)` (미조회 시 `0`)<br>- `diversityScore`: 탐지된 공격 유형이 3 종 이상이면 **15 점**, 2 종이면 **8 점**, 1 종 이하면 **0 점**<br>- 두 항목을 합산 후 40 점으로 상한을 두므로 AbuseIPDB 키를 설정했을 때 키가 없을 때보다 점수가 낮아지는 역전 현상이 발생하지 않습니다. |
| `S_infra` (인프라 노출) | 10 점 | Shodan InternetDB 기준 노출 CVE(`exposedVulnsCount > 0`) 확인 시 **+5 점**, 원격·관리 포트(`22`, `23`, `3389`, `3128`, `8080`) 개방 시 **+5 점** |

`populateBreakdown(CaseIpFinding)`은 DB에 저장된 스냅숏 점수(`scoreLog`, `scoreAbuse`, `scoreInfra`)가 있으면 재계산하지 않고 그대로 사용해 화면의 세부 점수 합이 항상 총점(`riskScore`)과 일치하게 유지하며 한국어 판단 근거(`riskReasonSummary`)와 권장 조치(`recommendedAction`) 문장을 생성합니다.

---

## 6. `CaseAnalysisService`, `CaseExportService`, `ThreatGuide`

- **`CaseAnalysisService`**: 공유 데몬 스레드풀(`LogTrace-Enrich-1..4`, 최대 4 스레드)과 `CompletableFuture.allOf(...).orTimeout(10, TimeUnit.SECONDS)`로 다중 공인 IP 보강 전체 대기 시간을 최대 10 초 안으로 묶습니다. 저장 트랜잭션 완료 후 신규 캐시 기록이 있으면 `pruneStaleCacheQuietly()`로 오래된 캐시를 정리합니다.
- **`CaseExportService`**: 보고서·차단 목록 생성 책임을 분리한 전용 클래스입니다.
  - `buildFindingsCsv`: `=`, `+`, `-`, `@`, `\t`, `\r`로 시작하는 셀 앞에 작은따옴표(`'`)를 붙여 스프레드시트 수식 주입을 막고 RFC 4180 인용 규칙으로 18 개 컬럼 CSV를 생성합니다.
  - `buildBlocklist`: 사설·예약 대역과 비IP 문자열을 항상 제외합니다. 사용자가 `riskLevel`이나 `actionTag` 필터를 직접 지정하지 않은 기본 상태에서는 **`riskLevel == HIGH`이거나 `actionTag`가 `BLOCK_CANDIDATE`·`BLOCKED`인 공인 IP만 포함하고 `BENIGN` 판정 IP는 제외**합니다. 파일 상단 주석(`# Inclusion criteria: ...`)에 적용된 추출 기준을 명시합니다.
- **`ThreatGuide`**: 8 종 공격 유형별 한글 명칭(`label`), 설명(`summary`), 점검 지침(`actionHint`) 카탈로그와 화면 상단 요약 카드(`Verdict`: `level`, `badgeText`, `headline`, `summary`, `nextAction`)를 생성합니다. `explainIpIntel`은 AbuseIPDB 조회 결과 `0%`와 키 미설정으로 인한 `미조회` 상태를 명확히 구분해 안내합니다.

---

## 7. JUnit 5 테스트 스위트 명세 (7 개 클래스, 53 건)

모든 테스트는 외부 네트워크나 실행 중인 MySQL 없이 메모리·스텁 기반으로 동작하며 `mvn clean test`로 실행됩니다.

| 테스트 클래스 | 실행 건수 | 검증 내용 |
| :--- | :---: | :--- |
| `AccessLogParserTest` | 28 건 (`@ParameterizedTest` 포함) | 원본 바이트·비UTF-8 SHA-256 일치, `parseAndHash` 스트리밍 및 고유 의심 줄 수·규칙 매치 수 분리, 이중 URL 디코딩, KST 정규화, 8 종 규칙 탐지, SQLi 주석·공백 우회 8 종 탐지, 정상 쿼리(`a=1=1`)·`/.github/workflows/ci.yml` 오탐 배제 6 종, Log4Shell·Shellshock·셸 체이닝 6 종, 10 분 슬라이딩 윈도(5 일 분산 미탐지 vs 4 분 집중 탐지), 샘플 로그 95 줄 무결성(공개 DNS 미포함 확인) |
| `RiskScoringServiceTest` | 6 건 | 정상 트래픽 0 점, `SCANNER_UA` 기본 15 점 조정 및 직접 공격 `2xx` 응답 +5 점 가산, AbuseIPDB 유무 전 조합 단조성 검증, 100 점·40 점 상한, 스냅숏 세부 점수 합 일치, IPv6 정규화 및 RFC 5737·RFC 2544·`INVALID_IP` 메타데이터 검증 |
| `DaoWhitelistTest` | 5 건 | `AnalysisCaseDao`·`IpIntelCacheDao`·`CaseIpFindingDao`(스냅숏 컬럼 기준) 정렬 화이트리스트 SQLi 방어, 상태·조치 태그 검증, `JdbcHelper.likePattern` 이스케이프 검증 |
| `ThreatGuideTest` | 5 건 | 8 종 공격 카탈로그(`label`, `summary`, `actionHint`) 완비 검증, 대시보드·점검 상세·IP 조회 `Verdict` 상태별 문구 및 `"점검 기록"` 용어 통일 검증, AbuseIPDB `"미조회"` 대 `"AbuseIPDB 0%"` 구분 검증 |
| `ApiJsonParsingTest` | 4 건 | InternetDB, RDAP(vCard·CIDR), KISA WHOIS(`apis.data.go.kr` HTTPS URL 생성·기인코딩 키 보존·로그 마스킹·포털/구형 JSON 양쪽 파싱), AbuseIPDB 응답 및 오류 JSON 처리 검증 |
| `SecurityAndExportTest` | 3 건 | CSV 수식 주입 방어, 기본 차단 목록의 고위험·차단 태그 공인 IP 한정 추출(`LOW`·`MEDIUM` 미확정·`BENIGN`·사설·예약·비IP 제외), `CsrfTokenUtil` 본문·헤더 허용 및 URL 쿼리 토큰 거부·토큰 회전 검증 |
| `ThreatEnrichmentTest` | 2 건 | 압축·확장 IPv6 단일 캐시 적중 및 중복 DB 쓰기 생략, `getCachedIntel` 무부작용 보장, 외부 API 장애·시간 초과 시 기존 정상 캐시 보존 및 `INVALID_IP` 비저장 검증 |
