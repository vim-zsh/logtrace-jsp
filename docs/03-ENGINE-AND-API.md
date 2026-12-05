# 03. 분석 엔진, 외부 Open API 클라이언트 및 서비스 계층 명세

이 문서는 스트리밍 로그 파서(`AccessLogParser`), 비동기 외부 Open API 클라이언트 4종(`com.logtrace.client`), 위협 정보 캐싱 및 보강 서비스(`ThreatEnrichmentService`), 복합 위험도 산출 서비스(`RiskScoringService`), 점검 분석·내보내기·안내 서비스(`CaseAnalysisService`, `CaseExportService`, `ThreatGuide`), JUnit 5 단위 테스트 7종(53건)을 설명합니다.

관련 문서: [README.md](../README.md) | [01. 아키텍처 및 인프라](01-ARCHITECTURE-AND-INFRA.md) | [02. 데이터베이스 및 DAO](02-DATABASE-AND-DAO.md) | [04. 웹 컨트롤러 및 뷰](04-WEB-CONTROLLERS-AND-VIEWS.md)

---

## 1. 점검 분석 파이프라인 흐름

파일 업로드 시 `CaseCreateServlet`이 멀티파트 `InputStream`을 전달하면 `CaseAnalysisService`가 스트리밍 파싱과 SHA-256 해시 계산, DB 캐시 일괄 선조회(`findByIps`), 캐시 미스 공인 IP에 한한 병렬 외부 API 보강, 위험도 산출, 단일 트랜잭션 배치 저장을 순서대로 수행합니다.

```mermaid
sequenceDiagram
    participant C as CaseCreateServlet
    participant S as CaseAnalysisService
    participant P as AccessLogParser
    participant E as ThreatEnrichmentService
    participant API as 외부 Open API 4종
    participant R as RiskScoringService
    participant TX as MySQL Transaction

    C->>S: analyzeAndSaveCase(title, "AUTO", filename, memo, InputStream)
    S->>P: parseAndHash(InputStream)
    P-->>S: StreamParseResult (ParseResult + SHA-256)

    S->>E: prefetchCached(고유 공인 IP 집합)
    E-->>S: 유효 캐시 맵 (단일 IN 쿼리)

    par 캐시 미스·만료 공인 IP만 병렬 조회 (최대 8 스레드, 10초 기한)
        S->>E: resolveWithPrefetchedCache(canonicalIp, prefetched, true)
        E->>API: lookupAsync (InternetDB, RDAP, 선택 시 KISA, AbuseIPDB)
        API-->>E: 응답 병합 (실패 시 기존 캐시 유지 또는 API_UNAVAILABLE)
        E-->>S: EnrichmentResolution(intel, persistToCache)
    end

    loop IP별 위험도 계산 및 스냅샷 생성
        S->>R: score(summary, intel)
        R-->>S: RiskResult (score, level, sLog, sAbuse, sInfra)
    end

    S->>TX: 단일 트랜잭션 저장 (analysis_cases + upsertBatch + insertBatch)
    TX-->>S: commit()
```

---

## 2. `AccessLogParser` 스트리밍 파서 및 8종 탐지 규칙

- **스트리밍 파싱 및 원본 바이트 해시**: `DigestInputStream`과 `BufferedReader`로 한 줄씩 읽으면서 동시에 SHA-256 해시를 계산하며, 연속된 동일 시각 문자열은 캐싱해 시간 파싱 비용을 줄입니다.
- **정규화 및 빠른 사전 가드**: `%`나 `+`가 있는 문자열만 최대 2회 URL 디코딩하고, SQL 인라인 주석(`/*...*/`)은 선형 스캔(`stripSqlComments`)으로 공백 치환합니다. 일반 정적 요청에서 불필요한 정규식 매칭이 돌지 않도록 구분 문자 존재 여부를 먼저 확인합니다.
- **선형 슬라이딩 윈도**: 로그인 반복 실패(10분 내 5회)와 과다 404(10분 내 10회)는 정렬 후 투 포인터(`left`, `right`, `addedUpTo`)로 $O(N)$ 시간에 판정합니다.

| 규칙 코드 | 분류 | 탐지 기준 요약 |
| :--- | :--- | :--- |
| `SQLI` | 직접 공격 (URI) | 주석 제거 후 `union [all] select`, 불리언 조건식, 다중 구문(`; drop/...`), `information_schema`, `sleep(`, `benchmark(`, `waitfor delay` |
| `PATH_TRAVERSAL` | 직접 공격 (URI) | `../`, `..\`, `/etc/passwd`, `/etc/shadow`, `/proc/self`, `win.ini`, `boot.ini` |
| `XSS` | 직접 공격 (URI) | `<script`, `javascript:`, `onerror=`, `onload=`, `<svg`, `<iframe` |
| `CMD_RCE` | 직접 공격 (URI, UA) | `${jndi:`(Log4Shell), `() {`(Shellshock), `/bin/sh`, `/bin/bash`, 백틱/서브셸 명령 및 셸 연결자 뒤 실행 명령 |
| `SCANNER_UA` | 탐색 및 도구 (UA) | `sqlmap`, `nikto`, `nmap`, `masscan`, `dirbuster`, `gobuster`, `nuclei`, `zgrab` |
| `SENSITIVE_FILE_SCAN` | 탐색 및 도구 (URI) | `/wp-admin`, `/phpmyadmin`, `/actuator` 및 경계 패턴(`/.git`, `/.env`, `.bak`, `.sql`, `/.github` 오탐 제외) |
| `BRUTE_FORCE_AUTH` | 시간 창 임계값 | 동일 IP에서 10분 이내 `401` 또는 인증 경로 `403` 응답 5건 이상 |
| `EXCESSIVE_404` | 시간 창 임계값 | 동일 IP에서 10분 이내 `404` 응답 10건 이상 |

---

## 3. 비동기 외부 Open API 클라이언트 4종 (`com.logtrace.client`)

모든 외부 API 클라이언트는 `ApiClientSupport.getJsonBodyAsync`(응답 크기 256KB 제한, 타임아웃 적용, 로그 내 API 키 마스킹)를 공유합니다.

| 클라이언트 | 엔드포인트 (HTTPS) | 인증 | 주요 파싱 필드 |
| :--- | :--- | :--- | :--- |
| `InternetDbClient` | `https://internetdb.shodan.io/{ip}` | 무인증 | 개방 포트(오름차순 CSV), 취약점(CVE) 개수, 호스트명 |
| `RdapClient` | `https://rdap.org/ip/{ip}` | 무인증 | 국가 코드, `entities[].vcardArray`(`fn`, `org`) 또는 `name`, 대역(`startAddress - endAddress` 또는 CIDR) |
| `KisaWhoisClient` | `https://apis.data.go.kr/B551505/whois/ip_address` | 선택 인증키 | 공공데이터포털 래퍼(`response.whois`) 및 한글/영문 기관명, IP 대역 |
| `AbuseIpDbClient` | `https://api.abuseipdb.com/api/v2/check` | 선택 API 키 | 악성 신고 신뢰도(`0`∼`100`), 누적 신고 건수, 국가 코드, ISP, 용도 |

---

## 4. `RiskScoringService` 복합 위험도 산출 공식

총점은 `min(100, S_log + S_abuse + S_infra)`로 계산하며 `HIGH`(70점 이상), `MEDIUM`(35점부터 69점), `LOW`(34점 이하)로 분류합니다.

- **`S_log` (최대 50점)**: 직접 공격 기본 25점(탐색·대입만 있으면 15점) + 의심 요청 빈도 `min(25, suspiciousRequests * 2)` + 직접 공격 `2xx` 응답 시 5점 추가
- **`S_abuse` (최대 40점)**: `min(40, abuseApiScore + diversityScore)`로 계산하며, AbuseIPDB 신뢰도 환산 점수(`round(confidence * 0.4)`)와 복합 공격 유형 점수(3종 이상 15점, 2종 8점)를 합산해 API 키 설정 시 기존보다 점수가 낮아지지 않게 유지합니다.
- **`S_infra` (최대 10점)**: 노출 취약점(`exposedVulnsCount > 0`) 5점 + 주요 원격·관리 포트(`22`, `23`, `3389`, `3128`, `8080`) 개방 시 5점

---

## 5. JUnit 5 단위 테스트 명세 (7개 클래스, 53건)

| 테스트 클래스 | 건수 | 주요 검증 내용 |
| :--- | :---: | :--- |
| `AccessLogParserTest` | 28건 | 원본 바이트 SHA-256 해시, 스트리밍 파싱, 이중 URL 디코딩, SQL 주석 우회 탐지, `/.github` 등 정상 경로 오탐 배제, 명령 실행 페이로드 탐지, 10분 슬라이딩 윈도, 샘플 로그 95줄 검증 |
| `RiskScoringServiceTest` | 6건 | 정상 트래픽 0점, 스캐너 기본 점수 및 2xx 가산점, AbuseIPDB 키 유무별 점수 일관성, 상한선 검증, 스냅샷 세부 점수 보존, IPv6 정규화 및 예약 대역 판별 |
| `DaoWhitelistTest` | 5건 | 정렬 화이트리스트 SQLi 차단, 상태 및 조치 태그 검증, `LIKE` 와일드카드 이스케이프, 국가 코드 정규화 및 필터 조건 일치 검증 |
| `ThreatGuideTest` | 5건 | 8종 공격 카탈로그 검증, 대시보드·점검 상세·IP 조회 요약 판정 문구 검증, AbuseIPDB 미조회와 0% 구분 검증 |
| `ApiJsonParsingTest` | 4건 | InternetDB, RDAP, KISA WHOIS(HTTPS URL 인코딩 및 로그 마스킹 포함), AbuseIPDB 응답 파싱 검증 |
| `SecurityAndExportTest` | 3건 | CSV 수식 주입 방어, 기본 차단 목록의 고위험·차단 지정 공인 IP 선별, 본문·헤더 CSRF 검증 및 인코딩/중복 쿼리 토큰 차단 검증 |
| `ThreatEnrichmentTest` | 2건 | IPv6 단일 캐시 적중 및 배치 선조회(`prefetchCached`), 읽기 전용 조회 DB 무변경 확인, 외부 API 실패 시 기존 캐시 보존 검증 |
