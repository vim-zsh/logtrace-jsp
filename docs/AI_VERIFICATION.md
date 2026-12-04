# 생성형 AI 활용·검증 및 결함 개선 기록

이 문서는 과제 평가 항목인 **"생성형 AI 활용 및 코드 구조·동작 원리 검증"**을 위해 LogTrace 개발 과정에서 생성형 AI를 어떻게 활용했고 AI가 만든 초기 구현과 문서에서 어떤 실제 결함을 찾아내어 공학적으로 검증·수정했는지 기록합니다.

관련 문서: [README.md](../README.md) | [전수 점검 보고서 (AUDIT_REPORT.md)](AUDIT_REPORT.md) | [01. 아키텍처](01-ARCHITECTURE-AND-INFRA.md) | [02. 데이터베이스](02-DATABASE-AND-DAO.md) | [03. 엔진 및 API](03-ENGINE-AND-API.md) | [04. 컨트롤러 및 뷰](04-WEB-CONTROLLERS-AND-VIEWS.md)

---

## 1. 생성형 AI 활용 방식과 검증 절차

### 1.1 단계별 역할 분담

1. **초기 프로토타이핑 (AI 보조 생성)**: 요구사항(Maven WAR, Jakarta Servlet 6.0·JSP·JSTL, 외부 Open API 4 종 연동, MySQL 8.0 저장·캐싱, Bootstrap·Chart.js 시각화)을 입력해 계층별 초기 골격, Combined/Common 로그 정규식 초안, 외부 JSON 응답 파서, 기본 단위 테스트를 빠르게 구성했습니다.
2. **전수 코드 정독 및 반례 주입 감사 (공학적 검증)**: AI가 작성한 코드는 겉보기에 컴파일되고 기본 시나리오 테스트를 통과하더라도 **도메인 경계 조건, 보안 세부 규약, 데이터 정합성, 최신 런타임 비권장 문법**에서 미묘한 오류를 자주 포함합니다. 이를 걸러내기 위해 전체 소스·SQL·스크립트·문서를 일일이 대조하고 우회 공격 페이로드와 오탐 유발 정상 URI를 직접 주입해 전수 점검([AUDIT_REPORT.md](AUDIT_REPORT.md))을 수행했습니다.
3. **계층별 결함 수정 및 회귀 테스트 고정**: 발견된 문제를 인프라·스키마, 탐지·점수 엔진, 웹·뷰, 문서의 4 개 영역으로 나누어 수정하고 재발을 막는 단위·회귀 테스트를 기존 34 건에서 **7 개 클래스 53 건**으로 확충한 뒤 실제 MySQL 8.0과 Tomcat 11 위에서 엔드투엔드 동작을 재검증했습니다.

### 1.2 AI 생성 결과물 검증에서 확인한 핵심 교훈

- **기능 명칭과 실제 조건식의 불일치**: AI는 UI 버튼 이름을 `"방화벽 차단 목록"`이나 `"감지된 의심 요청"`으로 자연스럽게 붙이지만 내부 코드에서는 필터 조건이 비어 있을 때 전체 공인 IP를 내보내거나 줄 수가 아닌 규칙 매치 행 수를 세는 식의 논리 비약을 일으키기 쉽습니다.
- **수식 분기에서의 비단조성**: API 키 유무에 따라 `if / else`로 서로 다른 보정식을 작성하면, 외부 유료·인증 API를 연결했을 때 오히려 위험도 점수가 떨어지는 역전 현상이 생길 수 있습니다.
- **프레임워크·버전별 세부 동작 오해**: 멀티파트 폼에서 필터가 본문 파라미터를 읽지 못한다고 단정해 URL 쿼리에 CSRF 토큰을 노출하거나, 구형 KISA HTTP 주소와 MySQL 8.0에서 비권장(deprecated)된 `VALUES()` 구문을 습관적으로 생성하는 사례를 직접 실행 로그와 DB 경고 확인으로 잡아냈습니다.

---

## 2. 전수 점검으로 발견한 주요 결함 10 건과 개선 내역

초기 구현에서 발견한 대표 결함 10 건의 원인과 그대로 두었을 때의 위험, 실제 수정 방법과 검증 결과는 다음과 같습니다. 전체 항목(`F-1`∼`F-14`, `D-1`∼`D-6`, `S-1`∼`S-8`, `A-1`∼`A-8`, `U-1`∼`U-8`, `P-1`∼`P-6`)의 전수 처리 현황은 [AUDIT_REPORT.md 7 장](AUDIT_REPORT.md)에 정리되어 있습니다.

### 결함 1. 방화벽 차단 목록의 정상·저위험 공인 IP 과다 포함 (`F-1`, 심각도 높음)

- **발견 경위**: 초기 차단 목록 생성 로직은 사설 IP만 제외하고 현재 조회된 모든 공인 IP를 `deny <ip>;` 형태로 출력했습니다. 필터를 걸지 않은 기본 상태에서 내려받으면 위험도가 0 점인 정상 방문자(`LOW`·`BENIGN`)까지 방화벽 차단 규칙에 들어가 서비스 장애를 유발하는 상태였습니다.
- **수정 내용**: 내보내기 전용 `CaseExportService.buildBlocklist`로 분리하고 사용자가 위험 등급이나 조치 상태 필터를 명시하지 않았을 때는 `riskLevel == HIGH`이거나 `actionTag`가 `BLOCK_CANDIDATE`·`BLOCKED`인 공인 IP만 추출하며 `BENIGN` 판정 IP는 항상 제외하도록 고쳤습니다. 출력 파일 상단에는 `# Inclusion criteria:` 주석을 넣어 포함 기준을 명시했습니다.
- **검증**: `SecurityAndExportTest` 및 라이브 `GET /cases/export?id=1&format=nginx` 호출에서 샘플 로그 6 개 IP 중 고위험 공인 IP 1 개(`45.33.32.156`)만 포함됨을 확인했습니다.

### 결함 2. 다중 규칙 매치 시 "감지된 의심 요청" 수 부풀림 (`F-2`)

- **발견 경위**: 한 줄의 HTTP 요청이 `SQLI`와 `SCANNER_UA` 등 여러 규칙에 동시에 걸릴 때 초기 코드는 `(줄, 규칙)` 조합마다 건수를 더해 화면 KPI에 표시했습니다. 샘플 로그 기준 실제 의심 줄은 57∼58 줄인데 화면에는 훨씬 많은 건수로 과장되었습니다.
- **수정 내용**: `AccessLogParser.ParseResult`에서 고유 의심 줄 수(`suspiciousLineCount`, IP별 `suspiciousLineIndices` 집합 크기의 합)와 전체 규칙 매치 행 수(`suspiciousEvents.size()`)를 분리했습니다. `analysis_cases` 테이블에도 `matched_rules_count` 컬럼을 추가해 `suspicious_events_count`에는 정확한 고유 의심 요청 줄 수(샘플 기준 `58`)를, `matched_rules_count`에는 규칙 매치 행 수(`75`)를 저장합니다.
- **검증**: `AccessLogParserTest`에서 1 줄 다중 규칙 매치 시 `suspiciousLineCount == 1`, `suspiciousEvents.size() == 2` 불변식을 검증했습니다.

### 결함 3. 실시간 캐시 조인으로 인한 과거 점검 결과 사후 변조 (`F-3`, `A-1`)

- **발견 경위**: 초기 `CaseIpFindingDao`는 `case_ip_findings`에 위협 정보를 저장하지 않고 매번 `ip_intel_cache`를 `LEFT JOIN`으로 읽어 세부 점수를 다시 계산했습니다. 그 결과 나중에 IP 캐시를 갱신하면 과거 점검 기록의 기관명·포트·세부 점수가 바뀌어 저장된 `risk_score`와 세부 점수 합이 어긋났고 외래키를 맞추려고 비IP 문자열까지 캐시 테이블에 가짜 행으로 넣는 문제가 있었습니다.
- **수정 내용**: `case_ip_findings` 테이블에 분석 시점 스냅숏 컬럼 13 개(`score_log`, `score_abuse`, `score_infra`, `is_private`, `country_code`, `org_name`, `network_range`, `usage_type`, `abuse_confidence_score`, `total_reports`, `open_ports`, `exposed_vulns_count`, `source_apis`)를 추가하고 `fk_findings_ip` 외래키를 제거했습니다. `RiskScoringService.populateBreakdown`은 저장된 스냅숏 점수를 그대로 보존합니다.
- **검증**: 라이브 점검 생성 후 DB의 `ip_intel_cache` 값을 임의로 변경한 뒤 `GET /cases/detail?id=1`을 다시 조회해 과거 점검 화면과 점수가 조금도 변하지 않음을 확인했습니다.

### 결함 4. AbuseIPDB 연동 시 위험도 점수가 오히려 낮아지는 역전 현상 (`F-4`)

- **발견 경위**: 초기 `calculateAbuseScore`는 AbuseIPDB 키가 없을 때 복합 공격 3 종에 20 점을 주면서, 키가 있을 때는 그 보정을 없애고 `round(confidence * 0.4)`만 반환했습니다. 그래서 신규 공격자 IP(`confidence = 0%`)가 3 종 복합 공격을 수행하면 API 키를 넣었을 때 점수가 20 점 떨어지는 비단조성이 발생했습니다. 또한 키 미설정 시 `S_abuse` 최대치가 20 점인데 문서에는 40 점으로 잘못 적혀 있었습니다.
- **수정 내용**: 공식을 `S_abuse = min(40, abuseApiScore + diversityScore)`(`abuseApiScore = round(confidence * 0.4)`, `diversityScore = 3종 이상 15점 / 2종 8점`)로 재설계해 AbuseIPDB 조회 여부가 점수를 절대 깎지 않도록 단조성을 보장했습니다.
- **검증**: `RiskScoringServiceTest.enablingAbuseIpDbIsStrictlyMonotonicAcrossAllAttackCountsAndConfidences`에서 공격 유형 수(0∼3 종)와 신뢰도(0∼100%)의 모든 조합을 전수 대조해 단조성을 검증했습니다.

### 결함 5. SQLi 주석 우회 미탐, 정상 경로 오탐 및 시간 창 부재 (`D-1`∼`D-5`)

- **발견 경위**: 반례 시험 입력을 넣어 본 결과 고정 문자열 8 개만 보던 초기 파서는 `1+UNION+ALL+SELECT+1,2`, `1/**/UNION/**/SELECT/**/1`, `1' AND '1'='1`, `1;DROP TABLE users`를 모두 놓쳤고 반대로 정상 주소인 `/docs/page?a=1=1`(`1=1` 포함)과 `/.github/workflows/ci.yml`(`/.git` 접두 일치), 5 일에 걸쳐 하루 1 번씩 실패한 `/login` 401 5 회를 공격으로 오탐했습니다. 또한 Log4Shell(`${jndi:`)과 셸 명령 주입 규칙이 없었습니다.
- **수정 내용**:
  - 선형 시간(`O(n)`) `stripSqlComments`로 `/*...*/` 주석을 공백으로 정규화하고 백트래킹 위험이 없는 경계 정규식 6 종으로 SQLi를 판별합니다.
  - 민감 경로 규칙은 `(?:^|/)\.git(?:/|[?#;]|$)` 경계 정규식을 써서 `/.github`와 `/.gitignore` 오탐을 없앴습니다.
  - 8 번째 규칙 `CMD_RCE`(Log4Shell, Shellshock, `;wget`, `|sh`, `` `id` ``, `/bin/sh`)를 URI와 User-Agent 양쪽에 추가했습니다.
  - `BRUTE_FORCE_AUTH`(5 회)와 `EXCESSIVE_404`(10 회)에 **10 분 슬라이딩 윈도**(`THRESHOLD_WINDOW_MINUTES = 10`)를 도입했습니다.
  - 스캐너 UA 기본 점수를 탐색 수준(15 점)으로 조정하고 직접 공격이 `2xx` 응답을 받았을 때 +5 점을 가산했습니다.
- **검증**: `AccessLogParserTest`의 `@ParameterizedTest`로 우회 페이로드 14 종 탐지, 정상 경로 6 종 오탐 0 건, 5 일 분산 미탐지 vs 4 분 집중 탐지를 자동 검증했습니다.

### 결함 6. 멀티파트 업로드 폼의 URL 쿼리 CSRF 토큰 유출 (`S-2`, `S-7`)

- **발견 경위**: 초기 `case-form.jsp`는 멀티파트 요청에서 필터가 파라미터를 읽으려는 목적으로 `<form action=".../cases/new?_csrf=...">`처럼 URL 쿼리에 CSRF 토큰을 붙였습니다. 실제 Tomcat 접근 로그(`localhost_access_log`)를 확인한 결과 64 자리 세션 CSRF 토큰이 평문으로 기록되고 있었습니다.
- **수정 내용**: `META-INF/context.xml`에 `allowCasualMultipartParsing="true"`와 `sameSiteCookies="lax"`를 설정하고 `case-form.jsp`의 쿼리 파라미터를 제거해 본문 숨김 `<input type="hidden" name="_csrf">`만 전송하게 바꿨습니다. 아울러 `CsrfTokenUtil`은 URL 쿼리 문자열로만 들어온 `_csrf` 값을 거부하도록 강화했습니다.
- **검증**: 라이브 멀티파트 업로드 후 `.local-tomcat/logs/localhost_access_log*` 전체를 검색해 `_csrf` 노출이 **0 건**임을 확인했습니다.

### 결함 7. KISA WHOIS 평문 HTTP 호출 및 구형 엔드포인트 사용 (`S-3`)

- **발견 경위**: 초기 `KisaWhoisClient`는 평문 `http://whois.kisa.or.kr/openapi/whois.jsp`로 API 키를 쿼리에 실어 전송했습니다.
- **수정 내용**: 공공데이터포털 공식 HTTPS 엔드포인트(`https://apis.data.go.kr/B551505/whois/ip_address`)와 `serviceKey` 파라미터로 이관했습니다. 포털 인증키가 이미 퍼센트 인코딩된 상태인지 판별해 이중 인코딩을 막고 포털 응답 래퍼(`response.result` + `response.whois`)와 기존 `whois` JSON 구조를 모두 파싱하며 로그 출력 시 `serviceKey=***`로 마스킹합니다.
- **검증**: `ApiJsonParsingTest`에서 HTTPS URL 생성, 인코딩 보존, 로그 마스킹, 두 응답 포맷 파싱을 검증했습니다.

### 결함 8. 미인증 로컬 서버의 전체 네트워크 노출 및 GET 요청 부작용 (`S-1`, `S-5`, `S-6`)

- **발견 경위**: 로그인 기능이 없는 로컬 분석 도구인데 Tomcat이 모든 인터페이스(`*:8080`)에서 요청을 받았고 `GET /ips?selectedIp=...` 요청만으로도 외부 API 호출과 DB 저장이 일어났으며 빌드된 `logtrace.war` 안에 로컬 `config.properties`가 포함되었습니다.
- **수정 내용**: `start-local-tomcat.sh`가 Connector를 `127.0.0.1:8080`(종료 포트 `127.0.0.1:8006`)에만 바인딩하도록 패치했고 `IpLookupServlet.doGet`은 읽기 전용 `getCachedIntel`만 호출하도록 분리했으며 `pom.xml`의 `packagingExcludes`로 WAR에서 `config.properties`를 제외하고 외부 파일(`$CATALINA_BASE/conf/logtrace.properties`)에서 읽도록 변경했습니다.
- **검증**: `lsof`로 루프백 전용 수신을 확인하고 `jar tf target/logtrace.war`로 설정 파일 미포함을 확인했으며 미캐시 IP로 `GET /ips?selectedIp=...` 호출 전후 `ip_intel_cache` 행 수가 변하지 않음(`5 -> 5`)을 실측했습니다.

### 결함 9. AbuseIPDB 미조회 상태의 `"0% / 0 건"` 오표기 및 샘플 공개 DNS 오남용 (`F-5`, `U-8`)

- **발견 경위**: AbuseIPDB API 키를 넣지 않아 조회하지 않았는데도 화면에 `"신고 신뢰도 0%, 누적 0 건"`이 표시되어 사용자가 "악성 신고가 없는 깨끗한 IP"로 오해할 위험이 있었고 시연용 샘플 로그에 `8.8.8.8`·`1.1.1.1`(Google·Cloudflare 공개 DNS)이 섞여 있었습니다.
- **수정 내용**: `isAbuseChecked()`(`sourceApis` 내 `ABUSEIPDB` 포함 여부)가 `false`일 때 모든 화면과 판정 문구에서 `"미조회 (API 키 미설정)"`으로 명확히 구분해 표시하고 샘플 로그의 공개 DNS 주소를 실제 스캐너·테스트 대역 IP(`91.240.118.172`, `198.235.24.130`)로 교체했습니다.

### 결함 10. MySQL 8.0 비권장 구문 경고 및 컴파일러 `-Xlint:all` 경고 누락 (`A-8`, `4.9`)

- **발견 경위**: 초기 문서는 "컴파일 경고 0 건"이라고 적었지만 실제로 `javac -Xlint:all`을 직접 실행하면 서블릿 5 개의 `serialVersionUID` 누락 경고 5 건이 발생했고(`-Dmaven.compiler.compilerArgs` 전달 방식 문제), MySQL 8.0.46에서는 `ON DUPLICATE KEY UPDATE ... VALUES(col)` 실행 시 경고 1287이 발생했습니다.
- **수정 내용**: `pom.xml`의 `maven-compiler-plugin` 설정에 `<arg>-Xlint:all</arg>`을 직접 고정하고 5 개 서블릿에 `serialVersionUID`와 `transient` 서비스 필드를 선언했습니다. `IpIntelCacheDao.upsert`는 MySQL 8.0 권장 별칭 구문(`VALUES (...) AS new_row ON DUPLICATE KEY UPDATE col = new_row.col`)으로 교체했습니다.
- **검증**: `javac --release 17 -Xlint:all -Werror` 경고·오류 0 건 및 MySQL `SHOW WARNINGS` 0 건을 확인했습니다.

---

## 3. 재현 가능한 검증 명령어와 실측 결과

아래 명령어로 정적 검사, 단위 테스트, 패키징 검증, 라이브 엔드투엔드 점검을 동일하게 재현할 수 있습니다.

```bash
# 1. 엄격 정적 컴파일 및 전체 단위 테스트(7 개 클래스 53 건), WAR 패키징
mvn clean test package

# 2. WAR 내부 비밀 파일 제외 및 필수 리소스 포함 여부 확인
jar tf target/logtrace.war | grep -E "config\.properties|sample_access\.log|context\.xml"

# 3. 로컬 격리 MySQL(127.0.0.1:3316) 및 Tomcat 11(127.0.0.1:8080) 기동
./scripts/start-local-mysql.sh
./scripts/start-local-tomcat.sh

# 4. 루프백 전용 수신 포트 확인
lsof -nP -iTCP:8080 -sTCP:LISTEN
lsof -nP -iTCP:3316 -sTCP:LISTEN
```

### 최종 검증 요약표

| 검증 구분 | 검증 방법 | 실측 결과 |
| :--- | :--- | :--- |
| 정적 컴파일 | `javac --release 17 -Xlint:all -Werror` (메인 39 개 + 테스트 7 개) | **경고 0 건, 오류 0 건** |
| 단위·회귀 테스트 | `mvn clean test` (JUnit 5) | **7 개 클래스 53/53 통과** (실패 0, 오류 0) |
| CSS 활성 선택자 대조 | `app.css` 선택자 vs `WEB-INF/**/*.{jsp,jspf,tag}` + `app.js` 대조 | **68/68 전수 사용** (미사용 클래스 0 개) |
| 샘플 로그 업로드 정합성 | `sample_access.log` (95 줄, SHA-256 `3de2a766...2509980`) 업로드 | `total_lines=95`, 고유 의심 줄 `58`(`SUM(suspicious_requests)=58`), 규칙 매치 `75`, 고위험 IP `1` |
| 보안 헤더·쿠키·SRI | `GET /logtrace/dashboard` 응답 헤더 및 CDN 해시 대조 | `SameSite=Lax; HttpOnly`, 인라인 스크립트 0 건, CDN 3 종 `sha384` 일치 |
| CSRF·쿨다운·멱등성·404 | `curl` 시나리오 검증 | 무토큰 `POST` **403**, 접근 로그 내 `_csrf` **0 건**, 연속 업로드 **429**, `GET /ips` DB 쓰기 **0 건**, 없는 점검 삭제 **404** |
| HTTP 200 응답 시간 | macOS arm64, JDK 17.0.20.1, Tomcat 11.0.29 + MySQL 8.0.46 루프백, 웜업 3 회 후 5 회 중앙값 | `/dashboard` **3.52 ms**, `/cases` **2.12 ms**, `/cases/detail?id=1` **6.53 ms**, `/ips` **2.17 ms**, `/ips?selectedIp=185.220.101.1` **2.90 ms** |

---

## 4. 남은 한계와 운영 시 유의사항

1. **로컬 단일 사용자 전제 (인증 미포함)**: 과제 범위에 맞춰 별도 로그인·권한 체계를 두지 않은 대신 Tomcat과 MySQL을 `127.0.0.1` 루프백에만 바인딩했습니다. 외부 네트워크에 공개하려면 앞단에 리버스 프록시 TLS와 사용자 인증 계층을 먼저 추가해야 합니다.
2. **동기 요청 내 제한 시간 외부 보강**: 새 점검 업로드 시 외부 API 조회가 요청 스레드에서 최대 10 초(`CompletableFuture.allOf` 일괄 상한) 및 공인 IP 상위 25 개 한도로 수행됩니다. 수백 개 이상의 고유 공인 IP를 한꺼번에 보강해야 하는 대규모 환경에서는 별도 비동기 작업 큐 전환이 적합합니다.
3. **규칙 기반 탐지의 범위**: 8 종 정규식·토큰 규칙과 10 분 슬라이딩 윈도는 알려진 웹 공격 흔적과 자동화 스캔을 일관되게 가려내지만 애플리케이션 비즈니스 로직 악용이나 암호화된 본문(`POST` 바디) 내부 페이로드까지는 접속 로그 한 줄만으로 판별할 수 없습니다.
