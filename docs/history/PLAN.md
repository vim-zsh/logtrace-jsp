# [이력 문서] LogTrace 초기 상세 설계 및 구현 계획서

> [!NOTE]
> 이 문서는 개발 착수 전에 작성한 초기 설계 계획서 보관본입니다. 이후 전수 점검과 리팩터링을 거치면서 스키마(스냅숏 컬럼 추가), 탐지 규칙, 위험도 산식, 보안 설정이 변경되었습니다. 현재 코드와 일치하는 최신 명세는 [README.md](../../README.md), [01-ARCHITECTURE-AND-INFRA.md](../01-ARCHITECTURE-AND-INFRA.md)부터 [04-WEB-CONTROLLERS-AND-VIEWS.md](../04-WEB-CONTROLLERS-AND-VIEWS.md)까지, [AI_VERIFICATION.md](../AI_VERIFICATION.md), [AUDIT_REPORT.md](../AUDIT_REPORT.md)를 참고해 주십시오.

## 1. 프로젝트 목표와 배경

웹 서버(`Tomcat`, `Apache`, `Nginx`)를 운영할 때 쌓이는 `access.log` 파일에서 공격 의심 요청과 IP를 자동 추출하고, 공공·무료 외부 Open API로 공격 IP의 소속 기관·국가·악성 신고 이력·노출 포트를 수집해 MySQL에 저장·가공·시각화하는 MVC 웹 애플리케이션을 구현합니다.

본 설계는 두 가지 기준을 동시에 만족하도록 구성했습니다.
- **과제 평가 기준 충족** Maven, Servlet·JSP·JSTL, 외부 JSON API 파싱, JDBC·MySQL 저장, 검색·정렬·필터링·통계 가공, Bootstrap UI, 생성형 AI 활용 검증까지 8 개 개발 목표를 빠짐없이 반영합니다.
- **입문자 설명 가능성 확보** 복잡한 위협 인텔리전스 용어를 배제하고 HTTP 요청 구조, 7 종 웹 공격 패턴, 외부 IP 평판 대조, 3 요소 합산 위험도 점수처럼 직관적인 규칙만으로 동작 원리를 설명할 수 있게 설계합니다.

### 과제 필수 요건 매핑

| 과제 개발 목표 | LogTrace 구현 방식 |
| :--- | :--- |
| Maven 프로젝트 구성·관리 | `pom.xml` 및 Maven Wrapper(`mvnw`) 구성, WAR 패키징 |
| 외부 Open API 데이터 수집 | `java.net.http.HttpClient` 기반 KISA WHOIS, AbuseIPDB v2, Shodan InternetDB, RDAP JSON 연동 |
| JSON 파싱 및 객체 변환 | `Gson`을 사용해 외부 API 응답을 도메인 DTO 객체로 역직렬화 |
| JDBC·MySQL 데이터 저장·관리 | MySQL 8.0, `PreparedStatement` 기반 DAO, 트랜잭션 처리, 24 시간 유효기간(TTL) 캐싱 |
| Servlet·JSP 기반 MVC 구현 | Controller(Servlet), Service, DAO, View(`/WEB-INF/views/*.jsp`, JSTL) 계층 분리 및 스크립틀릿 금지 |
| 검색·정렬·필터링 및 가공 | 다중 조건 검색·필터, 화이트리스트 정렬, 100 점 만점 위험도 산출, 공격유형·국가·시간대별 통계 |
| Bootstrap UI 구현 | Bootstrap 5.3 + Chart.js 기반 대시보드, 사건 상세 분석표, 위험 등급 배지 |
| 생성형 AI 활용 및 결과 검증 | JUnit 5 단위 테스트(로그 파서, 위험도 계산, SQLi·XSS 방어) 및 `docs/AI_VERIFICATION.md` 검증 기록 |

---

## 2. User Review Required

> [!IMPORTANT]
> **계획 승인 후 저장소 내 플랜 파일 기록 안내**
> 현재 계획 모드의 안전 규칙에 따라 작업 공간 파일은 아직 수정하지 않았습니다. 본 계획을 승인해 주시면 첫 단계로 동일 내용을 프로젝트 저장소의 `docs/PLAN.md` 파일로 저장하고 커밋한 뒤 개발을 시작합니다.

> [!WARNING]
> **수업 제출용 Tomcat 버전 확인 필요**
> 현재 Mac 로컬에는 **Apache Tomcat 11.0.29 (`jakarta.servlet.*` 네임스페이스)**와 **MySQL 8.0.46**, **Java 17**이 설치되어 있습니다. 본 계획은 로컬 환경과 일치하는 **Tomcat 10·11 (Jakarta Servlet 6.0 / JSTL 3.0)** 기준으로 작성했습니다. 만약 교수님 채점 환경이나 실습실 서버가 **Tomcat 9 (`javax.servlet.*`)** 고정이라면 구현 전에 알려 주시기 바랍니다.

---

## 3. Open Questions

> [!NOTE]
> **확인 요청 사항 (기본 권장안 포함)**
> 1. **실행 WAS 기준** 로컬에 설치된 **Tomcat 11 (`jakarta.*`, 권장)** 기준으로 진행할지, 학교 실습실 호환용 **Tomcat 9 (`javax.*`)** 기준으로 맞출지 확인 부탁드립니다.
> 2. **외부 API 인증키 준비** KISA WHOIS(공공데이터포털)와 AbuseIPDB 키는 나중에 설정 파일(`config.properties`)에 입력만 하면 바로 작동하도록 비워 두고, 키가 없는 상태에서도 즉시 실제 외부 통신이 되도록 **무인증 무료 API(Shodan InternetDB + RDAP JSON) 자동 보완 구조(권장)**로 구현할지 확인 부탁드립니다.

---

## 4. 시스템 아키텍처 및 데이터 흐름

### 4.1 전체 MVC 및 외부 연동 구조

```mermaid
flowchart LR
    User["사용자 브라우저 (Bootstrap 5 + Chart.js)"]
    Controller["Servlet Controller 계층 (/dashboard, /cases, /ips)"]
    Service["Service 계층 (로그 파싱, API 보강, 위험도 산출)"]
    DAO["DAO 계층 (JDBC PreparedStatement)"]
    DB[("MySQL 8.0 (logtrace DB)")]
    API1["KISA WHOIS API (국내 IP 기관·주소)"]
    API2["AbuseIPDB v2 API (악성 신고 점수·횟수)"]
    API3["Shodan InternetDB + RDAP (무인증 포트·CVE·해외기관)"]

    User -->|"HTTP 요청 (로그 업로드, 검색·필터)"| Controller
    Controller -->|"DTO 전달"| Service
    Service -->|"캐시 조회 및 결과 저장"| DAO
    DAO <-->|"SQL"| DB
    Service -->|"캐시 미적중·만료 시 JSON 요청"| API1
    Service -->|"캐시 미적중·만료 시 JSON 요청"| API2
    Service -->|"기본·보완 JSON 요청"| API3
    Controller -->|"Request Attribute 바인딩"| View["JSP + JSTL View (/WEB-INF/views/*.jsp)"]
    View -->|"이스케이프된 HTML 응답"| User
```

### 4.2 데이터베이스 스키마 (ERD)

데이터베이스 이름은 `logtrace`이며 문자셋은 `utf8mb4`를 사용합니다. 정규화된 4 개 테이블로 사건 관리, 외부 API 캐싱, IP별 위험도 가공·판정, 원본 의심 로그 증거를 분리합니다.

```mermaid
erDiagram
    analysis_cases ||--o{ case_ip_findings : "포함"
    analysis_cases ||--o{ log_events : "추출"
    ip_intel_cache ||--o{ case_ip_findings : "참조"

    analysis_cases {
        BIGINT case_id PK
        VARCHAR title
        VARCHAR log_format
        VARCHAR original_filename
        CHAR file_sha256
        INT total_lines
        INT suspicious_events_count
        INT unique_ips_count
        INT high_risk_ips_count
        VARCHAR status
        TEXT analyst_memo
        DATETIME created_at
        DATETIME updated_at
    }

    ip_intel_cache {
        VARCHAR ip_address PK
        TINYINT is_private
        CHAR country_code
        VARCHAR org_name
        VARCHAR network_range
        INT abuse_confidence_score
        INT total_reports
        VARCHAR usage_type
        VARCHAR open_ports
        INT exposed_vulns_count
        VARCHAR hostnames
        VARCHAR source_apis
        JSON raw_json
        DATETIME fetched_at
    }

    case_ip_findings {
        BIGINT finding_id PK
        BIGINT case_id FK
        VARCHAR ip_address FK
        INT total_requests
        INT suspicious_requests
        INT error_status_count
        VARCHAR main_attack_types
        DATETIME first_seen_at
        DATETIME last_seen_at
        INT risk_score
        VARCHAR risk_level
        VARCHAR action_tag
        VARCHAR analyst_note
    }

    log_events {
        BIGINT event_id PK
        BIGINT case_id FK
        VARCHAR ip_address
        DATETIME event_time
        VARCHAR http_method
        VARCHAR request_uri
        INT status_code
        BIGINT response_bytes
        VARCHAR user_agent
        VARCHAR attack_type
        VARCHAR matched_rule
        TEXT raw_line
    }
```

---

## 5. 핵심 도메인 로직 설계 (파싱·API·위험도 가공)

### 5.1 접속 로그 파싱 및 7 종 공격 탐지 규칙

Apache·Nginx·Tomcat의 Combined 및 Common 로그 형식을 정규식으로 파싱합니다. URL 인코딩(`%27`, `%2e%2e%2f` 등)을 우회하는 시도를 잡기 위해 검사 전에 1 회 안전 디코딩 후 소문자 기준으로 매칭합니다.

1. `SQLI` (SQL Injection 시도)
   - 요청 경로·쿼리에 `' or `, `union select`, `information_schema`, `sleep(`, `benchmark(`, `waitfor delay` 포함
2. `PATH_TRAVERSAL` (경로 탐색 시도)
   - `../`, `..\`, `/etc/passwd`, `/proc/self`, `boot.ini`, `win.ini` 포함
3. `XSS` (스크립트 삽입 시도)
   - `<script`, `javascript:`, `onerror=`, `onload=`, `<svg` 포함
4. `SENSITIVE_FILE_SCAN` (민감 경로·설정 파일 탐색)
   - `/.env`, `/.git`, `/wp-admin`, `/wp-login.php`, `/phpmyadmin`, `/manager/html`, `/actuator`, `.bak`, `.sql` 접근
5. `SCANNER_UA` (자동화 해킹 도구 User-Agent)
   - User-Agent에 `sqlmap`, `nikto`, `nmap`, `masscan`, `dirbuster`, `gobuster`, `nuclei`, `zgrab` 포함
6. `BRUTE_FORCE_AUTH` (인증 무차별 대입 징후)
   - 동일 IP에서 로그인·관리자 경로 요청에 `401` 또는 `403` 응답이 5 회 이상 발생
7. `EXCESSIVE_404` (디렉터리·파일 무차별 스캔 징후)
   - 동일 IP에서 `404` 응답이 10 회 이상 반복 발생

### 5.2 외부 Open API 다중 수집 및 DB 캐싱 전략

로그 한 파일에서 같은 IP가 수백 번 등장하더라도 IP 단위로 중복을 제거한 뒤 외부 API를 호출합니다.

1. **사설·루프백 IP 선별** `127.0.0.1`, `10.x.x.x`, `192.168.x.x`, `172.16.x.x∼172.31.x.x`는 외부 API를 호출하지 않고 `INTERNAL`로 즉시 분류합니다.
2. **MySQL 캐시 확인 (`ip_intel_cache`)** `fetched_at`이 최근 24 시간 이내인 레코드가 있으면 외부 API 호출 없이 DB 데이터를 재사용합니다. (강제 새로고침 버튼을 누른 경우에만 재호출)
3. **다중 API 조합 호출**
   - **Shodan InternetDB** (`https://internetdb.shodan.io/{ip}`, 키 불필요) 오픈 포트(`ports`), 노출 취약점 수(`vulns`), 호스트명 조회
   - **RDAP JSON** (`https://rdap.org/ip/{ip}`, 키 불필요) 기본 국가 코드, 네트워크 대역, 해외 기관명 조회
   - **KISA WHOIS 오픈API** (`config.properties`에 키 설정 시 활성화) 국내 IP(`KR`)에 대해 한글 기관명(`orgName`)과 주소 정밀 보강
   - **AbuseIPDB v2 API** (`config.properties`에 키 설정 시 활성화) 글로벌 악성 신고 신뢰도(`abuseConfidenceScore`, 0∼100), 누적 신고 수(`totalReports`), ISP, 용도 조회

### 5.3 복합 위험도 점수(0∼100 점) 산출 공식

수집한 원본 데이터를 단순 나열하지 않고, 세 가지 요소를 합산해 직관적인 위험도 점수와 등급을 산출합니다.

$$\text{RiskScore} = \min\left(100,\; S_{\text{log}} + S_{\text{abuse}} + S_{\text{infra}}\right)$$

- **로그 공격 행위 점수 $S_{\text{log}}$ (최대 50 점)**
  - 직접 공격 페이로드(`SQLI`, `PATH_TRAVERSAL`, `XSS`, `SCANNER_UA`) 1 건 이상 존재 시 기본 25 점
  - 탐색·무차별 징후(`SENSITIVE_FILE_SCAN`, `BRUTE_FORCE_AUTH`, `EXCESSIVE_404`)만 존재 시 기본 15 점
  - 의심 요청 건수 가산점 $\min(25,\; \text{suspiciousRequests} \times 2)$ 합산 후 최대 50 점 상한 적용
- **외부 악성 평판 점수 $S_{\text{abuse}}$ (최대 40 점)**
  - AbuseIPDB 연동 시 $\text{round}(\text{abuseConfidenceScore} \times 0.4)$ 반영
  - AbuseIPDB 키 미설정 환경에서는 다중 공격 유형 결합(2 종 이상 +10 점, 3 종 이상 +20 점)으로 보정
- **인프라 노출 가산점 $S_{\text{infra}}$ (최대 10 점)**
  - Shodan InternetDB에서 노출 CVE(`exposed_vulns_count > 0`) 확인 시 +5 점
  - 원격관리·프록시 포트(`22`, `23`, `3389`, `3128`, `8080`) 개방 시 +5 점
- **최종 등급 분류**
  - `70∼100 점` → `HIGH` (위험·차단 권고)
  - `35∼69 점` → `MEDIUM` (주의·검토 필요)
  - `0∼34 점` → `LOW` (낮음·관찰)

---

## 6. 화면 구성 및 URL 라우팅 설계

모든 JSP 파일은 `/WEB-INF/views/` 아래에 배치해 브라우저에서 `.jsp` 경로로 직접 접근하지 못하게 막고 반드시 Servlet을 거치도록 강제합니다.

| 화면명 | URL 및 HTTP 메서드 | 제공 기능 |
| :--- | :--- | :--- |
| 통합 대시보드 | `GET /dashboard` | 누적 사건·탐지 이벤트·고위험 IP 요약 카드, 공격 유형 분포 도넛 차트, 국가별 상위 공격 IP 막대 차트, 최근 분석 사건 5 건 |
| 새 로그 분석 등록 | `GET /cases/new`, `POST /cases/new` | 사건 제목·메모 입력, `.log`/`.txt` 파일 업로드(최대 10 MB) 또는 텍스트 직접 붙여넣기, **시연용 샘플 로그 자동 채우기 버튼**, SHA-256 해시 생성 및 분석 실행 |
| 사건 목록 관리 | `GET /cases`, `POST /cases/delete` | 사건 상태(`OPEN`, `IN_REVIEW`, `RESOLVED`) 필터, 제목 키워드 검색, 정렬(최신순·고위험순·이벤트순), 사건 삭제 |
| 사건 상세·포렌식 뷰 | `GET /cases/detail`, `POST /cases/update`, `POST /findings/update` | 사건 메타데이터(원본 SHA-256 무결성 해시 포함) 및 사건 상태·메모 수정, 시간대별 요청 추이 차트, **의심 IP 판정 테이블**(위험등급·국가·조치태그 필터, 위험도·요청수 정렬, 조치 태그·메모 저장), **개별 공격 로그 증거 테이블**(공격유형 필터, 키워드 검색, 페이징) |
| IP 인텔리전스 조회소 | `GET /ips`, `POST /ips/lookup`, `POST /ips/refresh` | 단일 IP 즉시 조회(로그 파일 없이도 외부 API 테스트·저장 가능), DB에 누적된 전체 IP 캐시 목록 검색·정렬 및 만료 캐시 재수집 |

---

## 7. Proposed Changes

### 프로젝트 문서 및 빌드·DB 초기화 계층

#### [NEW] docs/PLAN.md
승인된 본 설계 계획서를 프로젝트 저장소에 보관하는 문서입니다.

#### [NEW] pom.xml
Java 17, WAR 패키징, Jakarta Servlet 6.0(`provided`), Jakarta JSP·JSTL 3.0(`jakarta.servlet.jsp.jstl-api` + `org.glassfish.web:jakarta.servlet.jsp.jstl`), MySQL Connector/J `8.4.0`, HikariCP, Gson, SLF4J, JUnit 5 의존성을 정의합니다.

#### [NEW] sql/schema.sql
`logtrace` 데이터베이스와 4 개 테이블(`analysis_cases`, `ip_intel_cache`, `case_ip_findings`, `log_events`) 및 검색·집계용 인덱스를 생성하는 DDL 스크립트입니다.

#### [NEW] sample-logs/sample_access.log
정상 사용자 트래픽과 함께 SQL Injection, `/.env` 탐색, `../etc/passwd` 경로 탐색, `sqlmap` 스캐너, 관리자 로그인 401 반복, 실존 공개 IP(예: Cloudflare, Google DNS, 공개 테스트 대역 등)가 섞여 있어 1 클릭으로 전체 기능을 시연·검증할 수 있는 샘플 로그 파일입니다.

#### [NEW] src/main/resources/config.example.properties
DB 접속 정보와 `KISA_WHOIS_API_KEY`, `ABUSEIPDB_API_KEY` 설정 예시 파일입니다. 실제 키를 담는 `config.properties`는 `.gitignore`로 이미 제외되어 있습니다.

---

### 공통 설정·보안 필터 계층 (`com.logtrace.config`, `com.logtrace.filter`)

#### [NEW] AppConfig.java
환경변수와 `config.properties`에서 DB 접속 정보, API 키, 타임아웃, 캐시 유효시간(기본 24 시간)을 로드합니다.

#### [NEW] DataSourceProvider.java
HikariCP 커넥션 풀을 초기화하고 애플리케이션 종료 시(`ServletContextListener`) 안전하게 정리합니다.

#### [NEW] SecurityHeadersFilter.java
모든 요청·응답에 UTF-8 인코딩을 지정하고, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy` 응답 헤더를 부여해 외부 로그·API 문자열로 인한 브라우저 스크립트 실행 위험을 이중으로 차단합니다.

---

### 모델·DTO 및 DAO 계층 (`com.logtrace.model`, `com.logtrace.dao`)

#### [NEW] AnalysisCase.java / IpIntel.java / CaseIpFinding.java / LogEvent.java / DashboardStats.java
테이블과 화면 전달용 데이터를 담는 불변·표준 Java 객체입니다.

#### [NEW] AnalysisCaseDao.java / IpIntelCacheDao.java / CaseIpFindingDao.java / LogEventDao.java / StatsDao.java
모든 SQL을 `PreparedStatement`로 작성합니다. 동적 정렬(`ORDER BY`) 파라미터는 `Map<String, String>` 화이트리스트 매핑만 허용해 SQL Injection 가능성을 원천 차단합니다. 대량 `log_events` 저장 시에는 JDBC `addBatch()`·`executeBatch()`와 트랜잭션 커밋을 적용해 수천 줄 로그도 빠르게 적재합니다.

---

### 서비스 및 외부 API 클라이언트 계층 (`com.logtrace.service`, `com.logtrace.client`)

#### [NEW] AccessLogParser.java
Combined·Common 로그 정규식 파싱, URL 안전 디코딩, 7 종 공격 규칙 판별, 원본 텍스트 SHA-256 해시 계산(`MessageDigest`)을 담당합니다.

#### [NEW] InternetDbClient.java / RdapClient.java / KisaWhoisClient.java / AbuseIpDbClient.java
`java.net.http.HttpClient`(연결·응답 타임아웃 4 초)와 `Gson`으로 각 외부 API를 호출하고 표준 부분 결과 객체로 변환합니다. 특정 외부 API가 일시 장애나 호출 제한(HTTP 429)을 반환해도 전체 분석이 멈추지 않고 나머지 API 결과와 로그 점수로 분석을 완료하도록 격리합니다.

#### [NEW] ThreatEnrichmentService.java
사설 IP 제외, `ip_intel_cache` 만료 여부 확인, 외부 API 조합 호출 및 병합 저장을 조율합니다. 한 번의 로그 업로드에서 고유 외부 IP가 과도하게 많을 때 응답 지연을 막기 위해 의심 요청 상위 N 개(기본 25 개) 고유 IP를 우선 실시간 보강합니다.

#### [NEW] RiskScoringService.java
명시된 3 요소 합산 공식($S_{\text{log}} + S_{\text{abuse}} + S_{\text{infra}}$)으로 0∼100 점 점수와 `HIGH`·`MEDIUM`·`LOW` 등급을 산출합니다.

#### [NEW] CaseAnalysisService.java
로그 파싱 → IP 외부 보강 → 위험도 산출 → 사건·판정·이벤트 트랜잭션 일괄 저장 흐름과 사건·판정 수정·삭제 비즈니스 로직을 통합합니다.

---

### 컨트롤러(Servlet) 및 JSP·JSTL 뷰 계층 (`com.logtrace.controller`, `src/main/webapp`)

#### [NEW] DashboardServlet.java / CaseListServlet.java / CaseCreateServlet.java / CaseDetailServlet.java / IpLookupServlet.java
요청 파라미터 검증 후 Service를 호출하고 `/WEB-INF/views/*.jsp`로 포워딩(조회) 또는 PRG(Post-Redirect-Get, 등록·수정·삭제) 패턴으로 리다이렉트합니다.

#### [NEW] header.jspf / footer.jspf / dashboard.jsp / case-form.jsp / case-list.jsp / case-detail.jsp / ip-lookup.jsp / error.jsp
Bootstrap 5.3 기반 반응형 UI를 구성하며 모든 동적 문자열 출력에 `<c:out value="..." />`를 적용합니다.

#### [NEW] docs/AI_VERIFICATION.md
과제 평가 항목인 "생성형 AI 활용 및 코드 구조·동작 원리 검증"을 뒷받침하기 위해 모듈별 역할, 정규식·위험도 공식 검증 사례, 시큐어 코딩 점검 내역을 학생 본인이 발표·보고서에 바로 참고할 수 있게 정리합니다.

---

## 8. Verification Plan

### 8.1 환경 준비 및 자동화 단위 테스트 (JUnit 5)

Maven 설치(또는 `./mvnw` 구성) 후 아래 명령으로 파서·위험도 산식·보안 검증 로직을 테스트합니다.

```bash
mvn clean test
```

검증할 단위 테스트 목록은 다음과 같습니다.
- `AccessLogParserTest` 정상 요청 통과 여부, URL 인코딩된 SQLi(`%27%20OR%201=1`)·경로 탐색(`..%2fetc%2fpasswd`)·스캐너 UA·반복 401/404 탐지 정확도, SHA-256 해시 일치 여부 검증
- `RiskScoringServiceTest` 경계값(0 점, 34 점, 35 점, 69 점, 70 점, 100 점 초과 상한 처리) 및 API 키 유무별 점수 계산 검증
- `ApiJsonParsingTest` KISA WHOIS, AbuseIPDB v2, Shodan InternetDB, RDAP 실제 응답 샘플 JSON에 대한 Gson 파싱 및 누락 필드 방어 검증
- `SortWhitelistTest` 허용되지 않은 정렬 파라미터(`risk_score; DROP TABLE--`) 입력 시 기본 안전 컬럼으로 대체되는지 검증

### 8.2 통합 빌드·DB·서버 기동 검증

1. 로컬 MySQL 8.0 기동 후 `sql/schema.sql` 적용 및 테이블 생성 확인
2. `mvn clean package`로 `target/logtrace.war` 빌드 성공 확인
3. 로컬 Tomcat 11에 배포 후 실제 엔드포인트 동작 검증
   - `sample_access.log` 업로드 → 파싱 건수, 외부 API 실시간 수집(`ip_intel_cache` 적재), 위험도 점수 계산, `case_ip_findings` 및 `log_events` 저장 확인
   - 동일 IP 재분석 시 외부 호출 없이 DB 캐시가 재사용되는지 확인
   - 검색·필터·정렬 파라미터 조합 동작과 조치 태그·메모 수정·사건 삭제(CASCADE) 동작 확인
   - 로그 내 `<script>alert(1)</script>` 공격 문자열이 사건 상세 화면에서 스크립트로 실행되지 않고 문자열 그대로 안전하게 렌더링되는지 확인

### 8.3 사용자 수동 확인 항목

구현 및 브라우저 검증 완료 후 아래 두 가지만 직접 확인해 주시면 됩니다.
1. 웹 브라우저에서 대시보드와 사건 상세 화면의 구성을 살펴보고 발표 시 설명하기 어색한 용어나 레이아웃이 있는지 확인
2. (선택) 공공데이터포털 KISA WHOIS 인증키와 AbuseIPDB 무료 키를 발급받아 `config.properties`에 넣었을 때 국내 기관명과 신고 점수가 추가로 표시되는지 확인
