# 01. 시스템 아키텍처 및 인프라 계층 명세

이 문서는 LogTrace의 계층 구조, 디렉터리 구성, 로컬 격리 실행 스크립트(`MySQL 8.0`, `Tomcat 11`), Maven 빌드 설정, 설정 및 커넥션 풀, 보안 필터, 공통 유틸리티(`com.logtrace.util`), 공유 모델(`com.logtrace.model`)을 코드 기준으로 설명합니다.

관련 문서: [README.md](../README.md) | [02. 데이터베이스 및 DAO](02-DATABASE-AND-DAO.md) | [03. 분석 엔진 및 외부 API](03-ENGINE-AND-API.md) | [04. 웹 컨트롤러 및 뷰](04-WEB-CONTROLLERS-AND-VIEWS.md)

---

## 1. 전체 계층 구조

LogTrace는 Jakarta Servlet 6.0, JSP 3.1, JSTL 3.0 기반의 MVC 웹 애플리케이션입니다. 브라우저 요청은 `SecurityHeadersFilter`에서 인코딩 설정, 보안 헤더 부여, POST 본문 및 헤더 CSRF 검증을 거친 뒤 서블릿 컨트롤러로 전달됩니다. 서비스 계층은 스트리밍 로그 파싱, 배치 캐시 조회 및 비동기 외부 API 보강, 위험도 점수 계산, 보고서와 차단 목록 생성을 담당하고 DAO 계층은 HikariCP 커넥션 풀과 `PreparedStatement`로 MySQL 8.0에 접근합니다.

```mermaid
flowchart LR
    Browser["브라우저 (Bootstrap 5.3.3 + Chart.js 4.4.4)"]
    Filter["SecurityHeadersFilter (UTF-8, CSP, CSRF 검증)"]
    Controller["Controller (5개 Servlet + WebUtil)"]
    View["JSP 6종 / JSPF 2종 / Tag 4종"]
    Service["Service (AccessLogParser, ThreatEnrichment, RiskScoring, ThreatGuide, CaseAnalysis, CaseExport)"]
    Client["외부 API Client (InternetDB, RDAP, KISA WHOIS, AbuseIPDB)"]
    DAO["DAO (5개 DAO + JdbcHelper)"]
    Pool["DataSourceProvider (HikariCP)"]
    DB[("독립 MySQL 8.0 (127.0.0.1:3316 / logtrace)")]
    Config["AppConfig (외부 파일 및 환경변수 로드)"]

    Browser -->|"HTTP 요청"| Filter
    Filter --> Controller
    Controller --> Service
    Service --> Client
    Service --> DAO
    DAO --> Pool
    Pool <-->|"JDBC PreparedStatement"| DB
    Config -.->|"DB 접속 정보"| Pool
    Config -.->|"타임아웃, TTL, IP 상한"| Service
    Controller -->|"Request Attribute"| View
    View -->|"이스케이프된 HTML"| Browser
```

### 패키지 및 디렉터리 구조

메인 Java 소스 **39개 파일(9개 패키지)**, JUnit 5 테스트 **7개 파일(53건)**, JSP **6종**, JSPF **2종**, JSTL 커스텀 태그 **4종**, 외부 스크립트와 스타일시트로 구성됩니다.

```text
jsp-ex/
├── pom.xml                                  # Java 17(-Xlint:all), WAR 패키징(config.properties 제외)
├── README.md                                # 프로젝트 개요 및 실행 안내
├── docs/                                    # 계층별 설계 문서
│   ├── 01-ARCHITECTURE-AND-INFRA.md
│   ├── 02-DATABASE-AND-DAO.md
│   ├── 03-ENGINE-AND-API.md
│   └── 04-WEB-CONTROLLERS-AND-VIEWS.md
├── scripts/
│   ├── start-local-mysql.sh                 # 127.0.0.1:3316 독립 MySQL 기동 및 스키마 적용
│   ├── stop-local-mysql.sh                  # 독립 MySQL 종료
│   ├── start-local-tomcat.sh                # 127.0.0.1:8080 독립 Tomcat 11 배포 및 기동
│   └── stop-local-tomcat.sh                 # 독립 Tomcat 11 종료
├── sql/
│   └── schema.sql                           # 테이블 4종, 인덱스 19개, 외래키 2개, CHECK 3개
├── sample-logs/
│   └── sample_access.log                    # 시연용 샘플 접속 로그 (95줄)
└── src/
    ├── main/
    │   ├── java/com/logtrace/
    │   │   ├── client/      (5)             # ApiClientSupport, InternetDbClient, RdapClient, KisaWhoisClient, AbuseIpDbClient
    │   │   ├── config/      (3)             # AppConfig, DataSourceProvider, AppLifecycleListener
    │   │   ├── controller/  (6)             # WebUtil, DashboardServlet, CaseListServlet, CaseCreateServlet, CaseDetailServlet, IpLookupServlet
    │   │   ├── dao/         (6)             # JdbcHelper, AnalysisCaseDao, IpIntelCacheDao, CaseIpFindingDao, LogEventDao, StatsDao
    │   │   ├── filter/      (1)             # SecurityHeadersFilter
    │   │   ├── model/       (9)             # RiskLevel, AnalysisCase, IpIntel, CaseIpFinding, ParsedLogLine, LogEvent, FindingFilter, EventFilter, DashboardStats
    │   │   ├── security/    (1)             # CsrfTokenUtil
    │   │   ├── service/     (6)             # AccessLogParser, ThreatEnrichmentService, RiskScoringService, ThreatGuide, CaseAnalysisService, CaseExportService
    │   │   └── util/        (2)             # StringUtil, DateTimeUtil
    │   ├── resources/
    │   │   ├── config.example.properties    # 기본 설정 템플릿
    │   │   └── sample_access.log            # 클래스패스 내장 샘플 로그 (95줄)
    │   └── webapp/
    │       ├── META-INF/context.xml         # SameSite=Lax 쿠키 및 멀티파트 파싱 설정
    │       ├── assets/
    │       │   ├── css/app.css              # 애플리케이션 스타일시트
    │       │   └── js/app.js                # 차트, 복사, 파일 용량 검사, 확인창 스크립트
    │       └── WEB-INF/
    │           ├── web.xml                  # Servlet 6.0, 스크립틀릿 금지, 에러 페이지 매핑
    │           ├── tags/                    # caseStatusPill.tag, riskPill.tag, caseFilterInputs.tag, pagination.tag
    │           └── views/                   # common/{header,footer}.jspf + JSP 6종
    └── test/java/com/logtrace/  (7)         # AccessLogParserTest, RiskScoringServiceTest, DaoWhitelistTest, ThreatGuideTest, ApiJsonParsingTest, SecurityAndExportTest, ThreatEnrichmentTest
```

---

## 2. 로컬 격리 실행 환경 및 스크립트 동작

개발 장비의 기존 MySQL(`3306`)이나 다른 Tomcat 인스턴스와 충돌하지 않도록 두 서버 모두 루프백 인터페이스(`127.0.0.1`)에만 바인딩합니다.

### 2.1 독립 MySQL 8.0 스크립트 (`scripts/start-local-mysql.sh`, `stop-local-mysql.sh`)

- **바이너리 탐색 및 포트 확인**: `MYSQL_BIN_DIR` 환경변수, Homebrew 경로, `PATH` 순서로 `mysqld`를 찾고 `lsof`로 포트 `3316` 충돌 여부를 확인합니다.
- **격리 실행 옵션**: `.local-mysql/` 아래에 데이터 디렉터리와 소켓을 두고 `--bind-address=127.0.0.1`, `--port=3316`, `--mysqlx=0`, `--default-time-zone='+09:00'`, `--character-set-server=utf8mb4` 옵션으로 기동한 뒤 `sql/schema.sql`을 적용합니다.
- **비밀번호 우선순위**: `LOGTRACE_DB_PASSWORD` 환경변수, `src/main/resources/config.properties`의 `db.password`, 기본값 `logtrace1234` 순서로 비밀번호를 읽어 로컬 계정에 적용합니다.

### 2.2 독립 Tomcat 11 스크립트 (`scripts/start-local-tomcat.sh`, `stop-local-tomcat.sh`)

- **루프백 바인딩**: `.local-tomcat/conf/server.xml`의 종료 포트를 `127.0.0.1:8006`으로, HTTP/1.1 Connector를 `127.0.0.1:8080`으로 설정합니다.
- **외부 설정 파일 동기화**: `src/main/resources/config.properties`가 있으면 `.local-tomcat/conf/logtrace.properties`(`chmod 600`)로 복사하고, 없으면 이전 복사본을 제거해 설정이 남지 않게 합니다.
- **재배포 및 기동 확인**: 기존 압축 해제 디렉터리와 작업 캐시를 정리한 뒤 `target/logtrace.war`를 배포하고 `/logtrace/dashboard`의 HTTP 200 응답을 확인합니다.

---

## 3. Maven 빌드 및 의존성 구성 (`pom.xml`)

| 구분 | 아티팩트 / 플러그인 | 버전 | 역할 및 주요 설정 |
| :--- | :--- | :--- | :--- |
| WAS 제공 API | `jakarta.servlet-api`, `jakarta.servlet.jsp-api` | `6.0.0`, `3.1.1` | `provided` 스코프, Tomcat 11 런타임 제공 |
| JSTL 3.0 | `jakarta.servlet.jsp.jstl-api`, `jakarta.servlet.jsp.jstl` | `3.0.0`, `3.0.1` | JSTL 태그 렌더링 및 `<c:out>` 이스케이프 |
| DB 및 커넥션 풀 | `mysql-connector-j`, `HikariCP` | `8.4.0`, `5.1.0` | MySQL 8.0 JDBC 드라이버 및 커넥션 풀 |
| JSON 및 로깅 | `gson`, `slf4j-api`, `slf4j-simple` | `2.11.0`, `2.0.16` | 외부 API JSON 파싱, 차트 데이터 직렬화, 로깅 |
| 단위 테스트 | `junit-jupiter` | `5.10.3` | JUnit 5 단위 테스트 실행 |
| 빌드 플러그인 | `maven-compiler-plugin`, `maven-war-plugin`, `maven-surefire-plugin` | `3.13.0`, `3.4.0`, `3.2.5` | Java 17 `-Xlint:all` 컴파일 및 WAR 패키징 시 `config.properties` 제외 |

---

## 4. 설정, 커넥션 풀 및 보안 필터 계층

### 4.1 `AppConfig`
정적 초기화 블록에서 운영체제 환경변수, 외부 설정 파일(`LOGTRACE_CONFIG_FILE`, `${catalina.base}/conf/logtrace.properties`, `src/main/resources/config.properties`), 기본 템플릿(`config.example.properties`) 순서로 설정을 한 번 읽어 상수로 보관합니다.

### 4.2 `DataSourceProvider` 및 `AppLifecycleListener`
- `DataSourceProvider`: `HikariDataSource`(`maximumPoolSize=8`, `minimumIdle=2`, `prepStmtCacheSize=250`, `useServerPrepStmts=true`, `rewriteBatchedStatements=true`, `useLocalSessionState=true`, `elideSetAutoCommits=true`)를 지연 생성합니다.
- `AppLifecycleListener`: 애플리케이션 종료 시 보강 스레드풀(`CaseAnalysisService.shutdownExecutor()`), HTTP 클라이언트 스레드풀(`ApiClientSupport.shutdown()`), HikariCP 풀(`DataSourceProvider.close()`), MySQL 정리 스레드 및 JDBC 드라이버를 순서대로 해제합니다.

### 4.3 `CsrfTokenUtil` 및 `SecurityHeadersFilter`
- `CsrfTokenUtil`: `SecureRandom` 32바이트 난수로 생성한 64자리 세션 토큰(`LOGTRACE_CSRF_TOKEN`)을 발급하고 `MessageDigest.isEqual`로 비교합니다. `X-CSRF-Token` 헤더나 POST 본문 `_csrf` 파라미터만 인정하며, URL 쿼리 문자열로 전달된 `_csrf` 값(퍼센트 인코딩 및 다중 파라미터 포함)은 제외합니다.
- `SecurityHeadersFilter`: UTF-8 인코딩, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` 헤더를 부여합니다. 10MB 초과 멀티파트 요청은 HTTP `400`으로 안내하고, 유효한 CSRF 토큰이 없는 POST 요청은 HTTP `403`과 함께 `error.jsp`로 포워드합니다.

---

## 5. 공통 유틸리티 및 공유 모델 명세

### 5.1 `com.logtrace.util` 패키지 (2개 클래스)
- `StringUtil`: 문자열 공백 판별(`isBlank`), 트림, 길이 절단(`truncate`), 2자리 영문 국가 코드 정규화(`normalizeCountryCode`), URL 인코딩(`urlEncode`), CSV 토큰 파싱 및 무할당 대소문자 무시 비교(`containsCsvTokenIgnoreCase`)를 제공합니다.
- `DateTimeUtil`: 표준 시간대 `Asia/Seoul`과 표시 포맷(`yyyy-MM-dd HH:mm:ss`) 변환을 담당합니다.

### 5.2 `com.logtrace.model` 패키지 (9개 타입)
- `RiskLevel`: `HIGH(70)`, `MEDIUM(35)`, `LOW(0)` 기준 정의 및 `fromScore(int)`, `resolveCode(int)` 제공
- `AnalysisCase`: 점검 기록 메타데이터 및 집계 DTO
- `IpIntel`: 외부 위협 정보 캐시 및 단건 조회 DTO (`isAbuseChecked`, `isInvalidIp` 포함)
- `CaseIpFinding`: 점검별 IP 분석 결과, 세부 점수, 평판 스냅샷 DTO (`applyIntelSnapshot` 포함)
- `ParsedLogLine` / `LogEvent`: 파싱된 로그 줄 및 규칙 일치 상세 이벤트 DTO
- `FindingFilter` / `EventFilter`: 점검 상세 필터 및 조건 일치(`matches`, `isUnfiltered`) DTO
- `DashboardStats`: 전체 현황 요약 지표 및 차트 집계 DTO
