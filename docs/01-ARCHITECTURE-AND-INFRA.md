# 01. 시스템 아키텍처 및 인프라 계층 명세

이 문서는 LogTrace의 계층 구조, 디렉터리 구성, 로컬 격리 실행 스크립트(`MySQL 8.0`·`Tomcat 11`), Maven 빌드 설정, 공통 설정·커넥션 풀·보안 필터 계층, 공통 유틸리티(`com.logtrace.util`), 공유 모델(`com.logtrace.model`)을 실제 코드 기준으로 설명합니다.

관련 문서: [README.md](../README.md) | [02. 데이터베이스 및 DAO](02-DATABASE-AND-DAO.md) | [03. 분석 엔진 및 외부 API](03-ENGINE-AND-API.md) | [04. 웹 컨트롤러 및 뷰](04-WEB-CONTROLLERS-AND-VIEWS.md) | [AI 활용 및 검증 기록](AI_VERIFICATION.md) | [전수 점검 보고서](AUDIT_REPORT.md)

---

## 1. 전체 계층 구조

LogTrace는 Jakarta Servlet 6.0과 JSP 3.1·JSTL 3.0 기반의 MVC 2 웹 애플리케이션입니다. 브라우저 요청은 `SecurityHeadersFilter`에서 인코딩 설정, 보안 헤더 부여, `POST` 본문·헤더 CSRF 검증을 거친 뒤 서블릿 컨트롤러로 전달됩니다. 서비스 계층은 스트리밍 로그 파싱, 비동기 외부 API 보강, 위험도 점수 계산, 보고서·차단 목록 생성을 수행하고 DAO 계층은 HikariCP 커넥션 풀과 `PreparedStatement`로 MySQL 8.0에 접근합니다.

```mermaid
flowchart LR
    Browser["브라우저 (Bootstrap 5.3.3 + Chart.js 4.4.4)"]
    Filter["SecurityHeadersFilter (UTF-8, CSP, CSRF 검증)"]
    Controller["Controller (5 개 Servlet + WebUtil)"]
    View["JSP 6 종 / JSPF 2 종 / Tag 4 종"]
    Service["Service (AccessLogParser, ThreatEnrichment, RiskScoring, ThreatGuide, CaseAnalysis, CaseExport)"]
    Client["외부 API Client (InternetDB, RDAP, KISA WHOIS, AbuseIPDB)"]
    DAO["DAO (5 개 DAO + JdbcHelper)"]
    Pool["DataSourceProvider (HikariCP)"]
    DB[("독립 MySQL 8.0 (127.0.0.1:3316 / logtrace)")]
    Config["AppConfig (외부 파일·환경변수 1 회 로딩)"]

    Browser -->|"HTTP 요청"| Filter
    Filter --> Controller
    Controller --> Service
    Service --> Client
    Service --> DAO
    DAO --> Pool
    Pool <-->|"JDBC PreparedStatement"| DB
    Config -.->|"DB 접속·타임아웃·API 키"| Pool
    Config -.->|"타임아웃·TTL·IP 상한"| Service
    Controller -->|"Request Attribute"| View
    View -->|"이스케이프된 HTML"| Browser
```

### 패키지 및 디렉터리 구조

메인 Java 소스 **39 개 파일(9 개 패키지)**, JUnit 5 테스트 **7 개 파일(53 건)**, JSP **6 종**·JSPF **2 종**·JSTL 커스텀 태그 **4 종**, 정적 스크립트·스타일시트로 구성됩니다.

```text
jsp-ex/
├── pom.xml                                  # Java 17(-Xlint:all), WAR 패키징(config.properties 제외)
├── README.md                                # 프로젝트 개요, 빠른 시작, 실측 요약
├── docs/                                    # 계층별 기술 명세 및 점검·검증 문서
│   ├── 01-ARCHITECTURE-AND-INFRA.md
│   ├── 02-DATABASE-AND-DAO.md
│   ├── 03-ENGINE-AND-API.md
│   ├── 04-WEB-CONTROLLERS-AND-VIEWS.md
│   ├── AI_VERIFICATION.md
│   ├── AUDIT_REPORT.md
│   └── history/                             # 초기 계획서 보관본 (PLAN.md, IDEAL_STATE_PLAN.md)
├── scripts/
│   ├── start-local-mysql.sh                 # 127.0.0.1:3316 독립 MySQL 기동 및 스키마 마이그레이션
│   ├── stop-local-mysql.sh                  # 독립 MySQL 종료 및 프로세스 소멸 확인
│   ├── start-local-tomcat.sh                # 127.0.0.1:8080 독립 Tomcat 11 배포·기동
│   └── stop-local-tomcat.sh                 # 독립 Tomcat 11 종료 및 정리
├── sql/
│   └── schema.sql                           # 테이블 4 종, 인덱스 19 개, 외래키 2 개, CHECK 3 개
├── sample-logs/
│   └── sample_access.log                    # 시연·회귀 검증용 샘플 로그 (95 줄)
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
    │   │   ├── config.properties            # 로컬 전용 설정 (.gitignore 및 WAR 패키징 제외)
    │   │   └── sample_access.log            # 클래스패스 내장 샘플 로그 (95 줄, sample-logs와 동일)
    │   └── webapp/
    │       ├── META-INF/context.xml         # SameSite=Lax 쿠키 및 멀티파트 필터 파싱 허용
    │       ├── assets/
    │       │   ├── css/app.css              # 보안 점검 콘솔 스타일시트 (68 개 클래스 전수 사용)
    │       │   └── js/app.js                # 차트·복사·파일 크기 검사·확인창 외부 스크립트
    │       └── WEB-INF/
    │           ├── web.xml                  # Servlet 6.0, 스크립틀릿 금지, 에러 페이지 매핑
    │           ├── tags/                    # caseStatusPill.tag, riskPill.tag, caseFilterInputs.tag, pagination.tag
    │           └── views/                   # common/{header,footer}.jspf + JSP 6 종
    └── test/java/com/logtrace/  (7)         # AccessLogParserTest, RiskScoringServiceTest, DaoWhitelistTest, ThreatGuideTest, ApiJsonParsingTest, SecurityAndExportTest, ThreatEnrichmentTest
```

---

## 2. 로컬 격리 실행 환경 및 스크립트 동작

개발 장비의 기존 MySQL(`3306`)이나 다른 Tomcat 인스턴스와 충돌하지 않고 인증 기능이 없는 과제용 웹앱이 공유 네트워크에 노출되지 않도록 두 서버 모두 루프백 인터페이스(`127.0.0.1`)에만 바인딩합니다.

### 2.1 독립 MySQL 8.0 스크립트 (`scripts/start-local-mysql.sh`, `stop-local-mysql.sh`)

- **바이너리 탐색 및 포트 사전 점검**: `MYSQL_BIN_DIR` 환경변수를 먼저 확인하고 Homebrew(`/opt/homebrew/opt/mysql@8.0/bin` 등)와 `PATH` 순서로 `mysqld`를 찾습니다. 기동 전 `lsof`로 `MYSQL_PORT`(기본 `3316`) 점유 여부를 검사해 다른 프로세스와 충돌하면 즉시 오류를 출력합니다.
- **격리 실행 옵션**: `.local-mysql/` 아래에 `data`, `mysql.sock`, `mysql.pid`, `mysql.err`를 두고 `--bind-address=127.0.0.1`, `--port=3316`, `--mysqlx=0`, `--default-time-zone='+09:00'`, `--character-set-server=utf8mb4`, `--collation-server=utf8mb4_unicode_ci` 옵션으로 기동합니다.
- **비밀번호 우선순위 존중**: `LOGTRACE_DB_PASSWORD` 환경변수 -> `src/main/resources/config.properties`의 `db.password` -> 기본값 `logtrace1234` 순서로 비밀번호를 읽어 `'logtrace'@'127.0.0.1'` 및 `'logtrace'@'localhost'` 계정에 적용합니다.
- **무중단 V2 스키마 마이그레이션**: 기존 V1 테이블(`matched_rules_count` 컬럼 미존재)이 감지되면 사용자 데이터 유무를 확인해 스냅숏 컬럼 13 개 추가, `fk_findings_ip` 외래키 제거, 기존 캐시 값 백필, `INVALID_IP` 행 정리, 인덱스 및 `CHECK` 제약 추가를 자동으로 수행한 뒤 `sql/schema.sql`을 적용합니다.
- **안전 종료**: `stop-local-mysql.sh`는 `mysqladmin shutdown` 후 프로세스 종료를 확인하며 잔존 시 `SIGTERM` 전송 후 `kill -0` 루프로 실제 소멸을 확인한 뒤 PID 파일을 지웁니다.

### 2.2 독립 Tomcat 11 스크립트 (`scripts/start-local-tomcat.sh`, `stop-local-tomcat.sh`)

- **필수 명령 및 버전 검증**: 시작 시 `python3`와 `curl` 설치 여부를 확인하고 `version.sh` 출력에서 Tomcat 메이저 버전이 10 미만(Jakarta Servlet 미지원)이면 즉시 중단합니다.
- **루프백 바인딩 및 포트 격리**: `python3`로 `.local-tomcat/conf/server.xml`의 `<Server>` 종료 포트를 `127.0.0.1:8006`(`TOMCAT_SHUTDOWN_PORT`)으로, 활성 HTTP/1.1 `<Connector>`를 `address="127.0.0.1"`(`TOMCAT_BIND_ADDRESS`)과 `port="8080"`(`TOMCAT_PORT`)으로 패치합니다.
- **외부 설정 파일 주입**: `src/main/resources/config.properties`가 있으면 WAR 내부에 넣지 않고 `.local-tomcat/conf/logtrace.properties`(`chmod 600`)로 복사해 애플리케이션이 읽게 합니다.
- **깨끗한 재배포 및 기동 확인**: 이전 압축 해제 디렉터리(`webapps/logtrace`)와 작업 캐시(`work/Catalina`)를 비운 뒤 `target/logtrace.war`를 복사해 기동하고 최대 20 초 동안 `http://127.0.0.1:8080/logtrace/dashboard`의 HTTP 200 응답을 확인합니다.

---

## 3. Maven 빌드 및 의존성 구성 (`pom.xml`)

프로젝트 좌표는 `com.logtrace:logtrace:1.0.0-SNAPSHOT`(`war` 패키징)입니다.

| 구분 | 아티팩트 / 플러그인 | 버전 | 역할 및 주요 설정 |
| :--- | :--- | :--- | :--- |
| WAS 제공 API | `jakarta.servlet:jakarta.servlet-api`, `jakarta.servlet.jsp:jakarta.servlet.jsp-api` | `6.0.0`, `3.1.1` | `provided` 스코프, Tomcat 11 런타임 제공 |
| JSTL 3.0 | `jakarta.servlet.jsp.jstl-api`, `org.glassfish.web:jakarta.servlet.jsp.jstl` | `3.0.0`, `3.0.1` | 스크립틀릿 없는 JSP 렌더링 및 `<c:out>` 이스케이프 |
| DB·풀 | `com.mysql:mysql-connector-j`, `com.zaxxer:HikariCP` | `8.4.0`, `5.1.0` | MySQL 8.0 JDBC 드라이버 및 커넥션 풀(`rewriteBatchedStatements=true`) |
| JSON·로깅 | `com.google.code.gson:gson`, `org.slf4j:slf4j-api`·`slf4j-simple` | `2.11.0`, `2.0.16` | 외부 API JSON 파싱, 엄격 JSON 검증, 차트 데이터 직렬화, 표준 로깅 |
| 단위 테스트 | `org.junit.jupiter:junit-jupiter` | `5.10.3` | JUnit 5(`@Test`, `@ParameterizedTest`) 테스트 스위트 실행 |
| 컴파일러 플러그인 | `maven-compiler-plugin` | `3.13.0` | `<release>17</release>` 및 `<compilerArgs><arg>-Xlint:all</arg></compilerArgs>` 상시 활성화 |
| WAR 플러그인 | `maven-war-plugin` | `3.4.0` | `<packagingExcludes>WEB-INF/classes/config.properties</packagingExcludes>`로 로컬 비밀값 유출 차단 |
| 테스트 플러그인 | `maven-surefire-plugin` | `3.2.5` | JUnit 5 테스트 자동 탐지 및 실행 |

---

## 4. 설정·커넥션 풀·보안 필터 계층

### 4.1 `AppConfig` (`com.logtrace.config.AppConfig`)

클래스 로딩 시 정적 초기화 블록에서 설정을 한 번 읽어 상수에 보관합니다. 설정 파일 탐색 순서와 값 우선순위는 다음과 같습니다.

1. **운영체제 환경변수** (비어 있지 않은 값 우선 적용, DB 비밀번호는 빈 문자열도 허용하도록 `!= null` 기준 판별)
2. **외부 설정 파일** (첫 번째로 발견된 파일 로드): `LOGTRACE_CONFIG_FILE` 환경변수 또는 `-Dlogtrace.config.file` 시스템 속성 -> `${catalina.base}/conf/logtrace.properties` -> 작업 디렉터리의 `src/main/resources/config.properties` -> 클래스패스 `config.properties`
3. **기본 템플릿**: 클래스패스 `config.example.properties`
4. **코드 내장 기본값**

| 메서드 | 환경변수 | 프로퍼티 키 | 코드 기본값 |
| :--- | :--- | :--- | :--- |
| `getDbUrl()` | `LOGTRACE_DB_URL` | `db.url` | `jdbc:mysql://127.0.0.1:3316/logtrace?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=Asia/Seoul&characterEncoding=UTF-8` |
| `getDbUser()` | `LOGTRACE_DB_USER` | `db.user` | `logtrace` |
| `getDbPassword()` | `LOGTRACE_DB_PASSWORD` | `db.password` | `""` (`config.example.properties` 기준 `logtrace1234`) |
| `getKisaWhoisApiKey()` | `KISA_DATA_GO_KR_SERVICE_KEY`, `KISA_WHOIS_API_KEY` | `kisa.whois.api.key` | `""` |
| `getAbuseIpDbApiKey()` | `ABUSEIPDB_API_KEY` | `abuseipdb.api.key` | `""` |
| `getApiTimeoutSeconds()` | `LOGTRACE_API_TIMEOUT_SECONDS` | `api.timeout.seconds` | `4` |
| `getCacheTtlHours()` | `LOGTRACE_CACHE_TTL_HOURS` | `cache.ttl.hours` | `24` |
| `getEnrichmentMaxIps()` | `LOGTRACE_ENRICHMENT_MAX_IPS` | `enrichment.max.ips` | `25` |
| `getAssetVersion()` | 없음 | 없음 | `Long.toString(System.currentTimeMillis())` (`?v=` 캐시 무효화용) |

### 4.2 `DataSourceProvider` 및 `AppLifecycleListener`

- `DataSourceProvider`: 이중 검사 잠금으로 `HikariDataSource`(`maximumPoolSize=8`, `minimumIdle=1`, `connectionTimeout=5000ms`, `cachePrepStmts=true`, `useServerPrepStmts=true`, `rewriteBatchedStatements=true`)를 지연 생성합니다. `close()` 호출 시 `shuttingDown = true` 플래그를 세워 애플리케이션 종료 이후 지연 호출이 새 커넥션 풀을 다시 열지 못하도록 `IllegalStateException`을 던지며 재배포 시작 시 `AppLifecycleListener.contextInitialized()`가 `markRunning()`으로 상태를 복원합니다.
- `AppLifecycleListener`: `contextDestroyed()`에서 공유 보강 스레드풀(`CaseAnalysisService.shutdownExecutor()`), HikariCP 풀(`DataSourceProvider.close()`), MySQL `AbandonedConnectionCleanupThread`, 웹앱 클래스로더 소속 JDBC 드라이버를 순서대로 해제합니다.

### 4.3 `CsrfTokenUtil` 및 `META-INF/context.xml`

- `META-INF/context.xml`에 `<Context allowCasualMultipartParsing="true"><CookieProcessor sameSiteCookies="lax" /></Context>`를 선언했습니다. 세션 쿠키에 `SameSite=Lax`가 자동 부착되며 `@MultipartConfig` 서블릿 앞단의 필터에서도 멀티파트 본문 내 숨김 필드를 바로 읽습니다.
- `CsrfTokenUtil`: `SecureRandom` 32 바이트 난수를 `HexFormat`으로 인코딩한 64 자 세션 토큰(`LOGTRACE_CSRF_TOKEN`)을 발급·회전(`rotateToken`)하고 `MessageDigest.isEqual`로 상수 시간 비교를 수행합니다. `extractSubmittedToken`은 `X-CSRF-Token` 헤더와 `POST` 본문 `_csrf` 파라미터만 인정하며 URL 쿼리 문자열(`?_csrf=...`)로만 전달된 토큰은 명시적으로 거부해 접근 로그와 브라우저 이력에 토큰이 남지 않게 막습니다.

### 4.4 `SecurityHeadersFilter` (`@WebFilter("/*")`)

모든 요청·응답에 UTF-8 인코딩과 보안 헤더를 일괄 적용합니다.
- **보안 헤더**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- **CSP 정책**: `default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`
- **캐시 제어 및 CSRF 차단**: `/assets/` 정적 파일에 `v=` 버전 쿼리가 있으면 `public, max-age=31536000, immutable`을 부여하고 동적 화면에는 `Cache-Control: no-store, max-age=0`과 `assetVersion`·`csrfToken` 속성을 설정합니다. 유효한 CSRF 토큰이 없는 `POST` 요청은 즉시 HTTP `403`과 함께 `error.jsp`로 포워드합니다.

---

## 5. 공통 유틸리티 및 공유 모델 명세

### 5.1 `com.logtrace.util` 패키지 (2 개 클래스)

| 클래스 | 주요 멤버 및 역할 |
| :--- | :--- |
| `StringUtil` | 전 계층에서 중복되던 문자열·CSV 처리를 통합한 유틸리티입니다. `isBlank`, `trimToNull`, `trimToEmpty`, `nonNull`, `defaultIfBlank`, `truncate(value, maxLength)`, `firstNonBlank(String...)`, `normalizeCountryCode`(2 자 대문자 정규화), `splitCsvSet`, `collectCsvTokens`, `containsCsvTokenIgnoreCase`를 제공합니다. |
| `DateTimeUtil` | 애플리케이션 표준 시간대 `APP_ZONE = ZoneId.of("Asia/Seoul")`와 표시 포맷터 `DISPLAY_FORMATTER`(`yyyy-MM-dd HH:mm:ss`)를 정의합니다. `now()`로 KST 현재 시각을 생성하고 `formatDateTime(LocalDateTime)`으로 `null` 안전 문자열(`null`이면 `"-"`)을 반환해 JSP에서 불안정한 문자열 잘라내기를 쓰지 않게 합니다. |

### 5.2 `com.logtrace.model` 패키지 (9 개 타입)

| 타입명 | 분류 | 주요 필드 및 헬퍼 메서드 |
| :--- | :--- | :--- |
| `RiskLevel` | `enum` | `HIGH(70)`, `MEDIUM(35)`, `LOW(0)` 임계값 정의 및 `fromScore(int)`, `resolveCode(int)` 제공 |
| `AnalysisCase` | DTO | `caseId`, `title`, `logFormat`(기본 `"AUTO"`), `originalFilename`, `fileSha256`, `totalLines`, `suspiciousEventsCount`(고유 의심 줄 수), `matchedRulesCount`(규칙 매치 행 수), `uniqueIpsCount`, `highRiskIpsCount`, `status`(`"OPEN"`), `analystMemo`, `createdAt`, `updatedAt` + `getCreatedAtFormatted()`, `getUpdatedAtFormatted()` |
| `IpIntel` | DTO | `ipAddress`, `privateIp`, `countryCode`, `orgName`, `networkRange`, `abuseConfidenceScore`, `totalReports`, `usageType`, `openPorts`, `exposedVulnsCount`, `hostnames`, `sourceApis`, `rawJson`, `fetchedAt` + `getFetchedAtFormatted()`, `isAbuseChecked()`, `isInvalidIp()` |
| `CaseIpFinding` | DTO | 요청 통계(`totalRequests`, `suspiciousRequests`, `errorStatusCount`, `mainAttackTypes`, `firstSeenAt`, `lastSeenAt`), 점수·판정(`riskScore`, `scoreLog`, `scoreAbuse`, `scoreInfra`, `riskLevel`, `actionTag`, `analystNote`), 한국어 안내(`riskReasonSummary`, `recommendedAction`), 평판 스냅숏(`privateIp`, `countryCode`, `orgName`, `networkRange`, `usageType`, `abuseConfidenceScore`, `totalReports`, `openPorts`, `exposedVulnsCount`, `sourceApis`) + `applyIntelSnapshot(IpIntel)`, `isAbuseChecked()`, `isInvalidIp()`, `getFirstSeenAtFormatted()`, `getLastSeenAtFormatted()` |
| `ParsedLogLine` | DTO | 파싱된 단일 로그 줄의 공통 필드(`ipAddress`, `eventTime`, `httpMethod`, `requestUri`, `statusCode`, `responseBytes`, `userAgent`, `rawLine`) 및 `getEventTimeFormatted()` |
| `LogEvent` | DTO | `ParsedLogLine`을 상속해 필드 중복을 없애고 `eventId`, `caseId`, `attackType`, `matchedRule`과 정적 팩토리 `fromParsedLine(line, attackType, matchedRule)`을 추가한 이벤트 객체 |
| `FindingFilter` | 필터 DTO | `keyword`, `riskLevel`, `countryCode`, `actionTag`, `sortBy`, `sortDir` + 차단 목록 대상 지정 여부를 판별하는 `hasExplicitTargetFilter()`, `isUnfiltered()` |
| `EventFilter` | 필터 DTO | `keyword`, `attackType`, `ipAddress`, `page`(최소 1), `pageSize`(기본 25) |
| `DashboardStats` | 집계 DTO | `totalCases`, `totalSuspiciousEvents`, `totalTrackedIps`, `highRiskFindingsCount`, `attackTypeCounts`, `countryCounts`, `hourlyCounts`, `recentCases` |
