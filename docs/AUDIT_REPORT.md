# LogTrace 전수 점검 보고서

- 점검일: 2026-12-05
- 범위: Java 35개, JSP 6개, JSPF 2개, `app.js`, `app.css`, `schema.sql`, 스크립트 4개, 문서 8개, 테스트 5개 클래스(34건)
- 방식: 전체 코드 정독, 빌드·테스트 실행, 로컬 DB·Tomcat 실측, 탐지 규칙 시험 입력, 문서와 코드 대조

---

## 1. 결론 요약

과제용 MVC 웹 애플리케이션으로서 기본은 탄탄합니다. 계층 분리, 전 구간 `PreparedStatement`, `<c:out>` 출력, CSP, CSRF 토큰, CSV 수식 주입 방어가 갖춰져 있고 테스트 34건이 모두 통과합니다. CSS에서 쓰지 않는 클래스는 0개입니다.

문제는 화면 결과를 사용자가 그대로 믿었을 때 잘못된 조치로 이어지는 지점이 있다는 것입니다. 문서도 숫자와 주장이 코드와 어긋나는 곳이 여러 곳입니다. 먼저 고칠 항목은 다음 7가지입니다.

| 순위 | 문제 | 그대로 두면 생기는 결과 | 수정 난이도 |
| :-- | :-- | :-- | :-- |
| 1 | 방화벽 차단 목록이 위험도와 관계없이 모든 공인 IP를 담습니다 | Nginx·UFW 파일을 그대로 적용하면 정상 방문자도 차단됩니다. 샘플 로그로 만든 목록에는 8.8.8.8과 1.1.1.1까지 들어갑니다 | 낮음 |
| 2 | 소스 전체가 Git에 커밋돼 있지 않습니다 | `src`, `docs`, `pom.xml`, `sql`, `scripts`가 모두 추적되지 않습니다. 디스크 사고나 실수 한 번에 전부 사라질 수 있습니다 | 매우 낮음 |
| 3 | 로그인이 없는데 Tomcat이 모든 네트워크(`*:8080`)에서 요청을 받습니다 | 같은 Wi-Fi에 있는 사람이 점검 기록을 열람하고 삭제할 수 있습니다 | 낮음 |
| 4 | "의심 요청" 수가 부풀려집니다 | 한 줄이 여러 규칙에 걸리면 여러 건으로 셉니다. 샘플은 84건으로 표시되지만 실제 의심 줄은 57줄입니다(47% 과다) | 중간 |
| 5 | AbuseIPDB 키가 없을 때 "신고 신뢰도 0%, 누적 신고 0건"으로 표시합니다 | 조회하지 않은 상태를 "신고 이력 없음"으로 오해하게 됩니다 | 낮음 |
| 6 | 과거 점검 결과의 IP 정보와 세부 점수가 최신 캐시를 따라 바뀝니다 | IP를 재조회하면 지난 점검의 판단 근거가 달라집니다. 저장된 총점과 세부 점수 합도 어긋날 수 있습니다 | 중간 |
| 7 | 문서 주장이 코드와 다릅니다 | 평가자가 확인하면 바로 드러납니다. CSS 53/53(실제 68개), 경고 0건(실제 5건), 정의 없는 QA-01∼QA-10, AI 활용 기록이 없는 `AI_VERIFICATION.md`가 대표 사례입니다 | 낮음 |

---

## 2. 프로젝트 개요

LogTrace는 웹 서버 접속 로그(`access.log`)를 올리면 다음 순서로 처리합니다.

1. 7종 규칙으로 공격 의심 요청을 찾습니다.
2. 외부 API(Shodan InternetDB, RDAP, 선택 시 KISA WHOIS와 AbuseIPDB)로 IP 정보를 보강합니다.
3. IP마다 100점 만점 위험도를 계산합니다.
4. 결과를 MySQL에 저장하고 대시보드, 점검 상세, IP 조회 화면으로 보여 줍니다.

```mermaid
flowchart LR
    U["업로드 / 붙여넣기"] --> S["CaseCreateServlet"]
    S --> A["CaseAnalysisService"]
    A --> P["AccessLogParser (7종 규칙)"]
    A --> E["ThreatEnrichmentService"]
    E --> C[("ip_intel_cache")]
    E --> X["InternetDB / RDAP / KISA / AbuseIPDB"]
    A --> R["RiskScoringService"]
    A --> DB[("analysis_cases, case_ip_findings, log_events")]
    DB --> V["대시보드 / 점검 상세 / IP 조회 JSP"]
```

| 구분 | 내용 |
| :-- | :-- |
| 기술 | Java 17, Jakarta Servlet 6.0, JSP 3.1, JSTL 3.0, MySQL 8.0, HikariCP, Gson, Bootstrap 5.3.3, Chart.js 4.4.4 |
| 규모 | 소스·문서 약 12,600줄(문서 약 2,000줄 포함) |
| 테이블 | 4개, 보조 인덱스 포함 인덱스 19개 |
| 화면 | 대시보드, 새 점검, 점검 목록, 점검 상세, IP 조회, 오류 |

---

## 3. 직접 검증한 내용

| 항목 | 결과 |
| :-- | :-- |
| `mvn -o test` | 34/34 통과(파서 11, 위험도 6, API JSON 4, 화이트리스트·보안 8, 안내 문구 5) |
| `javac --release 17 -Xlint:all` | 경고 5건. 서블릿 5개에 `serialVersionUID`가 없어서 발생합니다. README의 "경고 0건"과 다릅니다 |
| 미사용 CSS 검사 | 선택자 68개 중 미사용 0개 |
| 로컬 DB 실측 | `log_events` 84행 중 서로 다른 원본 줄은 57개 |
| `ON DUPLICATE KEY UPDATE ... VALUES()` 재현 | MySQL 8.0.46에서 경고 1287(deprecated)이 발생합니다 |
| 탐지 규칙 시험 입력 8개 | 미탐 4개, 오탐 2개(4.2절 참고) |
| Tomcat 접근 로그 | `POST /logtrace/cases/new?_csrf=...` 형태로 CSRF 토큰이 기록된 줄 1건을 확인했습니다 |
| 수신 소켓 | `java ... TCP *:8080 (LISTEN)`으로 모든 인터페이스에서 받습니다 |
| WAR 내용 | `config.properties`(DB 비밀번호 포함)는 들어 있고 샘플 로그는 없습니다 |

---

## 4. 상세 발견 사항

심각도 기준은 다음과 같습니다.
- **높음**: 잘못된 조치나 데이터 유실로 이어집니다.
- **중간**: 결과를 오해하게 하거나 보안 약점이 됩니다.
- **낮음**: 품질과 유지보수 문제입니다.

### 4.1 기능 정확성

| ID | 심각도 | 문제 | 근거 | 해결 |
| :-- | :-- | :-- | :-- | :-- |
| F-1 | 높음 | 차단 목록이 필터가 없으면 LOW·BENIGN까지 모든 공인 IP를 포함합니다. 메뉴 이름은 "차단 대상 공인 IP 목록"입니다 | [CaseAnalysisService.java#L406-L442](../src/main/java/com/logtrace/service/CaseAnalysisService.java), [case-detail.jsp#L125-L134](../src/main/webapp/WEB-INF/views/case-detail.jsp) | 기본값을 `HIGH` 또는 `BLOCK_CANDIDATE`·`BLOCKED`로 제한합니다. 파일 머리에 포함 기준을 주석으로 적습니다 |
| F-2 | 중간 | `suspicious_events_count`가 (줄, 규칙) 조합마다 1건씩 셉니다. 화면 KPI 이름은 "감지된 의심 요청"입니다 | [AccessLogParser.java#L272-L316](../src/main/java/com/logtrace/service/AccessLogParser.java), 실측 84건과 57줄 | KPI를 고유 줄 수(IP별 `suspicious_requests` 합)로 바꿉니다. 규칙 매치 수는 별도 지표로 둡니다 |
| F-3 | 중간 | 점검 결과가 IP 정보를 저장하지 않고 `ip_intel_cache`를 실시간 조인합니다. 세부 점수(로그·평판·인프라)도 읽을 때마다 다시 계산합니다 | [CaseIpFindingDao.java#L27-L37](../src/main/java/com/logtrace/dao/CaseIpFindingDao.java), [CaseAnalysisService.java#L329-L339](../src/main/java/com/logtrace/service/CaseAnalysisService.java) | `case_ip_findings`에 분석 시점의 국가, 기관, 신고 점수, 포트, 세부 점수를 저장합니다(스냅숏) |
| F-4 | 중간 | AbuseIPDB 키가 있으면 다중 공격 보정(최대 20점)이 사라집니다. 같은 로그라도 키를 넣으면 위험도가 내려갈 수 있습니다. 키가 없으면 평판 점수 상한은 40점이 아니라 20점입니다 | [RiskScoringService.java#L154-L164](../src/main/java/com/logtrace/service/RiskScoringService.java) | 평판 점수와 다중 공격 보정을 독립 항목으로 나눕니다. 문서의 "최대 40점"도 고칩니다 |
| F-5 | 중간 | AbuseIPDB를 조회하지 않았는데 신고 신뢰도 0%와 누적 0건을 표시합니다 | [ip-lookup.jsp#L102-L110](../src/main/webapp/WEB-INF/views/ip-lookup.jsp) | `sourceApis`에 `ABUSEIPDB`가 없으면 "미조회(API 키 없음)"로 표시합니다 |
| F-6 | 중간 | 대시보드의 "의심 접속 국가 분포"가 의심 IP가 아니라 캐시된 모든 IP를 집계합니다. 정상 IP와 수동 조회 IP도 들어갑니다. "확인된 외부·내부 IP" KPI에는 IP가 아닌 문자열도 포함됩니다 | [StatsDao.java#L18-L81](../src/main/java/com/logtrace/dao/StatsDao.java) | `case_ip_findings`의 `suspicious_requests > 0`과 조인해 집계하거나 화면 제목을 바꿉니다 |
| F-7 | 낮음 | 로그 형식 선택(COMBINED/COMMON)이 분석에 아무 영향을 주지 않습니다. 파서는 정규식 하나로 두 형식을 모두 처리합니다 | [case-form.jsp#L77-L83](../src/main/webapp/WEB-INF/views/case-form.jsp) | 선택 항목을 없애고 "자동 인식"으로 표시합니다 |
| F-8 | 낮음 | IP가 아닌 문자열에 국가 코드 `NA`(나미비아 ISO 코드)와 "사설/내부망" 배지가 붙습니다 | [ThreatEnrichmentService.java#L373-L387](../src/main/java/com/logtrace/service/ThreatEnrichmentService.java) | 국가 코드는 `NULL`로 둡니다. `is_private`와 별도로 "비IP" 상태를 표시합니다 |
| F-9 | 낮음 | 병렬 보강이 시간 초과되면 기존 정상 캐시를 `API_UNAVAILABLE` 임시 값으로 덮어씁니다 | [CaseAnalysisService.java#L226-L238](../src/main/java/com/logtrace/service/CaseAnalysisService.java) | 시간 초과 시 기존 캐시가 있으면 그 값을 씁니다 |
| F-10 | 낮음 | 공격 유형이 없는데 평판 점수만으로 '주의' 등급이 되면 "정상 접속" 배지와 '주의' 배지가 같은 행에 함께 나옵니다 | [case-detail.jsp#L372-L425](../src/main/webapp/WEB-INF/views/case-detail.jsp) | "공격 패턴 없음"처럼 사실만 적는 문구로 바꿉니다 |
| F-11 | 낮음 | 샘플 로그를 WAR에 넣지 않고 `user.dir`과 배포 경로의 상위 폴더에서 찾습니다. 프로젝트 밖에 배포하면 16줄짜리 내장 샘플로 대체됩니다 | [CaseCreateServlet.java#L121-L156](../src/main/java/com/logtrace/controller/CaseCreateServlet.java) | 샘플을 `src/main/resources`로 옮겨 클래스패스에서 읽습니다. 내장 샘플은 삭제합니다 |
| F-12 | 낮음 | 날짜를 `fn:substring`으로 잘라 표시합니다. 화면마다 16자 또는 19자로 다르고, 초가 00이면 `LocalDateTime.toString()`이 초를 생략합니다 | dashboard.jsp L282, case-detail.jsp L98 | 서블릿이나 EL 함수 하나에서 `DateTimeFormatter`로 통일합니다 |
| F-13 | 낮음 | 없는 점검 ID를 삭제해도 "삭제했습니다"라고 표시합니다 | [CaseListServlet.java#L58-L60](../src/main/java/com/logtrace/controller/CaseListServlet.java) | `deleteCase` 반환값을 확인해 404를 돌려줍니다 |
| F-14 | 낮음 | SHA-256 설명이 "원본이 1글자도 변조되지 않았음을 증명"한다고 과장합니다. 원본 파일을 저장하지 않으므로 사용자가 원본을 따로 보관해야 대조할 수 있습니다. UTF-8이 아닌 바이트는 문자로 바뀐 뒤 해시돼서 `sha256sum` 결과와 다를 수 있습니다 | [case-detail.jsp#L174-L176](../src/main/webapp/WEB-INF/views/case-detail.jsp), [CaseCreateServlet.java#L80-L82](../src/main/java/com/logtrace/controller/CaseCreateServlet.java) | 업로드 바이트 원본으로 해시를 계산합니다. 문구는 "업로드 파일 지문"으로 낮춥니다 |

### 4.2 탐지 엔진 품질

시험 입력 결과는 다음과 같습니다.

| 입력 | 기대 | 실제 |
| :-- | :-- | :-- |
| `id=1+UNION+ALL+SELECT+1,2` | SQLI | 미탐 |
| `id=1/**/UNION/**/SELECT/**/1` | SQLI | 미탐 |
| `id=1%27%20AND%20%271%27=%271` | SQLI | 미탐 |
| `id=1;DROP TABLE users` | SQLI | 미탐 |
| `/docs/page?a=1=1` | 정상 | SQLI(오탐) |
| `/.github/workflows/ci.yml` | 정상 | 민감 파일 탐색(오탐) |
| 5일에 걸친 `/login` 401 5회 | 정상 | 무차별 대입 |

| ID | 심각도 | 문제 | 해결 |
| :-- | :-- | :-- | :-- |
| D-1 | 중간 | SQLi 토큰이 고정 문자열 8개뿐이라 공백 변형과 주석 우회를 놓칩니다 | `union\s+(all\s+)?select`처럼 정규식으로 만들고, 비교 전에 `/**/`를 제거해 정규화합니다 |
| D-2 | 중간 | 접근 로그에 흔한 공격군이 규칙에 없습니다. Log4Shell(`${jndi:`), 명령 주입(`;wget`, `\|sh`), Shellshock(User-Agent의 `() {`)이 대표적입니다 | 규칙 8∼10번으로 추가합니다 |
| D-3 | 중간 | 무차별 대입과 과다 404 규칙에 시간 범위가 없습니다 | "10분 안에 5회"처럼 슬라이딩 윈도로 판정합니다 |
| D-4 | 낮음 | 응답 코드를 반영하지 않아서 403으로 막힌 시도와 200으로 응답한 시도를 같은 점수로 봅니다 | 2xx 응답 공격에 가산점을 줍니다 |
| D-5 | 낮음 | 스캐너 User-Agent를 직접 공격(기본 25점)으로 분류합니다 | 탐색 유형(15점)으로 옮깁니다 |
| D-6 | 낮음 | IPv6를 정규화하지 않아 같은 주소가 다른 캐시 키가 됩니다. 문서용 대역(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)과 198.18.0.0/15를 예약 대역으로 보지 않아 외부 API로 조회합니다 | `InetAddress.getHostAddress()`로 정규화하고 예약 대역 표를 보강합니다 |

탐지 규칙은 [AccessLogParser.java#L60-L83](../src/main/java/com/logtrace/service/AccessLogParser.java), 예약 대역 판정은 [ThreatEnrichmentService.java#L158-L164](../src/main/java/com/logtrace/service/ThreatEnrichmentService.java)에 있습니다.

### 4.3 보안

**잘 되어 있는 부분**
- 전 구간 `PreparedStatement`와 `ORDER BY` 화이트리스트, `LIKE ... ESCAPE`를 씁니다.
- 출력은 `<c:out>`으로 하고 스크립틀릿을 금지합니다.
- 차트 JSON의 `<`를 이스케이프하고 CSV 수식 주입을 막습니다.
- 수정 쿼리에 `case_id`를 함께 걸어 다른 점검의 항목을 고칠 수 없습니다(IDOR 방어).
- CSRF 토큰을 `MessageDigest.isEqual`로 비교합니다.

| ID | 심각도 | 문제 | 근거 | 해결 |
| :-- | :-- | :-- | :-- | :-- |
| S-1 | 높음(공유 네트워크) | 인증과 권한 검사가 없는데 Tomcat이 `*:8080`에서 요청을 받습니다. 누구나 점검 기록을 열람·삭제하고 외부 조회를 실행할 수 있습니다 | 소켓 실측, [server.xml](../.local-tomcat/conf/server.xml) L70 | 시작 스크립트에서 Connector에 `address="127.0.0.1"`을 넣습니다. 공개 배포가 목표라면 로그인을 추가합니다 |
| S-2 | 중간 | 업로드 폼의 CSRF 토큰을 URL 쿼리에 넣어서 접근 로그와 브라우저 기록에 남습니다. 토큰은 세션 내내 바뀌지 않습니다 | [case-form.jsp#L23-L25](../src/main/webapp/WEB-INF/views/case-form.jsp), Tomcat 접근 로그 | 숨김 필드만 씁니다(`@MultipartConfig` 서블릿은 필터에서도 `getParameter`로 읽을 수 있습니다). 크기 초과 시에만 헤더로 대체합니다 |
| S-3 | 중간 | KISA WHOIS를 평문 `http://`로 호출하고 API 키를 쿼리에 넣습니다. 이 엔드포인트는 공공데이터포털(`https://apis.data.go.kr/B551505/whois/ip_address`, `serviceKey` 사용)로 이관된 것으로 보입니다 | [KisaWhoisClient.java#L14](../src/main/java/com/logtrace/client/KisaWhoisClient.java) | 새 HTTPS 엔드포인트로 옮기고 응답 구조를 다시 확인합니다 |
| S-4 | 중간 | CDN 스크립트에 SRI(`integrity`)가 없고 CSP가 `cdn.jsdelivr.net` 전체를 허용합니다. 주입 취약점이 하나라도 생기면 jsDelivr에 올라온 임의의 npm 패키지 스크립트를 실행할 수 있습니다 | [footer.jspf#L15-L19](../src/main/webapp/WEB-INF/views/common/footer.jspf), [SecurityHeadersFilter.java#L20-L29](../src/main/java/com/logtrace/filter/SecurityHeadersFilter.java) | Bootstrap과 Chart.js를 `assets/vendor`에 두고 CSP를 `script-src 'self'`로 줄입니다 |
| S-5 | 낮음 | `GET /ips?selectedIp=...`가 외부 API를 호출하고 DB에 씁니다. GET 요청에 부작용이 있습니다 | [IpLookupServlet.java#L40-L57](../src/main/java/com/logtrace/controller/IpLookupServlet.java) | GET은 캐시만 읽고, 조회는 POST에서만 합니다 |
| S-6 | 낮음 | DB 비밀번호가 든 `config.properties`가 WAR에 포함됩니다. 로컬 MySQL root 계정은 비밀번호가 없고, 앱 계정 비밀번호 `logtrace1234`가 스크립트와 문서에 하드코딩돼 있습니다 | WAR 목록, [start-local-mysql.sh#L50](../scripts/start-local-mysql.sh), L92-L95 | 비밀 값은 환경변수로만 받습니다. WAR 빌드에서 `config.properties`를 제외합니다 |
| S-7 | 낮음 | 세션 쿠키에 `SameSite`와 `Secure`가 없습니다 | [web.xml](../src/main/webapp/WEB-INF/web.xml) | `context.xml`의 `CookieProcessor`에 `sameSiteCookies="strict"`를 지정합니다 |
| S-8 | 낮음 | 업로드 한 번으로 외부 조회가 최대 25 IP × 4개 API만큼 일어나는데 요청 속도 제한이 없습니다 | [CaseAnalysisService.java#L145-L176](../src/main/java/com/logtrace/service/CaseAnalysisService.java) | 세션별 업로드 간격을 제한합니다 |

### 4.4 설계와 데이터 모델

| ID | 심각도 | 문제 | 해결 |
| :-- | :-- | :-- | :-- |
| A-1 | 중간 | 점검 결과가 외래 키로 캐시 테이블에 묶여 있습니다. IP가 아닌 문자열도 외래 키를 만족시키려고 캐시에 가짜 행을 만듭니다(F-3, F-8과 같은 원인) | 스냅숏 컬럼을 추가하고 `fk_findings_ip`를 없앱니다 |
| A-2 | 중간 | 분석이 업로드 요청 스레드에서 동기로 돕니다. 최대 25 IP, 스레드 4개, IP당 12초 대기를 순차로 받기 때문에 최악의 경우 수십 초간 화면이 멈춥니다 | 분석 작업을 큐에 넣고 상세 화면에서 진행 상태를 보여 줍니다(과제 범위라면 IP 상한을 10으로 낮춥니다) |
| A-3 | 낮음 | 상태값과 조치 태그를 `VARCHAR`에 넣고 앱에서만 검사합니다 | MySQL 8.0.16 이상의 `CHECK` 제약이나 `ENUM`을 씁니다 |
| A-4 | 낮음 | 마이그레이션 도구가 없고 `CREATE TABLE IF NOT EXISTS`만 씁니다. 기존 DB에는 컬럼·인덱스 변경이 반영되지 않습니다 | 버전 번호를 붙인 SQL 파일(`V2__snapshot.sql`)이나 Flyway를 씁니다 |
| A-5 | 낮음 | `CaseAnalysisService`(507줄)가 파싱 지휘, 스레드 풀, 트랜잭션, CSV, 차단 목록, 입력 검증을 모두 맡습니다 | 내보내기를 `ExportService`로, 병렬 보강을 `EnrichmentBatch`로 나눕니다 |
| A-6 | 낮음 | 시간대 기준이 섞여 있습니다. 이벤트 시각은 `Asia/Seoul` 고정, `fetched_at`은 JVM 기본 시간대, `created_at`은 MySQL `CURRENT_TIMESTAMP`를 따릅니다 | 한 기준(`Asia/Seoul` 또는 UTC)을 정해 `Clock`으로 주입합니다 |
| A-7 | 낮음 | `ip_intel_cache`를 정리하는 정책이 없어 계속 커지고, 점검 목록과 IP 목록에는 페이지 나누기가 없습니다 | TTL의 N배가 지난 미참조 행을 삭제하고 목록에 `LIMIT/OFFSET`을 적용합니다 |
| A-8 | 낮음 | `ON DUPLICATE KEY UPDATE col = VALUES(col)` 문법은 deprecated입니다(경고 1287) | `INSERT ... VALUES (...) AS new ON DUPLICATE KEY UPDATE col = new.col`로 바꿉니다 |

### 4.5 UI·UX와 디자인

**잘 되어 있는 부분**
- CSS 변수로 색과 글꼴을 토큰화했습니다.
- 등급 배지가 점·색·글자를 함께 써서 색만으로 의미를 전달하지 않습니다.
- `<details>`로 정보를 단계적으로 펼치고, 빈 상태 안내와 첫 사용 3단계 안내가 있습니다.

| ID | 심각도 | 문제 | 해결 |
| :-- | :-- | :-- | :-- |
| U-1 | 중간 | 용어가 섞여 있습니다. 화면은 "점검", 오류 메시지는 "케이스"("유효한 케이스 ID가 필요합니다"), 문서는 "사건"과 "케이스"를 씁니다 | 사용자에게 보이는 말은 "점검"으로 통일합니다 |
| U-2 | 중간 | 탐지 근거(`matched_rule`, 예: `URI matched: union select`)를 저장하지만 화면에 보여 주지 않습니다. 사용자는 왜 의심 요청인지 알 수 없습니다 | 상세 기록 표의 "탐지된 위험 유형" 아래에 근거를 표시합니다 |
| U-3 | 중간 | 유형별 권장 조치 문구 7개(`AttackMeta.actionHint`)를 작성해 두고 어디에도 표시하지 않습니다 | 새 점검 화면의 규칙 설명과 상세 화면 유형 칩 툴팁에 노출합니다 |
| U-4 | 낮음 | "해외 악성 신고 이력", "해외 보안망"이라는 표현이 정확하지 않습니다. AbuseIPDB는 국가와 무관한 신고 데이터베이스입니다 | "외부 악성 신고 이력(AbuseIPDB)"으로 바꿉니다 |
| U-5 | 낮음 | 도넛 차트 팔레트의 두 번째 색이 빨강(`#DC2626`)이라 위험 등급 색과 헷갈립니다. 차트 `canvas`에는 대체 텍스트가 없습니다 | 회색과 파랑 계열만 쓰고 `aria-label`이나 표 형태의 대체 내용을 넣습니다 |
| U-6 | 낮음 | 메모 입력란이 새 점검 화면에서는 여러 줄, 수정 화면에서는 한 줄입니다 | 둘 다 `textarea`로 맞춥니다 |
| U-7 | 낮음 | 파일 크기를 브라우저에서 미리 검사하지 않습니다. 10MB를 넘으면 업로드가 끝난 뒤에야 오류가 나옵니다 | `app.js`에서 `file.size`를 확인합니다 |
| U-8 | 낮음 | 샘플 로그가 1.1.1.1과 8.8.8.8(Cloudflare·Google 공개 DNS)을 공격자로 등장시킵니다. 시연 결과에 "Google DNS 차단 검토"가 나와 신뢰도를 떨어뜨립니다 | 실제 스캐너 대역이나 Tor 출구 노드 같은 IP로 바꿉니다 |

### 4.6 성능과 최적화

대시보드 4 ms 응답처럼 이미 충분히 빠른 부분은 더 다듬을 필요가 없습니다. 효과가 큰 순서대로 적습니다.

| ID | 문제 | 기대 효과 | 해결 |
| :-- | :-- | :-- | :-- |
| P-1 | 업로드 지연의 대부분이 외부 API 대기입니다. `future.get(12s)`를 순차로 호출해서 대기가 겹치지 않을 때가 있습니다 | 최악 지연 단축 | `CompletableFuture.allOf(...).orTimeout(전체 상한)` 하나로 묶습니다 |
| P-2 | 트랜잭션 안에서 캐시에서 읽은 IP 정보까지 모두 다시 upsert합니다 | 쓰기 횟수 감소, 동시 업로드 잠금 경합 감소 | 새로 조회한 IP만 저장합니다 |
| P-3 | 상세 화면 요청 한 번에 쿼리를 6∼7회 실행하고, 필터가 있으면 IP 결과를 두 번 조회합니다 | 쿼리 1회 감소 | 전체를 한 번 조회한 뒤 메모리에서 거릅니다(IP 수가 적어 부담이 없습니다) |
| P-4 | 업로드 파일 전체를 `String`으로 메모리에 올립니다(10MB 파일이면 문자열 약 20MB) | 메모리 사용 절반 이하 | `BufferedReader`로 줄 단위 스트리밍 파싱을 하고 해시는 `DigestInputStream`으로 동시에 계산합니다 |
| P-5 | `log_events`에 보조 인덱스가 5개 있습니다. `idx_findings_case_risk`는 기본 정렬(`risk_score DESC`)에 쓰이지 않고, `idx_ip_country`는 `is_private` 조건 때문에 커버링 인덱스가 아닙니다 | 쓰기 비용 감소 | `EXPLAIN`으로 확인한 뒤 `(case_id, risk_score)`, `(is_private, country_code)`로 바꿉니다 |
| P-6 | BOM 제거를 전체 문자열에 한 번, 줄마다 한 번 더 합니다 | 미미함 | 줄 단위 호출을 없앱니다 |

### 4.7 데드 코드

| 대상 | 위치 | 근거 | 조치 |
| :-- | :-- | :-- | :-- |
| 동기 `lookup()` 4개와 `ApiClientSupport.getJsonBody` | `client/*.java` | 호출하는 곳이 0곳입니다. 실제 경로는 `lookupAsync`입니다 | 삭제(약 50줄) |
| `AttackMeta.code`, `severity`, `actionHint` | [ThreatGuide.java#L388-L422](../src/main/java/com/logtrace/service/ThreatGuide.java) | 화면에서 쓰지 않습니다 | `actionHint`는 화면에 노출하고(U-3) 나머지는 삭제합니다 |
| `Verdict.highlightCount` | ThreatGuide.java | 모든 판정에서 계산하지만 화면에서 쓰지 않습니다 | 삭제 |
| 분석 시점의 `setScoreLog/Abuse/Infra` 호출 | [CaseAnalysisService.java#L121-L123](../src/main/java/com/logtrace/service/CaseAnalysisService.java) | DB에 컬럼이 없어 저장되지 않고 읽을 때 다시 계산합니다 | 스냅숏 컬럼을 추가하거나 삭제합니다 |
| `err=finding_not_found` 안내 분기 | [case-detail.jsp#L48-L52](../src/main/webapp/WEB-INF/views/case-detail.jsp) | 서블릿이 이 값으로 리다이렉트하지 않습니다(404 화면으로 보냄) | 삭제 |
| `FALLBACK_SAMPLE_LOG` | CaseCreateServlet.java L28-L45 | 샘플 파일 내용과 중복입니다 | F-11 해결 후 삭제 |
| `normalizeTitle`, 로그 형식 재정규화 | CaseAnalysisService.java L83-L86, L498-L506 | 서블릿이 이미 같은 처리를 합니다 | 한쪽에만 둡니다 |
| 로그 형식 선택 UI와 `log_format` 컬럼 | case-form.jsp | 동작에 영향이 없습니다(F-7) | 삭제 또는 자동 인식 결과 저장 |
| `JdbcHelper.isActiveFilter`의 `"ALL"` 처리 | JdbcHelper.java L104-L106 | UI는 `"ALL"`을 보내지 않습니다 | 단순화 |
| `CaseIpFinding.networkRange`, `usageType` | CaseIpFindingDao.java | 조회만 하고 상세 화면에 표시하지 않습니다 | 표시하거나 SELECT에서 뺍니다 |
| `AccessLogParser.parseLine` | AccessLogParser.java L141-L147 | 테스트에서만 씁니다 | 패키지 전용으로 낮춥니다 |
| `DataSourceProvider`의 풀 재생성 경로 | DataSourceProvider.java L19-L27 | 앱 종료 후 호출되면 풀을 새로 만들어 누수가 생깁니다 | 종료 플래그를 두고 예외를 던집니다 |
| `CsrfTokenUtil`의 헤더 토큰 경로 | CsrfTokenUtil.java L68-L71, L84-L85 | 헤더를 보내는 JS가 없습니다 | 유지해도 무해합니다(S-2 수정 시 활용) |

### 4.8 슬롭 점검(중복, 과잉 방어, 장황함)

**같은 코드가 여러 벌 있습니다.**
- `truncate`가 4벌(`WebUtil`, `AccessLogParser`, `ApiClientSupport`, `JdbcHelper`), `isBlank`가 2벌, `normalizeCountryCode`가 2벌 있습니다.
- 등급 상수 `LEVEL_HIGH/MEDIUM/LOW`가 `ThreatGuide`와 `RiskScoringService`에 따로 있습니다.
- `RiskScoringService` 안에 쉼표로 나누는 반복문이 3벌(`collectCsvTokens`, `containsCsvTokenIgnoreCase`, `hasHighRiskOpenPort`) 있습니다.
- `ParsedLogLine`과 `LogEvent`의 필드가 거의 같습니다.
- 처리 방법: `util/Strings` 하나, `RiskLevel` 열거형 하나로 모으고 CSV 분할은 `Set<String>`으로 한 번만 만듭니다.

**JSP 반복이 많습니다.**
- 필터 조건을 유지하는 숨김 필드와 `c:param` 블록이 [case-detail.jsp](../src/main/webapp/WEB-INF/views/case-detail.jsp)에 5번(약 45줄) 반복됩니다. 서버가 이미 `exportFilterQuery`와 `eventsPageBaseQuery`를 만들어 주는데 JSP가 같은 일을 다시 합니다.
- 상태 라벨·배지 매핑이 대시보드, 점검 목록, 점검 상세에 3번 반복됩니다.
- 처리 방법: 태그 파일 `WEB-INF/tags/statusPill.tag`, `filterHidden.tag` 두 개로 줄입니다.

**쓸모없는 방어 코드가 있습니다.**
- DAO는 `null`을 돌려주지 않는데 `cachedIps != null`, `stats == null`을 검사합니다.
- `dashboard.jsp`는 서블릿이 항상 채우는 `dashboardVerdict`에 대해 폴백 문구를 4번 준비합니다.
- `SQLException`을 `IllegalStateException`으로 감싸는 `try/catch`가 서비스에 13번 반복됩니다. DAO가 비검사 예외를 던지게 하면 한 곳으로 줄어듭니다.

**이름과 내용이 맞지 않습니다.**
- 테스트 클래스 `SortWhitelistTest`에 CSRF, CSV, 차단 목록 테스트가 섞여 있습니다.

**문서에 근거 없는 강조어가 많습니다.**
- "AI 티 완전 제거", "코드 청결성 100% 유지", "타협 없는 1:1 QA 검증", "성능 극대화"가 대표 사례입니다.
- 실제로는 객체를 만드는데 "무할당 스트리밍"이라고 적은 곳이 있습니다.
- "장식용 색깔 띠를 제거한"처럼 기능이 아니라 작업 이력을 적은 문장도 있습니다. 자세한 위치는 4.9절에 있습니다.

### 4.9 문서

대부분의 수치는 코드와 일치합니다. 파일 수, 테스트 34건과 메서드명, 인덱스 19개, DTO 8종, 의존성 버전, 임계값 5·10·50이 그렇습니다. 어긋나는 곳은 구현 세부 서술, 검증 명령, 성능·QA 주장에 몰려 있습니다.

**주요 불일치**

| 문서 위치 | 문서 주장 | 실제 | 심각도 |
| :-- | :-- | :-- | :-- |
| README L104, AI_VERIFICATION 전체 | "생성형 AI 활용 기록" | AI 활용 내역(프롬프트, AI가 만든 오류와 수정)이 없고 약 85%가 README와 01∼04 요약입니다 | 높음(과제 요건) |
| AI_VERIFICATION L81-90과 IDEAL_STATE_PLAN L64-69 | V-01∼V-06 결과 | 두 문서에서 번호의 의미가 다릅니다. V-06은 결과 칸이 "확인 대상"으로 비어 있습니다 | 높음 |
| README L39·L99 | QA-01∼QA-10 기준 | 어느 문서에도 정의가 없습니다 | 중간 |
| README L34, AI_VERIFICATION L98 | 경고 0건, `-Dmaven.compiler.compilerArgs=-Xlint:all` | 실제 경고는 5건입니다. 이 `-D` 값은 컴파일러 플러그인에 전달되지 않는 것으로 보입니다 | 중간 |
| README L39, 04 L95 등 | CSS 53/53 활성 | 68개입니다 | 중간 |
| README L22, AI_VERIFICATION L64 | 평판 점수 최대 40점 | 키가 없으면 최대 20점입니다 | 중간 |
| 03 L263 | 호출마다 스레드 풀을 만들고 종료 | 공유 정적 풀을 씁니다 | 중간 |
| 03 L117·L125 | HTTP 호출은 `lookup`, `getJsonBody` | 데드 코드이고 실제는 `*Async`입니다 | 중간 |
| 01 L236, 04 L131 | CSRF 쿼리 토큰은 "안전", API 키는 노출되지 않음 | 접근 로그에 토큰이 남고 KISA 키는 평문 HTTP로 전송됩니다 | 중간 |
| README L36-38 | 4.0 ms, 2.1∼3.8 ms, 2.75배 단축 | 측정 횟수와 조건이 없습니다. `POST /ips/lookup`은 302 리다이렉트 시간입니다 | 중간(검증 불가) |
| 03 L111 | `HEX_CHARS` 배열 사용 | `HexFormat`을 씁니다 | 낮음 |
| 02 L198 | `idx_ip_country`가 커버링 인덱스 | `is_private` 조건 때문에 커버링이 아닙니다 | 낮음 |

**중복과 폐기 대상**
- 같은 사실이 3∼5개 문서에 반복되며 약 2,000줄 중 25%(400줄 이상)로 추정합니다.
- 반복되는 내용은 7종 규칙 표, 위험도 공식, 테스트 표, 성능 수치, ERD, 빠른 시작, 보안 헤더입니다.
- `PLAN.md`에는 "User Review Required"와 "Open Questions"가 남아 있어 이력 문서로 보입니다.
- `IDEAL_STATE_PLAN.md`에는 개편 전 줄 번호와 작업자 모델 이름(`Gemini 4 Neon (High)`)이 들어 있습니다. 두 문서 모두 `docs/history/`로 옮기거나 지우는 편이 맞습니다.

**문체**
- 용어가 섞여 있습니다. 문서는 '사건'과 '케이스', 화면은 '점검'을 씁니다.
- 띄어쓰기가 섞여 있습니다. "7 종"과 "7종", "34 / 34"와 "34/34"가 함께 나옵니다.
- 오역이 있습니다. "폭발 디렉터리"는 exploded directory, "결정적 규칙"은 deterministic('결정론적'이 맞음)을 옮긴 말입니다.
- README의 "한 화면에서 처리"는 사실과 다릅니다. 실제로는 5개 화면입니다.

**권장 구성**
- 문서를 `README.md`(소개와 실행), `ARCHITECTURE.md`(01∼04 통합), `AI_USAGE.md`(실제 AI 활용 기록), `AUDIT_REPORT.md`(이 문서) 4개로 줄입니다.

### 4.10 스크립트, 빌드, 저장소

**저장소**
- 커밋은 1개뿐이고 소스 전체가 추적되지 않습니다(결론 2번).

**빌드**
- Maven Wrapper가 없어서 Maven 버전이 사람마다 달라집니다.
- 서블릿 5개에 `serialVersionUID` 경고가 있습니다.
- 정적 분석 도구(SpotBugs, Checkstyle)를 쓰지 않습니다.

**스크립트**
- 기본은 좋습니다. `set -euo pipefail`과 `$(dirname "$0")` 기준 경로를 쓰고 비밀번호를 명령줄 인자로 넘기지 않습니다.
- `start-local-tomcat.sh`
  - Tomcat 버전을 확인하지 않습니다. Homebrew에 설치된 어떤 버전이든 씁니다.
  - shutdown 포트 8005를 바꾸지 않아 다른 Tomcat과 충돌합니다.
  - 포트를 다른 프로세스가 쓰고 있는지 미리 확인하지 않습니다. 그 프로세스가 200을 돌려주면 기동 성공으로 오판할 수 있습니다.
  - README에 없는 `python3`와 `curl`에 의존합니다.
  - Connector 주소를 127.0.0.1로 바꾸지 않습니다(S-1).
- `start-local-mysql.sh`
  - 실행할 때마다 `ALTER USER`로 비밀번호를 `logtrace1234`로 되돌립니다. 그래서 `LOGTRACE_DB_PASSWORD`를 바꾸면 DB와 어긋납니다.
  - 포트 사전 점검이 없어서 30초를 기다린 뒤에야 실패합니다.
- `stop-local-mysql.sh`는 SIGTERM을 보내고 2초 뒤 PID 파일을 지웁니다. 프로세스가 살아 있어도 "not running"을 출력할 수 있습니다.

### 4.11 테스트

- **있는 테스트**: 파서, 점수, JSON 파싱, 화이트리스트, 안내 문구를 순수 단위 테스트 34건으로 확인합니다.
- **없는 테스트**
  - `analyzeAndSaveCase` 전체 흐름
  - `resolveIntel`의 캐시 분기(TTL 만료, 재시도, 강제 갱신 실패 시 보존)
  - DAO SQL
  - CSRF 필터 403 응답
  - 차단 목록 기본 필터
  - 의심 요청 집계 기준
  - 4.2절에서 찾은 미탐 사례의 회귀 테스트
- **권장**: MySQL Testcontainers로 DAO와 서비스를 통합 테스트하고, 시험 입력 표를 `@ParameterizedTest`로 옮깁니다.

---

## 5. 개선 순서

| 단계 | 소요 | 작업 |
| :-- | :-- | :-- |
| 1단계 | 1∼2시간 | Git 커밋, 차단 목록 기본 필터(F-1), Tomcat `127.0.0.1` 바인딩(S-1), AbuseIPDB 미조회 표시(F-5), 문서 수치 수정(4.9) |
| 2단계 | 1∼2일 | 의심 요청을 고유 줄로 집계(F-2), 점검 스냅숏 컬럼(F-3, A-1), CSRF 숨김 필드(S-2), `VALUES()` 교체(A-8), KISA HTTPS 이관(S-3), 데드 코드·중복 정리(4.7, 4.8), 탐지 근거와 권장 조치 노출(U-2, U-3), 용어 통일(U-1) |
| 3단계 | 선택 | 탐지 규칙 보강과 시간 범위(D-1∼D-3), 분석 비동기화(A-2), 페이지 나누기(A-7), CDN 로컬화(S-4), 문서 4개로 통합, 통합 테스트 |

---

## 6. 이번 점검의 한계

- 문서의 성능 수치(4.0 ms 등)는 다시 측정하지 않았습니다.
- 화면은 코드와 JSP를 기준으로 검토했고 브라우저로 직접 열어 보지는 않았습니다.
- KISA 엔드포인트 이관은 웹 검색 결과를 근거로 판단했습니다. API 키로 실제 호출해 보지는 않았습니다.
- 문서 대조 일부는 보조 에이전트가 수행했고, 핵심 수치는 직접 다시 확인했습니다.

---

## 7. 조치 완료 결과 (Remediation Summary)

- 조치 및 재검증일: 2026-12-05
- 최종 상태: 정적 컴파일(`javac --release 17 -Xlint:all -Werror`, 메인 39개·테스트 7개) **경고 0건·오류 0건**, JUnit 5 단위·회귀 테스트 **7개 클래스 53/53 통과**, `app.css` 선택자 **68/68 활성 사용**, 로컬 MySQL 8.0(`127.0.0.1:3316`) 및 Tomcat 11(`127.0.0.1:8080`) 엔드투엔드 재검증 통과.
- 참고: Git 커밋·변경 추적(결론 2번 및 4.10절 저장소 항목)은 사용자 환경 정책에 따라 자동 실행하지 않고 작업 트리에 변경분만 반영해 두었습니다.

### 7.1 기능 정확성 (`F-1`∼`F-14`)

| ID | 상태 | 조치 내용 및 검증 근거 |
| :-- | :--: | :-- |
| F-1 | 완료 | `CaseExportService.buildBlocklist`로 분리해 필터 미지정 시 `HIGH` 등급 또는 `BLOCK_CANDIDATE`·`BLOCKED` 공인 IP만 포함하고 `BENIGN`·사설·예약·비IP를 제외했습니다. 파일 상단에 `# Inclusion criteria:` 주석을 기록했습니다(`SecurityAndExportTest`, 라이브 `/cases/export` 검증). |
| F-2 | 완료 | `AccessLogParser.ParseResult`가 고유 의심 줄 수(`suspiciousLineCount`)와 규칙 매치 행 수(`suspiciousEvents.size()`)를 분리 집계합니다. `analysis_cases.suspicious_events_count`에는 고유 줄 수(샘플 58건)를, 신설 `matched_rules_count`에는 규칙 매치 수(75건)를 저장합니다. |
| F-3 | 완료 | `case_ip_findings`에 분석 시점 스냅숏 컬럼 13개(`score_log`, `score_abuse`, `score_infra`, 국가, 기관, 신고 점수·건수, 포트, CVE 수, 출처 등)를 저장하고 `populateBreakdown`이 스냅숏 점수를 보존해 사후 캐시 변경에도 과거 점검 점수가 바뀌지 않습니다. |
| F-4 | 완료 | `RiskScoringService.calculateAbuseScore`를 `min(40, abuseApiScore + diversityScore)`(`3종 이상 15점, 2종 8점`) 가산 구조로 개편해 AbuseIPDB 키 설정 시 점수가 내려가는 비단조성을 해소했습니다(`RiskScoringServiceTest` 전 조합 검증). |
| F-5 | 완료 | `CaseIpFinding.isAbuseChecked()`·`IpIntel.isAbuseChecked()`를 추가하고 `ABUSEIPDB` 미포함 시 `case-detail.jsp`, `ip-lookup.jsp`, `ThreatGuide`에서 `"미조회 (API 키 미설정)"`으로 표시합니다. |
| F-6 | 완료 | `StatsDao.queryTopCountryCounts`가 캐시 전체가 아닌 `case_ip_findings`(`is_private = 0 AND suspicious_requests > 0`)의 외부 의심 고유 IP만 집계하며 `total_tracked_ips`에서도 `INVALID_IP`를 제외했습니다. |
| F-7 | 완료 | `case-form.jsp`에서 동작 영향이 없던 로그 형식 선택창을 제거하고 기본값을 `'AUTO'` 자동 인식으로 통일했습니다. |
| F-8 | 완료 | `buildInvalidIpIntel`의 `privateIp`를 `false`로, `countryCode`를 `null`로 고쳐 나미비아(`NA`)·사설망 오분류를 없앴고 `IpIntelCacheDao`가 `INVALID_IP` 저장을 거부합니다. |
| F-9 | 완료 | 강제 새로고침이나 배치 시간 초과 시 유효한 기존 캐시가 있으면 `API_UNAVAILABLE`로 덮어쓰지 않고 보존합니다(`ThreatEnrichmentTest` 검증). |
| F-10 | 완료 | `case-detail.jsp`에서 공격 패턴이 없으나 평판 점수가 있는 행은 `"정상 접속"` 대신 중립 칩 `"로그 내 공격 패턴 없음"`을 출력합니다. |
| F-11 | 완료 | `src/main/resources/sample_access.log`를 WAR 클래스패스에 포함해 `CaseCreateServlet`이 우선 로드하며 중복 상수 `FALLBACK_SAMPLE_LOG`를 삭제했습니다. |
| F-12 | 완료 | `DateTimeUtil.formatDateTime`(`yyyy-MM-dd HH:mm:ss`) 기반 포맷팅 getter를 전 DTO에 추가하고 JSP의 `fn:substring` 날짜 절단을 전량 제거했습니다. |
| F-13 | 완료 | `CaseListServlet.doPost`(`/cases/delete`)가 `deleteCase` 반환값을 확인해 미존재 점검 번호면 HTTP `404`를 반환합니다. |
| F-14 | 완료 | `DigestInputStream`으로 업로드 원본 바이트 그대로 SHA-256을 계산해 비UTF-8 파일도 `shasum -a 256`과 일치하며 화면 안내 문구를 `"업로드 시점 원본 데이터의 SHA-256 해시값"`으로 바로잡았습니다. |

### 7.2 탐지 엔진 품질 (`D-1`∼`D-6`)

| ID | 상태 | 조치 내용 및 검증 근거 |
| :-- | :--: | :-- |
| D-1 | 완료 | `stripSqlComments`로 `/*...*/` 주석을 선형 시간에 제거하고 경계 정규식 6종을 적용해 `UNION ALL SELECT`, 주석 우회, 불리언 항진식, 다중 DDL/DML을 탐지하면서 `/docs/page?a=1=1` 오탐을 제거했습니다. |
| D-2 | 완료 | 8번째 규칙 `CMD_RCE`(Log4Shell `${jndi:`, Shellshock `() {`, `;wget`, `\|sh`, `` `id` ``, `/bin/sh`)를 URI·UA에 추가하고 `(?:^\|/)\.git(?:/\|[?#;]\|$` 경계 정규식으로 `/.github/workflows/ci.yml` 오탐을 해소했습니다. |
| D-3 | 완료 | `BRUTE_FORCE_AUTH`(5회)와 `EXCESSIVE_404`(10회)에 10분 슬라이딩 윈도(`THRESHOLD_WINDOW_MINUTES = 10`)를 적용해 여러 날에 걸친 정상 실패 오탐을 차단했습니다. |
| D-4 | 완료 | 직접 공격 4종 요청이 `2xx` 응답을 받은 경우 `S_log`에 `+5점`(상한 50점 내)을 가산합니다. |
| D-5 | 완료 | `SCANNER_UA`를 탐색·도구군(기본 15점)으로 조정했습니다. |
| D-6 | 완료 | `ThreatEnrichmentService.canonicalizeIp`로 압축·확장 IPv6 캐시 키를 단일화하고 RFC 5737(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) 및 RFC 2544(`198.18.0.0/15`) 대역을 예약 대역 판별에 추가했습니다. |

### 7.3 보안 (`S-1`∼`S-8`)

| ID | 상태 | 조치 내용 및 검증 근거 |
| :-- | :--: | :-- |
| S-1 | 완료 | `start-local-tomcat.sh`가 HTTP Connector를 `127.0.0.1:8080`, 종료 포트를 `127.0.0.1:8006`으로 바인딩합니다(`lsof` 검증 완료). |
| S-2 | 완료 | `META-INF/context.xml`에 `allowCasualMultipartParsing="true"`를 설정하고 `case-form.jsp` URL 쿼리의 `_csrf`를 제거했습니다. `CsrfTokenUtil`은 쿼리 전용 토큰을 거부하며 접근 로그 내 `_csrf` 기록이 0건임을 확인했습니다. |
| S-3 | 완료 | `KisaWhoisClient`를 공공데이터포털 공식 HTTPS(`https://apis.data.go.kr/B551505/whois/ip_address`, `serviceKey` 파라미터)로 이관하고 기인코딩 키 보존·응답 양식 호환·로그 `serviceKey=***` 마스킹을 적용했습니다. |
| S-4 | 완료 | `header.jspf`·`footer.jspf`의 Bootstrap 5.3.3 CSS/JS와 Chart.js 4.4.4 스크립트에 실측 검증한 `sha384` SRI(`integrity`, `crossorigin="anonymous"`)를 추가하고 CSP에서 불필요한 외부 `font-src`·`connect-src` 허용과 `object-src`를 닫았습니다. |
| S-5 | 완료 | `GET /ips?selectedIp=...`가 읽기 전용 `getCachedIntel`만 호출하도록 고쳐 GET 요청에서 외부 호출과 DB 쓰기가 전혀 일어나지 않습니다. |
| S-6 | 완료 | `pom.xml` `packagingExcludes`로 WAR에서 `config.properties`를 제외하고 `AppConfig`가 `$CATALINA_BASE/conf/logtrace.properties` 및 환경변수를 읽도록 변경했습니다. `start-local-mysql.sh`도 `LOGTRACE_DB_PASSWORD`를 우선 존중합니다. |
| S-7 | 완료 | `META-INF/context.xml`의 `<CookieProcessor sameSiteCookies="lax" />`로 세션 쿠키에 `SameSite=Lax`와 `HttpOnly`가 함께 부여됨을 응답 헤더로 확인했습니다. |
| S-8 | 완료 | `CaseCreateServlet`에 세션별 동시 업로드 차단 잠금과 기본 3초 재업로드 간격 제한(HTTP `429` + `Retry-After`)을 적용했습니다. |

### 7.4 설계·데이터 모델 (`A-1`∼`A-8`), UI·UX (`U-1`∼`U-8`), 성능 (`P-1`∼`P-6`)

| ID | 상태 | 조치 내용 및 검증 근거 |
| :-- | :--: | :-- |
| A-1 | 완료 | `case_ip_findings` 스냅숏 컬럼 도입과 함께 `fk_findings_ip` 외래키를 제거했습니다. |
| A-2 | 완료 | 과제 아키텍처 범위 안에서 `CaseAnalysisService`의 병렬 보강을 `CompletableFuture.allOf(...).orTimeout(10, TimeUnit.SECONDS)` 단일 상한과 세션 동시 실행 잠금으로 묶어 최악 대기 시간을 10초 이내로 제한했습니다. |
| A-3 | 완료 | `sql/schema.sql`에 `chk_cases_status`, `chk_findings_risk_level`, `chk_findings_action_tag` 3종 `CHECK` 제약조건을 추가했습니다. |
| A-4 | 완료 | `start-local-mysql.sh`에 기존 V1 테이블을 감지해 V2 스냅숏 스키마로 무손실 전환·백필하는 멱등 마이그레이션 블록을 추가했습니다. |
| A-5 | 완료 | CSV·차단 목록 포맷팅 로직을 `CaseExportService`로 분리해 `CaseAnalysisService`의 책임을 줄였습니다. |
| A-6 | 완료 | `DateTimeUtil.APP_ZONE`(`Asia/Seoul`)과 MySQL `--default-time-zone='+09:00'`으로 전 계층 시간대 기준을 통일했습니다. |
| A-7 | 완료 | `IpIntelCacheDao.pruneExpired`(TTL 7배 경과 행 정리)와 점검 목록(`/cases`, 20건)·IP 목록(`/ips`, 25건) 서버 사이드 페이징 및 `pagination.tag`를 적용했습니다. |
| A-8 | 완료 | `IpIntelCacheDao.upsert`를 `VALUES (...) AS new_row ON DUPLICATE KEY UPDATE col = new_row.col`로 교체해 MySQL 8.0 경고 1287이 0건임을 `SHOW WARNINGS`로 확인했습니다. |
| U-1 | 완료 | 모든 서블릿·JSP·안내 문구의 사용자 용어를 `"점검 / 점검 기록 / 점검 번호"`로 통일했습니다(`"케이스"`, `"사건"` 0건). |
| U-2 | 완료 | `case-detail.jsp` 상세 로그 표에 `ev.matchedRule` 탐지 근거 칩을 표시합니다. |
| U-3 | 완료 | `AttackMeta.actionHint`를 `case-form.jsp` 위험 신호 안내와 `case-detail.jsp` 이벤트 목록에 노출했습니다. |
| U-4 | 완료 | `"해외 악성 신고 이력"` 표현을 `"외부 악성 신고 이력 (AbuseIPDB)"`으로 바로잡았습니다. |
| U-5 | 완료 | `app.js` 도넛 차트 팔레트에서 빨강·주황을 제거해 중립 남색·파랑·청록 8색으로 교체하고 모든 `<canvas>`에 `role="img"`와 `aria-label`을 부여했습니다. |
| U-6 | 완료 | `case-detail.jsp`의 점검 메모 수정란을 `case-form.jsp`와 동일한 `<textarea rows="2">`로 통일했습니다. |
| U-7 | 완료 | `app.js`에서 업로드 전 `file.size > 10MB`를 검사해 즉시 안내 배너를 띄웁니다. |
| U-8 | 완료 | `sample_access.log`(클래스패스·`sample-logs/` 동기화)에서 `8.8.8.8`·`1.1.1.1`을 제거하고 `91.240.118.172`·`198.235.24.130`으로 교체했습니다. |
| P-1 | 완료 | 순차 `future.get(12s)` 루프를 `CompletableFuture.allOf(...).orTimeout(10s)` 단일 일괄 상한으로 교체했습니다. |
| P-2 | 완료 | `EnrichmentResolution.persistToCache` 플래그로 새로 외부 조회한 공인 IP만 트랜잭션에서 `upsert`합니다. |
| P-3 | 완료 | `CaseDetailServlet`이 전체 IP 판정을 1회만 조회한 뒤 필터 활성 시 메모리에서 걸러 중복 DB 쿼리를 제거했습니다. |
| P-4 | 완료 | `DigestInputStream` + `BufferedReader` 스트리밍(`parseAndHash(InputStream)`)으로 대용량 문자열 전체 적재를 없앴습니다. |
| P-5 | 완료 | `idx_findings_case_score (case_id, risk_score DESC)`, `idx_ip_public_country (is_private, country_code)`로 개편하고 미사용 단일 컬럼 인덱스 `idx_events_event_time`을 제거해 총 19개 인덱스를 최적화했습니다. |
| P-6 | 완료 | `AccessLogParser.parse(Reader)`에서 첫 번째 원본 줄(`firstRawLine`)에만 BOM 제거를 수행합니다. |

### 7.5 데드 코드(4.7), 슬롭·중복(4.8), 문서(4.9), 스크립트·테스트(4.10∼4.11)

- **데드 코드 전량 정리**: 4개 클라이언트의 미호출 동기 `lookup()`과 `ApiClientSupport.getJsonBody`, `AttackMeta.code`·`severity`, `Verdict.highlightCount`, `finding_not_found` 죽은 JSP 분기, `FALLBACK_SAMPLE_LOG`, `"ALL"` 필터 분기를 모두 삭제하고 `parseLine`을 패키지 전용으로 낮췄으며 `DataSourceProvider` 종료 후 재개방 차단 플래그(`shuttingDown`)를 추가했습니다.
- **중복 유틸·JSP 태그 통합**: 중복 문자열·CSV 헬퍼를 `StringUtil`로, 시간 포맷터를 `DateTimeUtil`로, 등급 상수를 `RiskLevel` 열거형으로, DTO 중복 필드를 `LogEvent extends ParsedLogLine` 상속으로 통합했습니다. JSP 반복 블록은 `WEB-INF/tags/` 아래 4개 커스텀 태그(`caseStatusPill.tag`, `riskPill.tag`, `caseFilterInputs.tag`, `pagination.tag`)로 추출했고 `app.css`는 68/68 선택자 전수 사용을 유지합니다.
- **문서 정합성 및 이력 분리**: `PLAN.md`와 `IDEAL_STATE_PLAN.md`는 상단 이력 안내 배너와 함께 `docs/history/`로 이동했습니다. `README.md`, `01`∼`04` 계층 명세, `AI_VERIFICATION.md`의 모든 수치·클래스명·메서드·공식·인덱스·성능 실측 조건(5회 HTTP 200 중앙값)을 수정 후 코드와 1:1로 일치시키고 정의 없는 `QA-01∼QA-10`·과장 표현·오역(`폭발 디렉터리` 등)을 모두 제거했습니다.
- **스크립트 및 회귀 테스트 보강**: Tomcat 버전(10 이상)·포트 충돌·필수 명령(`python3`, `curl`) 사전 검사 및 종료 대기 루프를 스크립트에 반영했고 `SortWhitelistTest`를 역할에 맞게 `DaoWhitelistTest`와 `SecurityAndExportTest`로 분리하며 총 **7개 테스트 클래스 53건**의 회귀 테스트를 구축했습니다.

