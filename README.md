# LogTrace (웹 서버 접속 기록 보안 점검 도구)

Maven 기반 Jakarta Servlet 6.0·JSP 3.1·JSTL 3.0 MVC 웹 애플리케이션입니다. 웹 서버(`Apache`, `Nginx`, `Tomcat`)의 접속 로그(`access.log`)에서 공격 의심 요청과 발신 IP를 분류하고 외부 Open API 4 종으로 수집한 국가·기관·개방 포트·취약점(CVE)·악성 신고 정보를 결합해 MySQL 8.0에 저장하고 시각화합니다.

## 1. 개발 배경과 목적

웹 서버를 운영하면 SQL Injection, 경로 탐색(`../`), 스크립트 삽입(XSS), 원격 명령 실행(`${jndi:`, `;wget`), 설정 파일 탐색(`/.env`, `/.git/`), 자동화 스캐너(`sqlmap`, `Nikto`), 반복 인증 실패(401·403) 요청이 접속 로그에 계속 기록됩니다. 보안에 익숙하지 않은 운영자가 수천 줄의 텍스트 로그를 직접 읽고 IP마다 외부 조회 사이트를 대조하기는 어렵습니다.

LogTrace는 로그 파일을 올리거나 붙여 넣으면 다음 네 단계를 자동으로 처리하고 6 개 화면(전체 현황, 새 로그 점검, 점검 기록, 점검 상세, IP 주소 조회, 오류 안내)으로 제공합니다.

1. 스트리밍 파서(`AccessLogParser`)가 원본 바이트의 SHA-256 지문을 계산하고 8 종 탐지 규칙과 10 분 슬라이딩 윈도로 의심 요청을 추출합니다.
2. 위협 보강 서비스(`ThreatEnrichmentService`)가 사설·예약 대역을 걸러낸 뒤 Shodan InternetDB, RDAP, KISA WHOIS(선택), AbuseIPDB(선택)를 병렬 조회하고 결과를 24 시간 동안 `ip_intel_cache`에 캐싱합니다.
3. 위험도 엔진(`RiskScoringService`)이 로그 행위(최대 50 점), 외부 평판·복합 공격(최대 40 점), 인프라 노출(최대 10 점)을 합산해 0 점부터 100 점까지 점수와 한국어 판단 근거·권장 조치를 생성합니다.
4. 분석 시점의 IP 평판과 세부 점수를 `case_ip_findings`에 스냅숏으로 저장하고 수식 주입을 막은 CSV 보고서와 고위험 공인 IP 전용 방화벽 차단 목록(`Nginx`, `UFW`, IP 목록) 내보내기를 지원합니다.

## 2. 주요 기능 요약

- **접속 로그 파싱 및 8 종 규칙 탐지**: Combined·Common 형식 자동 인식, 이중 URL 디코딩, SQL 주석(`/*...*/`) 제거 정규화, `SQLI`·`PATH_TRAVERSAL`·`XSS`·`CMD_RCE`·`SCANNER_UA`·`BRUTE_FORCE_AUTH`(10 분 내 5 회)·`SENSITIVE_FILE_SCAN`·`EXCESSIVE_404`(10 분 내 10 회) 탐지, 고유 의심 줄 수(`suspicious_events_count`)와 규칙 매치 건수(`matched_rules_count`) 분리 집계를 지원합니다.
- **외부 Open API 병렬 보강 및 스냅숏 보존**: 무인증 기본 API(Shodan InternetDB, RDAP)와 선택 API(공공데이터포털 KISA WHOIS HTTPS, AbuseIPDB v2)를 비동기 병렬 호출하며 IPv6 주소를 표준 형식으로 정규화해 캐시 키를 일원화합니다. 점검 결과는 분석 시점 스냅숏으로 기록되어 이후 캐시를 갱신해도 과거 점검 기록이 변하지 않습니다.
- **비전문가용 한국어 안내와 안전한 내보내기**: 화면 상단 요약 판정 카드(`ThreatGuide`), 탐지 근거(`matchedRule`) 칩, 공격 유형별 점검 지침(`actionHint`), AbuseIPDB 미조회 상태(`미조회 (API 키 미설정)`) 구분 표시를 제공합니다. 방화벽 차단 목록은 별도 필터가 없을 때 `HIGH` 등급 또는 `BLOCK_CANDIDATE`·`BLOCKED`로 지정된 공인 IP만 포함하고 `BENIGN`과 사설·예약 대역을 제외합니다.
- **점검 기록 관리 및 웹 보안 통제**: 점검 상태(`OPEN`, `IN_REVIEW`, `RESOLVED`)·메모 수정, IP 조치 상태(`BENIGN`, `NEEDS_REVIEW`, `BLOCK_CANDIDATE`, `BLOCKED`) 저장(`case_id` 소유권 검증으로 IDOR 차단), 연쇄 삭제(`ON DELETE CASCADE`), 목록 페이징을 지원합니다. 전 구간 `PreparedStatement` 바인딩, `LIKE ... ESCAPE '\\'`, 정렬 화이트리스트, 본문 숨김 필드·헤더 전용 CSRF 검증, `SameSite=Lax`·`HttpOnly` 세션 쿠키, 인라인 스크립트를 배제한 CSP, CDN 리소스 SRI(`sha384`) 무결성 검증을 적용했습니다.

## 3. 검증 및 실측 결과

| 검증 항목 | 측정 결과 |
| :--- | :--- |
| 정적 컴파일 검사 (`javac --release 17 -Xlint:all -Werror`) | 메인 **39 개** + 테스트 **7 개** Java 파일 **경고 0 건, 오류 0 건** |
| 단위·회귀 테스트 (`mvn clean test package`) | **7 개 클래스 53/53 통과** (파서 28, 위험도 6, DAO 화이트리스트 5, 안내 문구 5, API JSON 4, 보안·내보내기 3, 캐시·보강 2) |
| 스타일시트·데드 코드 점검 | `app.css` 선택자 **68/68 활성 사용**(미사용 0 개), 미호출 메서드·필드 **0 건** |
| WAR 패키징 및 네트워크 격리 검증 | `logtrace.war` 내부 `config.properties` 미포함, `sample_access.log`·`META-INF/context.xml` 포함, Tomcat(`127.0.0.1:8080`)·MySQL(`127.0.0.1:3316`) 루프백 전용 수신 확인 |
| 런타임 보안 및 기능 검증 | CSRF 누락 `POST` 403 차단, 멀티파트 업로드 시 접근 로그 내 `_csrf` 노출 0 건, 연속 업로드 3 초 쿨다운(429), `GET /ips` 무부작용(DB 쓰기 0 건), 미존재 점검 삭제 404 응답, MySQL 8.0 Upsert 경고 0 건 확인 |
| HTTP 200 응답 지연 시간 (5 회 중앙값) | `GET /dashboard` **3.52 ms** (`3.04∼4.55 ms`), `GET /cases` **2.12 ms** (`2.05∼2.27 ms`), `GET /cases/detail?id=1` **6.53 ms** (`5.85∼7.05 ms`), `GET /ips` **2.17 ms** (`2.06∼2.50 ms`), `GET /ips?selectedIp=185.220.101.1` **2.90 ms** (`2.63∼4.06 ms`) |

> 측정 조건. macOS arm64(`aarch64`), Eclipse Temurin JDK 17.0.20.1+1, Apache Tomcat 11.0.29(`127.0.0.1:8080`) 및 MySQL 8.0.46(`127.0.0.1:3316`) 로컬 루프백 환경에서 샘플 로그 95 줄(고유 IP 6 개, 고유 의심 요청 58 건, 규칙 매치 75 건)을 적재한 뒤 웜업 3 회 후 `curl -w "%{time_total}"`로 측정한 HTTP 200 전체 HTML 응답 시간입니다(302 리다이렉트 응답 제외).

## 4. 사전 요구 사항 및 기술 스택

- **필수 실행 도구**: Java 17, Apache Maven 3.9 이상, MySQL 8.0, Apache Tomcat 11(또는 10.1 이상), `python3`, `curl`
- **백엔드**: Jakarta Servlet 6.0, JSP 3.1, JSTL 3.0, JDBC(`PreparedStatement`), HikariCP 5.1.0, `java.net.http.HttpClient`, Gson 2.11.0, SLF4J 2.0.16, JUnit 5.10.3
- **프론트엔드**: Bootstrap 5.3.3(SRI 검증), Chart.js 4.4.4(SRI 검증), 정적 스크립트(`assets/js/app.js`), 커스텀 스타일시트(`assets/css/app.css`)

## 5. 빠른 시작 (로컬 실행)

### 1) 포트 3316 독립 MySQL 8.0 기동

시스템 기본 MySQL(`3306`)과 충돌하지 않도록 `.local-mysql/` 디렉터리에 독립 인스턴스를 띄우고 `sql/schema.sql`을 적용합니다.

```bash
./scripts/start-local-mysql.sh
```

### 2) 외부 설정 파일 준비 (선택 사항)

외부 API 키가 없어도 Shodan InternetDB와 RDAP 조회가 바로 동작합니다. 공공데이터포털 KISA WHOIS 서비스 키나 AbuseIPDB 키를 쓰려면 템플릿을 복사해 값을 입력하거나 환경변수(`KISA_DATA_GO_KR_SERVICE_KEY`, `ABUSEIPDB_API_KEY`)를 설정합니다. `config.properties`는 WAR 파일 안에 포함되지 않으며 기동 스크립트가 `.local-tomcat/conf/logtrace.properties`로 복사해 읽습니다.

```bash
cp src/main/resources/config.example.properties src/main/resources/config.properties
```

### 3) 단위 테스트 실행 및 WAR 패키징

```bash
mvn clean test package
```

### 4) 독립 Tomcat 11 배포 및 접속

`.local-tomcat/` 인스턴스를 루프백 주소(`127.0.0.1:8080`)로 바인딩해 `target/logtrace.war`를 배포하고 기동합니다.

```bash
./scripts/start-local-tomcat.sh
```

브라우저에서 아래 주소로 접속합니다.

```text
http://127.0.0.1:8080/logtrace/dashboard
```

실행을 마친 뒤에는 아래 명령으로 Tomcat과 MySQL을 종료합니다.

```bash
./scripts/stop-local-tomcat.sh
./scripts/stop-local-mysql.sh
```

## 6. 상세 문서 안내

| 문서 | 설명 |
| :--- | :--- |
| [docs/01-ARCHITECTURE-AND-INFRA.md](docs/01-ARCHITECTURE-AND-INFRA.md) | 전체 아키텍처, 패키지 구조(39 개 클래스), 독립 MySQL·Tomcat 스크립트, Maven 설정, `AppConfig`·HikariCP·CSRF·CSP 필터, 공통 유틸 및 DTO 명세 |
| [docs/02-DATABASE-AND-DAO.md](docs/02-DATABASE-AND-DAO.md) | 스냅숏 기반 데이터베이스 ERD, 테이블 4 종, 인덱스 19 개·제약조건 매핑, `JdbcHelper` 및 DAO 5 종, SQLi·IDOR 방어 설계 |
| [docs/03-ENGINE-AND-API.md](docs/03-ENGINE-AND-API.md) | 스트리밍 로그 파서, 8 종 탐지 규칙·슬라이딩 윈도, 외부 Open API 클라이언트 4 종, 캐싱·위험도 공식·내보내기 서비스, JUnit 5 테스트 53 건 명세 |
| [docs/04-WEB-CONTROLLERS-AND-VIEWS.md](docs/04-WEB-CONTROLLERS-AND-VIEWS.md) | URL 라우팅과 PRG 흐름, 서블릿 5 종·`WebUtil`, JSP 6 종·JSPF 2 종·JSTL 태그 4 종, `app.js`·`app.css`(68 개 선택자) 및 뷰 보안 통제 |
| [docs/AI_VERIFICATION.md](docs/AI_VERIFICATION.md) | 생성형 AI 활용 과정, 초기 결과물에서 발견한 결함 10 건의 원인·수정 내역, 재현 가능한 검증 명령어와 실측 결과 |
| [docs/AUDIT_REPORT.md](docs/AUDIT_REPORT.md) | 코드·보안·탐지·성능·문서 전수 점검 보고서 및 전 항목 조치 완료 요약(7 장) |
| [docs/history/](docs/history/) | 개발 초기 설계 계획서(`PLAN.md`) 및 UI 개편 작업 계획서(`IDEAL_STATE_PLAN.md`) 이력 보관본 |
