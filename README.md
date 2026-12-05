# LogTrace (웹 서버 접속 기록 보안 점검 도구)

Maven 기반 Jakarta Servlet 6.0, JSP 3.1, JSTL 3.0 웹 애플리케이션입니다. 웹 서버(`Apache`, `Nginx`, `Tomcat`)의 접속 로그(`access.log`)에서 공격 의심 요청과 발신 IP를 자동 분류하고, 외부 Open API 4종으로 수집한 국가, 소속 기관, 개방 포트, 알려진 취약점(CVE), 악성 신고 정보를 결합해 MySQL 8.0에 저장하고 시각화합니다.

## 1. 개발 배경과 목적

웹 서버를 운영하면 SQL 인젝션, 경로 탐색(`../`), 스크립트 삽입(XSS), 원격 명령 실행(`${jndi:`, `;wget`), 민감 설정 파일 탐색(`/.env`, `/.git/`), 자동화 스캐너(`sqlmap`, `Nikto`), 로그인 반복 실패(401, 403) 요청이 접속 로그에 계속 쌓입니다. 텍스트 로그를 직접 읽고 의심 IP마다 외부 조회 사이트를 일일이 대조하는 과정을 줄이기 위해 LogTrace를 구현했습니다.

로그 파일을 올리거나 텍스트를 붙여 넣으면 다음 네 단계를 자동으로 수행하고 6개 화면(전체 현황, 새 로그 점검, 점검 기록, 점검 상세, IP 주소 조회, 오류 안내)으로 제공합니다.

1. 스트리밍 파서(`AccessLogParser`)가 원본 바이트의 SHA-256 해시를 계산하면서 8종 공격 규칙과 10분 슬라이딩 윈도로 의심 요청을 추출합니다.
2. 위협 보강 서비스(`ThreatEnrichmentService`)가 사설 및 예약 대역을 분리한 뒤 `ip_intel_cache`를 일괄 조회하고, 캐시에 없거나 만료된 공인 IP만 Shodan InternetDB, RDAP, KISA WHOIS(선택), AbuseIPDB(선택)로 병렬 조회해 24시간 동안 캐싱합니다.
3. 위험도 산출 서비스(`RiskScoringService`)가 로그 행위(최대 50점), 외부 신고 및 복합 공격(최대 40점), 포트 및 취약점 노출(최대 10점)을 합산해 0점부터 100점까지의 점수와 한국어 판단 근거, 권장 조치를 생성합니다.
4. 분석 시점의 IP 평판과 세부 점수를 `case_ip_findings`에 스냅샷으로 저장하고, 수식 주입을 막은 CSV 보고서와 고위험 공인 IP 전용 방화벽 차단 목록(`Nginx`, `UFW`, IP 목록) 내보내기를 지원합니다.

## 2. 주요 기능

- **접속 로그 파싱 및 8종 공격 탐지**: Combined와 Common 형식 자동 인식, 최대 2회 URL 디코딩, SQL 인라인 주석(`/*...*/`) 제거, 8종 규칙(`SQLI`, `PATH_TRAVERSAL`, `XSS`, `CMD_RCE`, `SCANNER_UA`, `BRUTE_FORCE_AUTH`, `SENSITIVE_FILE_SCAN`, `EXCESSIVE_404`) 탐지, 의심 요청 줄 수와 규칙 일치 건수 분리 집계를 지원합니다.
- **외부 Open API 병렬 보강 및 스냅샷 저장**: 무인증 기본 API(Shodan InternetDB, RDAP)와 선택 API(공공데이터포털 KISA WHOIS, AbuseIPDB v2)를 비동기 병렬 호출하며, IPv6 주소를 표준 소문자 형식으로 정규화해 중복 저장을 막습니다. 점검 결과는 분석 시점 스냅샷으로 기록되어 이후 캐시를 갱신해도 과거 점검 기록이 바뀌지 않습니다.
- **한국어 요약 안내 및 안전한 차단 목록 내보내기**: 상단 종합 판정 카드(`ThreatGuide`), 탐지 근거(`matchedRule`) 칩, 공격 유형별 권장 조치(`actionHint`), AbuseIPDB 미조회 상태(`미조회 (API 키 미설정)`) 구분 표시를 제공합니다. 방화벽 차단 목록은 별도 필터가 없을 때 `HIGH` 등급이거나 `BLOCK_CANDIDATE`, `BLOCKED`로 지정된 공인 IP만 포함하고 `BENIGN`과 사설 및 예약 대역을 제외합니다.
- **점검 기록 관리 및 웹 보안 처리**: 점검 상태(`OPEN`, `IN_REVIEW`, `RESOLVED`)와 메모 수정, IP별 조치 상태 저장(`case_id` 소유권 검증으로 교차 수정 차단), 연쇄 삭제(`ON DELETE CASCADE`), 목록 페이징을 지원합니다. 모든 쿼리에 `PreparedStatement` 바인딩, `LIKE ... ESCAPE '\\'`, 정렬 화이트리스트를 적용했고 POST 본문 및 헤더 기반 CSRF 검증, `SameSite=Lax` 및 `HttpOnly` 세션 쿠키, CSP 헤더, CDN 리소스 SRI(`sha384`) 검증을 적용했습니다.

## 3. 사전 요구 사항 및 기술 스택

- **실행 환경**: Java 17, Apache Maven 3.9 이상, MySQL 8.0, Apache Tomcat 11(또는 10.1 이상), `python3`, `curl`
- **백엔드**: Jakarta Servlet 6.0, JSP 3.1, JSTL 3.0, JDBC(`PreparedStatement`), HikariCP 5.1.0, `java.net.http.HttpClient`, Gson 2.11.0, SLF4J 2.0.16, JUnit 5.10.3
- **프론트엔드**: Bootstrap 5.3.3, Chart.js 4.4.4, `assets/js/app.js`, `assets/css/app.css`

## 4. 빠른 시작 (로컬 실행)

### 1) 포트 3316 독립 MySQL 8.0 기동

시스템 기본 MySQL(`3306`)과 충돌하지 않도록 `.local-mysql/` 디렉터리에 독립 인스턴스를 띄우고 `sql/schema.sql`을 적용합니다.

```bash
./scripts/start-local-mysql.sh
```

### 2) 외부 설정 파일 준비 (선택 사항)

외부 API 키가 없어도 Shodan InternetDB와 RDAP 조회가 바로 동작합니다. 공공데이터포털 KISA WHOIS 인증키나 AbuseIPDB 키를 쓰려면 템플릿을 복사해 값을 입력하거나 환경변수(`KISA_DATA_GO_KR_SERVICE_KEY`, `ABUSEIPDB_API_KEY`)를 설정합니다. `config.properties`는 WAR 파일에 포함되지 않으며 기동 스크립트가 `.local-tomcat/conf/logtrace.properties`로 복사해 읽습니다.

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

## 5. 설계 문서 안내

| 문서 | 설명 |
| :--- | :--- |
| [docs/01-ARCHITECTURE-AND-INFRA.md](docs/01-ARCHITECTURE-AND-INFRA.md) | 전체 아키텍처, 패키지 구조(39개 클래스), 독립 MySQL 및 Tomcat 실행 스크립트, Maven 설정, `AppConfig`, HikariCP, 보안 필터, 유틸리티 및 DTO 명세 |
| [docs/02-DATABASE-AND-DAO.md](docs/02-DATABASE-AND-DAO.md) | 스냅샷 기반 데이터베이스 ERD, 테이블 4종과 인덱스 19개, `JdbcHelper` 및 DAO 5종, SQL 인젝션 및 IDOR 방어 구조 |
| [docs/03-ENGINE-AND-API.md](docs/03-ENGINE-AND-API.md) | 스트리밍 로그 파서, 8종 탐지 규칙과 슬라이딩 윈도, 외부 Open API 클라이언트 4종, 배치 캐싱, 위험도 산출 공식, JUnit 5 테스트 53건 명세 |
| [docs/04-WEB-CONTROLLERS-AND-VIEWS.md](docs/04-WEB-CONTROLLERS-AND-VIEWS.md) | URL 라우팅과 PRG 흐름, 서블릿 5종과 `WebUtil`, JSP 6종과 커스텀 태그 4종, 정적 리소스 및 뷰 보안 처리 |
