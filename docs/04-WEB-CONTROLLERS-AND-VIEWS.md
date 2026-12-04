# 04. 웹 컨트롤러, JSP·태그 뷰 및 정적 자산 명세

이 문서는 Jakarta Servlet 6.0 컨트롤러(`com.logtrace.controller`), 배포 서술자(`web.xml`, `META-INF/context.xml`), JSP 6 종·JSPF 2 종·JSTL 커스텀 태그 4 종(`WEB-INF/`), 외부 스크립트(`assets/js/app.js`), 스타일시트(`assets/css/app.css`)의 구조와 뷰 계층 보안 통제를 설명합니다.

관련 문서: [README.md](../README.md) | [01. 아키텍처 및 인프라](01-ARCHITECTURE-AND-INFRA.md) | [02. 데이터베이스 및 DAO](02-DATABASE-AND-DAO.md) | [03. 분석 엔진 및 외부 API](03-ENGINE-AND-API.md) | [AI 활용 및 검증 기록](AI_VERIFICATION.md)

---

## 1. URL 라우팅 및 PRG 흐름

상태를 변경하는 모든 요청(`POST`)은 `SecurityHeadersFilter`에서 본문 `_csrf` 숨김 필드 또는 `X-CSRF-Token` 헤더를 검증한 뒤 처리하며 정상 처리 후 `302 Found`로 리다이렉트하는 PRG(Post-Redirect-Get) 패턴을 따릅니다. 모든 사용자 대면 문구는 `"점검"`과 `"점검 기록"`으로 통일했습니다.

| URL 패턴 | 메서드 | 담당 서블릿 | 주요 요청 파라미터 | 응답 동작 및 예외 처리 |
| :--- | :---: | :--- | :--- | :--- |
| `""`, `/dashboard` | `GET` | `DashboardServlet` | 없음 | `dashboard.jsp` 포워드 |
| `/cases` | `GET` | `CaseListServlet` | `keyword`, `status`, `sortBy`, `page` | 페이지당 20 건 기준으로 조회 후 `case-list.jsp` 포워드 |
| `/cases/delete` | `POST` | `CaseListServlet` | `_csrf`, `caseId` | 삭제 성공 시 `/cases?msg=deleted` 리다이렉트, 미존재 번호는 HTTP `404`(`error.jsp`) |
| `/cases/new` | `GET` | `CaseCreateServlet` | 없음 | `attackCatalog`(8 종) 바인딩 후 `case-form.jsp` 포워드 |
| `/cases/new` | `POST` | `CaseCreateServlet` | `_csrf`(본문 숨김 필드), `title`, `analystMemo`, `logFile`(multipart), `logText` | 성공 시 `/cases/detail?id={id}&msg=created` 리다이렉트. 10 MB 초과·빈 입력 시 `400`, 세션 내 중복 실행 또는 3 초 이내 재요청 시 `429`(`Retry-After` 헤더 포함) 응답 |
| `/cases/sample` | `GET` | `CaseCreateServlet` | 없음 | 클래스패스 `/sample_access.log`(95 줄)를 `text/plain; charset=UTF-8`로 반환 |
| `/cases/detail` | `GET` | `CaseDetailServlet` | `id`, `FindingFilter` 파라미터, `eventKeyword`, `attackType`, `eventIp`, `page` | `case-detail.jsp` 포워드 (잘못된 번호는 `400`, 없는 번호는 `404`) |
| `/cases/export` | `GET` | `CaseDetailServlet` | `id`, `format`(`csv`/`nginx`/`ufw`/`ips`), `FindingFilter` 파라미터 | `Content-Disposition: attachment` 파일 다운로드 응답 |
| `/cases/update` | `POST` | `CaseDetailServlet` | `_csrf`, `caseId`, `title`, `status`, `analystMemo` | 성공 시 `/cases/detail?id={id}&msg=updated` 리다이렉트, 미존재 번호는 `404` |
| `/findings/update` | `POST` | `CaseDetailServlet` | `_csrf`, `findingId`, `caseId`, `actionTag`, `analystNote`, 활성 필터·페이지 파라미터 | `case_id` 소유권 확인 후 활성 필터와 페이지를 유지한 채 `#findings-section`으로 리다이렉트, 타 점검 항목·미존재 시 `404` |
| `/ips` | `GET` | `IpLookupServlet` | `keyword`, `countryCode`, `sortBy`, `selectedIp`, `page` | 페이지당 25 건 캐시 목록 조회. `selectedIp`는 캐시만 읽으며(외부 호출·DB 쓰기 없음) 미보유 공인 IP는 조회 안내 버튼 표시 |
| `/ips/lookup` | `POST` | `IpLookupServlet` | `_csrf`, `ipAddress` | 캐시 적중 또는 외부 API 보강 후 DB 저장, `/ips?selectedIp={ip}` 리다이렉트 |
| `/ips/refresh` | `POST` | `IpLookupServlet` | `_csrf`, `ipAddress` | 강제 외부 재조회 후 `/ips?selectedIp={ip}&msg=refreshed` 리다이렉트 |

---

## 2. 컨테이너 설정 (`web.xml`, `META-INF/context.xml`)

| 파일 및 영역 | 설정값 | 역할 |
| :--- | :--- | :--- |
| `web.xml` `<session-config>` | `session-timeout=30`, `http-only=true`, `tracking-mode=COOKIE` | 세션 쿠키의 JavaScript 접근(`document.cookie`)과 URL 내 `jsessionid` 노출 차단 |
| `web.xml` `<jsp-config>` | `*.jsp`·`*.jspf` `UTF-8`, `scripting-invalid=true`, `trim-directive-whitespaces=true` | JSP 스크립틀릿(`<% ... %>`) 컴파일 자체를 컨테이너 수준에서 거부 |
| `web.xml` `<error-page>` | `400`, `404`, `500`, `java.lang.Throwable` -> `/WEB-INF/views/error.jsp` | 스택 트레이스 노출을 막고 한국어 오류 안내 화면으로 통합 |
| `META-INF/context.xml` | `<Context allowCasualMultipartParsing="true"><CookieProcessor sameSiteCookies="lax" /></Context>` | 세션 쿠키에 `SameSite=Lax`를 부여하고 멀티파트 업로드 요청에서도 필터가 URL 노출 없이 본문 `_csrf` 필드를 검증하도록 지원 |

---

## 3. 서블릿 5 종 및 `WebUtil` 구현 상세

5 개 `HttpServlet` 하위 클래스 모두 `private static final long serialVersionUID = 1L;`을 선언하고 서비스 필드를 `private final transient`로 지정해 `javac --release 17 -Xlint:all -Werror` 검사에서 직렬화 경고가 발생하지 않습니다.

- **`WebUtil`**: 문자열 정리는 `StringUtil`을 사용하고 웹 전용 기능만 제공합니다. 차트 삽입용 JSON에서 `</`와 `<`를 이스케이프하는 `toSafeScriptJson`, 양수 ID·페이지 파싱(`parsePositiveLong`, `parsePositiveInt`), URL 인코딩 쿼리 조립(`appendQueryParam`), 5 페이지 이동 창을 계산해 요청 속성에 바인딩하는 `applyPagination`을 담당합니다.
- **`DashboardServlet`**: 누적 지표, 공격 규칙 개수(`attackRuleCount = 8`), 상단 요약 판정(`dashboardVerdict`), 한글 공격 명칭으로 매핑한 차트 JSON(`dashboardChartJson`)을 바인딩합니다.
- **`CaseListServlet`**: 점검 기록 목록에 서버 사이드 페이징(`DEFAULT_PAGE_SIZE = 20`)을 적용하고 삭제 요청 시 `deleteCase` 반환값을 확인해 존재하지 않는 점검 번호면 성공 메시지 대신 HTTP `404`를 반환합니다.
- **`CaseCreateServlet`**:
  - 단일 파일 최대 10 MB(`@MultipartConfig(maxFileSize = 10485760, maxRequestSize = 12582912)`) 제한을 초과하면 `IllegalStateException`을 잡아 HTTP `400` 한국어 안내 배너로 응답합니다.
  - 세션별 `AtomicBoolean` 동시 실행 잠금과 `AtomicLong` 기반 3 초 업로드 간격 제한(`LOGTRACE_UPLOAD_COOLDOWN_MS` 환경변수로 조정 가능)을 두어 중복 제출과 외부 API 호출 남용을 HTTP `429`(`Retry-After`)로 제어합니다.
  - 업로드 파일은 `filePart.getInputStream()`을 그대로 서비스에 넘겨 스트리밍 파싱과 원본 바이트 SHA-256 계산을 한 번에 처리합니다.
  - 샘플 로그(`GET /cases/sample`)는 WAR 내부 클래스패스 리소스(`/sample_access.log`)에서 먼저 읽고 개발 디렉터리 파일 탐색을 보조 경로로 둡니다.
- **`CaseDetailServlet`**: `doGet`에서 정렬만 적용된 전체 IP 판정 목록(`allCaseFindings`)을 **단 1 회** DB에서 조회한 뒤 상단 종합 판정(`caseVerdict`)에 그대로 쓰고 검색·등급·국가·태그 필터가 있을 때는 메모리에서 걸러(`filterFindingsInMemory`) 불필요한 중복 쿼리를 없앴습니다.
- **`IpLookupServlet`**: `GET /ips?selectedIp=...` 요청은 읽기 전용 `getCachedIntel`만 호출해 멱등성을 지킵니다. 캐시에 없는 공인 IP가 전달되면 `uncachedSelectedIp` 속성을 설정해 사용자가 버튼 한 번으로 `POST /ips/lookup` 조회를 실행하게 안내합니다.

---

## 4. JSP 6 종, 커스텀 태그 4 종 및 정적 자산

### 4.1 JSTL 커스텀 태그 (`WEB-INF/tags/*.tag`)

JSP 간 중복되던 마크업을 4 개 태그 파일로 분리했습니다.

| 태그 파일 | 주요 속성 | 역할 |
| :--- | :--- | :--- |
| `caseStatusPill.tag` | `status` | `OPEN`(`확인 전`), `IN_REVIEW`(`검토 중`), `RESOLVED`(`조치 완료`) 상태 배지 렌더링 |
| `riskPill.tag` | `level`, `label`(선택), `score`(선택) | `HIGH`(`위험`), `MEDIUM`(`주의`), `LOW`(`낮음`), `CLEAN`(`안전`) 점 표시 배지 및 점수 표기 |
| `caseFilterInputs.tag` | `findingFilter`, `eventFilter`, `actionTagParamName`, `page` | 조치 상태 저장·필터 초기화 폼에서 현재 검색 조건과 페이지 번호를 유지하는 숨김 필드 생성 |
| `pagination.tag` | `currentPage`, `totalPages`, `startPage`, `endPage`, `totalItems`, `baseUrl`, `anchor`, `ariaLabel` | 점검 목록, 점검 상세 이벤트, IP 캐시 목록이 공유하는 페이지 이동 내비게이션 |

### 4.2 JSP 6 종 및 공통 프래그먼트 2 종

| 파일 | 주요 화면 구성 및 개선 사항 |
| :--- | :--- |
| `common/header.jspf`, `footer.jspf` | 상단 내비게이션(`전체 현황`, `새 로그 점검`, `점검 기록`, `IP 주소 조회`), `?v=${assetVersion}` 정적 자산 버전 부여, Bootstrap 5.3.3 CSS/JS 및 Chart.js 4.4.4 CDN 스크립트에 검증된 `sha384` SRI(`integrity`, `crossorigin="anonymous"`) 적용 |
| `dashboard.jsp` | 상단 종합 판정 카드(`.lt-verdict`), 데이터 0 건 시 3 단계 시작 안내, 요약 KPI 4 종, 접근성 속성(`role="img"`, `aria-label`)을 갖춘 차트 3 종(의심 접속 국가 분포는 의심 요청이 탐지된 외부 고유 IP 기준 명시), 최근 점검 기록 5 건 표(`createdAtFormatted` 사용) |
| `case-form.jsp` | 본문 숨김 `_csrf` 필드 전용 전송(URL 쿼리 노출 제거), 1 클릭 예시 로그 불러오기, 파일 업로드 드롭존, 다중 줄 메모 입력란, 우측 8 가지 위험 신호 해설(`actionHint` 포함) 및 단조 위험도 점수 기준 안내 |
| `case-list.jsp` | 키워드·상태·정렬 검색 바, `caseStatusPill`·`riskPill` 기반 7 컬럼 점검 기록 표, 확인 대화상자 포함 삭제 폼, `pagination.tag` 페이지 이동 |
| `case-detail.jsp` | 상단 판정 카드 및 CSV·방화벽 차단 목록(`Nginx`, `UFW`, IP 목록) 내려받기, KPI 4 종(고유 의심 요청 수 기준), `<details>` 접기 영역 내 상태·다중 줄 메모(`<textarea>`) 수정과 업로드 파일 SHA-256 지문 대조 안내, IP 판정 표(공격 패턴이 없고 평점만 있는 경우 `"로그 내 공격 패턴 없음"` 중립 칩 표시, AbuseIPDB 미조회 시 `"미조회 (API 키 미설정)"` 표시), 상세 로그 표(`ev.matchedRule` 탐지 근거 칩 및 유형별 `actionHint` 표시) |
| `ip-lookup.jsp` | 단건 IP 조회·새로고침(`POST`), 미캐시 공인 IP 원클릭 조회 안내, 예시 IP 빠른 입력, `selectedIpVerdict` 요약 카드, AbuseIPDB `"미조회 (API 키 미설정)"` 구분 표시, `<details>` 원본 JSON 보기, 캐시 목록 페이징 |
| `error.jsp` | HTTP 400·403·404·429·500 상태 코드별 한국어 복구 안내 및 이전 화면·전체 현황 이동 버튼 |

### 4.3 스타일시트(`app.css`) 및 외부 스크립트(`app.js`)

- **`assets/css/app.css`**: 밝은 무채색 배경(`#F8F9FA`)과 흰색 카드 표면(`#FFFFFF`), `1px` 실선 테두리(`#E4E4E7`), 고정폭 숫자(`font-variant-numeric: tabular-nums`), `6px` 원형 점을 함께 쓰는 위험 등급 배지(`.lt-pill`)로 구성되어 색각 이상 환경에서도 글자와 점으로 상태를 구분합니다. 정의된 클래스 선택자 **68 개가 모두 JSP·태그·JS에서 실제로 참조됩니다(미사용 선택자 0 개)**.
- **`assets/js/app.js`**: 인라인 스크립트 없이 모든 화면 동작을 위임 처리합니다.
  - 업로드 폼 제출 전 브라우저에서 `file.size > 10 * 1024 * 1024` 여부를 먼저 검사해 10 MB 초과 파일을 전송 전에 즉시 안내합니다.
  - 도넛 차트 팔레트에서 위험·주의 배지 색상과 혼동되던 빨강(`#DC2626`)과 주황(`#D97706`)을 빼고 남색·파랑·청록·슬레이트 계열 8 색(`#1E293B`, `#2563EB`, `#475569`, `#0284C7`, `#0F766E`, `#64748B`, `#94A3B8`, `#CBD5E1`)을 적용했습니다.
  - 샘플 로그 불러오기, 클립보드 복사, 삭제 확인창(`data-confirm`), 뒤로가기(`data-history-back`), 브라우저 캐시 복원(`pageshow`) 시 제출 버튼 상태 초기화를 담당합니다.

---

## 5. 뷰·컨트롤러 계층 보안 통제 요약

| 통제 항목 | 구현 방식 |
| :--- | :--- |
| 인라인 스크립트 제거 및 CSP + SRI | 실행 가능한 인라인 `<script>`와 `on*=` 이벤트 핸들러를 0 건으로 유지해 `script-src`에서 `'unsafe-inline'`을 제거했고 외부 CDN 자산 3 종 모두 `sha384` 해시로 무결성을 검증함 |
| URL 노출 없는 CSRF 검증 | 모든 `POST` 폼이 본문 숨김 `_csrf` 필드만 전송하며 URL 쿼리 토큰은 거부해 접근 로그·리퍼러 유출을 차단함 |
| 출력 이스케이프 및 안전 JSON 직렬화 | JSP·태그 파일의 동적 값 전체에 `<c:out>`을 적용하고 차트 데이터 JSON은 `<script type="application/json">` 블록 안에 `</`·`<` 이스케이프 후 삽입함 |
| 직접 뷰 접근 및 스크립틀릿 차단 | 모든 JSP·JSPF를 `/WEB-INF/views/` 아래에 배치해 직접 URL 요청 시 `404`를 반환하고 `scripting-invalid=true`로 서버 측 코드 삽입을 차단함 |
