# 04. 웹 컨트롤러, JSP 뷰 및 정적 리소스 명세

이 문서는 Jakarta Servlet 6.0 컨트롤러(`com.logtrace.controller`), 배포 설정(`web.xml`, `META-INF/context.xml`), JSP 6종과 JSPF 2종, JSTL 커스텀 태그 4종, 외부 스크립트(`assets/js/app.js`) 및 스타일시트(`assets/css/app.css`)를 설명합니다.

관련 문서: [README.md](../README.md) | [01. 아키텍처 및 인프라](01-ARCHITECTURE-AND-INFRA.md) | [02. 데이터베이스 및 DAO](02-DATABASE-AND-DAO.md) | [03. 분석 엔진 및 외부 API](03-ENGINE-AND-API.md)

---

## 1. URL 라우팅 및 PRG 흐름

상태를 변경하는 모든 `POST` 요청은 `SecurityHeadersFilter`에서 본문 `_csrf` 숨김 필드 또는 `X-CSRF-Token` 헤더를 검증한 뒤 처리하며, 처리 완료 후 `302 Found`로 리다이렉트하는 PRG(Post-Redirect-Get) 패턴을 따릅니다.

| URL 패턴 | 메서드 | 담당 서블릿 | 주요 동작 |
| :--- | :---: | :--- | :--- |
| `""`, `/dashboard` | `GET` | `DashboardServlet` | 누적 지표, 상단 요약 판정, 차트 3종 데이터를 바인딩해 `dashboard.jsp` 포워드 |
| `/cases` | `GET` | `CaseListServlet` | 단일 커넥션으로 건수 확인 및 목록 페이징 조회 후 `case-list.jsp` 포워드 |
| `/cases/delete` | `POST` | `CaseListServlet` | 점검 기록 삭제 후 `/cases?msg=deleted` 리다이렉트 (미존재 시 `404`) |
| `/cases/new` | `GET` | `CaseCreateServlet` | 8종 공격 카탈로그 바인딩 후 `case-form.jsp` 포워드 |
| `/cases/new` | `POST` | `CaseCreateServlet` | 스트리밍 분석 및 저장 후 상세 화면 리다이렉트 (10MB 초과 시 `400`, 3초 내 재요청 시 `429`) |
| `/cases/sample` | `GET` | `CaseCreateServlet` | 클래스패스 `/sample_access.log`(95줄) 텍스트 반환 |
| `/cases/detail` | `GET` | `CaseDetailServlet` | 단일 커넥션으로 점검 정보, IP 판정, 이벤트 페이징, 시간대 통계를 조회해 `case-detail.jsp` 포워드 |
| `/cases/export` | `GET` | `CaseDetailServlet` | CSV 보고서 또는 방화벽 차단 목록(`nginx`, `ufw`, `ips`) 파일 다운로드 |
| `/cases/update` | `POST` | `CaseDetailServlet` | 점검 제목, 상태, 메모 수정 후 상세 화면 리다이렉트 |
| `/findings/update` | `POST` | `CaseDetailServlet` | `case_id` 소유권 확인 후 IP 조치 상태와 메모를 저장하고 현재 필터와 페이지를 유지해 리다이렉트 |
| `/ips` | `GET` | `IpLookupServlet` | 저장된 캐시 기준 단건 선택 정보와 페이징 목록을 조회해 `ip-lookup.jsp` 포워드 |
| `/ips/lookup`, `/ips/refresh` | `POST` | `IpLookupServlet` | 외부 API 조회 또는 강제 재조회 후 캐시 저장 및 `/ips?selectedIp=...` 리다이렉트 |

---

## 2. 컨테이너 설정 (`web.xml`, `META-INF/context.xml`)

- **`web.xml`**: 세션 타임아웃 30분, `HttpOnly` 쿠키, 쿠키 기반 세션 추적(`COOKIE`), 모든 JSP/JSPF 스크립틀릿 금지(`scripting-invalid=true`), HTTP `400`, `403`, `404`, `405`, `429`, `500` 및 예외 발생 시 `error.jsp` 통합 포워딩을 설정합니다.
- **`META-INF/context.xml`**: `allowCasualMultipartParsing="true"`와 `sameSiteCookies="lax"`를 설정해 세션 쿠키 보호와 멀티파트 본문 내 `_csrf` 숨김 필드 파싱을 지원합니다.

---

## 3. 뷰 계층 및 정적 리소스

### 3.1 JSTL 커스텀 태그 (`WEB-INF/tags/*.tag`)
- `caseStatusPill.tag`: `OPEN`(`확인 전`), `IN_REVIEW`(`검토 중`), `RESOLVED`(`조치 완료`) 상태 배지 렌더링
- `riskPill.tag`: `HIGH`(`위험`), `MEDIUM`(`주의`), `LOW`(`낮음`), `CLEAN`(`안전`) 배지 및 점수 표시
- `caseFilterInputs.tag`: 조치 상태 변경 시 검색 조건과 페이지 번호를 유지하는 숨김 필드 생성
- `pagination.tag`: 공통 페이지 이동 내비게이션

### 3.2 JSP 6종 및 프론트엔드 스크립트
- 모든 동적 문자열은 `<c:out>`으로 이스케이프하며, 차트 데이터는 `<script type="application/json">` 블록 안에 `</` 및 `<` 이스케이프(`WebUtil.toSafeScriptJson`)를 적용해 삽입합니다.
- `assets/js/app.js`: 인라인 스크립트 없이 샘플 로그 불러오기(이전 선택 파일 자동 초기화 포함), 업로드 전 10MB 용량 확인, 클립보드 복사, 삭제 확인창, Chart.js 차트 생성 및 기존 인스턴스 정리를 처리합니다.
- `assets/css/app.css`: 카드, 표, 필터 바, 원형 점 표시 배지(`.lt-pill`), 반응형 차트 래퍼 스타일을 정의합니다.
