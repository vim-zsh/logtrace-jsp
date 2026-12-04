# [이력 문서] LogTrace UI·UX 재설계 작업 계획서

> [!NOTE]
> 이 문서는 중간 단계 UI 개편 당시 작성한 작업 계획서 보관본입니다. 문서 안의 줄 번호와 작업 분담, 초기 검증 항목(`V-01`∼`V-06`)은 개편 당시 시점의 기록이며 현재 코드베이스와 다릅니다. 최신 구현 명세와 실측 검증 결과는 [README.md](../../README.md), [04-WEB-CONTROLLERS-AND-VIEWS.md](../04-WEB-CONTROLLERS-AND-VIEWS.md), [AI_VERIFICATION.md](../AI_VERIFICATION.md), [AUDIT_REPORT.md](../AUDIT_REPORT.md)를 참고해 주십시오.

## 1. 최종 사용자 정의 및 실제 사용 시나리오

이 결과물이 직접 맞닿아 영향을 주는 사용자는 관리자 전문가만이 아닙니다. 보안 용어에 익숙하지 않은 사람부터 엄격한 평가자까지 세 부류의 실제 행동을 기준으로 설계합니다.

### 사용자 1. 보안 비전문가·초보 웹 서비스 운영자·발표 청중
- **어떻게 사용하는가** 자신의 소규모 웹 서버나 과제 서버 로그를 처음 올려 보고 *"지금 우리 서버가 해킹당한 건가? 당장 뭘 해야 하지?"*라는 답을 찾으려 합니다. `SQLI`, `PATH_TRAVERSAL`, `COMBINED`, `SHA-256`, `RDAP` 같은 약어를 모릅니다.
- **무엇이 문제를 푸는가** 화면 최상단에서 **10 초 안에 일상 한국어로 현재 상태와 다음 행동 1 가지**를 알려 주고, 모든 공격 유형을 쉬운 말(`DB 조회·조작 시도`, `서버 내부 파일 접근 시도`)로 먼저 보여 주며, 각 IP마다 왜 위험한지와 어떤 조치를 권하는지 문장으로 풀어 주어야 합니다.

### 사용자 2. 보안·포렌식 입문 대학생이자 발표자 (본인)
- **어떻게 사용하는가** 수업 발표와 포트폴리오 시연에서 앱을 띄워 샘플 로그를 1 클릭으로 분석하고, 흐름을 자연스럽게 설명합니다.
- **무엇이 문제를 푸는가** AI 템플릿 특유의 원색 왼쪽 색깔 띠(`border-left` / `::before`), 네온 그라데이션, 알록달록한 배지 범벅이 있으면 첫인상에서 완성도가 낮아 보입니다. Cloudflare Security, GitHub Security Advisories, Vanta, Vercel처럼 절제된 무채색 표면(`#F8F9FA` 배경, `#FFFFFF` 1 px `#E4E4E7` 카드)과 작은 상태 점(`6 px` 도트) 중심의 정돈된 제품 디자인이어야 설득력이 생깁니다. 동시에 질문이 들어오면 접혀 있는 기술 세부(`SHA-256`, 점수 산식, 원본 JSON)를 1 클릭으로 펼쳐 근거를 제시할 수 있어야 합니다.

### 사용자 3. 과제 평가자(교수·조교) 및 보안 직무 면접관
- **어떻게 사용하는가** 과제 필수 요건(외부 API 수집·파싱, MySQL 저장·캐싱, 검색·정렬·필터·통계, CRUD, 시큐어 코딩)을 꼼꼼히 대조하고, 재배포 직후 스타일 깨짐 여부, CSRF·IDOR·XSS·SQLi·엄격 CSP 준수 여부, 데드코드·컴파일 경고 유무를 확인합니다.
- **무엇이 문제를 푸는가** 기능 축소나 보안 후퇴가 단 하나도 없어야 하며, 정적 에셋(`app.css`, `app.js`)에 버전 쿼리(`?v=${assetVersion}`)가 붙어 재배포 즉시 최신 화면이 열려야 합니다.

---

## 2. 가장 이상적인 상태 (Ideal State) 정의와 이유

| 축 | 가장 이상적인 상태 | 논리적 이유 |
| :--- | :--- | :--- |
| **1. 시각 디자인 (AI 티 완전 제거)** | 카드 좌측·상단 색깔 띠(`::before`, `border-left`, `border-top` 강조선), 로고·배경 그라데이션, 네온 발광 효과, 이모지, 원색 배지 남발이 **0 건**입니다. `#F8F9FA` 캔버스 위 `#FFFFFF` 표면과 `1 px solid #E4E4E7` 헤어라인 테두리, 고정폭 숫자(`tabular-nums`), `6 px` 상태 도트가 달린 저채도 배지(`.lt-pill`), 최대 4 색 절제 차트만 사용합니다. | 색깔 띠와 무지개 KPI 카드는 생성형 AI 대시보드의 대표 특징이며 실제 위협 신호의 주목도를 오히려 떨어뜨립니다. 무채색 기반에 위험 상태에만 색을 제한해야 시선이 즉시 위험 IP로 모입니다. |
| **2. 10 초 상황 판단 (Executive Verdict)** | 대시보드, 사건 상세, IP 조회 결과 모두 최상단에 **일상 한국어 한줄 결론 + 2 줄 상황 설명 + 바로 실행 버튼**으로 구성된 요약 카드를 배치합니다. | 비전문가는 표와 차트를 해석하기 전에 "안전한지/위험한지, 무엇을 먼저 눌러야 하는지"부터 확인해야 불안을 덜고 올바른 동선으로 이동합니다. |
| **3. 역전된 정보 계층과 점진적 공개** | 전문 코드(`SQLI`, `EXCESSIVE_404`, `SHA-256`, `COMBINED`, `출처 API`) 대신 **쉬운 한국어 명칭과 권장 조치 문장**을 주 텍스트로 두고, 기술 식별자는 작은 고정폭 보조 라벨이나 `<details>` 접기 영역에 배치합니다. | 비전문가는 막힘없이 읽고, 발표자·평가자는 필요할 때 기술 근거를 즉시 펼쳐 볼 수 있어 두 사용자층을 동시에 만족시킵니다. |
| **4. 캐시 무결성과 무마찰 조작** | `app.css`·`app.js`가 `?v=${assetVersion}`으로 로드되어 재배포 후 구버전 캐시 충돌이 없으며, 모든 필터·페이지네이션·내보내기·복사·샘플 체험이 콘솔/CSP 오류 0 건, 가로 스크롤 0 px로 동작합니다. | 소프트 새로고침 시 이전 CSS가 남아 레이아웃이 어긋나면 실사용과 시연 모두에서 경험 열화가 발생합니다. |
| **5. 보안·백엔드·코드 청결성 100% 유지** | CSRF 검증, IDOR 차단, 엄격 CSP(`script-src` `'unsafe-inline'` 금지), SQL `LIKE` 이스케이프, XSS `<c:out>`, 병렬 외부 API 보강, `javac -Xlint:all` 경고 0 건, 데드코드·미사용 CSS 규칙 0 건을 그대로 유지·강화합니다. | UI 개편 과정에서 기존 보안 통제나 테스트가 하나라도 깨지면 리그레션이기 때문입니다. |

---

## 3. 현재 상태 vs 이상적 상태 차이점 전수 목록 (코드 감사 근거)

1. **D1 (`app.css:124-136`) KPI 카드 좌측 4 px 무지개 색깔 띠** `.lt-kpi-card::before`가 파랑·빨강·주황·하늘색 4 px 띠를 그려 전형적인 AI 템플릿 인상을 줌 → 완전 삭제하고 단색 중립 KPI 카드로 교체.
2. **D2 (`app.css:40-97`, `header.jspf:22-54`) 그라데이션 로고·네온 상단바·개발자 API 알약** 파랑-시안 그라데이션 아이콘, 시안 발광 활성 탭, 상단 우측을 차지하는 3 개 네온 도트 API 알약(`InternetDB·RDAP`, `KISA`, `AbuseIPDB`) → 정갈한 단색 상단바(`전체 현황`, `새 로그 점검`, `점검 기록`, `IP 주소 조회`)로 교체.
3. **D3 (전 JSP 공통) 원색 배지 범벅(Badge Soup) 및 원색 Bootstrap `alert-*` 박스** 한 셀에 4∼6 개 유색 배지와 진한 `bg-danger`/`bg-warning`/`bg-success` HTTP 상태 블록, `border-primary` 카드 테두리 혼재 → `6 px` 도트 기반 저채도 `.lt-pill` 1 개 + 무채색 `.lt-chip` 규칙으로 통일.
4. **D4 (`dashboard.jsp`, `case-detail.jsp`, `ip-lookup.jsp`) 비전문가용 10 초 종합 진단 부재** 페이지 진입 시 숫자·해시·테이블부터 노출되어 현재 위험 여부와 첫 행동을 바로 알기 어려움 → `ThreatGuide` 기반 한국어 종합 진단 카드(`Verdict`) 신설.
5. **D5 (`DashboardServlet`, 전 JSP) 영문 공격 코드 직접 노출** 차트 범례·필터·테이블에 `SQLI`, `PATH_TRAVERSAL`, `SENSITIVE_FILE_SCAN`, `EXCESSIVE_404` 및 영문 배지(`Attack Types`, `Top Countries`, `Hourly`)가 그대로 노출됨 → `ThreatGuide.AttackMeta` 한국어 명칭·설명으로 전면 변환.
6. **D6 (`case-detail.jsp`) IP별 판단 이유·권장 조치 문장 부재 및 기술 정보 과다 노출** `로그 50 · 평판 20 · 인프라 10` 숫자만 있고 비전문가용 해석 문장과 권장 행동이 없으며, 64 자 `SHA-256` 박스와 `출처: internetdb,rdap`가 상단·표를 복잡하게 만듦 → `CaseIpFinding`에 `riskReasonSummary`·`recommendedAction` 문장 추가, `SHA-256`·사건 수정은 `<details>` 접기 바로 정리.
7. **D7 (`case-form.jsp`) 비전문가 온보딩 약함** 샘플 체험 버튼이 작은 보조 버튼으로 숨어 있고 우측 안내에 정규식 페이로드(`OR 1=1`, `../`, `sqlmap`)가 나열됨 → 상단 1 클릭 체험 배너 + 접기형 선택 설정(`로그 형식`) + 쉬운 7 대 점검 항목 안내로 개편.
8. **D8 (`case-list.jsp`, `error.jsp`, `footer.jspf`) 내부 용어·스택 노출** `OPEN/IN_REVIEW`, `COMBINED`, 행별 `SHA256:...`, 푸터 `Tomcat 11 / Jakarta Servlet 6.0 / MySQL 8.0`, 오류 페이지 `포트 3316`·`CSRF` 용어 노출 → 사용자 친화 한국어로 정리.
9. **D9 (`header.jspf`, `footer.jspf`, `AppConfig`, `SecurityHeadersFilter`) 정적 에셋 캐시 버스팅 누락** `app.css`·`app.js`에 `?v=...`가 없어 재배포 직후 이전 CSS가 남을 수 있음 → `assetVersion` 자동 주입 적용.
10. **D10 (`WebUtil`, `app.css`) 중복 속성 및 개편 후 잔존 레거시 CSS 위험** `kisaApiConfigured`/`kisaConfigured` 중복 바인딩 정리 및 구버전 CSS 셀렉터 전량 제거.

---

## 4. 세분화 병렬 구현 계획 (전 워커 `Gemini 4 Neon (High)`)

파일 충돌이 전혀 없도록 6 개 구현 슬라이스와 1 개 전담 검증 워커로 쪼개 동시에 실행합니다.

1. **`infra`** `AppConfig.getAssetVersion()`, `SecurityHeadersFilter` 전역 `assetVersion` 바인딩, `CaseIpFinding`의 `riskReasonSummary`·`recommendedAction` 필드 추가, `docs/IDEAL_STATE_PLAN.md` 반영
2. **`engine`** `ThreatGuide`(`AttackMeta` 7 종 한국어 사전, 대시보드·사건·IP 3 종 `Verdict` 생성기), `RiskScoringService.populateBreakdown` 한국어 사유·권장 조치 문장 생성, 신규 단위 테스트(`ThreatGuideTest` 등) 추가
3. **`web`** 5 개 Servlet 및 `WebUtil` 업데이트 (`dashboardVerdict`, `caseVerdict`, `selectedIpVerdict`, `attackCatalog` 바인딩, 대시보드 차트 공격 라벨 한국어 변환, 중복 API 속성 정리)
4. **`ui-system`** `app.css` 전면 재작성(색깔 띠·그라데이션·네온 0 건, Geist/Primer 무채색 토큰 반영), `header.jspf`·`footer.jspf` 단색 네비게이션 및 `?v=${assetVersion}` 캐시 버스팅, `app.js` 절제된 차트 팔레트·도넛 컷아웃 적용
5. **`ui-pages`** `dashboard.jsp`(10 초 진단 + 3 단계 시작 안내 + 단색 KPI + 한글 차트), `case-form.jsp`(1 클릭 샘플 체험 + 접기형 고급 옵션 + 쉬운 점검 안내), `case-list.jsp`(간결 7 컬럼), `error.jsp`(친절한 복구 안내) 재작성
6. **`ui-forensics`** `case-detail.jsp`(10 초 사건 결론 + 내보내기 안내 + `<details>` 무결성/수정 바 + 한국어 사유·권장 조치가 담긴 IP 표 + 한글 상세 이벤트 표), `ip-lookup.jsp`(IP 한줄 판정 카드 + 예시 IP 설명 칩 + 접기형 원본 JSON) 재작성
7. **`verifier` + 인앱 브라우저 QA** 데드코드·미사용 CSS·색깔 띠 0 건 감사, `-Xlint:all` 0 경고, 전체 단위 테스트 통과, WAR 재배포 후 라이브 HTTP + 인앱 브라우저 전 화면 1:1 대조 검증

---

## 5. 타협 없는 1:1 QA 검증 시나리오

- **V-01 (색깔 띠·AI 티 제로 정적/DOM 검증)** `app.css`와 전 JSP에서 `::before` 컬러 스트라이프, `border-left`/`border-start`/`border-top` 강조선(2 px 이상), `linear-gradient`, 네온 `box-shadow`, 이모지 **0 건** 확인. 인앱 브라우저 `getComputedStyle`로 모든 카드의 상하좌우 테두리가 `1px` 단색 중립선인지 실측 확인.
- **V-02 (비전문가 이해도 전수 검증)** 대시보드·사건 상세·IP 조회 상단에 한국어 종합 진단(`Verdict`)이 표시되고, 차트 범례·IP 표·이벤트 표에서 영문 코드 단독 노출 없이 쉬운 한국어 명칭(`DB 조회·조작 시도` 등)과 권장 조치 문장이 표시됨을 확인.
- **V-03 (캐시 버스팅 검증)** 렌더링된 HTML의 `app.css?v=...`와 `app.js?v=...` 쿼리가 모두 존재하고 HTTP 200으로 로드됨을 확인.
- **V-04 (데드코드·슬롭·컴파일 경고 검증)** `mvn clean test-compile -Dmaven.compiler.showWarnings=true -Dmaven.compiler.compilerArgs=-Xlint:all` 경고 0 건, 모든 CSS 클래스가 실제 JSP/JS에서 참조되는지 대조, JUnit 5 전체 테스트 100% 통과.
- **V-05 (보안 5 축 회귀 검증)** 엄격 CSP(`script-src`에 `'unsafe-inline'` 부재, 콘솔 위반 0 건), 전 `POST` 폼 CSRF 누락/위조 시 HTTP 403 차단 및 정상 토큰 통과, `/findings/update` 타 사건 IDOR HTTP 404 차단, `%_%` `LIKE` 검색 0 건, `<script>alert(1)</script>` XSS 미실행 확인.
- **V-06 (인앱 브라우저 데스크톱·태블릿 레이아웃 및 인터랙션 검증)** `1280px` 및 `768px` 뷰포트에서 6 개 전 페이지 렌더링, Chart.js 4 개 캔버스 정상 출력, 샘플 로그 적재·빈 입력 차단·SHA-256 복사·크로스 필터 유지·CSV/방화벽 내보내기·삭제 취소 확인창 동작 및 데스크톱 테이블 가로 오버플로우 `0 px` 실측 확인.
