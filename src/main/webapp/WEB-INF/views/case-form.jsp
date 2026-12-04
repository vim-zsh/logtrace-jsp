<%@ page contentType="text/html; charset=UTF-8" pageEncoding="UTF-8" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>
<c:set var="pageTitle" value="새 로그 점검" scope="request" />
<c:set var="activeNav" value="new" scope="request" />
<%@ include file="/WEB-INF/views/common/header.jspf" %>

<div class="d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-2 mb-4">
    <div>
        <h1 class="h4 fw-semibold mb-1">새 서버 로그 점검</h1>
        <p class="text-muted small mb-0">웹 서버 접속 기록 파일(access.log)을 올리면 위험한 IP와 공격 의도를 쉬운 설명으로 정리해 드립니다.</p>
    </div>
    <a href="${ctx}/cases" class="btn lt-btn-outline btn-sm">점검 기록 보기</a>
</div>

<c:if test="${not empty errorMessage}">
    <div class="lt-notice lt-notice-danger mb-3" role="alert">
        <c:out value="${errorMessage}" />
    </div>
</c:if>

<div class="lt-notice lt-notice-warn mb-3 d-none" id="clientValidationAlert" role="alert"></div>

<div class="row g-4">
    <div class="col-lg-8">
        <div class="lt-notice lt-notice-info mb-3">
            <div class="d-flex flex-column flex-sm-row justify-content-between align-items-sm-center gap-2">
                <div>
                    <div class="fw-semibold">처음 사용하시나요? 실제 공격 기록이 포함된 예시 로그로 결과를 먼저 확인해 보세요.</div>
                    <div class="small text-muted mt-1" id="sampleStatusMsg">버튼을 누르면 여러 공격 신호가 담긴 예시 접속 기록이 아래 입력란에 자동으로 채워집니다.</div>
                </div>
                <button type="button" class="btn lt-btn-outline btn-sm flex-shrink-0" id="loadSampleBtn"
                        data-sample-url="${ctx}/cases/sample">
                    예시 로그 불러오기
                </button>
            </div>
        </div>

        <div class="lt-card">
            <div class="lt-card-body">
                <form method="post" action="${ctx}/cases/new" enctype="multipart/form-data" id="caseCreateForm">
                    <input type="hidden" name="_csrf" value="<c:out value='${csrfToken}' />">

                    <div class="mb-3">
                        <label for="title" class="form-label fw-semibold">
                            점검 이름 <span class="text-muted fw-normal small">(비워 두면 파일 이름으로 자동 저장)</span>
                        </label>
                        <input type="text" class="form-control" id="title" name="title" maxlength="150"
                               placeholder="예: 운영 웹서버 12월 접속 기록 점검"
                               value="<c:out value='${formTitle}' />">
                    </div>

                    <div class="mb-3">
                        <label for="logFile" class="form-label fw-semibold">
                            접속 기록 파일 올리기 <span class="text-muted fw-normal small">(최대 10MB, .log / .txt · Apache·Nginx·Tomcat 형식 자동 인식)</span>
                        </label>
                        <div class="lt-dropzone">
                            <input type="file" class="form-control" id="logFile" name="logFile" accept=".log,.txt,text/plain">
                            <div class="small text-muted mt-2">
                                파일을 선택하면 아래 텍스트 입력 내용 대신 업로드한 파일을 점검합니다. Combined와 Common 로그 형식을 모두 자동으로 판별합니다.
                            </div>
                        </div>
                    </div>

                    <div class="mb-3">
                        <label for="logText" class="form-label fw-semibold">또는 접속 기록 텍스트 직접 붙여넣기</label>
                        <textarea class="form-control lt-mono" id="logText" name="logText" rows="10"
                                  placeholder='203.0.113.10 - - [04/Dec/2026:10:15:22 +0900] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"'><c:out value="${formLogText}" /></textarea>
                    </div>

                    <details class="lt-details mb-4" ${not empty formAnalystMemo ? 'open' : ''}>
                        <summary>점검 메모 남기기 (선택 · 대상 서버나 참고 배경 기록)</summary>
                        <div class="p-3">
                            <label for="analystMemo" class="form-label fw-semibold small">점검 메모</label>
                            <textarea class="form-control form-control-sm" id="analystMemo" name="analystMemo" rows="2"
                                      placeholder="점검 대상 서버나 참고할 배경을 간단히 적어 두세요."><c:out value="${formAnalystMemo}" /></textarea>
                        </div>
                    </details>

                    <div class="d-flex justify-content-end gap-2">
                        <a href="${ctx}/dashboard" class="btn lt-btn-outline">취소</a>
                        <button type="submit" class="btn lt-btn-primary px-4" id="submitAnalyzeBtn">
                            <span class="spinner-border spinner-border-sm me-1 d-none" id="submitSpinner" role="status" aria-hidden="true"></span>
                            <span id="submitBtnText" data-default-label="로그 점검 시작">로그 점검 시작</span>
                        </button>
                    </div>
                </form>
            </div>
        </div>
    </div>

    <div class="col-lg-4">
        <div class="lt-card mb-3">
            <div class="lt-card-header">
                <h2 class="lt-card-title mb-0">자동으로 찾아내는 <c:out value="${fn:length(attackCatalog)}" />가지 위험 신호</h2>
            </div>
            <div class="lt-card-body">
                <ul class="list-unstyled mb-0 d-flex flex-column gap-3">
                    <c:forEach var="entry" items="${attackCatalog}">
                        <li>
                            <div class="fw-semibold small mb-1"><c:out value="${entry.value.label}" /></div>
                            <div class="small text-muted">
                                <c:out value="${entry.value.summary}" />
                            </div>
                            <c:if test="${not empty entry.value.actionHint}">
                                <div class="small text-secondary mt-1">
                                    <span class="fw-medium text-dark">권장 조치:</span> <c:out value="${entry.value.actionHint}" />
                                </div>
                            </c:if>
                        </li>
                    </c:forEach>
                </ul>
            </div>
        </div>

        <div class="lt-card">
            <div class="lt-card-header">
                <h2 class="lt-card-title mb-0">위험도 점수는 어떻게 계산하나요?</h2>
            </div>
            <div class="lt-card-body">
                <div class="lt-notice lt-notice-info small mb-3">
                    접속 기록 내 공격 강도(50점) + 외부 악성 신고·복합 공격(40점) + 서버 포트·취약점 노출(10점)
                </div>
                <ul class="small text-muted ps-3 mb-3 d-flex flex-column gap-2">
                    <li><strong class="text-dark">공격 강도 (최대 50점)</strong>: 직접 공격 기본 점수(25점) 또는 탐색·대입 기본 점수(15점)에 의심 요청 빈도(최대 25점)와 직접 공격 2xx 성공 응답 가산점(+5점)을 더합니다.</li>
                    <li><strong class="text-dark">외부 악성 신고·복합 공격 (최대 40점)</strong>: 외부 악성 신고 점수(AbuseIPDB 신뢰도 &times; 0.4)와 복합 공격 유형 보정(2종 +8점, 3종 이상 +15점)을 합산합니다.</li>
                    <li><strong class="text-dark">서버 포트·취약점 노출 (최대 10점)</strong>: 접속한 공인 IP에서 알려진 취약점(CVE, +5점)이나 주요 관리 포트(22, 23, 3389, 3128, 8080, +5점)가 확인되면 가산합니다.</li>
                </ul>
                <div class="d-flex flex-wrap gap-2 mb-3">
                    <span class="lt-pill lt-pill-high">
                        <span class="lt-dot" aria-hidden="true"></span>위험 · 70점 이상
                    </span>
                    <span class="lt-pill lt-pill-med">
                        <span class="lt-dot" aria-hidden="true"></span>주의 · 35∼69점
                    </span>
                    <span class="lt-pill lt-pill-low">
                        <span class="lt-dot" aria-hidden="true"></span>낮음 · 34점 이하
                    </span>
                </div>
                <div class="small text-muted pt-2 border-top">
                    업로드 시점 원본 데이터의 SHA-256 해시값을 함께 기록하며, 보관 중인 원본 파일과 대조할 때 사용합니다.
                </div>
            </div>
        </div>
    </div>
</div>

<%@ include file="/WEB-INF/views/common/footer.jspf" %>
