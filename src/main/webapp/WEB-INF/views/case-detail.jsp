<%@ page contentType="text/html; charset=UTF-8" pageEncoding="UTF-8" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fmt" uri="jakarta.tags.fmt" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>
<%@ taglib prefix="lt" tagdir="/WEB-INF/tags" %>
<c:set var="pageTitle" value="점검 상세 #${analysisCase.caseId}" scope="request" />
<c:set var="activeNav" value="cases" scope="request" />
<c:set var="includeChartJs" value="${true}" scope="request" />
<%@ include file="/WEB-INF/views/common/header.jspf" %>

<div class="d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-2 mb-3">
    <nav aria-label="현재 위치">
        <ol class="breadcrumb mb-0 small">
            <li class="breadcrumb-item"><a href="${ctx}/dashboard" class="text-decoration-none">전체 현황</a></li>
            <li class="breadcrumb-item"><a href="${ctx}/cases" class="text-decoration-none">점검 기록</a></li>
            <li class="breadcrumb-item active lt-mono lt-tabular" aria-current="page">#<c:out value="${analysisCase.caseId}" /></li>
        </ol>
    </nav>
    <div>
        <a href="${ctx}/cases" class="btn btn-sm lt-btn-outline">점검 목록으로</a>
    </div>
</div>

<c:if test="${param.msg eq 'created'}">
    <div class="lt-notice lt-notice-success mb-3" role="status">
        로그 분석과 외부 위협 정보 대조를 마쳐 점검 결과를 생성했습니다.
    </div>
</c:if>
<c:if test="${param.msg eq 'updated'}">
    <div class="lt-notice lt-notice-success mb-3" role="status">
        점검 제목과 처리 상태, 메모를 저장했습니다.
    </div>
</c:if>
<c:if test="${param.msg eq 'finding_updated'}">
    <div class="lt-notice lt-notice-success mb-3" role="status">
        선택한 접속 IP의 조치 상태와 메모를 저장했습니다.
    </div>
</c:if>
<c:if test="${param.err eq 'invalid_status'}">
    <div class="lt-notice lt-notice-danger mb-3" role="alert">
        올바르지 않은 점검 상태입니다. 확인 전, 검토 중, 조치 완료 가운데 하나를 선택해 주세요.
    </div>
</c:if>
<c:if test="${param.err eq 'invalid_action'}">
    <div class="lt-notice lt-notice-danger mb-3" role="alert">
        올바르지 않은 조치 상태입니다. 확인 필요, 차단 후보, 차단 완료, 정상 접속 가운데 하나를 선택해 주세요.
    </div>
</c:if>

<section class="lt-verdict ${caseVerdict.level eq 'HIGH' ? 'lt-verdict-high' : ''} mb-4" aria-label="점검 종합 요약">
    <div class="lt-verdict-body">
        <div class="lt-verdict-meta d-flex flex-wrap align-items-center gap-2">
            <c:if test="${not empty caseVerdict}">
                <lt:riskPill level="${caseVerdict.level}" label="${caseVerdict.badgeText}" />
            </c:if>
            <lt:caseStatusPill status="${analysisCase.status}" />
            <span class="small text-muted">
                파일: <c:out value="${empty analysisCase.originalFilename ? '직접 입력한 로그' : analysisCase.originalFilename}" />
            </span>
            <span class="small text-muted lt-mono lt-tabular">
                <c:out value="${analysisCase.createdAtFormatted}" />
            </span>
        </div>

        <h1 class="h4 fw-semibold mb-1"><c:out value="${analysisCase.title}" /></h1>

        <c:if test="${not empty caseVerdict}">
            <div class="lt-verdict-title"><c:out value="${caseVerdict.headline}" /></div>
            <p class="lt-verdict-summary"><c:out value="${caseVerdict.summary}" /></p>
            <p class="small mb-0">
                <span class="fw-semibold">권장 다음 단계:</span>
                <c:out value="${caseVerdict.nextAction}" />
            </p>
        </c:if>

        <c:if test="${not empty analysisCase.analystMemo}">
            <div class="small text-muted">
                <span class="fw-semibold text-body">메모:</span>
                <c:out value="${analysisCase.analystMemo}" />
            </div>
        </c:if>
    </div>

    <div class="lt-verdict-actions mt-3 pt-3 border-top">
        <c:if test="${analysisCase.highRiskIpsCount > 0}">
            <a href="${ctx}/cases/detail?<c:out value='${eventOnlyFilterQuery}' />&amp;riskLevel=HIGH#findings-section" class="btn btn-sm lt-btn-primary">위험 IP만 모아 보기</a>
        </c:if>
        <a href="${ctx}/cases/export?<c:out value='${exportFilterQuery}' />&amp;format=csv" class="btn btn-sm lt-btn-outline">점검 표 내려받기 (CSV)</a>
        <div class="btn-group btn-group-sm">
            <button type="button" class="btn btn-sm lt-btn-outline dropdown-toggle" data-bs-toggle="dropdown" aria-expanded="false">
                방화벽 차단 규칙 내려받기
            </button>
            <ul class="dropdown-menu dropdown-menu-end">
                <li><a class="dropdown-item" href="${ctx}/cases/export?<c:out value='${exportFilterQuery}' />&amp;format=nginx">Nginx 웹서버 차단용 (.conf)</a></li>
                <li><a class="dropdown-item" href="${ctx}/cases/export?<c:out value='${exportFilterQuery}' />&amp;format=ufw">Ubuntu UFW 방화벽용 (.txt)</a></li>
                <li><a class="dropdown-item" href="${ctx}/cases/export?<c:out value='${exportFilterQuery}' />&amp;format=ips">차단 대상 공인 IP 목록 (.txt)</a></li>
            </ul>
        </div>
    </div>
</section>

<div class="row g-3 mb-4">
    <div class="col-6 col-lg-3">
        <div class="lt-kpi-card">
            <div class="lt-kpi-label">전체 접속 줄 수</div>
            <div class="lt-kpi-value lt-tabular"><fmt:formatNumber value="${analysisCase.totalLines}" /></div>
            <div class="lt-kpi-sub">분석을 마친 전체 로그 행</div>
        </div>
    </div>
    <div class="col-6 col-lg-3">
        <div class="lt-kpi-card">
            <div class="lt-kpi-label">감지된 의심 요청</div>
            <div class="lt-kpi-value lt-tabular"><fmt:formatNumber value="${analysisCase.suspiciousEventsCount}" /></div>
            <div class="lt-kpi-sub">
                <c:choose>
                    <c:when test="${analysisCase.matchedRulesCount > analysisCase.suspiciousEventsCount}">
                        고유 의심 줄 수 (규칙 일치 <fmt:formatNumber value="${analysisCase.matchedRulesCount}" />건)
                    </c:when>
                    <c:otherwise>공격·탐색 패턴에 걸린 고유 요청 줄</c:otherwise>
                </c:choose>
            </div>
        </div>
    </div>
    <div class="col-6 col-lg-3">
        <div class="lt-kpi-card">
            <div class="lt-kpi-label">접속한 고유 IP</div>
            <div class="lt-kpi-value lt-tabular"><fmt:formatNumber value="${analysisCase.uniqueIpsCount}" /></div>
            <div class="lt-kpi-sub">소속과 위협 이력을 조회한 IP</div>
        </div>
    </div>
    <div class="col-6 col-lg-3">
        <div class="lt-kpi-card">
            <div class="lt-kpi-label">차단 권장 (위험 IP)</div>
            <div class="lt-kpi-value lt-tabular"><fmt:formatNumber value="${analysisCase.highRiskIpsCount}" /></div>
            <div class="lt-kpi-sub">위험도 70점 이상 접속 IP</div>
        </div>
    </div>
</div>

<details class="lt-details mb-4">
    <summary>점검 상태·메모 수정 및 업로드 파일 지문(SHA-256) 보기</summary>
    <div class="p-3">
        <div class="mb-3 pb-3 border-bottom">
            <p class="small text-muted mb-2">
                업로드 시점 원본 데이터의 SHA-256 해시값으로, 보관 중인 원본 파일과 대조할 때 사용합니다.
            </p>
            <div class="d-flex flex-wrap align-items-center gap-2">
                <code id="caseSha256" class="lt-chip lt-mono text-break"><c:out value="${empty analysisCase.fileSha256 ? '-' : analysisCase.fileSha256}" /></code>
                <c:if test="${not empty analysisCase.fileSha256}">
                    <button type="button" class="btn btn-sm lt-btn-outline" data-copy-target="#caseSha256">지문 복사</button>
                </c:if>
                <span class="small text-muted ms-auto">
                    로그 형식: <span class="lt-mono"><c:out value="${empty analysisCase.logFormat or analysisCase.logFormat eq 'AUTO' ? '자동 인식' : analysisCase.logFormat}" /></span>
                </span>
            </div>
        </div>

        <form method="post" action="${ctx}/cases/update" class="row g-2 align-items-end mb-3">
            <input type="hidden" name="_csrf" value="<c:out value='${csrfToken}' />">
            <input type="hidden" name="caseId" value="<c:out value='${analysisCase.caseId}' />">
            <div class="col-md-4">
                <label class="form-label small fw-medium mb-1" for="editTitle">점검 제목</label>
                <input type="text" class="form-control form-control-sm" id="editTitle" name="title" required maxlength="150"
                       value="<c:out value='${analysisCase.title}' />">
            </div>
            <div class="col-md-2">
                <label class="form-label small fw-medium mb-1" for="editStatus">처리 상태</label>
                <select class="form-select form-select-sm" id="editStatus" name="status">
                    <option value="OPEN" ${analysisCase.status eq 'OPEN' ? 'selected' : ''}>확인 전</option>
                    <option value="IN_REVIEW" ${analysisCase.status eq 'IN_REVIEW' ? 'selected' : ''}>검토 중</option>
                    <option value="RESOLVED" ${analysisCase.status eq 'RESOLVED' ? 'selected' : ''}>조치 완료</option>
                </select>
            </div>
            <div class="col-md-4">
                <label class="form-label small fw-medium mb-1" for="editMemo">점검 메모</label>
                <textarea class="form-control form-control-sm" id="editMemo" name="analystMemo" rows="2"
                          placeholder="확인 내용이나 조치 계획을 남겨 두세요"><c:out value="${analysisCase.analystMemo}" /></textarea>
            </div>
            <div class="col-md-2">
                <button type="submit" class="btn btn-sm lt-btn-primary w-100">변경 저장</button>
            </div>
        </form>

        <div class="pt-2 border-top d-flex justify-content-between align-items-center flex-wrap gap-2">
            <span class="small text-muted">이 점검 기록이 더 이상 필요하지 않다면 관련 로그와 함께 삭제할 수 있습니다.</span>
            <form method="post" action="${ctx}/cases/delete" class="d-inline"
                  data-confirm="이 점검 기록과 연관된 의심 접속 로그를 모두 삭제할까요?">
                <input type="hidden" name="_csrf" value="<c:out value='${csrfToken}' />">
                <input type="hidden" name="caseId" value="<c:out value='${analysisCase.caseId}' />">
                <button type="submit" class="btn btn-sm lt-btn-outline">점검 기록 삭제</button>
            </form>
        </div>
    </div>
</details>

<div class="lt-card mb-4">
    <div class="lt-card-header d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-1">
        <div>
            <h2 class="lt-card-title mb-0">시간대별 의심 요청 추이</h2>
            <p class="small text-muted mb-0 mt-1">공격이나 스캔 시도가 집중된 시간대를 보여 줍니다 (한국 표준시 기준).</p>
        </div>
        <span class="small text-muted lt-mono lt-tabular">점검 #<c:out value="${analysisCase.caseId}" /></span>
    </div>
    <div class="lt-card-body">
        <div class="lt-chart-wrap-sm">
            <canvas id="caseHourlyChart" role="img" aria-label="이 점검 기록의 00시부터 23시까지 시간대별 의심 요청 건수 막대 차트"></canvas>
        </div>
    </div>
</div>

<div class="lt-card mb-4" id="findings-section">
    <div class="lt-card-header d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-2">
        <div class="d-flex flex-wrap align-items-center gap-2">
            <h2 class="lt-card-title mb-0">접속 IP별 위험도 및 권장 조치</h2>
            <span class="lt-pill lt-pill-neutral lt-tabular"><c:out value="${fn:length(findings)}" />개 IP</span>
        </div>
        <span class="small text-muted">의심 요청 수, 공격 유형, 외부 악성 신고 이력(AbuseIPDB), 열린 포트를 종합해 위험도를 계산합니다.</span>
    </div>

    <div class="p-3 border-bottom">
        <form method="get" action="${ctx}/cases/detail#findings-section" class="lt-filter-row">
            <input type="hidden" name="id" value="<c:out value='${analysisCase.caseId}' />">
            <lt:caseFilterInputs eventFilter="${eventFilter}" />
            <div class="flex-grow-1">
                <label class="form-label small fw-medium mb-1" for="fKeyword">IP · 기관 · 메모 검색</label>
                <input type="text" class="form-control form-control-sm" id="fKeyword" name="keyword"
                       placeholder="IP 주소, 기관명, 포트, 메모" value="<c:out value='${findingFilter.keyword}' />">
            </div>
            <div class="flex-shrink-0">
                <label class="form-label small fw-medium mb-1" for="fRisk">위험도</label>
                <select class="form-select form-select-sm" id="fRisk" name="riskLevel">
                    <option value="">모든 위험도</option>
                    <option value="HIGH" ${findingFilter.riskLevel eq 'HIGH' ? 'selected' : ''}>위험 (70점 이상)</option>
                    <option value="MEDIUM" ${findingFilter.riskLevel eq 'MEDIUM' ? 'selected' : ''}>주의 (35∼69점)</option>
                    <option value="LOW" ${findingFilter.riskLevel eq 'LOW' ? 'selected' : ''}>낮음 (34점 이하)</option>
                </select>
            </div>
            <div class="flex-shrink-0">
                <label class="form-label small fw-medium mb-1" for="fCountry">국가</label>
                <input type="text" class="form-control form-control-sm lt-mono" id="fCountry" name="countryCode"
                       maxlength="2" size="4" placeholder="KR" value="<c:out value='${findingFilter.countryCode}' />">
            </div>
            <div class="flex-shrink-0">
                <label class="form-label small fw-medium mb-1" for="fAction">조치 상태</label>
                <select class="form-select form-select-sm" id="fAction" name="actionTag">
                    <option value="">모든 조치 상태</option>
                    <option value="NEEDS_REVIEW" ${findingFilter.actionTag eq 'NEEDS_REVIEW' ? 'selected' : ''}>확인 필요</option>
                    <option value="BLOCK_CANDIDATE" ${findingFilter.actionTag eq 'BLOCK_CANDIDATE' ? 'selected' : ''}>차단 후보</option>
                    <option value="BLOCKED" ${findingFilter.actionTag eq 'BLOCKED' ? 'selected' : ''}>차단 완료</option>
                    <option value="BENIGN" ${findingFilter.actionTag eq 'BENIGN' ? 'selected' : ''}>정상 접속</option>
                </select>
            </div>
            <div class="flex-shrink-0">
                <label class="form-label small fw-medium mb-1" for="fSortBy">정렬 기준</label>
                <select class="form-select form-select-sm" id="fSortBy" name="sortBy">
                    <option value="risk_score" ${empty findingFilter.sortBy or findingFilter.sortBy eq 'risk_score' ? 'selected' : ''}>위험도순</option>
                    <option value="suspicious_requests" ${findingFilter.sortBy eq 'suspicious_requests' ? 'selected' : ''}>의심 요청순</option>
                    <option value="total_requests" ${findingFilter.sortBy eq 'total_requests' ? 'selected' : ''}>전체 요청순</option>
                    <option value="abuse_score" ${findingFilter.sortBy eq 'abuse_score' ? 'selected' : ''}>외부 신고순</option>
                    <option value="last_seen" ${findingFilter.sortBy eq 'last_seen' ? 'selected' : ''}>최근 접속순</option>
                </select>
            </div>
            <div class="flex-shrink-0">
                <label class="form-label small fw-medium mb-1" for="fSortDir">순서</label>
                <select class="form-select form-select-sm" id="fSortDir" name="sortDir">
                    <option value="desc" ${empty findingFilter.sortDir or findingFilter.sortDir eq 'desc' ? 'selected' : ''}>높은순</option>
                    <option value="asc" ${findingFilter.sortDir eq 'asc' ? 'selected' : ''}>낮은순</option>
                </select>
            </div>
            <div class="d-flex gap-1 flex-shrink-0">
                <button type="submit" class="btn btn-sm lt-btn-primary text-nowrap">적용</button>
                <a href="${ctx}/cases/detail?<c:out value='${eventOnlyFilterQuery}' />#findings-section" class="btn btn-sm lt-btn-outline text-nowrap">초기화</a>
            </div>
        </form>
    </div>

    <div class="table-responsive">
        <c:choose>
            <c:when test="${not empty findings}">
                <table class="table table-hover lt-table lt-findings-table mb-0">
                    <thead>
                        <tr>
                            <th>접속 IP · 소속</th>
                            <th>주요 의심 행위</th>
                            <th>위험도 · 판단 근거</th>
                            <th>열린 포트 · 외부 신고</th>
                            <th>조치 기록</th>
                        </tr>
                    </thead>
                    <tbody>
                        <c:forEach var="f" items="${findings}">
                            <c:url var="ipDetailUrl" value="/ips">
                                <c:param name="selectedIp" value="${f.ipAddress}" />
                            </c:url>
                            <c:url var="ipParamFragment" value="">
                                <c:param name="eventIp" value="${f.ipAddress}" />
                            </c:url>
                            <tr>
                                <td>
                                    <div class="d-flex flex-wrap align-items-center gap-1 mb-1">
                                        <c:choose>
                                            <c:when test="${f.invalidIp}">
                                                <span class="lt-mono fw-semibold text-nowrap"><c:out value="${f.ipAddress}" /></span>
                                                <span class="lt-pill lt-pill-neutral">비IP 문자열</span>
                                            </c:when>
                                            <c:when test="${f.privateIp}">
                                                <a href="${ipDetailUrl}" class="lt-mono fw-semibold text-decoration-none text-nowrap">
                                                    <c:out value="${f.ipAddress}" />
                                                </a>
                                                <span class="lt-pill lt-pill-neutral">사설/내부망</span>
                                            </c:when>
                                            <c:otherwise>
                                                <a href="${ipDetailUrl}" class="lt-mono fw-semibold text-decoration-none text-nowrap">
                                                    <c:out value="${f.ipAddress}" />
                                                </a>
                                                <span class="lt-chip lt-mono"><c:out value="${empty f.countryCode ? '--' : f.countryCode}" /></span>
                                            </c:otherwise>
                                        </c:choose>
                                    </div>
                                    <c:if test="${not f.privateIp and not f.invalidIp}">
                                        <c:set var="orgLabel" value="${empty f.orgName ? '기관 정보 없음' : f.orgName}" />
                                        <div class="small text-muted" title="<c:out value='${orgLabel}' />">
                                            <c:out value="${orgLabel}" />
                                        </div>
                                        <c:if test="${not empty f.networkRange}">
                                            <div class="small text-muted lt-mono"><c:out value="${f.networkRange}" /></div>
                                        </c:if>
                                    </c:if>
                                </td>

                                <td>
                                    <c:choose>
                                        <c:when test="${not empty f.mainAttackTypes}">
                                            <div class="d-flex flex-wrap gap-1 mb-1">
                                                <c:forTokens items="${f.mainAttackTypes}" delims="," var="atk">
                                                    <c:set var="trimmedAtk" value="${fn:trim(atk)}" />
                                                    <c:if test="${not empty trimmedAtk}">
                                                        <c:set var="atkMeta" value="${attackCatalog[trimmedAtk]}" />
                                                        <span class="lt-chip" title="<c:out value='${not empty atkMeta ? atkMeta.actionHint : ""}' />">
                                                            <c:out value="${not empty atkMeta ? atkMeta.label : trimmedAtk}" />
                                                        </span>
                                                    </c:if>
                                                </c:forTokens>
                                            </div>
                                        </c:when>
                                        <c:when test="${f.riskScore > 0}">
                                            <div class="mb-1">
                                                <span class="lt-chip">로그 내 공격 패턴 없음</span>
                                            </div>
                                        </c:when>
                                        <c:otherwise>
                                            <div class="mb-1">
                                                <span class="lt-pill lt-pill-safe">
                                                    <span class="lt-dot" aria-hidden="true"></span>정상 접속
                                                </span>
                                            </div>
                                        </c:otherwise>
                                    </c:choose>
                                    <div class="small text-muted lt-tabular">
                                        의심 <strong class="text-body"><fmt:formatNumber value="${f.suspiciousRequests}" /></strong>건 /
                                        전체 <fmt:formatNumber value="${f.totalRequests}" />건
                                    </div>
                                </td>

                                <td>
                                    <div class="mb-1">
                                        <lt:riskPill level="${f.riskLevel}" score="${f.riskScore}" />
                                    </div>
                                    <c:if test="${not empty f.riskReasonSummary}">
                                        <div class="small text-muted"><c:out value="${f.riskReasonSummary}" /></div>
                                    </c:if>
                                    <c:if test="${not empty f.recommendedAction}">
                                        <div class="small fw-semibold mt-1"><c:out value="${f.recommendedAction}" /></div>
                                    </c:if>
                                </td>

                                <td>
                                    <div class="port-chip-list">
                                        <c:choose>
                                            <c:when test="${not empty f.openPorts}">
                                                <c:forTokens items="${f.openPorts}" delims="," var="port">
                                                    <span class="port-chip"><c:out value="${fn:trim(port)}" /></span>
                                                </c:forTokens>
                                            </c:when>
                                            <c:otherwise>
                                                <span class="small text-muted">확인된 포트 없음</span>
                                            </c:otherwise>
                                        </c:choose>
                                    </div>
                                    <c:if test="${f.exposedVulnsCount > 0}">
                                        <div class="small text-muted lt-tabular mt-1">
                                            알려진 취약점 <strong class="text-body"><c:out value="${f.exposedVulnsCount}" /></strong>건
                                        </div>
                                    </c:if>
                                    <c:if test="${not f.privateIp and not f.invalidIp}">
                                        <c:choose>
                                            <c:when test="${f.abuseChecked}">
                                                <div class="small text-muted lt-tabular mt-1">
                                                    외부 악성 신고(AbuseIPDB) <c:out value="${f.abuseConfidenceScore}" />% (<fmt:formatNumber value="${f.totalReports}" />건)
                                                </div>
                                            </c:when>
                                            <c:otherwise>
                                                <div class="small text-muted mt-1">
                                                    외부 악성 신고(AbuseIPDB): 미조회 (API 키 미설정)
                                                </div>
                                            </c:otherwise>
                                        </c:choose>
                                    </c:if>
                                </td>

                                <td>
                                    <form method="post" action="${ctx}/findings/update" class="d-flex flex-column gap-1">
                                        <input type="hidden" name="_csrf" value="<c:out value='${csrfToken}' />">
                                        <input type="hidden" name="findingId" value="<c:out value='${f.findingId}' />">
                                        <input type="hidden" name="caseId" value="<c:out value='${analysisCase.caseId}' />">
                                        <lt:caseFilterInputs findingFilter="${findingFilter}" eventFilter="${eventFilter}"
                                                             actionTagParamName="filterActionTag" page="${currentPage}" />
                                        <div class="d-flex gap-1">
                                            <select name="actionTag" class="form-select form-select-sm flex-grow-1" aria-label="조치 상태 선택">
                                                <option value="NEEDS_REVIEW" ${f.actionTag eq 'NEEDS_REVIEW' ? 'selected' : ''}>확인 필요</option>
                                                <option value="BLOCK_CANDIDATE" ${f.actionTag eq 'BLOCK_CANDIDATE' ? 'selected' : ''}>차단 후보</option>
                                                <option value="BLOCKED" ${f.actionTag eq 'BLOCKED' ? 'selected' : ''}>차단 완료</option>
                                                <option value="BENIGN" ${f.actionTag eq 'BENIGN' ? 'selected' : ''}>정상 접속</option>
                                            </select>
                                            <button type="submit" class="btn btn-sm lt-btn-outline text-nowrap px-2">저장</button>
                                        </div>
                                        <input type="text" name="analystNote" class="form-control form-control-sm" maxlength="500"
                                               placeholder="조치 근거 메모" value="<c:out value='${f.analystNote}' />">
                                    </form>
                                    <div class="mt-1">
                                        <a href="${ctx}/cases/detail?<c:out value='${exportFilterQuery}' />&amp;<c:out value='${fn:substringAfter(ipParamFragment, "?")}' />#events-section" class="small text-decoration-none">
                                            상세 로그 보기 &rarr;
                                        </a>
                                    </div>
                                </td>
                            </tr>
                        </c:forEach>
                    </tbody>
                </table>
            </c:when>
            <c:otherwise>
                <div class="lt-empty-state">필터 조건에 해당하는 접속 IP가 없습니다.</div>
            </c:otherwise>
        </c:choose>
    </div>
</div>

<div class="lt-card" id="events-section">
    <div class="lt-card-header d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-2">
        <div class="d-flex flex-wrap align-items-center gap-2">
            <h2 class="lt-card-title mb-0">의심 접속 상세 기록</h2>
            <span class="lt-pill lt-pill-neutral lt-tabular"><fmt:formatNumber value="${totalEvents}" />건</span>
        </div>
        <span class="small text-muted">요청 주소와 탐지 근거, 원본 로그는 안전하게 텍스트로만 표시합니다.</span>
    </div>

    <div class="p-3 border-bottom">
        <form method="get" action="${ctx}/cases/detail#events-section" class="row g-2 align-items-end">
            <input type="hidden" name="id" value="<c:out value='${analysisCase.caseId}' />">
            <lt:caseFilterInputs findingFilter="${findingFilter}" />

            <div class="col-md-4">
                <label class="form-label small fw-medium mb-1" for="eKeyword">요청 주소 · 도구 · 원본 검색</label>
                <input type="text" class="form-control form-control-sm" id="eKeyword" name="eventKeyword"
                       placeholder="예: /admin, /etc/passwd, sqlmap" value="<c:out value='${eventFilter.keyword}' />">
            </div>
            <div class="col-6 col-md-3">
                <label class="form-label small fw-medium mb-1" for="eAttackType">탐지된 위험 유형</label>
                <select class="form-select form-select-sm" id="eAttackType" name="attackType">
                    <option value="">모든 위험 유형</option>
                    <c:forEach var="entry" items="${attackCatalog}">
                        <option value="<c:out value='${entry.key}' />" ${eventFilter.attackType eq entry.key ? 'selected' : ''}>
                            <c:out value="${entry.value.label}" />
                        </option>
                    </c:forEach>
                </select>
            </div>
            <div class="col-6 col-md-3">
                <label class="form-label small fw-medium mb-1" for="eIp">접속 IP</label>
                <input type="text" class="form-control form-control-sm lt-mono" id="eIp" name="eventIp"
                       placeholder="예: 185.220.101.1" value="<c:out value='${eventFilter.ipAddress}' />">
            </div>
            <div class="col-md-2 d-flex gap-1">
                <button type="submit" class="btn btn-sm lt-btn-primary flex-grow-1">검색</button>
                <a href="${ctx}/cases/detail?<c:out value='${exportFilterQuery}' />#events-section" class="btn btn-sm lt-btn-outline">초기화</a>
            </div>
        </form>
    </div>

    <div class="table-responsive">
        <c:choose>
            <c:when test="${not empty events}">
                <table class="table table-hover lt-table mb-0">
                    <thead>
                        <tr>
                            <th>시각</th>
                            <th>접속 IP</th>
                            <th>탐지된 위험 유형 · 근거</th>
                            <th>요청 경로</th>
                            <th class="text-end">응답 코드</th>
                        </tr>
                    </thead>
                    <tbody>
                        <c:forEach var="ev" items="${events}">
                            <c:set var="evMeta" value="${attackCatalog[ev.attackType]}" />
                            <tr>
                                <td class="lt-mono lt-tabular small text-muted text-nowrap">
                                    <c:out value="${ev.eventTimeFormatted}" />
                                </td>
                                <td class="lt-mono text-nowrap">
                                    <c:url var="evIpUrl" value="/ips">
                                        <c:param name="selectedIp" value="${ev.ipAddress}" />
                                    </c:url>
                                    <a href="${evIpUrl}" class="text-decoration-none"><c:out value="${ev.ipAddress}" /></a>
                                </td>
                                <td>
                                    <div class="fw-medium text-nowrap">
                                        <c:out value="${not empty evMeta ? evMeta.label : ev.attackType}" />
                                    </div>
                                    <c:if test="${not empty ev.matchedRule}">
                                        <div class="mt-1">
                                            <span class="lt-chip lt-mono text-wrap text-start"><c:out value="${ev.matchedRule}" /></span>
                                        </div>
                                    </c:if>
                                </td>
                                <td>
                                    <div class="d-flex align-items-start gap-2">
                                        <span class="lt-chip lt-mono flex-shrink-0"><c:out value="${ev.httpMethod}" /></span>
                                        <span class="lt-mono text-break"><c:out value="${ev.requestUri}" /></span>
                                    </div>
                                    <details class="lt-details mt-2">
                                        <summary>원본 로그 및 권장 조치 보기</summary>
                                        <div class="p-2">
                                            <c:if test="${not empty evMeta and not empty evMeta.actionHint}">
                                                <div class="small text-secondary mb-1">
                                                    <span class="fw-semibold text-dark">권장 조치:</span> <c:out value="${evMeta.actionHint}" />
                                                </div>
                                            </c:if>
                                            <c:if test="${not empty ev.userAgent}">
                                                <div class="small text-muted mb-1 text-break">
                                                    접속 도구(User-Agent): <span class="lt-mono"><c:out value="${ev.userAgent}" /></span>
                                                </div>
                                            </c:if>
                                            <pre class="lt-code-block mb-0"><c:out value="${ev.rawLine}" /></pre>
                                        </div>
                                    </details>
                                </td>
                                <td class="text-end text-nowrap">
                                    <span class="lt-chip lt-mono lt-tabular"><c:out value="${ev.statusCode}" /></span>
                                </td>
                            </tr>
                        </c:forEach>
                    </tbody>
                </table>
            </c:when>
            <c:otherwise>
                <div class="lt-empty-state">조건에 해당하는 의심 접속 기록이 없습니다.</div>
            </c:otherwise>
        </c:choose>
    </div>

    <lt:pagination currentPage="${currentPage}" totalPages="${totalPages}"
                   startPage="${startPage}" endPage="${endPage}" totalItems="${totalEvents}"
                   baseUrl="${ctx}/cases/detail?${eventsPageBaseQuery}"
                   anchor="#events-section" ariaLabel="상세 기록 페이지 이동" />
</div>

<script id="caseHourlyChartData" type="application/json">${hourlyChartJson}</script>

<%@ include file="/WEB-INF/views/common/footer.jspf" %>
