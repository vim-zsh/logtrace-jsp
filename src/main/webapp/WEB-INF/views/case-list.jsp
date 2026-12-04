<%@ page contentType="text/html; charset=UTF-8" pageEncoding="UTF-8" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fmt" uri="jakarta.tags.fmt" %>
<%@ taglib prefix="lt" tagdir="/WEB-INF/tags" %>
<c:set var="pageTitle" value="점검 기록" scope="request" />
<c:set var="activeNav" value="cases" scope="request" />
<%@ include file="/WEB-INF/views/common/header.jspf" %>

<div class="d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-2 mb-4">
    <div>
        <h1 class="h4 fw-semibold mb-1">점검 기록</h1>
        <p class="text-muted small mb-0">저장된 서버 로그 점검 내역을 검색하고 조치 진행 상태를 관리합니다.</p>
    </div>
    <a href="${ctx}/cases/new" class="btn lt-btn-primary btn-sm">+ 새 로그 점검</a>
</div>

<c:if test="${param.msg eq 'deleted'}">
    <div class="lt-notice lt-notice-success mb-3" role="status">
        선택한 점검 기록과 관련 접속 데이터를 삭제했습니다.
    </div>
</c:if>

<div class="lt-card mb-4">
    <div class="lt-card-body">
        <form method="get" action="${ctx}/cases" class="row g-2 align-items-end">
            <div class="col-md-5">
                <label for="keyword" class="form-label small fw-semibold mb-1">제목·파일명·메모 검색</label>
                <input type="text" class="form-control form-control-sm" id="keyword" name="keyword"
                       placeholder="점검 이름이나 파일명을 입력하세요" value="<c:out value='${keyword}' />">
            </div>
            <div class="col-md-3">
                <label for="status" class="form-label small fw-semibold mb-1">진행 상태</label>
                <select class="form-select form-select-sm" id="status" name="status">
                    <option value="">전체 상태</option>
                    <option value="OPEN" ${status eq 'OPEN' ? 'selected' : ''}>확인 전</option>
                    <option value="IN_REVIEW" ${status eq 'IN_REVIEW' ? 'selected' : ''}>검토 중</option>
                    <option value="RESOLVED" ${status eq 'RESOLVED' ? 'selected' : ''}>조치 완료</option>
                </select>
            </div>
            <div class="col-md-2">
                <label for="sortBy" class="form-label small fw-semibold mb-1">정렬</label>
                <select class="form-select form-select-sm" id="sortBy" name="sortBy">
                    <option value="newest" ${empty sortBy or sortBy eq 'newest' ? 'selected' : ''}>최근 점검순</option>
                    <option value="high_risk" ${sortBy eq 'high_risk' ? 'selected' : ''}>위험 IP 많은 순</option>
                    <option value="events" ${sortBy eq 'events' ? 'selected' : ''}>의심 요청 많은 순</option>
                </select>
            </div>
            <div class="col-md-2 d-flex gap-1">
                <button type="submit" class="btn lt-btn-primary btn-sm flex-grow-1">조회</button>
                <a href="${ctx}/cases" class="btn lt-btn-outline btn-sm">초기화</a>
            </div>
        </form>
    </div>
</div>

<div class="lt-card">
    <div class="lt-card-header d-flex justify-content-between align-items-center gap-2">
        <div class="d-flex align-items-center gap-2">
            <h2 class="lt-card-title mb-0">점검 목록</h2>
            <span class="lt-chip lt-tabular"><fmt:formatNumber value="${totalCases}" />건</span>
        </div>
    </div>
    <div class="table-responsive">
        <c:choose>
            <c:when test="${not empty cases}">
                <table class="table table-hover lt-table mb-0">
                    <thead>
                        <tr>
                            <th>점검 이름</th>
                            <th>진행 상태</th>
                            <th class="text-end">전체 기록</th>
                            <th class="text-end">의심 요청</th>
                            <th class="text-end">위험 IP</th>
                            <th>점검 일시</th>
                            <th class="text-end">관리</th>
                        </tr>
                    </thead>
                    <tbody>
                        <c:forEach var="cItem" items="${cases}">
                            <tr>
                                <td>
                                    <a href="${ctx}/cases/detail?id=${cItem.caseId}" class="fw-semibold text-decoration-none text-dark">
                                        <c:out value="${cItem.title}" />
                                    </a>
                                    <div class="small text-muted mt-1">
                                        <c:out value="${empty cItem.originalFilename ? '직접 입력 로그' : cItem.originalFilename}" />
                                    </div>
                                </td>
                                <td>
                                    <lt:caseStatusPill status="${cItem.status}" />
                                </td>
                                <td class="text-end lt-tabular">
                                    <fmt:formatNumber value="${cItem.totalLines}" />줄
                                </td>
                                <td class="text-end lt-tabular fw-semibold">
                                    <fmt:formatNumber value="${cItem.suspiciousEventsCount}" />건
                                </td>
                                <td class="text-end lt-tabular">
                                    <c:choose>
                                        <c:when test="${cItem.highRiskIpsCount > 0}">
                                            <span class="lt-pill lt-pill-high">
                                                <span class="lt-dot" aria-hidden="true"></span>위험 IP <fmt:formatNumber value="${cItem.highRiskIpsCount}" />개
                                            </span>
                                        </c:when>
                                        <c:otherwise>
                                            <span class="lt-pill lt-pill-safe">
                                                <span class="lt-dot" aria-hidden="true"></span>위험 IP 없음
                                            </span>
                                        </c:otherwise>
                                    </c:choose>
                                </td>
                                <td class="lt-mono lt-tabular small text-muted text-nowrap">
                                    <c:out value="${cItem.createdAtFormatted}" />
                                </td>
                                <td class="text-end text-nowrap">
                                    <a href="${ctx}/cases/detail?id=${cItem.caseId}" class="btn lt-btn-outline btn-sm">결과 보기</a>
                                    <form method="post" action="${ctx}/cases/delete" class="d-inline"
                                          data-confirm="이 점검 기록과 관련 접속 내역을 모두 삭제할까요?">
                                        <input type="hidden" name="_csrf" value="<c:out value='${csrfToken}' />">
                                        <input type="hidden" name="caseId" value="<c:out value='${cItem.caseId}' />">
                                        <button type="submit" class="btn lt-btn-outline btn-sm">삭제</button>
                                    </form>
                                </td>
                            </tr>
                        </c:forEach>
                    </tbody>
                </table>
            </c:when>
            <c:otherwise>
                <div class="lt-empty-state">
                    <p class="mb-3">조건에 해당하는 점검 기록이 없습니다.</p>
                    <a href="${ctx}/cases/new" class="btn lt-btn-primary btn-sm">+ 새 로그 점검 시작하기</a>
                </div>
            </c:otherwise>
        </c:choose>
    </div>

    <lt:pagination currentPage="${currentPage}" totalPages="${totalPages}"
                   startPage="${startPage}" endPage="${endPage}" totalItems="${totalCases}"
                   baseUrl="${casesPageBaseUrl}"
                   ariaLabel="점검 기록 페이지 이동" />
</div>

<%@ include file="/WEB-INF/views/common/footer.jspf" %>
