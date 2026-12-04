<%@ page contentType="text/html; charset=UTF-8" pageEncoding="UTF-8" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fmt" uri="jakarta.tags.fmt" %>
<%@ taglib prefix="fn" uri="jakarta.tags.functions" %>
<%@ taglib prefix="lt" tagdir="/WEB-INF/tags" %>
<c:set var="pageTitle" value="IP 주소 위험도 조회" scope="request" />
<c:set var="activeNav" value="ips" scope="request" />
<%@ include file="/WEB-INF/views/common/header.jspf" %>

<div class="mb-4">
    <h1 class="h4 fw-semibold mb-1">IP 주소 위험도 조회</h1>
    <p class="text-muted small mb-0">궁금한 IP 주소를 입력하면 소속 국가·기관과 외부 악성 신고 이력(AbuseIPDB), 노출 포트·취약점을 정리해 드립니다.</p>
</div>

<c:if test="${param.msg eq 'refreshed'}">
    <div class="lt-notice lt-notice-success mb-3" role="status">
        외부 보안 정보 출처에서 최신 IP 정보를 다시 불러와 반영했습니다.
    </div>
</c:if>
<c:if test="${not empty errorMessage}">
    <div class="lt-notice lt-notice-danger mb-3" role="alert">
        <c:out value="${errorMessage}" />
    </div>
</c:if>

<div class="lt-card mb-4">
    <div class="lt-card-body">
        <form method="post" action="${ctx}/ips/lookup" class="row g-2 align-items-center" id="ipLookupForm" data-loading-form="true">
            <input type="hidden" name="_csrf" value="<c:out value='${csrfToken}' />">
            <div class="col-md-7 col-lg-6">
                <label class="visually-hidden" for="ipLookupInput">IP 주소 입력</label>
                <input type="text" class="form-control lt-mono" name="ipAddress" id="ipLookupInput" required
                       placeholder="조회할 IP 주소 입력 (예: 1.1.1.1)"
                       value="<c:out value='${selectedIp}' />">
            </div>
            <div class="col-auto">
                <button type="submit" class="btn lt-btn-primary px-4" data-loading-label="조회 중...">IP 조회</button>
            </div>
            <div class="col-12 mt-2 d-flex flex-wrap align-items-center gap-2">
                <span class="small text-muted">바로 체험해 보기:</span>
                <button type="button" class="lt-quick-ip" data-ip="1.1.1.1">1.1.1.1 · Cloudflare 공개 DNS</button>
                <button type="button" class="lt-quick-ip" data-ip="8.8.8.8">8.8.8.8 · Google 공개 DNS</button>
                <button type="button" class="lt-quick-ip" data-ip="45.33.32.156">45.33.32.156 · 공개 보안 테스트 서버</button>
                <button type="button" class="lt-quick-ip" data-ip="192.168.1.50">192.168.1.50 · 내부 사설망 예시</button>
            </div>
        </form>
    </div>
</div>

<c:if test="${not empty uncachedSelectedIp}">
    <div class="lt-notice lt-notice-info mb-4 d-flex flex-column flex-sm-row justify-content-between align-items-sm-center gap-2" role="status">
        <div>
            <div class="fw-semibold">아직 캐시에 저장된 조회 기록이 없는 IP 주소입니다 (<span class="lt-mono"><c:out value="${uncachedSelectedIp}" /></span>).</div>
            <div class="small mt-1">목록 선택(GET)은 저장된 캐시만 읽습니다. 오른쪽 버튼을 누르면 외부 위협 정보 출처에서 조회해 저장합니다.</div>
        </div>
        <form method="post" action="${ctx}/ips/lookup" class="flex-shrink-0" data-loading-form="true">
            <input type="hidden" name="_csrf" value="<c:out value='${csrfToken}' />">
            <input type="hidden" name="ipAddress" value="<c:out value='${uncachedSelectedIp}' />">
            <button type="submit" class="btn btn-sm lt-btn-primary" data-loading-label="조회 중...">외부 위협 정보 조회하기</button>
        </form>
    </div>
</c:if>

<c:if test="${not empty selectedIpIntel}">
    <div class="lt-card mb-4">
        <div class="lt-card-header d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-2">
            <div class="d-flex flex-wrap align-items-center gap-2">
                <span class="h5 fw-semibold lt-mono mb-0"><c:out value="${selectedIpIntel.ipAddress}" /></span>
                <c:if test="${not empty selectedIpVerdict}">
                    <lt:riskPill level="${selectedIpVerdict.level}" label="${selectedIpVerdict.badgeText}" />
                </c:if>
                <span class="lt-pill lt-pill-neutral">
                    <c:out value="${selectedIpIntel.invalidIp ? '비IP 문자열' : (selectedIpIntel.privateIp ? '사설/내부망 IP' : '외부 공인 IP')}" />
                </span>
            </div>
            <c:if test="${not selectedIpIntel.privateIp and not selectedIpIntel.invalidIp}">
                <form method="post" action="${ctx}/ips/refresh" class="d-inline" data-loading-form="true">
                    <input type="hidden" name="_csrf" value="<c:out value='${csrfToken}' />">
                    <input type="hidden" name="ipAddress" value="<c:out value='${selectedIpIntel.ipAddress}' />">
                    <button type="submit" class="btn btn-sm lt-btn-outline" data-loading-label="조회 중...">최신 정보 다시 조회</button>
                </form>
            </c:if>
        </div>

        <div class="lt-card-body">
            <c:if test="${not empty selectedIpVerdict}">
                <div class="lt-verdict-body pb-3 mb-3 border-bottom">
                    <div class="lt-verdict-title"><c:out value="${selectedIpVerdict.headline}" /></div>
                    <p class="lt-verdict-summary"><c:out value="${selectedIpVerdict.summary}" /></p>
                    <p class="small mb-0">
                        <span class="fw-semibold">권장 확인:</span>
                        <c:out value="${selectedIpVerdict.nextAction}" />
                    </p>
                </div>
            </c:if>

            <div class="row g-3 pb-3 mb-3 border-bottom">
                <div class="col-md-6 col-lg-3">
                    <div class="lt-kpi-label mb-2">소속 국가·기관</div>
                    <div class="d-flex align-items-center gap-2 mb-1">
                        <span class="lt-chip lt-mono"><c:out value="${empty selectedIpIntel.countryCode ? '--' : selectedIpIntel.countryCode}" /></span>
                        <span class="fw-semibold text-break"><c:out value="${empty selectedIpIntel.orgName ? '기관 정보 없음' : selectedIpIntel.orgName}" /></span>
                    </div>
                    <div class="lt-kpi-sub">
                        <c:out value="${empty selectedIpIntel.usageType ? (selectedIpIntel.privateIp ? '내부 사설·예약 네트워크 대역' : '일반 외부 네트워크') : selectedIpIntel.usageType}" />
                    </div>
                </div>

                <div class="col-md-6 col-lg-3">
                    <div class="lt-kpi-label mb-2">외부 악성 신고 이력 (AbuseIPDB)</div>
                    <c:choose>
                        <c:when test="${selectedIpIntel.privateIp or selectedIpIntel.invalidIp}">
                            <div class="fw-semibold mb-1">조회 대상 아님</div>
                            <div class="lt-kpi-sub">사설·예약 대역은 외부 신고 조회를 생략합니다</div>
                        </c:when>
                        <c:when test="${selectedIpIntel.abuseChecked}">
                            <div class="fw-semibold lt-tabular mb-1">
                                신고 신뢰도 <c:out value="${selectedIpIntel.abuseConfidenceScore}" />%
                            </div>
                            <div class="lt-kpi-sub lt-tabular">
                                누적 신고 <fmt:formatNumber value="${selectedIpIntel.totalReports}" />건
                            </div>
                        </c:when>
                        <c:otherwise>
                            <div class="mb-1">
                                <span class="lt-pill lt-pill-neutral">미조회 (API 키 미설정)</span>
                            </div>
                            <div class="lt-kpi-sub">AbuseIPDB API 키를 설정하면 신고 이력을 조회합니다</div>
                        </c:otherwise>
                    </c:choose>
                </div>

                <div class="col-md-6 col-lg-3">
                    <div class="lt-kpi-label mb-2">열려 있는 서버 포트</div>
                    <div class="port-chip-list mb-1">
                        <c:choose>
                            <c:when test="${not empty selectedIpIntel.openPorts}">
                                <c:forTokens items="${selectedIpIntel.openPorts}" delims="," var="port">
                                    <span class="port-chip"><c:out value="${fn:trim(port)}" /></span>
                                </c:forTokens>
                            </c:when>
                            <c:otherwise>
                                <span class="small text-muted">확인된 열린 포트 없음</span>
                            </c:otherwise>
                        </c:choose>
                    </div>
                    <div class="lt-kpi-sub">외부에서 접속 가능한 서비스 포트</div>
                </div>

                <div class="col-md-6 col-lg-3">
                    <div class="lt-kpi-label mb-2">알려진 보안 취약점(CVE)</div>
                    <div class="mb-1">
                        <c:choose>
                            <c:when test="${selectedIpIntel.exposedVulnsCount > 0}">
                                <span class="lt-pill lt-pill-high lt-tabular">
                                    <span class="lt-dot" aria-hidden="true"></span><c:out value="${selectedIpIntel.exposedVulnsCount}" />건 확인
                                </span>
                            </c:when>
                            <c:otherwise>
                                <span class="lt-pill lt-pill-safe">
                                    <span class="lt-dot" aria-hidden="true"></span>발견 없음
                                </span>
                            </c:otherwise>
                        </c:choose>
                    </div>
                    <div class="lt-kpi-sub">
                        <c:out value="${selectedIpIntel.exposedVulnsCount > 0 ? '공개 보안 DB에 등록된 취약점이 있습니다.' : '공개 보안 DB에 등록된 취약점이 없습니다.'}" />
                    </div>
                </div>
            </div>

            <details class="lt-details">
                <summary>수집 출처 및 원본 기술 데이터(JSON) 보기</summary>
                <div class="p-3">
                    <div class="row g-2 small mb-3">
                        <div class="col-md-6">
                            <span class="text-muted">수집 출처:</span>
                            <span class="lt-mono"><c:out value="${empty selectedIpIntel.sourceApis ? '-' : selectedIpIntel.sourceApis}" /></span>
                        </div>
                        <div class="col-md-6">
                            <span class="text-muted">최근 조회 시각:</span>
                            <span class="lt-mono lt-tabular"><c:out value="${selectedIpIntel.fetchedAtFormatted}" /></span>
                        </div>
                        <div class="col-md-6">
                            <span class="text-muted">네트워크 대역:</span>
                            <span class="lt-mono"><c:out value="${empty selectedIpIntel.networkRange ? '-' : selectedIpIntel.networkRange}" /></span>
                        </div>
                        <div class="col-md-6 text-break">
                            <span class="text-muted">호스트명:</span>
                            <span class="lt-mono"><c:out value="${empty selectedIpIntel.hostnames ? '-' : selectedIpIntel.hostnames}" /></span>
                        </div>
                    </div>
                    <c:if test="${not empty selectedIpIntel.rawJson}">
                        <pre class="lt-code-block mb-0"><c:out value="${not empty selectedRawJsonPretty ? selectedRawJsonPretty : selectedIpIntel.rawJson}" /></pre>
                    </c:if>
                </div>
            </details>
        </div>
    </div>
</c:if>

<div class="lt-card">
    <div class="lt-card-header d-flex justify-content-between align-items-center flex-wrap gap-2">
        <div class="d-flex align-items-center gap-2">
            <h2 class="lt-card-title mb-0">최근 조회한 IP 기록</h2>
            <span class="lt-pill lt-pill-neutral lt-tabular"><fmt:formatNumber value="${totalCachedIps}" />건</span>
        </div>
        <span class="small text-muted">한 번 조회한 IP는 캐시에 저장해 두고 빠르게 다시 확인할 수 있습니다.</span>
    </div>

    <div class="p-3 border-bottom">
        <form method="get" action="${ctx}/ips" class="row g-2 align-items-end">
            <div class="col-md-5">
                <label class="form-label small fw-medium mb-1" for="ipKeyword">IP · 기관명 · 호스트명 검색</label>
                <input type="text" class="form-control form-control-sm" id="ipKeyword" name="keyword"
                       placeholder="예: Cloudflare, 1.1.1.1" value="<c:out value='${keyword}' />">
            </div>
            <div class="col-6 col-md-2">
                <label class="form-label small fw-medium mb-1" for="ipCountry">국가 코드</label>
                <input type="text" class="form-control form-control-sm lt-mono" id="ipCountry" name="countryCode"
                       maxlength="2" placeholder="US, KR" value="<c:out value='${countryCode}' />">
            </div>
            <div class="col-6 col-md-3">
                <label class="form-label small fw-medium mb-1" for="ipSortBy">정렬 기준</label>
                <select class="form-select form-select-sm" id="ipSortBy" name="sortBy">
                    <option value="recent" ${empty sortBy or sortBy eq 'recent' ? 'selected' : ''}>최근 조회순</option>
                    <option value="abuse_desc" ${sortBy eq 'abuse_desc' ? 'selected' : ''}>신고 위험 높은순</option>
                    <option value="reports_desc" ${sortBy eq 'reports_desc' ? 'selected' : ''}>신고 건수 많은순</option>
                </select>
            </div>
            <div class="col-md-2 d-flex gap-1">
                <button type="submit" class="btn btn-sm lt-btn-primary flex-grow-1">조회</button>
                <a href="${ctx}/ips" class="btn btn-sm lt-btn-outline">초기화</a>
            </div>
        </form>
    </div>

    <div class="table-responsive">
        <c:choose>
            <c:when test="${not empty cachedIps}">
                <table class="table table-hover lt-table mb-0">
                    <thead>
                        <tr>
                            <th>IP 주소</th>
                            <th>소속 국가·기관</th>
                            <th class="text-end">외부 악성 신고 (AbuseIPDB)</th>
                            <th>열린 포트 · 취약점</th>
                            <th>최근 조회 시각</th>
                            <th class="text-end">관리</th>
                        </tr>
                    </thead>
                    <tbody>
                        <c:forEach var="ip" items="${cachedIps}">
                            <c:url var="selectIpUrl" value="/ips">
                                <c:param name="selectedIp" value="${ip.ipAddress}" />
                            </c:url>
                            <tr>
                                <td class="lt-mono fw-semibold text-nowrap">
                                    <a href="${selectIpUrl}" class="text-decoration-none"><c:out value="${ip.ipAddress}" /></a>
                                    <c:if test="${ip.privateIp}">
                                        <span class="lt-pill lt-pill-neutral ms-1">사설/내부망</span>
                                    </c:if>
                                </td>
                                <td>
                                    <div class="d-flex align-items-center gap-2">
                                        <span class="lt-chip lt-mono"><c:out value="${empty ip.countryCode ? '--' : ip.countryCode}" /></span>
                                        <span><c:out value="${empty ip.orgName ? '기관 정보 없음' : ip.orgName}" /></span>
                                    </div>
                                    <c:if test="${not empty ip.networkRange}">
                                        <div class="small text-muted lt-mono mt-1"><c:out value="${ip.networkRange}" /></div>
                                    </c:if>
                                </td>
                                <td class="text-end lt-tabular text-nowrap">
                                    <c:choose>
                                        <c:when test="${ip.privateIp or ip.invalidIp}">
                                            <span class="text-muted small">해당 없음</span>
                                        </c:when>
                                        <c:when test="${ip.abuseChecked}">
                                            <c:choose>
                                                <c:when test="${ip.abuseConfidenceScore >= 50}">
                                                    <span class="lt-pill lt-pill-high lt-tabular">
                                                        <span class="lt-dot" aria-hidden="true"></span><c:out value="${ip.abuseConfidenceScore}" />%
                                                    </span>
                                                </c:when>
                                                <c:otherwise>
                                                    <span class="lt-mono"><c:out value="${ip.abuseConfidenceScore}" />%</span>
                                                </c:otherwise>
                                            </c:choose>
                                            <span class="text-muted small ms-1">(<fmt:formatNumber value="${ip.totalReports}" />건)</span>
                                        </c:when>
                                        <c:otherwise>
                                            <span class="text-muted small">미조회 (API 키 미설정)</span>
                                        </c:otherwise>
                                    </c:choose>
                                </td>
                                <td>
                                    <div class="port-chip-list">
                                        <c:choose>
                                            <c:when test="${not empty ip.openPorts}">
                                                <c:forTokens items="${ip.openPorts}" delims="," var="port">
                                                    <span class="port-chip"><c:out value="${fn:trim(port)}" /></span>
                                                </c:forTokens>
                                            </c:when>
                                            <c:otherwise>
                                                <span class="text-muted small">없음</span>
                                            </c:otherwise>
                                        </c:choose>
                                    </div>
                                    <c:if test="${ip.exposedVulnsCount > 0}">
                                        <div class="small text-muted lt-tabular mt-1">
                                            취약점 <strong class="text-body"><c:out value="${ip.exposedVulnsCount}" /></strong>건
                                        </div>
                                    </c:if>
                                </td>
                                <td class="lt-mono lt-tabular small text-muted text-nowrap">
                                    <c:out value="${ip.fetchedAtFormatted}" />
                                </td>
                                <td class="text-end text-nowrap">
                                    <a href="${selectIpUrl}" class="btn btn-sm lt-btn-outline">보기</a>
                                    <c:if test="${not ip.privateIp and not ip.invalidIp}">
                                        <form method="post" action="${ctx}/ips/refresh" class="d-inline" data-loading-form="true">
                                            <input type="hidden" name="_csrf" value="<c:out value='${csrfToken}' />">
                                            <input type="hidden" name="ipAddress" value="<c:out value='${ip.ipAddress}' />">
                                            <button type="submit" class="btn btn-sm lt-btn-outline" data-loading-label="조회 중...">재조회</button>
                                        </form>
                                    </c:if>
                                </td>
                            </tr>
                        </c:forEach>
                    </tbody>
                </table>
            </c:when>
            <c:otherwise>
                <div class="lt-empty-state">아직 조회한 IP 기록이 없습니다. 위 검색창에 궁금한 IP 주소를 입력해 확인해 보세요.</div>
            </c:otherwise>
        </c:choose>
    </div>

    <lt:pagination currentPage="${currentPage}" totalPages="${totalPages}"
                   startPage="${startPage}" endPage="${endPage}" totalItems="${totalCachedIps}"
                   baseUrl="${ipsPageBaseUrl}"
                   ariaLabel="IP 캐시 목록 페이지 이동" />
</div>

<%@ include file="/WEB-INF/views/common/footer.jspf" %>
