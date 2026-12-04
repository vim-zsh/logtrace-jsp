<%@ page contentType="text/html; charset=UTF-8" pageEncoding="UTF-8" %>
<%@ taglib prefix="c" uri="jakarta.tags.core" %>
<%@ taglib prefix="fmt" uri="jakarta.tags.fmt" %>
<%@ taglib prefix="lt" tagdir="/WEB-INF/tags" %>
<c:set var="pageTitle" value="전체 현황" scope="request" />
<c:set var="activeNav" value="dashboard" scope="request" />
<c:set var="includeChartJs" value="${true}" scope="request" />
<%@ include file="/WEB-INF/views/common/header.jspf" %>

<section class="lt-verdict ${dashboardVerdict.level eq 'HIGH' ? 'lt-verdict-high' : ''} d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-3 mb-4" aria-label="서버 보안 요약">
    <div class="lt-verdict-body">
        <div class="d-flex flex-wrap align-items-center gap-2">
            <lt:riskPill level="${dashboardVerdict.level}" label="${dashboardVerdict.badgeText}" />
            <span class="small text-muted">10초 요약</span>
        </div>
        <h1 class="lt-verdict-title"><c:out value="${dashboardVerdict.headline}" /></h1>
        <p class="lt-verdict-summary"><c:out value="${dashboardVerdict.summary}" /></p>
        <c:if test="${not empty dashboardVerdict.nextAction}">
            <div class="lt-verdict-meta">
                권장 다음 단계: <c:out value="${dashboardVerdict.nextAction}" />
            </div>
        </c:if>
    </div>
    <div class="lt-verdict-actions flex-shrink-0">
        <a href="${ctx}/cases/new" class="btn lt-btn-primary btn-sm">새 로그 점검하기</a>
        <a href="${ctx}/cases" class="btn lt-btn-outline btn-sm">점검 기록 보기</a>
    </div>
</section>

<c:if test="${stats.totalCases == 0}">
    <section class="lt-card mb-4" aria-label="처음 사용 안내">
        <div class="lt-card-header d-flex flex-column flex-sm-row justify-content-between align-items-sm-center gap-2">
            <div>
                <h2 class="lt-card-title mb-0">처음 사용하시나요? 3단계로 바로 확인해 보세요</h2>
                <p class="small text-muted mb-0 mt-1">실제 서버 파일이 없어도 제공된 예시 로그로 모든 결과를 바로 체험할 수 있습니다.</p>
            </div>
            <a href="${ctx}/cases/new" class="btn lt-btn-primary btn-sm flex-shrink-0">예시 로그로 체험하러 가기</a>
        </div>
        <div class="lt-card-body">
            <div class="row g-3">
                <div class="col-md-4">
                    <div class="lt-step-card h-100">
                        <div class="small text-muted fw-semibold mb-1">1단계</div>
                        <div class="fw-semibold mb-1">로그 파일 선택 또는 예시 불러오기</div>
                        <p class="small text-muted mb-0">웹 서버 접속 기록 파일(access.log)을 올리거나 버튼 한 번으로 예시 로그를 채워 넣습니다.</p>
                    </div>
                </div>
                <div class="col-md-4">
                    <div class="lt-step-card h-100">
                        <div class="small text-muted fw-semibold mb-1">2단계</div>
                        <div class="fw-semibold mb-1">위험 접속·공격 의도 자동 분류</div>
                        <p class="small text-muted mb-0"><c:out value="${attackRuleCount}" />가지 공격·스캔 신호를 자동으로 찾아내고 외부 위협 정보와 대조해 IP별 위험도를 계산합니다.</p>
                    </div>
                </div>
                <div class="col-md-4">
                    <div class="lt-step-card h-100">
                        <div class="small text-muted fw-semibold mb-1">3단계</div>
                        <div class="fw-semibold mb-1">차단 대상 확인 및 목록 저장</div>
                        <p class="small text-muted mb-0">차단 검토가 필요한 공인 IP와 판단 근거를 확인하고 방화벽 차단 규칙 파일로 내려받습니다.</p>
                    </div>
                </div>
            </div>
        </div>
    </section>
</c:if>

<section class="row g-3 mb-4" aria-label="주요 지표">
    <div class="col-6 col-lg-3">
        <div class="lt-kpi-card">
            <div class="lt-kpi-label">누적 점검 건수</div>
            <div class="lt-kpi-value lt-tabular">
                <fmt:formatNumber value="${stats.totalCases}" />
            </div>
            <div class="lt-kpi-sub">지금까지 분석해 저장한 점검 기록 수</div>
        </div>
    </div>
    <div class="col-6 col-lg-3">
        <div class="lt-kpi-card">
            <div class="lt-kpi-label">감지된 의심 요청</div>
            <div class="lt-kpi-value lt-tabular">
                <fmt:formatNumber value="${stats.totalSuspiciousEvents}" />
            </div>
            <div class="lt-kpi-sub"><c:out value="${attackRuleCount}" />가지 위험 신호에 걸린 고유 의심 요청 줄 수</div>
        </div>
    </div>
    <div class="col-6 col-lg-3">
        <div class="lt-kpi-card">
            <div class="lt-kpi-label">확인된 외부·내부 IP</div>
            <div class="lt-kpi-value lt-tabular">
                <fmt:formatNumber value="${stats.totalTrackedIps}" />
            </div>
            <div class="lt-kpi-sub">국가와 위협 이력을 확인한 유효 IP 주소</div>
        </div>
    </div>
    <div class="col-6 col-lg-3">
        <div class="lt-kpi-card">
            <div class="lt-kpi-label">차단 검토 필요 (위험 IP)</div>
            <div class="lt-kpi-value lt-tabular">
                <fmt:formatNumber value="${stats.highRiskFindingsCount}" />
            </div>
            <div class="lt-kpi-sub">위험 점수 70점 이상 우선 확인 대상</div>
        </div>
    </div>
</section>

<section class="row g-3 mb-4" aria-label="접속 추이 그래프">
    <div class="col-lg-4">
        <div class="lt-card h-100">
            <div class="lt-card-header">
                <div>
                    <h2 class="lt-card-title">의심 요청 유형 분포</h2>
                    <p class="small text-muted mb-0 mt-1">어떤 종류의 비정상 접근이 많았는지 보여 줍니다.</p>
                </div>
            </div>
            <div class="lt-card-body">
                <c:choose>
                    <c:when test="${not empty stats.attackTypeCounts}">
                        <div class="lt-chart-wrap">
                            <canvas id="attackTypeChart" role="img" aria-label="의심 요청 유형별 탐지 건수 분포 도넛 차트"></canvas>
                        </div>
                    </c:when>
                    <c:otherwise>
                        <div class="lt-empty-state">아직 감지된 의심 요청이 없습니다.</div>
                    </c:otherwise>
                </c:choose>
            </div>
        </div>
    </div>
    <div class="col-lg-4">
        <div class="lt-card h-100">
            <div class="lt-card-header">
                <div>
                    <h2 class="lt-card-title">의심 접속 국가 분포</h2>
                    <p class="small text-muted mb-0 mt-1">의심 요청이 탐지된 외부 고유 IP 기준 (사설망 제외)</p>
                </div>
            </div>
            <div class="lt-card-body">
                <c:choose>
                    <c:when test="${not empty stats.countryCounts}">
                        <div class="lt-chart-wrap">
                            <canvas id="countryChart" role="img" aria-label="의심 요청이 탐지된 상위 국가별 외부 고유 IP 수 막대 차트"></canvas>
                        </div>
                    </c:when>
                    <c:otherwise>
                        <div class="lt-empty-state">집계할 외부 의심 접속 국가 기록이 없습니다.</div>
                    </c:otherwise>
                </c:choose>
            </div>
        </div>
    </div>
    <div class="col-lg-4">
        <div class="lt-card h-100">
            <div class="lt-card-header">
                <div>
                    <h2 class="lt-card-title">시간대별 의심 접속 (00∼23시)</h2>
                    <p class="small text-muted mb-0 mt-1">어느 시간대에 접근이 집중되었는지 보여 줍니다.</p>
                </div>
            </div>
            <div class="lt-card-body">
                <c:choose>
                    <c:when test="${stats.totalSuspiciousEvents > 0}">
                        <div class="lt-chart-wrap">
                            <canvas id="hourlyChart" role="img" aria-label="00시부터 23시까지 시간대별 의심 요청 건수 막대 차트"></canvas>
                        </div>
                    </c:when>
                    <c:otherwise>
                        <div class="lt-empty-state">시간대별로 집계할 의심 요청이 없습니다.</div>
                    </c:otherwise>
                </c:choose>
            </div>
        </div>
    </div>
</section>

<section class="lt-card" aria-label="최근 점검 기록">
    <div class="lt-card-header d-flex justify-content-between align-items-center gap-2">
        <div>
            <h2 class="lt-card-title mb-0">최근 점검 기록</h2>
        </div>
        <a href="${ctx}/cases" class="btn lt-btn-outline btn-sm">점검 기록 전체 보기</a>
    </div>
    <div class="table-responsive">
        <c:choose>
            <c:when test="${not empty stats.recentCases}">
                <table class="table table-hover lt-table mb-0">
                    <thead>
                        <tr>
                            <th>점검 이름</th>
                            <th>진행 상태</th>
                            <th class="text-end">전체 기록</th>
                            <th class="text-end">의심 요청</th>
                            <th class="text-end">위험 IP</th>
                            <th>점검 일시</th>
                            <th class="text-end">결과 보기</th>
                        </tr>
                    </thead>
                    <tbody>
                        <c:forEach var="cItem" items="${stats.recentCases}">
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
                                                <span class="lt-dot" aria-hidden="true"></span>위험 <fmt:formatNumber value="${cItem.highRiskIpsCount}" />개
                                            </span>
                                        </c:when>
                                        <c:otherwise>
                                            <span class="lt-pill lt-pill-safe">
                                                <span class="lt-dot" aria-hidden="true"></span>없음
                                            </span>
                                        </c:otherwise>
                                    </c:choose>
                                </td>
                                <td class="lt-mono lt-tabular small text-muted text-nowrap">
                                    <c:out value="${cItem.createdAtFormatted}" />
                                </td>
                                <td class="text-end text-nowrap">
                                    <a href="${ctx}/cases/detail?id=${cItem.caseId}" class="btn lt-btn-outline btn-sm">결과 보기</a>
                                </td>
                            </tr>
                        </c:forEach>
                    </tbody>
                </table>
            </c:when>
            <c:otherwise>
                <div class="lt-empty-state">
                    <p class="mb-3">저장된 점검 기록이 아직 없습니다. 예시 로그를 불러와 첫 점검 결과를 확인해 보세요.</p>
                    <a href="${ctx}/cases/new" class="btn lt-btn-primary btn-sm">새 로그 점검 시작하기</a>
                </div>
            </c:otherwise>
        </c:choose>
    </div>
</section>

<script id="dashboardChartData" type="application/json">${dashboardChartJson}</script>

<%@ include file="/WEB-INF/views/common/footer.jspf" %>
