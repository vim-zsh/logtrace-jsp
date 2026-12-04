package com.logtrace.controller;

import com.logtrace.model.AnalysisCase;
import com.logtrace.model.CaseIpFinding;
import com.logtrace.model.EventFilter;
import com.logtrace.model.FindingFilter;
import com.logtrace.model.LogEvent;
import com.logtrace.service.CaseAnalysisService;
import com.logtrace.service.ThreatGuide;
import com.logtrace.util.StringUtil;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@WebServlet(name = "CaseDetailServlet", urlPatterns = {
        "/cases/detail", "/cases/update", "/cases/export", "/findings/update"
})
public class CaseDetailServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;
    private static final Logger LOG = LoggerFactory.getLogger(CaseDetailServlet.class);
    private static final int DEFAULT_PAGE_SIZE = 25;

    private final transient CaseAnalysisService caseAnalysisService = new CaseAnalysisService();

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        if ("/cases/export".equals(req.getServletPath())) {
            handleExport(req, resp);
            return;
        }
        Long caseId = WebUtil.parsePositiveLong(req.getParameter("id"));
        if (caseId == null) {
            WebUtil.forwardError(req, resp, HttpServletResponse.SC_BAD_REQUEST, "유효한 점검 번호가 필요합니다.");
            return;
        }

        try {
            Optional<AnalysisCase> caseOpt = caseAnalysisService.getCase(caseId);
            if (caseOpt.isEmpty()) {
                WebUtil.forwardError(req, resp, HttpServletResponse.SC_NOT_FOUND,
                        "요청한 점검 기록(#" + caseId + ")을 찾을 수 없습니다.");
                return;
            }
            AnalysisCase analysisCase = caseOpt.get();

            FindingFilter findingFilter = readFindingFilter(req);

            EventFilter eventFilter = new EventFilter();
            eventFilter.setKeyword(StringUtil.trimToNull(req.getParameter("eventKeyword")));
            eventFilter.setAttackType(StringUtil.trimToNull(req.getParameter("attackType")));
            eventFilter.setIpAddress(StringUtil.trimToNull(req.getParameter("eventIp")));
            eventFilter.setPageSize(DEFAULT_PAGE_SIZE);
            int requestedPage = WebUtil.parsePositiveInt(req.getParameter("page"), 1);

            FindingFilter sortOnlyFilter = new FindingFilter();
            sortOnlyFilter.setSortBy(findingFilter.getSortBy());
            sortOnlyFilter.setSortDir(findingFilter.getSortDir());
            List<CaseIpFinding> allCaseFindings = caseAnalysisService.getCaseFindings(caseId, sortOnlyFilter);
            List<CaseIpFinding> findings = hasActiveFindingFilter(findingFilter)
                    ? filterFindingsInMemory(allCaseFindings, findingFilter)
                    : allCaseFindings;

            int totalEvents = caseAnalysisService.countCaseEvents(caseId, eventFilter);
            int currentPage = WebUtil.applyPagination(req, requestedPage, DEFAULT_PAGE_SIZE, totalEvents);
            eventFilter.setPage(currentPage);

            List<LogEvent> events = caseAnalysisService.getCaseEvents(caseId, eventFilter);
            Map<Integer, Long> hourlyStats = caseAnalysisService.getCaseHourlyStats(caseId);

            req.setAttribute("analysisCase", analysisCase);
            req.setAttribute("caseVerdict", ThreatGuide.buildCaseVerdict(analysisCase, allCaseFindings));
            req.setAttribute("attackCatalog", ThreatGuide.getAttackCatalog());
            req.setAttribute("findings", findings);
            req.setAttribute("findingFilter", findingFilter);
            req.setAttribute("events", events);
            req.setAttribute("eventFilter", eventFilter);
            req.setAttribute("totalEvents", totalEvents);
            req.setAttribute("exportFilterQuery", buildFindingFilterQuery(caseId, findingFilter));
            req.setAttribute("eventOnlyFilterQuery", buildEventOnlyFilterQuery(caseId, eventFilter));
            req.setAttribute("eventsPageBaseQuery", buildEventsPageBaseQuery(caseId, findingFilter, eventFilter));
            req.setAttribute("hourlyChartJson", buildHourlyChartJson(hourlyStats));

            req.getRequestDispatcher("/WEB-INF/views/case-detail.jsp").forward(req, resp);
        } catch (Exception e) {
            LOG.error("Failed to load case detail id={}", caseId, e);
            WebUtil.forwardError(req, resp, HttpServletResponse.SC_INTERNAL_SERVER_ERROR,
                    "점검 상세 정보를 불러오는 중 오류가 발생했습니다.");
        }
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        String path = req.getServletPath();
        if ("/cases/update".equals(path)) {
            handleCaseUpdate(req, resp);
        } else if ("/findings/update".equals(path)) {
            handleFindingUpdate(req, resp);
        } else {
            resp.sendError(HttpServletResponse.SC_METHOD_NOT_ALLOWED);
        }
    }

    private void handleExport(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        Long caseId = WebUtil.parsePositiveLong(req.getParameter("id"));
        if (caseId == null) {
            WebUtil.forwardError(req, resp, HttpServletResponse.SC_BAD_REQUEST, "내보내기할 유효한 점검 번호가 필요합니다.");
            return;
        }

        String rawFormat = StringUtil.trimToEmpty(req.getParameter("format")).toLowerCase(Locale.ROOT);
        String format = rawFormat.isEmpty() ? "csv" : rawFormat;
        if (!"csv".equals(format) && !"nginx".equals(format) && !"ufw".equals(format) && !"ips".equals(format)) {
            WebUtil.forwardError(req, resp, HttpServletResponse.SC_BAD_REQUEST, "지원하지 않는 내보내기 형식입니다.");
            return;
        }

        try {
            if (caseAnalysisService.getCase(caseId).isEmpty()) {
                WebUtil.forwardError(req, resp, HttpServletResponse.SC_NOT_FOUND,
                        "요청한 점검 기록(#" + caseId + ")을 찾을 수 없습니다.");
                return;
            }

            FindingFilter filter = readFindingFilter(req);
            String body;
            String contentType;
            String filename;
            if ("csv".equals(format)) {
                body = caseAnalysisService.exportFindingsCsv(caseId, filter);
                contentType = "text/csv; charset=UTF-8";
                filename = "logtrace-case-" + caseId + "-findings.csv";
            } else {
                body = caseAnalysisService.exportBlocklist(caseId, filter, format);
                contentType = "text/plain; charset=UTF-8";
                filename = "logtrace-case-" + caseId + "-" + format + ".txt";
            }

            resp.setContentType(contentType);
            resp.setCharacterEncoding(StandardCharsets.UTF_8.name());
            resp.setHeader("Content-Disposition", "attachment; filename=\"" + filename + "\"");
            resp.getWriter().write(body);
        } catch (Exception e) {
            LOG.error("Failed to export case id={} format={}", caseId, format, e);
            WebUtil.forwardError(req, resp, HttpServletResponse.SC_INTERNAL_SERVER_ERROR,
                    "점검 결과를 내보내는 중 오류가 발생했습니다.");
        }
    }

    private void handleCaseUpdate(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        Long caseId = WebUtil.parsePositiveLong(req.getParameter("caseId"));
        if (caseId == null) {
            WebUtil.forwardError(req, resp, HttpServletResponse.SC_BAD_REQUEST, "유효한 점검 번호가 필요합니다.");
            return;
        }
        String title = StringUtil.trimToEmpty(req.getParameter("title"));
        String status = StringUtil.trimToEmpty(req.getParameter("status"));
        String analystMemo = StringUtil.trimToEmpty(req.getParameter("analystMemo"));
        title = StringUtil.truncate(title.isEmpty() ? "점검 기록 #" + caseId : title, 150);

        try {
            boolean updated = caseAnalysisService.updateCase(caseId, title, status, analystMemo);
            if (!updated) {
                WebUtil.forwardError(req, resp, HttpServletResponse.SC_NOT_FOUND,
                        "수정할 점검 기록(#" + caseId + ")을 찾을 수 없습니다.");
                return;
            }
            resp.sendRedirect(req.getContextPath() + "/cases/detail?id=" + caseId + "&msg=updated");
        } catch (IllegalArgumentException e) {
            resp.sendRedirect(req.getContextPath() + "/cases/detail?id=" + caseId + "&err=invalid_status");
        } catch (Exception e) {
            LOG.error("Failed to update case id={}", caseId, e);
            WebUtil.forwardError(req, resp, HttpServletResponse.SC_INTERNAL_SERVER_ERROR,
                    "점검 정보를 수정하는 중 오류가 발생했습니다.");
        }
    }

    private void handleFindingUpdate(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        Long findingId = WebUtil.parsePositiveLong(req.getParameter("findingId"));
        Long caseId = WebUtil.parsePositiveLong(req.getParameter("caseId"));
        if (findingId == null || caseId == null) {
            WebUtil.forwardError(req, resp, HttpServletResponse.SC_BAD_REQUEST,
                    "유효한 IP 탐지 항목과 점검 번호가 필요합니다.");
            return;
        }

        String actionTag = StringUtil.trimToEmpty(req.getParameter("actionTag"));
        String analystNote = StringUtil.truncate(StringUtil.trimToEmpty(req.getParameter("analystNote")), 500);

        try {
            boolean updated = caseAnalysisService.updateFindingAction(caseId, findingId, actionTag, analystNote);
            if (!updated) {
                WebUtil.forwardError(req, resp, HttpServletResponse.SC_NOT_FOUND,
                        "점검 기록(#" + caseId + ")에서 요청한 IP 항목을 찾을 수 없습니다.");
                return;
            }
            resp.sendRedirect(buildFindingRedirectUrl(req, caseId, "msg", "finding_updated"));
        } catch (IllegalArgumentException e) {
            resp.sendRedirect(buildFindingRedirectUrl(req, caseId, "err", "invalid_action"));
        } catch (Exception e) {
            LOG.error("Failed to update finding id={} caseId={}", findingId, caseId, e);
            WebUtil.forwardError(req, resp, HttpServletResponse.SC_INTERNAL_SERVER_ERROR,
                    "IP 조치 상태를 저장하는 중 오류가 발생했습니다.");
        }
    }

    private static FindingFilter readFindingFilter(HttpServletRequest req) {
        FindingFilter filter = new FindingFilter();
        filter.setKeyword(StringUtil.trimToNull(req.getParameter("keyword")));
        filter.setRiskLevel(StringUtil.trimToNull(req.getParameter("riskLevel")));
        filter.setCountryCode(StringUtil.normalizeCountryCode(req.getParameter("countryCode")));
        filter.setActionTag(StringUtil.trimToNull(req.getParameter("actionTag")));
        filter.setSortBy(StringUtil.trimToNull(req.getParameter("sortBy")));
        filter.setSortDir(StringUtil.trimToNull(req.getParameter("sortDir")));
        return filter;
    }

    private static boolean hasActiveFindingFilter(FindingFilter filter) {
        return filter.getKeyword() != null
                || filter.getRiskLevel() != null
                || filter.getCountryCode() != null
                || filter.getActionTag() != null;
    }

    private static List<CaseIpFinding> filterFindingsInMemory(List<CaseIpFinding> source, FindingFilter filter) {
        String keywordLower = filter.getKeyword() != null ? filter.getKeyword().toLowerCase(Locale.ROOT) : null;
        String riskLevel = filter.getRiskLevel();
        String countryCode = filter.getCountryCode();
        String actionTag = filter.getActionTag();

        List<CaseIpFinding> filtered = new ArrayList<>();
        for (CaseIpFinding f : source) {
            if (riskLevel != null && !riskLevel.equalsIgnoreCase(StringUtil.trimToEmpty(f.getRiskLevel()))) {
                continue;
            }
            if (countryCode != null && !countryCode.equalsIgnoreCase(StringUtil.trimToEmpty(f.getCountryCode()))) {
                continue;
            }
            if (actionTag != null && !actionTag.equalsIgnoreCase(StringUtil.trimToEmpty(f.getActionTag()))) {
                continue;
            }
            if (keywordLower != null && !matchesFindingKeyword(f, keywordLower)) {
                continue;
            }
            filtered.add(f);
        }
        return filtered;
    }

    private static boolean matchesFindingKeyword(CaseIpFinding f, String keywordLower) {
        return containsLower(f.getIpAddress(), keywordLower)
                || containsLower(f.getOrgName(), keywordLower)
                || containsLower(f.getMainAttackTypes(), keywordLower)
                || containsLower(f.getOpenPorts(), keywordLower)
                || containsLower(f.getAnalystNote(), keywordLower);
    }

    private static boolean containsLower(String value, String keywordLower) {
        return value != null && value.toLowerCase(Locale.ROOT).contains(keywordLower);
    }

    private static String buildFindingRedirectUrl(HttpServletRequest req, long caseId,
                                                  String statusParam, String statusValue) {
        StringBuilder query = new StringBuilder("id=").append(caseId)
                .append('&').append(statusParam).append('=').append(statusValue);
        WebUtil.appendQueryParam(query, "keyword", req.getParameter("keyword"));
        WebUtil.appendQueryParam(query, "riskLevel", req.getParameter("riskLevel"));
        WebUtil.appendQueryParam(query, "countryCode", req.getParameter("countryCode"));
        WebUtil.appendQueryParam(query, "actionTag", req.getParameter("filterActionTag"));
        WebUtil.appendQueryParam(query, "sortBy", req.getParameter("sortBy"));
        WebUtil.appendQueryParam(query, "sortDir", req.getParameter("sortDir"));
        WebUtil.appendQueryParam(query, "eventKeyword", req.getParameter("eventKeyword"));
        WebUtil.appendQueryParam(query, "attackType", req.getParameter("attackType"));
        WebUtil.appendQueryParam(query, "eventIp", req.getParameter("eventIp"));
        WebUtil.appendQueryParam(query, "page", req.getParameter("page"));
        return req.getContextPath() + "/cases/detail?" + query + "#findings-section";
    }

    private static String buildFindingFilterQuery(long caseId, FindingFilter f) {
        StringBuilder q = new StringBuilder("id=").append(caseId);
        WebUtil.appendQueryParam(q, "keyword", f.getKeyword());
        WebUtil.appendQueryParam(q, "riskLevel", f.getRiskLevel());
        WebUtil.appendQueryParam(q, "countryCode", f.getCountryCode());
        WebUtil.appendQueryParam(q, "actionTag", f.getActionTag());
        WebUtil.appendQueryParam(q, "sortBy", f.getSortBy());
        WebUtil.appendQueryParam(q, "sortDir", f.getSortDir());
        return q.toString();
    }

    private static String buildEventOnlyFilterQuery(long caseId, EventFilter e) {
        StringBuilder q = new StringBuilder("id=").append(caseId);
        WebUtil.appendQueryParam(q, "eventKeyword", e.getKeyword());
        WebUtil.appendQueryParam(q, "attackType", e.getAttackType());
        WebUtil.appendQueryParam(q, "eventIp", e.getIpAddress());
        return q.toString();
    }

    private static String buildEventsPageBaseQuery(long caseId, FindingFilter f, EventFilter e) {
        StringBuilder q = new StringBuilder(buildFindingFilterQuery(caseId, f));
        WebUtil.appendQueryParam(q, "eventKeyword", e.getKeyword());
        WebUtil.appendQueryParam(q, "attackType", e.getAttackType());
        WebUtil.appendQueryParam(q, "eventIp", e.getIpAddress());
        return q.toString();
    }

    private static String buildHourlyChartJson(Map<Integer, Long> hourlyStats) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("labels", WebUtil.HOURLY_LABELS);
        payload.put("values", WebUtil.buildHourlyValues(hourlyStats));
        return WebUtil.toSafeScriptJson(payload);
    }
}
