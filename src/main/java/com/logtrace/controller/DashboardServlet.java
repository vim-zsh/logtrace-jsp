package com.logtrace.controller;

import com.logtrace.model.DashboardStats;
import com.logtrace.service.CaseAnalysisService;
import com.logtrace.service.ThreatGuide;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@WebServlet(name = "DashboardServlet", urlPatterns = {"", "/dashboard"})
public class DashboardServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;
    private static final Logger LOG = LoggerFactory.getLogger(DashboardServlet.class);

    private final transient CaseAnalysisService caseAnalysisService = new CaseAnalysisService();

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        try {
            DashboardStats stats = caseAnalysisService.getDashboardStats();
            req.setAttribute("stats", stats);
            req.setAttribute("attackRuleCount", ThreatGuide.getAttackCatalog().size());
            req.setAttribute("dashboardVerdict", ThreatGuide.buildDashboardVerdict(stats));
            req.setAttribute("dashboardChartJson", buildChartJson(stats));
            req.getRequestDispatcher("/WEB-INF/views/dashboard.jsp").forward(req, resp);
        } catch (Exception e) {
            LOG.error("Failed to load dashboard statistics", e);
            WebUtil.forwardError(req, resp, HttpServletResponse.SC_INTERNAL_SERVER_ERROR,
                    "전체 현황 통계를 불러오는 중 오류가 발생했습니다.");
        }
    }

    private static String buildChartJson(DashboardStats stats) {
        Map<String, Object> payload = new LinkedHashMap<>();
        putChartSeries(payload, "attackLabels", "attackValues", stats.getAttackTypeCounts(),
                ThreatGuide::getAttackLabel);
        putChartSeries(payload, "countryLabels", "countryValues", stats.getCountryCounts(),
                UnaryOperator.identity());
        payload.put("hourlyLabels", WebUtil.HOURLY_LABELS);
        payload.put("hourlyValues", WebUtil.buildHourlyValues(stats.getHourlyCounts()));
        return WebUtil.toSafeScriptJson(payload);
    }

    private static void putChartSeries(Map<String, Object> target, String labelsKey, String valuesKey,
                                       Map<String, Long> source, UnaryOperator<String> labelMapper) {
        List<String> labels = new ArrayList<>();
        List<Long> values = new ArrayList<>();
        if (source != null) {
            for (Map.Entry<String, Long> entry : source.entrySet()) {
                labels.add(labelMapper.apply(entry.getKey()));
                values.add(entry.getValue() != null ? entry.getValue() : 0L);
            }
        }
        target.put(labelsKey, labels);
        target.put(valuesKey, values);
    }
}
