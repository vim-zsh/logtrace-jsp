package com.logtrace.controller;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.logtrace.util.StringUtil;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class WebUtil {

    static final List<String> HOURLY_LABELS = buildHourlyLabels();
    static final int DEFAULT_PAGE_WINDOW = 5;
    private static final Gson SCRIPT_GSON = new GsonBuilder().disableHtmlEscaping().create();

    private WebUtil() {
    }

    private static List<String> buildHourlyLabels() {
        List<String> labels = new ArrayList<>(24);
        for (int hour = 0; hour < 24; hour++) {
            labels.add(String.format("%02d시", hour));
        }
        return Collections.unmodifiableList(labels);
    }

    static List<Long> buildHourlyValues(Map<Integer, Long> hourlyCounts) {
        List<Long> values = new ArrayList<>(24);
        for (int hour = 0; hour < 24; hour++) {
            Long count = hourlyCounts != null ? hourlyCounts.get(hour) : null;
            values.add(count != null ? count : 0L);
        }
        return values;
    }

    static String buildHourlyChartJson(Map<Integer, Long> hourlyStats) {
        Map<String, Object> payload = new LinkedHashMap<>(2);
        payload.put("labels", HOURLY_LABELS);
        payload.put("values", buildHourlyValues(hourlyStats));
        return toSafeScriptJson(payload);
    }

    static String toSafeScriptJson(Object payload) {
        return SCRIPT_GSON.toJson(payload).replace("</", "<\\/").replace("<", "\\u003c");
    }

    static void forwardError(HttpServletRequest req, HttpServletResponse resp, int status, String message)
            throws ServletException, IOException {
        resp.setStatus(status);
        req.setAttribute("errorCode", status);
        req.setAttribute("errorMessage", message);
        req.getRequestDispatcher("/WEB-INF/views/error.jsp").forward(req, resp);
    }

    static Long parsePositiveLong(String raw) {
        if (StringUtil.isBlank(raw)) {
            return null;
        }
        try {
            long parsed = Long.parseLong(raw.trim());
            return parsed > 0 ? parsed : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    static int parsePositiveInt(String raw, int defaultValue) {
        if (StringUtil.isBlank(raw)) {
            return defaultValue;
        }
        try {
            int parsed = Integer.parseInt(raw.trim());
            return parsed > 0 ? parsed : defaultValue;
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    static void appendQueryParam(StringBuilder query, String name, String rawValue) {
        String value = StringUtil.trimToNull(rawValue);
        if (value == null) {
            return;
        }
        if (query.length() > 0) {
            query.append('&');
        }
        query.append(name).append('=').append(StringUtil.urlEncode(value));
    }

    static void appendQueryParamIfNotDefault(StringBuilder query, String name, String rawValue, String defaultValue) {
        String value = StringUtil.trimToNull(rawValue);
        if (value != null && !value.equalsIgnoreCase(defaultValue)) {
            appendQueryParam(query, name, value);
        }
    }

    static String buildBaseUrl(String contextPath, String servletPath, StringBuilder query) {
        String base = StringUtil.nonNull(contextPath) + servletPath;
        return (query != null && query.length() > 0) ? base + "?" + query : base;
    }

    static int applyPagination(HttpServletRequest req, int requestedPage, int pageSize, int totalItems) {
        int safePageSize = Math.max(1, pageSize);
        int totalPages = Math.max(1, (int) Math.ceil((double) totalItems / safePageSize));
        int currentPage = Math.min(Math.max(1, requestedPage), totalPages);
        int endPage = Math.min(totalPages, Math.max(DEFAULT_PAGE_WINDOW, currentPage + 2));
        int startPage = Math.max(1, endPage - DEFAULT_PAGE_WINDOW + 1);

        req.setAttribute("currentPage", currentPage);
        req.setAttribute("totalPages", totalPages);
        req.setAttribute("startPage", startPage);
        req.setAttribute("endPage", endPage);
        return currentPage;
    }
}
