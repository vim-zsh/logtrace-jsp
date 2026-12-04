package com.logtrace.controller;

import com.logtrace.model.IpIntel;
import com.logtrace.service.ThreatEnrichmentService;
import com.logtrace.service.ThreatGuide;
import com.logtrace.util.StringUtil;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@WebServlet(name = "IpLookupServlet", urlPatterns = {"/ips", "/ips/lookup", "/ips/refresh"})
public class IpLookupServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;
    private static final Logger LOG = LoggerFactory.getLogger(IpLookupServlet.class);
    private static final int DEFAULT_PAGE_SIZE = 25;

    private final transient ThreatEnrichmentService threatEnrichmentService = new ThreatEnrichmentService();

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        if (!"/ips".equals(req.getServletPath())) {
            resp.sendError(HttpServletResponse.SC_METHOD_NOT_ALLOWED);
            return;
        }

        String keyword = StringUtil.trimToNull(req.getParameter("keyword"));
        String countryCode = StringUtil.normalizeCountryCode(req.getParameter("countryCode"));
        String sortBy = StringUtil.defaultIfBlank(req.getParameter("sortBy"), "recent");
        String selectedIp = StringUtil.trimToNull(req.getParameter("selectedIp"));
        int requestedPage = WebUtil.parsePositiveInt(req.getParameter("page"), 1);

        if (selectedIp != null) {
            try {
                Optional<IpIntel> cachedOpt = threatEnrichmentService.getCachedIntel(selectedIp);
                if (cachedOpt.isPresent()) {
                    IpIntel selectedIntel = cachedOpt.get();
                    req.setAttribute("selectedIpIntel", selectedIntel);
                    req.setAttribute("selectedIpVerdict", ThreatGuide.explainIpIntel(selectedIntel));
                    if (!StringUtil.isBlank(selectedIntel.getRawJson())) {
                        req.setAttribute("selectedRawJsonPretty",
                                ThreatEnrichmentService.prettyPrintJson(selectedIntel.getRawJson()));
                    }
                } else {
                    req.setAttribute("uncachedSelectedIp", selectedIp);
                }
            } catch (IllegalArgumentException e) {
                req.setAttribute("errorMessage", "유효한 IP 주소 형식이 아닙니다: " + selectedIp);
            } catch (Exception e) {
                LOG.warn("Failed to load cached IP {}: {}", selectedIp, e.getMessage());
                req.setAttribute("errorMessage", "저장된 IP 평판 정보를 불러오는 중 오류가 발생했습니다.");
            }
        }

        populateCachedIpPage(req, keyword, countryCode, sortBy, requestedPage, selectedIp);
        req.getRequestDispatcher("/WEB-INF/views/ip-lookup.jsp").forward(req, resp);
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        String path = req.getServletPath();
        if (!"/ips/lookup".equals(path) && !"/ips/refresh".equals(path)) {
            resp.sendError(HttpServletResponse.SC_METHOD_NOT_ALLOWED);
            return;
        }

        boolean forceRefresh = "/ips/refresh".equals(path);
        String ipAddress = StringUtil.trimToNull(req.getParameter("ipAddress"));
        if (ipAddress == null) {
            forwardWithValidationError(req, resp, "조회할 IPv4 또는 IPv6 주소를 입력해 주세요.", "");
            return;
        }

        try {
            IpIntel intel = threatEnrichmentService.lookupOrEnrich(ipAddress, forceRefresh);
            String resolvedIp = (intel != null && intel.getIpAddress() != null) ? intel.getIpAddress() : ipAddress;
            String encodedIp = URLEncoder.encode(resolvedIp, StandardCharsets.UTF_8);
            resp.sendRedirect(req.getContextPath() + "/ips?selectedIp=" + encodedIp
                    + (forceRefresh ? "&msg=refreshed" : ""));
        } catch (IllegalArgumentException e) {
            forwardWithValidationError(req, resp, "유효한 IPv4 또는 IPv6 주소를 입력해 주세요: " + ipAddress, ipAddress);
        } catch (Exception e) {
            LOG.error("Failed to lookup IP={} (forceRefresh={})", ipAddress, forceRefresh, e);
            WebUtil.forwardError(req, resp, HttpServletResponse.SC_INTERNAL_SERVER_ERROR,
                    "IP 평판 조회 처리 중 오류가 발생했습니다.");
        }
    }

    private void forwardWithValidationError(HttpServletRequest req, HttpServletResponse resp,
                                            String errorMessage, String ipInput)
            throws ServletException, IOException {
        resp.setStatus(HttpServletResponse.SC_BAD_REQUEST);
        req.setAttribute("errorMessage", errorMessage);
        populateCachedIpPage(req, null, null, "recent", 1, ipInput);
        req.getRequestDispatcher("/WEB-INF/views/ip-lookup.jsp").forward(req, resp);
    }

    private void populateCachedIpPage(HttpServletRequest req, String keyword, String countryCode,
                                      String sortBy, int requestedPage, String selectedIp) {
        try {
            int totalCachedIps = threatEnrichmentService.countCachedIps(keyword, countryCode);
            int currentPage = WebUtil.applyPagination(req, requestedPage, DEFAULT_PAGE_SIZE, totalCachedIps);
            List<IpIntel> cachedIps = threatEnrichmentService.listCachedIps(
                    keyword, countryCode, sortBy, currentPage, DEFAULT_PAGE_SIZE);
            req.setAttribute("cachedIps", cachedIps);
            req.setAttribute("totalCachedIps", totalCachedIps);
        } catch (Exception e) {
            LOG.error("Failed to list cached IP intelligence", e);
            WebUtil.applyPagination(req, 1, DEFAULT_PAGE_SIZE, 0);
            req.setAttribute("cachedIps", Collections.emptyList());
            req.setAttribute("totalCachedIps", 0);
            if (req.getAttribute("errorMessage") == null) {
                req.setAttribute("errorMessage", "캐시된 IP 목록을 불러오는 중 오류가 발생했습니다.");
            }
        }

        req.setAttribute("keyword", StringUtil.nonNull(keyword));
        req.setAttribute("countryCode", StringUtil.nonNull(countryCode));
        req.setAttribute("sortBy", sortBy);
        req.setAttribute("selectedIp", StringUtil.nonNull(selectedIp));
        req.setAttribute("ipsPageBaseUrl", buildPageBaseUrl(req.getContextPath(), keyword, countryCode, sortBy, selectedIp));
    }

    private static String buildPageBaseUrl(String contextPath, String keyword, String countryCode,
                                           String sortBy, String selectedIp) {
        StringBuilder query = new StringBuilder();
        WebUtil.appendQueryParam(query, "keyword", keyword);
        WebUtil.appendQueryParam(query, "countryCode", countryCode);
        if (sortBy != null && !"recent".equalsIgnoreCase(sortBy)) {
            WebUtil.appendQueryParam(query, "sortBy", sortBy);
        }
        WebUtil.appendQueryParam(query, "selectedIp", selectedIp);
        String base = contextPath + "/ips";
        return query.length() > 0 ? base + "?" + query : base;
    }
}
