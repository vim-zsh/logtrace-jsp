package com.logtrace;

import com.logtrace.model.CaseIpFinding;
import com.logtrace.model.FindingFilter;
import com.logtrace.security.CsrfTokenUtil;
import com.logtrace.service.CaseExportService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class SecurityAndExportTest {

    @Test
    void csvExportNeutralizesFormulaInjectionAndQuotesSpecialChars() {
        assertEquals("'=CMD|' /C calc'!A0", CaseExportService.formatCsvCell("=CMD|' /C calc'!A0"));
        assertEquals("'+1+1", CaseExportService.formatCsvCell("+1+1"));
        assertEquals("'-2+3", CaseExportService.formatCsvCell("-2+3"));
        assertEquals("\"'@SUM(1,2)\"", CaseExportService.formatCsvCell("@SUM(1,2)"));
        assertEquals("\"Cloudflare, \"\"Inc.\"\"\"", CaseExportService.formatCsvCell("Cloudflare, \"Inc.\""));

        CaseIpFinding f = new CaseIpFinding();
        f.setIpAddress("45.33.32.156");
        f.setCountryCode("US");
        f.setOrgName("=HYPERLINK(\"http://evil\")");
        f.setRiskScore(80);
        f.setRiskLevel("HIGH");
        f.setScoreLog(50);
        f.setScoreAbuse(20);
        f.setScoreInfra(10);
        f.setActionTag("BLOCK_CANDIDATE");
        f.setAnalystNote("Confirmed, scan");

        String csv = CaseExportService.buildFindingsCsv(List.of(f));
        assertTrue(csv.startsWith("ip_address,country_code,org_name,risk_score,risk_level,score_log,score_abuse,score_infra,"));
        assertTrue(csv.contains("\"'=HYPERLINK(\"\"http://evil\"\")\""));
        assertTrue(csv.contains("\"Confirmed, scan\""));
    }

    @Test
    void defaultBlocklistIncludesOnlyConfirmedOrHighRiskPublicIps() {
        CaseIpFinding highDefault = finding("45.33.32.156", false, "HIGH", "NEEDS_REVIEW");
        CaseIpFinding medBlockCandidate = finding("185.220.101.1", false, "MEDIUM", "BLOCK_CANDIDATE");
        CaseIpFinding lowBlocked = finding("91.240.118.172", false, "LOW", "BLOCKED");
        CaseIpFinding medNeedsReview = finding("198.235.24.130", false, "MEDIUM", "NEEDS_REVIEW");
        CaseIpFinding lowVisitor = finding("202.30.50.51", false, "LOW", "BENIGN");
        CaseIpFinding highClearedAsBenign = finding("1.1.1.1", false, "HIGH", "BENIGN");
        CaseIpFinding privateHigh = finding("192.168.1.50", true, "HIGH", "BLOCK_CANDIDATE");
        CaseIpFinding testNetReserved = finding("203.0.113.10", false, "HIGH", "BLOCK_CANDIDATE");
        CaseIpFinding invalidHost = finding("crawl.example.com", false, "HIGH", "BLOCK_CANDIDATE");
        invalidHost.setSourceApis("INVALID_IP");

        List<CaseIpFinding> all = List.of(
                highDefault, medBlockCandidate, lowBlocked,
                medNeedsReview, lowVisitor, highClearedAsBenign,
                privateHigh, testNetReserved, invalidHost
        );

        String nginx = CaseExportService.buildBlocklist(7L, all, "nginx", new FindingFilter());
        assertTrue(nginx.contains("# LogTrace Blocklist - Case #7 (format=nginx, count=3)"));
        assertTrue(nginx.contains("# Inclusion criteria:"));
        assertTrue(nginx.contains("deny 45.33.32.156;"));
        assertTrue(nginx.contains("deny 185.220.101.1;"));
        assertTrue(nginx.contains("deny 91.240.118.172;"));

        assertFalse(nginx.contains("198.235.24.130"));
        assertFalse(nginx.contains("202.30.50.51"));
        assertFalse(nginx.contains("1.1.1.1"));
        assertFalse(nginx.contains("192.168.1.50"));
        assertFalse(nginx.contains("203.0.113.10"));
        assertFalse(nginx.contains("crawl.example.com"));

        String ufw = CaseExportService.buildBlocklist(7L, all, "ufw");
        assertTrue(ufw.contains("ufw deny from 45.33.32.156 to any"));
        assertFalse(ufw.contains("202.30.50.51"));

        // Explicit filter for MEDIUM includes non-BENIGN MEDIUM public IPs
        FindingFilter explicitMedium = new FindingFilter();
        explicitMedium.setRiskLevel("MEDIUM");
        String mediumIps = CaseExportService.buildBlocklist(7L, all, "ips", explicitMedium);
        assertTrue(mediumIps.contains("185.220.101.1\n"));
        assertTrue(mediumIps.contains("198.235.24.130\n"));
        assertFalse(mediumIps.contains("202.30.50.51"));
    }

    @Test
    void csrfTokenUtilAcceptsBodyParamAndHeaderWhileRejectingQueryStringLeakage() {
        Map<String, Object> sessionAttrs = new HashMap<>();
        HttpSession session = createSessionProxy(sessionAttrs);

        HttpServletRequest getReq = createRequestProxy(session, null, Map.of(), Map.of());
        String token = CsrfTokenUtil.getOrCreateToken(getReq);
        assertNotNull(token);
        assertEquals(64, token.length());
        assertEquals(token, CsrfTokenUtil.getOrCreateToken(getReq));

        HttpServletRequest validBodyParamReq = createRequestProxy(
                session, null, Map.of("_csrf", new String[]{token}), Map.of());
        assertTrue(CsrfTokenUtil.isValid(validBodyParamReq));

        HttpServletRequest validHeaderReq = createRequestProxy(
                session, null, Map.of(), Map.of("X-CSRF-Token", token));
        assertTrue(CsrfTokenUtil.isValid(validHeaderReq));

        // Tokens supplied only via URL query string (including percent-encoded or multi-param) are rejected
        HttpServletRequest queryLeakReq = createRequestProxy(
                session, "_csrf=" + token, Map.of("_csrf", new String[]{token}), Map.of());
        assertFalse(CsrfTokenUtil.isValid(queryLeakReq));

        String encodedQuery = "_csrf=%" + Integer.toHexString(token.charAt(0)) + token.substring(1);
        HttpServletRequest encodedQueryLeakReq = createRequestProxy(
                session, encodedQuery, Map.of("_csrf", new String[]{token}), Map.of());
        assertFalse(CsrfTokenUtil.isValid(encodedQueryLeakReq));

        HttpServletRequest doubleQueryLeakReq = createRequestProxy(
                session, "_csrf=dummy&_csrf=" + token, Map.of("_csrf", new String[]{"dummy", token}), Map.of());
        assertFalse(CsrfTokenUtil.isValid(doubleQueryLeakReq));

        HttpServletRequest queryPlusBodyReq = createRequestProxy(
                session, "_csrf=dummy", Map.of("_csrf", new String[]{"dummy", token}), Map.of());
        assertTrue(CsrfTokenUtil.isValid(queryPlusBodyReq));

        HttpServletRequest forgedReq = createRequestProxy(
                session, null, Map.of("_csrf", new String[]{"forged-token"}), Map.of());
        assertFalse(CsrfTokenUtil.isValid(forgedReq));

        HttpServletRequest noSessionReq = createRequestProxy(
                null, null, Map.of("_csrf", new String[]{token}), Map.of());
        assertFalse(CsrfTokenUtil.isValid(noSessionReq));
    }

    private static CaseIpFinding finding(String ip, boolean privateIp, String riskLevel, String actionTag) {
        CaseIpFinding f = new CaseIpFinding();
        f.setIpAddress(ip);
        f.setPrivateIp(privateIp);
        f.setRiskLevel(riskLevel);
        f.setActionTag(actionTag);
        return f;
    }

    private static HttpSession createSessionProxy(Map<String, Object> attrs) {
        return (HttpSession) Proxy.newProxyInstance(
                HttpSession.class.getClassLoader(),
                new Class<?>[]{HttpSession.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getAttribute" -> attrs.get((String) args[0]);
                    case "setAttribute" -> {
                        attrs.put((String) args[0], args[1]);
                        yield null;
                    }
                    default -> null;
                }
        );
    }

    private static HttpServletRequest createRequestProxy(HttpSession session,
                                                         String queryString,
                                                         Map<String, String[]> params,
                                                         Map<String, String> headers) {
        Map<String, Object> reqAttrs = new HashMap<>();
        return (HttpServletRequest) Proxy.newProxyInstance(
                HttpServletRequest.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getSession" -> session;
                    case "getQueryString" -> queryString;
                    case "getParameter" -> {
                        String[] vals = params.get((String) args[0]);
                        yield (vals != null && vals.length > 0) ? vals[0] : null;
                    }
                    case "getParameterValues" -> params.get((String) args[0]);
                    case "getHeader" -> headers.get((String) args[0]);
                    case "setAttribute" -> {
                        reqAttrs.put((String) args[0], args[1]);
                        yield null;
                    }
                    case "getAttribute" -> reqAttrs.get((String) args[0]);
                    default -> null;
                }
        );
    }
}
