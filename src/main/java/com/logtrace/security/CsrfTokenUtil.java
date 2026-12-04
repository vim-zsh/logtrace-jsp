package com.logtrace.security;

import com.logtrace.util.StringUtil;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;

public final class CsrfTokenUtil {

    public static final String SESSION_ATTR = "LOGTRACE_CSRF_TOKEN";
    public static final String REQUEST_ATTR = "csrfToken";
    public static final String PARAM_NAME = "_csrf";
    public static final String HEADER_NAME = "X-CSRF-Token";

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int TOKEN_BYTES = 32;

    private CsrfTokenUtil() {
    }

    public static String getOrCreateToken(HttpServletRequest req) {
        HttpSession session = req.getSession(true);
        Object existing = session.getAttribute(SESSION_ATTR);
        String token;
        if (existing instanceof String s && !StringUtil.isBlank(s)) {
            token = s;
        } else {
            token = generateToken();
            session.setAttribute(SESSION_ATTR, token);
        }
        req.setAttribute(REQUEST_ATTR, token);
        return token;
    }

    public static String rotateToken(HttpServletRequest req) {
        HttpSession session = req.getSession(true);
        String token = generateToken();
        session.setAttribute(SESSION_ATTR, token);
        req.setAttribute(REQUEST_ATTR, token);
        return token;
    }

    public static boolean isValid(HttpServletRequest req) {
        HttpSession session = req.getSession(false);
        if (session == null) {
            return false;
        }
        Object expectedObj = session.getAttribute(SESSION_ATTR);
        if (!(expectedObj instanceof String expected) || expected.isEmpty()) {
            return false;
        }
        String submitted = extractSubmittedToken(req);
        if (submitted == null || submitted.isEmpty()) {
            return false;
        }
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                submitted.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Reads CSRF token strictly from {@code X-CSRF-Token} header or POST body parameter {@code _csrf}.
     * URL query-string tokens are intentionally ignored so secrets never leak to access logs or browser history.
     */
    private static String extractSubmittedToken(HttpServletRequest req) {
        String fromHeader = StringUtil.trimToNull(req.getHeader(HEADER_NAME));
        if (fromHeader != null) {
            return fromHeader;
        }
        String queryToken = extractRawQueryToken(req.getQueryString());
        try {
            String fromParam = StringUtil.trimToNull(req.getParameter(PARAM_NAME));
            if (fromParam == null) {
                return null;
            }
            // Reject if getParameter("_csrf") only came from the URL query string instead of POST body
            if (queryToken != null && fromParam.equals(queryToken)) {
                String[] values = req.getParameterValues(PARAM_NAME);
                if (values == null || values.length <= 1) {
                    return null;
                }
                for (String candidate : values) {
                    String trimmed = StringUtil.trimToNull(candidate);
                    if (trimmed != null && !trimmed.equals(queryToken)) {
                        return trimmed;
                    }
                }
                return null;
            }
            return fromParam;
        } catch (IllegalStateException ex) {
            return null;
        }
    }

    private static String extractRawQueryToken(String queryString) {
        if (StringUtil.isBlank(queryString)) {
            return null;
        }
        int start = 0;
        int len = queryString.length();
        while (start < len) {
            int amp = queryString.indexOf('&', start);
            int end = amp < 0 ? len : amp;
            int eq = queryString.indexOf('=', start);
            if (eq > start && eq < end
                    && (eq - start) == PARAM_NAME.length()
                    && queryString.regionMatches(start, PARAM_NAME, 0, PARAM_NAME.length())) {
                return queryString.substring(eq + 1, end).trim();
            }
            if (amp < 0) {
                break;
            }
            start = amp + 1;
        }
        return null;
    }

    private static String generateToken() {
        byte[] bytes = new byte[TOKEN_BYTES];
        RANDOM.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }
}
