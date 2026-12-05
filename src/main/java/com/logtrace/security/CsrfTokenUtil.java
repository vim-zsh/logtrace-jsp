package com.logtrace.security;

import com.logtrace.util.StringUtil;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.net.URLDecoder;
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
     * Reads CSRF token from {@code X-CSRF-Token} header or POST body parameter {@code _csrf},
     * ignoring any {@code _csrf} entries supplied via the URL query string.
     */
    private static String extractSubmittedToken(HttpServletRequest req) {
        String fromHeader = StringUtil.trimToNull(req.getHeader(HEADER_NAME));
        if (fromHeader != null) {
            return fromHeader;
        }
        int queryCsrfCount = countQueryCsrfParams(req.getQueryString());
        if (queryCsrfCount == 0) {
            return StringUtil.trimToNull(req.getParameter(PARAM_NAME));
        }
        String[] values = req.getParameterValues(PARAM_NAME);
        if (values == null || values.length <= queryCsrfCount) {
            return null;
        }
        for (int i = queryCsrfCount; i < values.length; i++) {
            String candidate = StringUtil.trimToNull(values[i]);
            if (candidate != null) {
                return candidate;
            }
        }
        return null;
    }

    private static int countQueryCsrfParams(String queryString) {
        if (StringUtil.isBlank(queryString)) {
            return 0;
        }
        int count = 0;
        int start = 0;
        int len = queryString.length();
        while (start < len) {
            int amp = queryString.indexOf('&', start);
            int end = amp < 0 ? len : amp;
            if (end > start) {
                int eq = queryString.indexOf('=', start);
                String rawName = (eq >= start && eq < end)
                        ? queryString.substring(start, eq)
                        : queryString.substring(start, end);
                if (PARAM_NAME.equals(decodeQueryName(rawName))) {
                    count++;
                }
            }
            if (amp < 0) {
                break;
            }
            start = amp + 1;
        }
        return count;
    }

    private static String decodeQueryName(String rawName) {
        if (rawName.indexOf('%') < 0 && rawName.indexOf('+') < 0) {
            return rawName;
        }
        try {
            return URLDecoder.decode(rawName, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return rawName;
        }
    }

    private static String generateToken() {
        byte[] bytes = new byte[TOKEN_BYTES];
        RANDOM.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }
}
