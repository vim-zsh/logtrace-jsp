package com.logtrace.util;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

public final class StringUtil {

    private StringUtil() {
    }

    public static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    public static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    public static String trimToEmpty(String value) {
        return value == null ? "" : value.trim();
    }

    public static String nonNull(String value) {
        return value != null ? value : "";
    }

    public static String defaultIfBlank(String value, String fallback) {
        return isBlank(value) ? fallback : value.trim();
    }

    public static String truncate(String value, int maxLength) {
        if (value == null) {
            return null;
        }
        if (maxLength <= 0) {
            return "";
        }
        return value.length() <= maxLength ? value : value.substring(0, maxLength);
    }

    public static String firstNonBlank(String... candidates) {
        if (candidates == null) {
            return null;
        }
        for (String candidate : candidates) {
            if (!isBlank(candidate)) {
                return candidate.trim();
            }
        }
        return null;
    }

    public static String normalizeCountryCode(String code) {
        if (isBlank(code)) {
            return null;
        }
        String trimmed = code.trim().toUpperCase(Locale.ROOT);
        if (trimmed.length() != 2) {
            return null;
        }
        char c0 = trimmed.charAt(0);
        char c1 = trimmed.charAt(1);
        return (c0 >= 'A' && c0 <= 'Z' && c1 >= 'A' && c1 <= 'Z') ? trimmed : null;
    }

    public static String urlEncode(String value) {
        return value == null ? "" : URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    public static Set<String> splitCsvSet(String csv) {
        if (isBlank(csv)) {
            return Collections.emptySet();
        }
        Set<String> tokens = new LinkedHashSet<>();
        collectCsvTokens(csv, tokens);
        return tokens.isEmpty() ? Collections.emptySet() : Collections.unmodifiableSet(tokens);
    }

    public static void collectCsvTokens(String csv, Set<String> target) {
        if (isBlank(csv) || target == null) {
            return;
        }
        int start = 0;
        int len = csv.length();
        while (start <= len) {
            int comma = csv.indexOf(',', start);
            int end = comma < 0 ? len : comma;
            int s = start;
            int e = end;
            while (s < e && csv.charAt(s) <= ' ') {
                s++;
            }
            while (e > s && csv.charAt(e - 1) <= ' ') {
                e--;
            }
            if (s < e) {
                target.add(csv.substring(s, e));
            }
            if (comma < 0) {
                break;
            }
            start = comma + 1;
        }
    }

    public static boolean containsCsvTokenIgnoreCase(String csv, String target) {
        if (isBlank(csv) || isBlank(target)) {
            return false;
        }
        String needle = target.trim();
        int nLen = needle.length();
        int start = 0;
        int len = csv.length();
        while (start <= len) {
            int comma = csv.indexOf(',', start);
            int end = comma < 0 ? len : comma;
            int s = start;
            int e = end;
            while (s < e && csv.charAt(s) <= ' ') {
                s++;
            }
            while (e > s && csv.charAt(e - 1) <= ' ') {
                e--;
            }
            if ((e - s) == nLen && csv.regionMatches(true, s, needle, 0, nLen)) {
                return true;
            }
            if (comma < 0) {
                break;
            }
            start = comma + 1;
        }
        return false;
    }
}
