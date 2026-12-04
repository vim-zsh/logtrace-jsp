package com.logtrace.util;

import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

/**
 * Unified application timezone ({@code Asia/Seoul}) and display timestamp formatting helpers.
 */
public final class DateTimeUtil {

    public static final ZoneId APP_ZONE = ZoneId.of("Asia/Seoul");
    public static final DateTimeFormatter DISPLAY_FORMATTER =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private DateTimeUtil() {
    }

    public static LocalDateTime now() {
        return LocalDateTime.now(APP_ZONE);
    }

    public static String formatDateTime(LocalDateTime value) {
        return value == null ? "-" : value.format(DISPLAY_FORMATTER);
    }
}
