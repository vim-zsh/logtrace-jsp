package com.logtrace.service;

import com.logtrace.model.LogEvent;
import com.logtrace.model.ParsedLogLine;
import com.logtrace.util.DateTimeUtil;
import com.logtrace.util.StringUtil;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.io.StringReader;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class AccessLogParser {

    public static final String ATTACK_SQLI = "SQLI";
    public static final String ATTACK_PATH_TRAVERSAL = "PATH_TRAVERSAL";
    public static final String ATTACK_XSS = "XSS";
    public static final String ATTACK_CMD_RCE = "CMD_RCE";
    public static final String ATTACK_SENSITIVE_FILE_SCAN = "SENSITIVE_FILE_SCAN";
    public static final String ATTACK_SCANNER_UA = "SCANNER_UA";
    public static final String ATTACK_BRUTE_FORCE_AUTH = "BRUTE_FORCE_AUTH";
    public static final String ATTACK_EXCESSIVE_404 = "EXCESSIVE_404";

    public static final int BRUTE_FORCE_AUTH_THRESHOLD = 5;
    public static final int EXCESSIVE_404_THRESHOLD = 10;
    public static final long THRESHOLD_WINDOW_MINUTES = 10L;
    private static final int MAX_THRESHOLD_EVENTS_PER_IP = 50;

    private static final Pattern LOG_PATTERN = Pattern.compile(
            "^(\\S+)\\s+\\S+\\s+\\S+\\s+\\[([^\\]]+)\\]\\s+\"([A-Z]+)\\s+(.+?)(?:\\s+HTTP/[^\\s\"]+)?\"\\s+(\\d{3})\\s+(\\d+|-)(?:\\s+\"[^\"]*\"\\s+\"([^\"]*)\")?"
    );

    private static final DateTimeFormatter LOG_TIME_FORMATTER =
            DateTimeFormatter.ofPattern("dd/MMM/yyyy:HH:mm:ss Z", Locale.ENGLISH);
    private static final DateTimeFormatter LOG_TIME_FALLBACK_FORMATTER =
            DateTimeFormatter.ofPattern("dd/MMM/yyyy:HH:mm:ss", Locale.ENGLISH);

    private static final Pattern INVALID_PERCENT_PATTERN = Pattern.compile("%(?![0-9a-fA-F]{2})");
    private static final Pattern MULTI_SPACE_PATTERN = Pattern.compile("\\s+");

    private static final Pattern[] SQLI_PATTERNS = {
            Pattern.compile("\\bunion\\s+(?:all\\s+)?select\\b"),
            Pattern.compile("(?:^|['\"\\s)+(])(?:or|and)\\s+\\(*(?:['\"]?[a-z0-9_]+['\"]?\\s*=\\s*['\"]?[a-z0-9_]+|''\\s*=\\s*''|\"\"\\s*=\\s*\"\")"),
            Pattern.compile(";\\s*(?:drop|alter|truncate|insert|update|delete)\\b"),
            Pattern.compile("\\binformation_schema\\b"),
            Pattern.compile("\\b(?:sleep|benchmark)\\s*\\("),
            Pattern.compile("\\bwaitfor\\s+delay\\b")
    };

    private static final String[] PATH_TRAVERSAL_TOKENS = {
            "../", "..\\", "/etc/passwd", "/etc/shadow", "/proc/self", "win.ini", "boot.ini"
    };

    private static final String[] XSS_TOKENS = {
            "<script", "javascript:", "onerror=", "onload=", "<svg", "<iframe"
    };

    private static final String[] CMD_RCE_TOKENS = {
            "${jndi:", "() {", "/bin/sh", "/bin/bash", "`id`", "`whoami`", "$(id)", "$(whoami)"
    };
    private static final Pattern CMD_CHAIN_PATTERN = Pattern.compile(
            "(?:;|\\|\\||&&|\\|)\\s*(?:wget|curl|sh|bash|nc|ncat|whoami|id|uname)\\b"
    );

    private static final String[] SENSITIVE_PATH_TOKENS = {
            "/wp-admin", "/wp-login.php", "/phpmyadmin", "/manager/html", "/actuator"
    };
    private static final Pattern[] SENSITIVE_FILE_PATTERNS = {
            Pattern.compile("(?:/|^)\\.git(?:/|[?#;]|$)"),
            Pattern.compile("(?:/|^)\\.env(?:[./?#;]|$)"),
            Pattern.compile("\\.(?:bak|sql)(?:[?#;]|$)")
    };

    private static final String[] SCANNER_UA_TOKENS = {
            "sqlmap", "nikto", "nmap", "masscan", "dirbuster", "gobuster", "nuclei", "zgrab"
    };

    private static final String[] AUTH_PATH_TOKENS = {
            "/login", "/signin", "/auth", "/admin", "/wp-login", "/manager", "/oauth", "/token"
    };

    public static String sha256Hex(byte[] rawBytes) {
        byte[] safe = rawBytes == null ? new byte[0] : rawBytes;
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(safe);
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm not available", e);
        }
    }

    public static String sha256Hex(String content) {
        String safe = content == null ? "" : content;
        return sha256Hex(safe.getBytes(StandardCharsets.UTF_8));
    }

    public static String safeUrlDecode(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        if (raw.indexOf('%') < 0 && raw.indexOf('+') < 0) {
            return raw;
        }
        String current = raw;
        for (int round = 0; round < 2; round++) {
            String decoded = decodeOnceSafely(current);
            if (decoded.equals(current)) {
                break;
            }
            current = decoded;
            if (current.indexOf('%') < 0 && current.indexOf('+') < 0) {
                break;
            }
        }
        return current;
    }

    private static String decodeOnceSafely(String input) {
        try {
            return URLDecoder.decode(input, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            String sanitized = INVALID_PERCENT_PATTERN.matcher(input).replaceAll("%25");
            try {
                return URLDecoder.decode(sanitized, StandardCharsets.UTF_8);
            } catch (IllegalArgumentException ex2) {
                return input;
            }
        }
    }

    public static String stripLeadingBom(String text) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        int idx = 0;
        while (idx < text.length() && text.charAt(idx) == '\uFEFF') {
            idx++;
        }
        return idx == 0 ? text : text.substring(idx);
    }

    private static ParsedLogLine parseCleanLine(String trimmed, TimestampCache tsCache) {
        Matcher matcher = LOG_PATTERN.matcher(trimmed);
        if (!matcher.find()) {
            return null;
        }

        ParsedLogLine line = new ParsedLogLine();
        line.setIpAddress(StringUtil.nonNull(StringUtil.truncate(matcher.group(1), 45)));
        line.setEventTime(tsCache.parse(matcher.group(2)));
        line.setHttpMethod(StringUtil.nonNull(StringUtil.truncate(matcher.group(3), 10)));
        line.setRequestUri(StringUtil.nonNull(StringUtil.truncate(matcher.group(4), 1000)));
        line.setStatusCode(parseIntSafe(matcher.group(5), 0));
        line.setResponseBytes(parseBytesSafe(matcher.group(6)));
        line.setUserAgent(StringUtil.nonNull(StringUtil.truncate(
                matcher.group(7) != null ? matcher.group(7) : "", 500)));
        line.setRawLine(trimmed);
        return line;
    }

    public ParseResult parse(String rawLogContent) {
        if (StringUtil.isBlank(rawLogContent)) {
            return ParseResult.empty();
        }
        try {
            return parse(new StringReader(rawLogContent));
        } catch (IOException e) {
            throw new IllegalStateException("Unexpected I/O failure while reading in-memory log string", e);
        }
    }

    public StreamParseResult parseAndHash(InputStream inputStream) throws IOException {
        if (inputStream == null) {
            return new StreamParseResult(ParseResult.empty(), sha256Hex(new byte[0]));
        }
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm not available", e);
        }
        DigestInputStream digestStream = new DigestInputStream(inputStream, digest);
        ParseResult result = parse(new InputStreamReader(digestStream, StandardCharsets.UTF_8));
        byte[] drainBuf = new byte[1024];
        while (digestStream.read(drainBuf) != -1) {
            // drain remaining stream bytes so SHA-256 covers the full upload
        }
        String sha256 = HexFormat.of().formatHex(digest.digest());
        return new StreamParseResult(result, sha256);
    }

    public ParseResult parse(Reader reader) throws IOException {
        if (reader == null) {
            return ParseResult.empty();
        }
        BufferedReader br = (reader instanceof BufferedReader existing)
                ? existing
                : new BufferedReader(reader);

        int totalLines = 0;
        int parsedLines = 0;
        int lineIdx = 0;
        boolean firstRawLine = true;
        TimestampCache tsCache = new TimestampCache();

        List<LogEvent> suspiciousEvents = new ArrayList<>();
        Map<String, IpAccumulator> accumulators = new LinkedHashMap<>();

        String rawLine;
        while ((rawLine = br.readLine()) != null) {
            String candidate = firstRawLine ? stripLeadingBom(rawLine) : rawLine;
            firstRawLine = false;

            String trimmed = candidate.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            totalLines++;
            ParsedLogLine parsed = parseCleanLine(trimmed, tsCache);
            if (parsed != null) {
                parsedLines++;
                IpAccumulator acc = accumulators.computeIfAbsent(parsed.getIpAddress(), IpAccumulator::new);
                acc.recordLine(parsed);

                String rawUri = parsed.getRequestUri();
                String rawUriLower = rawUri == null ? "" : rawUri.toLowerCase(Locale.ROOT);
                String decodedUri = safeUrlDecode(rawUri);
                String decodedUriLower = decodedUri.equals(rawUri)
                        ? rawUriLower
                        : decodedUri.toLowerCase(Locale.ROOT);

                int status = parsed.getStatusCode();
                if (status == 401 || (status == 403 && findFirstToken(decodedUriLower, rawUriLower, AUTH_PATH_TOKENS) != null)) {
                    acc.authErrorLines.add(new IndexedLine(lineIdx, parsed));
                } else if (status == 404) {
                    acc.notFoundLines.add(new IndexedLine(lineIdx, parsed));
                }

                recordDirectRuleMatches(parsed, lineIdx, rawUriLower, decodedUriLower, acc, suspiciousEvents);
            }
            lineIdx++;
        }

        for (IpAccumulator acc : accumulators.values()) {
            emitSlidingWindowThresholdEvents(acc, acc.authErrorLines, BRUTE_FORCE_AUTH_THRESHOLD,
                    ATTACK_BRUTE_FORCE_AUTH, "401/auth-403", suspiciousEvents);
            emitSlidingWindowThresholdEvents(acc, acc.notFoundLines, EXCESSIVE_404_THRESHOLD,
                    ATTACK_EXCESSIVE_404, "404", suspiciousEvents);
        }

        int suspiciousLineCount = 0;
        Map<String, IpLogSummary> summaries = new LinkedHashMap<>(accumulators.size());
        for (Map.Entry<String, IpAccumulator> entry : accumulators.entrySet()) {
            IpLogSummary summary = entry.getValue().toSummary();
            suspiciousLineCount += summary.getSuspiciousRequests();
            summaries.put(entry.getKey(), summary);
        }

        return new ParseResult(totalLines, parsedLines, suspiciousLineCount, suspiciousEvents, summaries);
    }

    private static void emitSlidingWindowThresholdEvents(IpAccumulator acc,
                                                         List<IndexedLine> lines,
                                                         int threshold,
                                                         String attackType,
                                                         String labelPrefix,
                                                         List<LogEvent> suspiciousEvents) {
        if (lines.size() < threshold) {
            return;
        }

        List<IndexedLine> timed = new ArrayList<>(lines.size());
        List<IndexedLine> untimed = new ArrayList<>();
        for (IndexedLine item : lines) {
            if (item.line.getEventTime() != null) {
                timed.add(item);
            } else {
                untimed.add(item);
            }
        }

        Set<Integer> qualifyingIndices = new LinkedHashSet<>();
        int maxBurst = 0;

        if (timed.size() >= threshold) {
            timed.sort(Comparator
                    .comparing((IndexedLine il) -> il.line.getEventTime())
                    .thenComparingInt(il -> il.lineIndex));

            int left = 0;
            int addedUpTo = -1;
            for (int right = 0; right < timed.size(); right++) {
                LocalDateTime windowLimit = timed.get(right).line.getEventTime()
                        .minusMinutes(THRESHOLD_WINDOW_MINUTES);
                while (left < right && timed.get(left).line.getEventTime().isBefore(windowLimit)) {
                    left++;
                }
                int windowCount = right - left + 1;
                if (windowCount >= threshold) {
                    if (windowCount > maxBurst) {
                        maxBurst = windowCount;
                    }
                    for (int k = Math.max(left, addedUpTo + 1); k <= right; k++) {
                        qualifyingIndices.add(timed.get(k).lineIndex);
                    }
                    addedUpTo = right;
                }
            }
        }

        boolean untimedTriggered = untimed.size() >= threshold;
        if (untimedTriggered) {
            if (untimed.size() > maxBurst) {
                maxBurst = untimed.size();
            }
            for (IndexedLine item : untimed) {
                qualifyingIndices.add(item.lineIndex);
            }
        }

        if (qualifyingIndices.isEmpty()) {
            return;
        }

        acc.attackTypes.add(attackType);
        String rule = !timed.isEmpty() && maxBurst >= threshold && !untimedTriggered
                ? labelPrefix + " burst=" + maxBurst + "/10m (>=" + threshold + ")"
                : labelPrefix + " count=" + qualifyingIndices.size() + " (>=" + threshold + ")";

        int emitted = 0;
        for (IndexedLine item : lines) {
            if (!qualifyingIndices.contains(item.lineIndex)) {
                continue;
            }
            acc.suspiciousLineIndices.add(item.lineIndex);
            if (emitted < MAX_THRESHOLD_EVENTS_PER_IP) {
                suspiciousEvents.add(toLogEvent(item.line, attackType, rule));
                emitted++;
            }
        }
    }

    private static void recordDirectRuleMatches(ParsedLogLine line,
                                                int lineIdx,
                                                String rawUriLower,
                                                String decodedUriLower,
                                                IpAccumulator acc,
                                                List<LogEvent> suspiciousEvents) {
        String normDecodedUri = normalizeSpaces(decodedUriLower);
        String normRawUri = decodedUriLower.equals(rawUriLower) ? normDecodedUri : normalizeSpaces(rawUriLower);

        String decodedSqlNorm = decodedUriLower.indexOf("/*") < 0
                ? normDecodedUri
                : normalizeSpaces(stripSqlComments(decodedUriLower));
        String rawSqlNorm = decodedUriLower.equals(rawUriLower)
                ? decodedSqlNorm
                : (rawUriLower.indexOf("/*") < 0 ? normRawUri : normalizeSpaces(stripSqlComments(rawUriLower)));

        String rawUa = line.getUserAgent() == null ? "" : line.getUserAgent();
        String uaLower = rawUa.toLowerCase(Locale.ROOT);
        String decodedUa = safeUrlDecode(rawUa);
        String decodedUaLower = decodedUa.equals(rawUa) ? uaLower : decodedUa.toLowerCase(Locale.ROOT);
        String uaNorm = normalizeSpaces(decodedUaLower);

        boolean matchedDirectPayload = false;
        if (mayContainSqli(decodedSqlNorm) || (!rawSqlNorm.equals(decodedSqlNorm) && mayContainSqli(rawSqlNorm))) {
            matchedDirectPayload |= recordMatchIfPresent(line, ATTACK_SQLI, "URI matched: ",
                    findFirstPattern(decodedSqlNorm, rawSqlNorm, SQLI_PATTERNS), acc, suspiciousEvents);
        }
        matchedDirectPayload |= recordMatchIfPresent(line, ATTACK_PATH_TRAVERSAL, "URI matched: ",
                findFirstToken(decodedUriLower, rawUriLower, PATH_TRAVERSAL_TOKENS), acc, suspiciousEvents);
        matchedDirectPayload |= recordMatchIfPresent(line, ATTACK_XSS, "URI matched: ",
                findFirstToken(decodedUriLower, rawUriLower, XSS_TOKENS), acc, suspiciousEvents);

        String uriRceMatch = findCmdRceMatch(normDecodedUri, normRawUri);
        if (uriRceMatch != null) {
            matchedDirectPayload |= recordMatchIfPresent(line, ATTACK_CMD_RCE, "URI matched: ",
                    uriRceMatch, acc, suspiciousEvents);
        } else {
            String uaRceMatch = findCmdRceMatch(uaNorm, uaLower);
            matchedDirectPayload |= recordMatchIfPresent(line, ATTACK_CMD_RCE, "User-Agent matched: ",
                    uaRceMatch, acc, suspiciousEvents);
        }

        boolean matchedScan = false;
        matchedScan |= recordMatchIfPresent(line, ATTACK_SENSITIVE_FILE_SCAN, "URI matched: ",
                findSensitiveFileMatch(decodedUriLower, rawUriLower), acc, suspiciousEvents);
        matchedScan |= recordMatchIfPresent(line, ATTACK_SCANNER_UA, "User-Agent matched: ",
                findFirstToken(uaLower, decodedUaLower, SCANNER_UA_TOKENS), acc, suspiciousEvents);

        if (matchedDirectPayload || matchedScan) {
            acc.suspiciousLineIndices.add(lineIdx);
        }
        int status = line.getStatusCode();
        if (matchedDirectPayload && status >= 200 && status < 300) {
            acc.has2xxDirectPayload = true;
        }
    }

    private static boolean mayContainSqli(String s) {
        return s.indexOf(' ') >= 0
                || s.indexOf(';') >= 0
                || s.indexOf('(') >= 0
                || s.contains("information_schema");
    }

    private static boolean hasCmdChainSeparator(String s) {
        return s != null && (s.indexOf(';') >= 0 || s.indexOf('|') >= 0 || s.indexOf('&') >= 0);
    }

    private static String findCmdRceMatch(String primary, String secondary) {
        String token = findFirstToken(primary, secondary, CMD_RCE_TOKENS);
        if (token != null) {
            return token;
        }
        if (hasCmdChainSeparator(primary) || hasCmdChainSeparator(secondary)) {
            return findSinglePattern(primary, secondary, CMD_CHAIN_PATTERN);
        }
        return null;
    }

    private static String findSensitiveFileMatch(String primary, String secondary) {
        String token = findFirstToken(primary, secondary, SENSITIVE_PATH_TOKENS);
        if (token != null) {
            return token;
        }
        if ((primary != null && primary.indexOf('.') >= 0)
                || (secondary != null && secondary.indexOf('.') >= 0)) {
            return findFirstPattern(primary, secondary, SENSITIVE_FILE_PATTERNS);
        }
        return null;
    }

    private static boolean recordMatchIfPresent(ParsedLogLine line,
                                                String attackType,
                                                String rulePrefix,
                                                String token,
                                                IpAccumulator acc,
                                                List<LogEvent> suspiciousEvents) {
        if (token == null) {
            return false;
        }
        acc.attackTypes.add(attackType);
        suspiciousEvents.add(toLogEvent(line, attackType, rulePrefix + token));
        return true;
    }

    private static String findFirstToken(String primary, String secondary, String[] tokens) {
        boolean checkSecondary = secondary != null && !secondary.isEmpty() && !secondary.equals(primary);
        for (String token : tokens) {
            if ((primary != null && primary.contains(token))
                    || (checkSecondary && secondary.contains(token))) {
                return token;
            }
        }
        return null;
    }

    private static String findFirstPattern(String primary, String secondary, Pattern[] patterns) {
        for (Pattern pattern : patterns) {
            String found = findSinglePattern(primary, secondary, pattern);
            if (found != null) {
                return found;
            }
        }
        return null;
    }

    private static String findSinglePattern(String primary, String secondary, Pattern pattern) {
        if (primary != null && !primary.isEmpty()) {
            Matcher m = pattern.matcher(primary);
            if (m.find()) {
                return m.group().trim();
            }
        }
        if (secondary != null && !secondary.isEmpty() && !secondary.equals(primary)) {
            Matcher m = pattern.matcher(secondary);
            if (m.find()) {
                return m.group().trim();
            }
        }
        return null;
    }

    static String stripSqlComments(String text) {
        if (text == null || text.isEmpty() || text.indexOf("/*") < 0) {
            return text == null ? "" : text;
        }
        StringBuilder sb = new StringBuilder(text.length());
        int pos = 0;
        int len = text.length();
        while (pos < len) {
            int open = text.indexOf("/*", pos);
            if (open < 0) {
                sb.append(text, pos, len);
                break;
            }
            sb.append(text, pos, open);
            int close = text.indexOf("*/", open + 2);
            if (close < 0) {
                sb.append(' ').append(text, open + 2, len);
                break;
            }
            sb.append(' ');
            pos = close + 2;
        }
        return sb.toString();
    }

    private static String normalizeSpaces(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        boolean needsCollapse = false;
        boolean prevSpace = false;
        for (int i = 0, len = text.length(); i < len; i++) {
            char c = text.charAt(i);
            if (c == ' ') {
                if (prevSpace) {
                    needsCollapse = true;
                    break;
                }
                prevSpace = true;
            } else if (c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\u000B') {
                needsCollapse = true;
                break;
            } else {
                prevSpace = false;
            }
        }
        return needsCollapse ? MULTI_SPACE_PATTERN.matcher(text).replaceAll(" ") : text;
    }

    private static final class TimestampCache {
        private String lastRaw;
        private LocalDateTime lastParsed;

        LocalDateTime parse(String timestamp) {
            if (StringUtil.isBlank(timestamp)) {
                return null;
            }
            if (timestamp.equals(lastRaw)) {
                return lastParsed;
            }
            LocalDateTime parsed = parseTimestamp(timestamp);
            lastRaw = timestamp;
            lastParsed = parsed;
            return parsed;
        }
    }

    private static LocalDateTime parseTimestamp(String timestamp) {
        String trimmed = timestamp.trim();
        try {
            return ZonedDateTime.parse(trimmed, LOG_TIME_FORMATTER)
                    .withZoneSameInstant(DateTimeUtil.APP_ZONE)
                    .toLocalDateTime();
        } catch (DateTimeParseException ex) {
            try {
                int spaceIdx = trimmed.indexOf(' ');
                String noZone = spaceIdx > 0 ? trimmed.substring(0, spaceIdx) : trimmed;
                return LocalDateTime.parse(noZone, LOG_TIME_FALLBACK_FORMATTER);
            } catch (DateTimeParseException ex2) {
                return null;
            }
        }
    }

    private static int parseIntSafe(String value, int fallback) {
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException ex) {
            return fallback;
        }
    }

    private static long parseBytesSafe(String value) {
        if (value == null || "-".equals(value)) {
            return 0L;
        }
        try {
            return Long.parseLong(value);
        } catch (NumberFormatException ex) {
            return 0L;
        }
    }

    private static LogEvent toLogEvent(ParsedLogLine line, String attackType, String matchedRule) {
        return LogEvent.fromParsedLine(
                line,
                StringUtil.nonNull(StringUtil.truncate(attackType, 40)),
                StringUtil.nonNull(StringUtil.truncate(matchedRule, 120))
        );
    }

    private static final class IndexedLine {
        final int lineIndex;
        final ParsedLogLine line;

        IndexedLine(int lineIndex, ParsedLogLine line) {
            this.lineIndex = lineIndex;
            this.line = line;
        }
    }

    private static final class IpAccumulator {
        final String ipAddress;
        int totalRequests;
        int errorStatusCount;
        boolean has2xxDirectPayload;
        final Set<Integer> suspiciousLineIndices = new LinkedHashSet<>();
        final Set<String> attackTypes = new LinkedHashSet<>();
        final List<IndexedLine> authErrorLines = new ArrayList<>();
        final List<IndexedLine> notFoundLines = new ArrayList<>();
        LocalDateTime firstSeenAt;
        LocalDateTime lastSeenAt;

        IpAccumulator(String ipAddress) {
            this.ipAddress = ipAddress;
        }

        void recordLine(ParsedLogLine line) {
            totalRequests++;
            if (line.getStatusCode() >= 400) {
                errorStatusCount++;
            }
            LocalDateTime eventTime = line.getEventTime();
            if (eventTime != null) {
                if (firstSeenAt == null || eventTime.isBefore(firstSeenAt)) {
                    firstSeenAt = eventTime;
                }
                if (lastSeenAt == null || eventTime.isAfter(lastSeenAt)) {
                    lastSeenAt = eventTime;
                }
            }
        }

        IpLogSummary toSummary() {
            return new IpLogSummary(
                    ipAddress,
                    totalRequests,
                    suspiciousLineIndices.size(),
                    errorStatusCount,
                    has2xxDirectPayload,
                    new LinkedHashSet<>(attackTypes),
                    firstSeenAt,
                    lastSeenAt
            );
        }
    }

    public record StreamParseResult(ParseResult parseResult, String sha256Hex) {
    }

    public static class ParseResult {
        private final int totalLines;
        private final int parsedLines;
        private final int suspiciousLineCount;
        private final List<LogEvent> suspiciousEvents;
        private final Map<String, IpLogSummary> ipSummaries;

        public ParseResult(int totalLines,
                           int parsedLines,
                           int suspiciousLineCount,
                           List<LogEvent> suspiciousEvents,
                           Map<String, IpLogSummary> ipSummaries) {
            this.totalLines = totalLines;
            this.parsedLines = parsedLines;
            this.suspiciousLineCount = suspiciousLineCount;
            this.suspiciousEvents = suspiciousEvents;
            this.ipSummaries = ipSummaries;
        }

        public static ParseResult empty() {
            return new ParseResult(0, 0, 0, Collections.emptyList(), Collections.emptyMap());
        }

        public int getTotalLines() {
            return totalLines;
        }

        public int getParsedLines() {
            return parsedLines;
        }

        public int getSuspiciousLineCount() {
            return suspiciousLineCount;
        }

        public List<LogEvent> getSuspiciousEvents() {
            return suspiciousEvents;
        }

        public Map<String, IpLogSummary> getIpSummaries() {
            return ipSummaries;
        }
    }

    public static class IpLogSummary {
        private final String ipAddress;
        private final int totalRequests;
        private final int suspiciousRequests;
        private final int errorStatusCount;
        private final boolean has2xxDirectPayload;
        private final Set<String> attackTypes;
        private final LocalDateTime firstSeenAt;
        private final LocalDateTime lastSeenAt;

        public IpLogSummary(String ipAddress,
                            int totalRequests,
                            int suspiciousRequests,
                            int errorStatusCount,
                            boolean has2xxDirectPayload,
                            Set<String> attackTypes,
                            LocalDateTime firstSeenAt,
                            LocalDateTime lastSeenAt) {
            this.ipAddress = ipAddress;
            this.totalRequests = totalRequests;
            this.suspiciousRequests = suspiciousRequests;
            this.errorStatusCount = errorStatusCount;
            this.has2xxDirectPayload = has2xxDirectPayload;
            this.attackTypes = attackTypes;
            this.firstSeenAt = firstSeenAt;
            this.lastSeenAt = lastSeenAt;
        }

        public String getIpAddress() {
            return ipAddress;
        }

        public int getTotalRequests() {
            return totalRequests;
        }

        public int getSuspiciousRequests() {
            return suspiciousRequests;
        }

        public int getErrorStatusCount() {
            return errorStatusCount;
        }

        public boolean isHas2xxDirectPayload() {
            return has2xxDirectPayload;
        }

        public Set<String> getAttackTypes() {
            return attackTypes;
        }

        public LocalDateTime getFirstSeenAt() {
            return firstSeenAt;
        }

        public LocalDateTime getLastSeenAt() {
            return lastSeenAt;
        }

        public String getMainAttackTypesCsv() {
            if (attackTypes == null || attackTypes.isEmpty()) {
                return "";
            }
            return StringUtil.nonNull(StringUtil.truncate(String.join(",", attackTypes), 200));
        }
    }
}
