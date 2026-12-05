package com.logtrace.service;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.logtrace.client.AbuseIpDbClient;
import com.logtrace.client.ApiClientSupport;
import com.logtrace.client.InternetDbClient;
import com.logtrace.client.KisaWhoisClient;
import com.logtrace.client.RdapClient;
import com.logtrace.config.AppConfig;
import com.logtrace.config.DataSourceProvider;
import com.logtrace.dao.IpIntelCacheDao;
import com.logtrace.model.IpIntel;
import com.logtrace.util.DateTimeUtil;
import com.logtrace.util.StringUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

public class ThreatEnrichmentService {

    private static final Logger LOG = LoggerFactory.getLogger(ThreatEnrichmentService.class);

    public static final String SOURCE_LOCAL = "LOCAL";
    public static final String SOURCE_SKIPPED_CAP = "SKIPPED_CAP";
    public static final String SOURCE_INVALID_IP = "INVALID_IP";
    public static final String SOURCE_API_UNAVAILABLE = "API_UNAVAILABLE";

    private static final long PRUNE_COOLDOWN_MS = 15L * 60L * 1000L;
    private static final AtomicLong LAST_PRUNE_MS = new AtomicLong(0L);

    private static final Gson PRETTY_GSON = new GsonBuilder()
            .setPrettyPrinting()
            .disableHtmlEscaping()
            .create();

    private static final Pattern IPV6_CHARS_PATTERN = Pattern.compile("^[0-9a-fA-F:.]+$");

    private final IpIntelCacheDao ipIntelCacheDao;
    private final InternetDbClient internetDbClient;
    private final RdapClient rdapClient;
    private final KisaWhoisClient kisaWhoisClient;
    private final AbuseIpDbClient abuseIpDbClient;

    public ThreatEnrichmentService() {
        this(new IpIntelCacheDao(), new InternetDbClient(), new RdapClient(),
                new KisaWhoisClient(), new AbuseIpDbClient());
    }

    public ThreatEnrichmentService(IpIntelCacheDao ipIntelCacheDao,
                                   InternetDbClient internetDbClient,
                                   RdapClient rdapClient,
                                   KisaWhoisClient kisaWhoisClient,
                                   AbuseIpDbClient abuseIpDbClient) {
        this.ipIntelCacheDao = ipIntelCacheDao;
        this.internetDbClient = internetDbClient;
        this.rdapClient = rdapClient;
        this.kisaWhoisClient = kisaWhoisClient;
        this.abuseIpDbClient = abuseIpDbClient;
    }

    public record EnrichmentResolution(IpIntel intel, boolean persistToCache) {
    }

    public record CachedIpPage(int totalCount, List<IpIntel> items, Optional<IpIntel> selectedIntel) {
    }

    public static String prettyPrintJson(String rawJson) {
        if (StringUtil.isBlank(rawJson)) {
            return "";
        }
        try {
            JsonElement element = JsonParser.parseString(rawJson);
            return PRETTY_GSON.toJson(element);
        } catch (Exception e) {
            return rawJson;
        }
    }

    public static boolean isValidIpLiteral(String ip) {
        if (ip == null) {
            return false;
        }
        String trimmed = ip.trim();
        if (trimmed.isEmpty() || trimmed.length() > 45) {
            return false;
        }
        if (parseIpv4Octets(trimmed) != null || unwrapIpv4Mapped(trimmed) != null) {
            return true;
        }
        if (trimmed.indexOf(':') >= 0 && IPV6_CHARS_PATTERN.matcher(trimmed).matches()) {
            try {
                InetAddress addr = InetAddress.getByName(trimmed);
                return addr instanceof Inet6Address || addr instanceof Inet4Address;
            } catch (UnknownHostException e) {
                return false;
            }
        }
        return false;
    }

    public static String canonicalizeIp(String ip) {
        if (StringUtil.isBlank(ip)) {
            return "";
        }
        String trimmed = ip.trim();
        if ("localhost".equalsIgnoreCase(trimmed)) {
            return "localhost";
        }
        String unwrapped = unwrapIpv4Mapped(trimmed);
        if (unwrapped != null) {
            return unwrapped;
        }
        if (parseIpv4Octets(trimmed) != null) {
            return trimmed;
        }
        if (trimmed.indexOf(':') >= 0 && IPV6_CHARS_PATTERN.matcher(trimmed).matches()) {
            try {
                InetAddress addr = InetAddress.getByName(trimmed);
                return InetAddress.getByAddress(addr.getAddress())
                        .getHostAddress()
                        .toLowerCase(Locale.ROOT);
            } catch (UnknownHostException e) {
                return trimmed;
            }
        }
        return trimmed;
    }

    public static boolean isPrivateOrReservedIp(String ip) {
        if (ip == null) {
            return true;
        }
        String trimmed = ip.trim();
        if (trimmed.isEmpty() || "localhost".equalsIgnoreCase(trimmed)) {
            return true;
        }

        String unwrapped = unwrapIpv4Mapped(trimmed);
        int[] ipv4 = parseIpv4Octets(unwrapped != null ? unwrapped : trimmed);
        if (ipv4 != null) {
            return isPrivateOrReservedIpv4Octets(ipv4[0], ipv4[1], ipv4[2], ipv4[3]);
        }

        if (trimmed.indexOf(':') >= 0 && IPV6_CHARS_PATTERN.matcher(trimmed).matches()) {
            try {
                InetAddress addr = InetAddress.getByName(trimmed);
                if (addr instanceof Inet4Address) {
                    byte[] bytes = addr.getAddress();
                    return isPrivateOrReservedIpv4Octets(
                            bytes[0] & 0xFF, bytes[1] & 0xFF, bytes[2] & 0xFF, bytes[3] & 0xFF);
                }
                if (addr.isAnyLocalAddress()
                        || addr.isLoopbackAddress()
                        || addr.isLinkLocalAddress()
                        || addr.isSiteLocalAddress()
                        || addr.isMulticastAddress()) {
                    return true;
                }
                byte[] bytes = addr.getAddress();
                if (bytes.length == 16) {
                    if ((bytes[0] & 0xFE) == 0xFC) {
                        return true;
                    }
                    if ((bytes[0] & 0xFF) == 0x20
                            && (bytes[1] & 0xFF) == 0x01
                            && (bytes[2] & 0xFF) == 0x0D
                            && (bytes[3] & 0xFF) == 0xB8) {
                        return true;
                    }
                }
                return false;
            } catch (UnknownHostException e) {
                return true;
            }
        }

        return true;
    }

    private static int[] parseIpv4Octets(String s) {
        int len = s.length();
        if (len < 7 || len > 15) {
            return null;
        }
        int[] octets = new int[4];
        int part = 0;
        int val = 0;
        int digits = 0;
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            if (c == '.') {
                if (digits == 0 || part == 3) {
                    return null;
                }
                octets[part++] = val;
                val = 0;
                digits = 0;
            } else if (c >= '0' && c <= '9') {
                if (digits > 0 && val == 0) {
                    return null;
                }
                val = val * 10 + (c - '0');
                digits++;
                if (digits > 3 || val > 255) {
                    return null;
                }
            } else {
                return null;
            }
        }
        if (part != 3 || digits == 0) {
            return null;
        }
        octets[3] = val;
        return octets;
    }

    static boolean isPrivateOrReservedIpv4Octets(int o1, int o2, int o3, int o4) {
        if (o4 < 0) {
            return true;
        }
        return o1 == 0
                || o1 == 10
                || o1 == 127
                || o1 >= 224
                || (o1 == 100 && o2 >= 64 && o2 <= 127)
                || (o1 == 169 && o2 == 254)
                || (o1 == 172 && o2 >= 16 && o2 <= 31)
                || (o1 == 192 && o2 == 0 && o3 == 0)
                || (o1 == 192 && o2 == 0 && o3 == 2)
                || (o1 == 192 && o2 == 168)
                || (o1 == 198 && (o2 == 18 || o2 == 19))
                || (o1 == 198 && o2 == 51 && o3 == 100)
                || (o1 == 203 && o2 == 0 && o3 == 113);
    }

    private static String unwrapIpv4Mapped(String trimmed) {
        if (trimmed == null || trimmed.length() < 14) {
            return null;
        }
        if (trimmed.regionMatches(true, 0, "::ffff:", 0, 7)) {
            String suffix = trimmed.substring(7);
            if (parseIpv4Octets(suffix) != null) {
                return suffix;
            }
        }
        return null;
    }

    public Optional<IpIntel> getCachedIntel(String ipAddress) {
        String canonical = normalizeAndValidateIp(ipAddress);
        if (isPrivateOrReservedIp(canonical)) {
            return Optional.of(buildPrivateIntel(canonical));
        }
        Optional<IpIntel> cached = findCachedSafely(canonical);
        if (cached.isPresent()) {
            return cached;
        }
        String rawTrimmed = ipAddress.trim();
        if (!rawTrimmed.equals(canonical)) {
            return findCachedSafely(rawTrimmed);
        }
        return Optional.empty();
    }

    public IpIntel lookupOrEnrich(String ipAddress, boolean forceRefresh) {
        String canonical = normalizeAndValidateIp(ipAddress);
        EnrichmentResolution resolution = resolveForBatch(canonical, forceRefresh, true);
        if (resolution.persistToCache()) {
            try {
                ipIntelCacheDao.upsert(resolution.intel());
                pruneStaleCacheQuietly();
            } catch (SQLException e) {
                throw new IllegalStateException("IP 위협 정보 캐시 저장 중 오류가 발생했습니다: " + canonical, e);
            }
        }
        return resolution.intel();
    }

    public Map<String, IpIntel> prefetchCached(Collection<String> canonicalIps) {
        if (canonicalIps == null || canonicalIps.isEmpty()) {
            return Collections.emptyMap();
        }
        try {
            return ipIntelCacheDao.findByIps(canonicalIps);
        } catch (SQLException e) {
            LOG.warn("Failed to prefetch ip_intel_cache batch: {}", e.getMessage());
            return Collections.emptyMap();
        }
    }

    public static boolean isFreshValidCache(IpIntel cached) {
        return cached != null && !isRetryableCache(cached) && isWithinTtl(cached.getFetchedAt());
    }

    public EnrichmentResolution resolveWithPrefetchedCache(String canonicalIp,
                                                           IpIntel prefetched,
                                                           boolean allowExternalLookup) {
        if (isFreshValidCache(prefetched)) {
            return new EnrichmentResolution(prefetched, false);
        }
        if (!allowExternalLookup) {
            if (prefetched != null && !isRetryableCache(prefetched)) {
                return new EnrichmentResolution(prefetched, false);
            }
            return new EnrichmentResolution(buildSkippedCapIntel(canonicalIp), false);
        }

        IpIntel enriched = enrichFromExternalApis(canonicalIp);
        if (StringUtil.isBlank(enriched.getSourceApis())) {
            if (prefetched != null && !isRetryableCache(prefetched)) {
                LOG.warn("External APIs failed for {}; preserving existing valid cache entry.", canonicalIp);
                return new EnrichmentResolution(prefetched, false);
            }
            return new EnrichmentResolution(buildApiUnavailableIntel(canonicalIp), false);
        }
        return new EnrichmentResolution(enriched, true);
    }

    public EnrichmentResolution resolveForBatch(String ipAddress, boolean allowExternalLookup) {
        String trimmed = StringUtil.trimToEmpty(ipAddress);
        if (trimmed.isEmpty()) {
            return new EnrichmentResolution(buildInvalidIpIntel("unknown"), false);
        }
        return resolveForBatch(trimmed, false, allowExternalLookup);
    }

    private EnrichmentResolution resolveForBatch(String ip, boolean forceRefresh, boolean allowExternalLookup) {
        if (!"localhost".equalsIgnoreCase(ip) && !isValidIpLiteral(ip)) {
            return new EnrichmentResolution(buildInvalidIpIntel(ip), false);
        }
        String canonical = canonicalizeIp(ip);
        if (isPrivateOrReservedIp(canonical)) {
            return new EnrichmentResolution(buildPrivateIntel(canonical), false);
        }

        IpIntel cached = findCachedSafely(canonical).orElse(null);
        if (!forceRefresh) {
            return resolveWithPrefetchedCache(canonical, cached, allowExternalLookup);
        }

        if (!allowExternalLookup) {
            if (cached != null && !isRetryableCache(cached)) {
                return new EnrichmentResolution(cached, false);
            }
            return new EnrichmentResolution(buildSkippedCapIntel(canonical), false);
        }

        IpIntel enriched = enrichFromExternalApis(canonical);
        if (StringUtil.isBlank(enriched.getSourceApis())) {
            if (cached != null && !isRetryableCache(cached)) {
                LOG.warn("External APIs failed for {}; preserving existing valid cache entry.", canonical);
                return new EnrichmentResolution(cached, false);
            }
            return new EnrichmentResolution(buildApiUnavailableIntel(canonical), false);
        }
        return new EnrichmentResolution(enriched, true);
    }

    public IpIntel fallbackToCacheOrUnavailable(String ipAddress) {
        String canonical = canonicalizeIp(ipAddress);
        Optional<IpIntel> cachedOpt = findCachedSafely(canonical);
        if (cachedOpt.isPresent() && !isRetryableCache(cachedOpt.get())) {
            return cachedOpt.get();
        }
        return buildApiUnavailableIntel(canonical);
    }

    public static IpIntel fallbackToPrefetchedOrUnavailable(String canonicalIp, IpIntel prefetched) {
        if (prefetched != null && !isRetryableCache(prefetched)) {
            return prefetched;
        }
        return buildApiUnavailableIntel(canonicalIp);
    }

    public CachedIpPage loadCachedIpPage(String keyword,
                                         String countryCode,
                                         String sortBy,
                                         int requestedPage,
                                         int pageSize,
                                         String validatedSelectedCanonical,
                                         String rawSelectedInput) {
        try (Connection conn = DataSourceProvider.getDataSource().getConnection()) {
            Optional<IpIntel> selectedOpt = Optional.empty();
            if (validatedSelectedCanonical != null) {
                if (isPrivateOrReservedIp(validatedSelectedCanonical)) {
                    selectedOpt = Optional.of(buildPrivateIntel(validatedSelectedCanonical));
                } else {
                    selectedOpt = ipIntelCacheDao.findByIp(conn, validatedSelectedCanonical);
                    if (selectedOpt.isEmpty() && rawSelectedInput != null
                            && !rawSelectedInput.equals(validatedSelectedCanonical)) {
                        selectedOpt = ipIntelCacheDao.findByIp(conn, rawSelectedInput);
                    }
                }
            }

            int total = ipIntelCacheDao.countAll(conn, keyword, countryCode);
            if (total == 0) {
                return new CachedIpPage(0, Collections.emptyList(), selectedOpt);
            }
            int safeSize = Math.max(1, pageSize);
            int totalPages = Math.max(1, (int) Math.ceil((double) total / safeSize));
            int currentPage = Math.min(Math.max(1, requestedPage), totalPages);
            List<IpIntel> items = ipIntelCacheDao.findAll(conn, keyword, countryCode, sortBy, currentPage, safeSize);
            return new CachedIpPage(total, items, selectedOpt);
        } catch (SQLException e) {
            throw new IllegalStateException("캐시된 IP 목록을 조회하지 못했습니다.", e);
        }
    }

    public static String validateSelectedIpOrThrow(String ipAddress) {
        return normalizeAndValidateIp(ipAddress);
    }

    void pruneStaleCacheQuietly() {
        long nowMs = System.currentTimeMillis();
        long prev = LAST_PRUNE_MS.get();
        if (nowMs - prev < PRUNE_COOLDOWN_MS || !LAST_PRUNE_MS.compareAndSet(prev, nowMs)) {
            return;
        }
        try {
            int retentionHours = Math.max(24, AppConfig.getCacheTtlHours() * 7);
            ipIntelCacheDao.pruneExpired(retentionHours);
        } catch (SQLException e) {
            LOG.debug("Skipped ip_intel_cache expiration cleanup: {}", e.getMessage());
        }
    }

    private IpIntel enrichFromExternalApis(String canonicalIp) {
        String kisaKey = AppConfig.getKisaWhoisApiKey();
        String abuseKey = AppConfig.getAbuseIpDbApiKey();
        long overallDeadlineSeconds = AppConfig.getApiTimeoutSeconds() + 2L;

        CompletableFuture<Optional<InternetDbClient.InternetDbResult>> internetDbFuture =
                internetDbClient.lookupAsync(canonicalIp);
        CompletableFuture<Optional<RdapClient.RdapResult>> rdapFuture =
                rdapClient.lookupAsync(canonicalIp);
        CompletableFuture<Optional<KisaWhoisClient.KisaWhoisResult>> kisaFuture =
                StringUtil.isBlank(kisaKey)
                        ? CompletableFuture.completedFuture(Optional.empty())
                        : kisaWhoisClient.lookupAsync(canonicalIp, kisaKey);
        CompletableFuture<Optional<AbuseIpDbClient.AbuseIpDbResult>> abuseFuture =
                StringUtil.isBlank(abuseKey)
                        ? CompletableFuture.completedFuture(Optional.empty())
                        : abuseIpDbClient.lookupAsync(canonicalIp, abuseKey);

        CompletableFuture.allOf(internetDbFuture, rdapFuture, kisaFuture, abuseFuture)
                .orTimeout(overallDeadlineSeconds, TimeUnit.SECONDS)
                .exceptionally(ex -> null)
                .join();

        Optional<InternetDbClient.InternetDbResult> internetDbOpt = getCompletedOptional(internetDbFuture);
        Optional<RdapClient.RdapResult> rdapOpt = getCompletedOptional(rdapFuture);
        Optional<KisaWhoisClient.KisaWhoisResult> kisaOpt = getCompletedOptional(kisaFuture);
        Optional<AbuseIpDbClient.AbuseIpDbResult> abuseOpt = getCompletedOptional(abuseFuture);

        IpIntel intel = new IpIntel();
        intel.setIpAddress(StringUtil.truncate(canonicalIp, 45));
        intel.setPrivateIp(false);
        intel.setFetchedAt(DateTimeUtil.now());

        Set<String> sources = new LinkedHashSet<>();
        JsonObject summaryJson = new JsonObject();

        String kisaCountry = null;
        String kisaOrg = null;
        String kisaRange = null;
        if (kisaOpt.isPresent()) {
            KisaWhoisClient.KisaWhoisResult kisa = kisaOpt.get();
            sources.add("KISA_WHOIS");
            kisaCountry = kisa.getCountryCode();
            kisaOrg = kisa.getOrgName();
            kisaRange = kisa.getNetworkRange();
            summaryJson.add("kisaWhois", toJsonElement(kisa.getParsedJson(), kisa.getRawJson()));
        }

        String rdapCountry = null;
        String rdapOrg = null;
        String rdapRange = null;
        if (rdapOpt.isPresent()) {
            RdapClient.RdapResult rdap = rdapOpt.get();
            sources.add("RDAP");
            rdapCountry = rdap.getCountryCode();
            rdapOrg = rdap.getOrgName();
            rdapRange = rdap.getNetworkRange();
            JsonObject rdapSummary = new JsonObject();
            if (rdapCountry != null) rdapSummary.addProperty("country", rdapCountry);
            if (rdapOrg != null) rdapSummary.addProperty("orgName", rdapOrg);
            if (rdapRange != null) rdapSummary.addProperty("networkRange", rdapRange);
            summaryJson.add("rdap", rdapSummary);
        }

        String abuseCountry = null;
        String abuseIsp = null;
        if (abuseOpt.isPresent()) {
            AbuseIpDbClient.AbuseIpDbResult abuse = abuseOpt.get();
            sources.add("ABUSEIPDB");
            intel.setAbuseConfidenceScore(abuse.getAbuseConfidenceScore());
            intel.setTotalReports(abuse.getTotalReports());
            intel.setUsageType(abuse.getUsageType());
            abuseCountry = abuse.getCountryCode();
            abuseIsp = abuse.getIsp();
            JsonObject abuseSummary = new JsonObject();
            abuseSummary.addProperty("abuseConfidenceScore", abuse.getAbuseConfidenceScore());
            abuseSummary.addProperty("totalReports", abuse.getTotalReports());
            if (abuseCountry != null) abuseSummary.addProperty("countryCode", abuseCountry);
            if (abuseIsp != null) abuseSummary.addProperty("isp", abuseIsp);
            if (abuse.getUsageType() != null) abuseSummary.addProperty("usageType", abuse.getUsageType());
            summaryJson.add("abuseIpDb", abuseSummary);
        }

        if (internetDbOpt.isPresent()) {
            InternetDbClient.InternetDbResult idb = internetDbOpt.get();
            sources.add("INTERNETDB");
            intel.setOpenPorts(idb.getOpenPorts());
            intel.setExposedVulnsCount(idb.getExposedVulnsCount());
            intel.setHostnames(idb.getHostnames());
            summaryJson.add("internetdb", toJsonElement(idb.getParsedJson(), idb.getRawJson()));
        } else {
            intel.setOpenPorts("");
            intel.setExposedVulnsCount(0);
            intel.setHostnames("");
        }

        String countryCode = StringUtil.normalizeCountryCode(
                StringUtil.firstNonBlank(kisaCountry, abuseCountry, rdapCountry));
        intel.setCountryCode(countryCode);

        String orgName = ("KR".equalsIgnoreCase(countryCode) && !StringUtil.isBlank(kisaOrg))
                ? kisaOrg
                : StringUtil.firstNonBlank(abuseIsp, rdapOrg, kisaOrg);
        intel.setOrgName(StringUtil.truncate(orgName, 200));

        String networkRange = ("KR".equalsIgnoreCase(countryCode) && !StringUtil.isBlank(kisaRange))
                ? kisaRange
                : StringUtil.firstNonBlank(rdapRange, kisaRange);
        intel.setNetworkRange(StringUtil.truncate(networkRange, 100));

        intel.setSourceApis(StringUtil.nonNull(StringUtil.truncate(String.join(",", sources), 100)));
        intel.setRawJson(ApiClientSupport.gson().toJson(summaryJson));
        return intel;
    }

    private static <T> Optional<T> getCompletedOptional(CompletableFuture<Optional<T>> future) {
        if (future == null) {
            return Optional.empty();
        }
        if (!future.isDone()) {
            future.cancel(true);
            return Optional.empty();
        }
        if (future.isCompletedExceptionally() || future.isCancelled()) {
            return Optional.empty();
        }
        Optional<T> value = future.getNow(Optional.empty());
        return value != null ? value : Optional.empty();
    }

    public static IpIntel buildPrivateIntel(String ip) {
        IpIntel intel = new IpIntel();
        intel.setIpAddress(StringUtil.truncate(canonicalizeIp(ip), 45));
        intel.setPrivateIp(true);
        intel.setCountryCode("LO");
        intel.setOrgName("Private / Internal Network");
        intel.setNetworkRange("Private / Reserved");
        intel.setUsageType("Private Network");
        intel.setOpenPorts("");
        intel.setHostnames("");
        intel.setSourceApis(SOURCE_LOCAL);
        intel.setRawJson("{\"note\":\"Private or reserved IP address; external API lookup skipped.\"}");
        intel.setFetchedAt(DateTimeUtil.now());
        return intel;
    }

    public static IpIntel buildInvalidIpIntel(String ip) {
        IpIntel intel = new IpIntel();
        intel.setIpAddress(StringUtil.truncate(StringUtil.trimToEmpty(ip), 45));
        intel.setPrivateIp(false);
        intel.setCountryCode(null);
        intel.setOrgName("Non-IP Hostname / Invalid IP");
        intel.setNetworkRange("Invalid / Non-IP");
        intel.setUsageType("Non-IP Hostname");
        intel.setOpenPorts("");
        intel.setHostnames("");
        intel.setSourceApis(SOURCE_INVALID_IP);
        intel.setRawJson("{\"note\":\"Non-IP hostname or invalid IP syntax; external API lookup skipped.\"}");
        intel.setFetchedAt(DateTimeUtil.now());
        return intel;
    }

    public static IpIntel buildSkippedCapIntel(String ip) {
        IpIntel intel = new IpIntel();
        intel.setIpAddress(StringUtil.truncate(canonicalizeIp(ip), 45));
        intel.setPrivateIp(false);
        intel.setOrgName("Enrichment skipped (max IP cap)");
        intel.setOpenPorts("");
        intel.setHostnames("");
        intel.setSourceApis(SOURCE_SKIPPED_CAP);
        intel.setRawJson("{\"note\":\"External API enrichment skipped due to enrichment.max.ips limit.\"}");
        intel.setFetchedAt(DateTimeUtil.now());
        return intel;
    }

    public static IpIntel buildApiUnavailableIntel(String ip) {
        IpIntel intel = new IpIntel();
        intel.setIpAddress(StringUtil.truncate(canonicalizeIp(ip), 45));
        intel.setPrivateIp(false);
        intel.setOrgName("External API unavailable");
        intel.setOpenPorts("");
        intel.setHostnames("");
        intel.setSourceApis(SOURCE_API_UNAVAILABLE);
        intel.setRawJson("{\"note\":\"External threat-intelligence APIs failed or timed out; will retry on next lookup.\"}");
        intel.setFetchedAt(DateTimeUtil.now());
        return intel;
    }

    static boolean isRetryableCache(IpIntel cached) {
        if (cached == null) {
            return true;
        }
        String sources = cached.getSourceApis();
        if (StringUtil.isBlank(sources)) {
            return true;
        }
        String trimmed = sources.trim();
        return SOURCE_SKIPPED_CAP.equalsIgnoreCase(trimmed)
                || SOURCE_API_UNAVAILABLE.equalsIgnoreCase(trimmed)
                || SOURCE_INVALID_IP.equalsIgnoreCase(trimmed);
    }

    private Optional<IpIntel> findCachedSafely(String ip) {
        try {
            return ipIntelCacheDao.findByIp(ip);
        } catch (SQLException e) {
            LOG.warn("Failed to read ip_intel_cache for {}: {}", ip, e.getMessage());
            return Optional.empty();
        }
    }

    private static boolean isWithinTtl(LocalDateTime fetchedAt) {
        if (fetchedAt == null) {
            return false;
        }
        return fetchedAt.plusHours(AppConfig.getCacheTtlHours()).isAfter(DateTimeUtil.now());
    }

    private static String normalizeAndValidateIp(String ipAddress) {
        if (StringUtil.isBlank(ipAddress)) {
            throw new IllegalArgumentException("IP 주소를 입력해 주세요.");
        }
        String trimmed = ipAddress.trim();
        if ("localhost".equalsIgnoreCase(trimmed) || isValidIpLiteral(trimmed)) {
            return canonicalizeIp(trimmed);
        }
        throw new IllegalArgumentException("유효한 IPv4 또는 IPv6 주소 형식이 아닙니다: " + trimmed);
    }

    private static JsonElement toJsonElement(JsonObject parsed, String rawJson) {
        if (parsed != null) {
            return parsed;
        }
        if (StringUtil.isBlank(rawJson)) {
            return new JsonObject();
        }
        try {
            return JsonParser.parseString(rawJson);
        } catch (Exception e) {
            return new JsonObject();
        }
    }
}
