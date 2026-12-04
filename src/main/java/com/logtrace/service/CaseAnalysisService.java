package com.logtrace.service;

import com.logtrace.config.AppConfig;
import com.logtrace.config.DataSourceProvider;
import com.logtrace.dao.AnalysisCaseDao;
import com.logtrace.dao.CaseIpFindingDao;
import com.logtrace.dao.IpIntelCacheDao;
import com.logtrace.dao.LogEventDao;
import com.logtrace.dao.StatsDao;
import com.logtrace.model.AnalysisCase;
import com.logtrace.model.CaseIpFinding;
import com.logtrace.model.DashboardStats;
import com.logtrace.model.EventFilter;
import com.logtrace.model.FindingFilter;
import com.logtrace.model.IpIntel;
import com.logtrace.model.LogEvent;
import com.logtrace.util.StringUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Orchestrates streaming log parsing, bounded-deadline parallel IP enrichment,
 * point-in-time snapshot risk scoring, and single-transaction persistence.
 */
public class CaseAnalysisService {

    private static final Logger LOG = LoggerFactory.getLogger(CaseAnalysisService.class);
    private static final int MAX_ENRICHMENT_THREADS = 4;
    private static final long BATCH_ENRICHMENT_TIMEOUT_SECONDS = 10L;
    private static final AtomicInteger THREAD_SEQ = new AtomicInteger(1);
    private static volatile ExecutorService sharedEnrichmentExecutor;

    public static final Set<String> VALID_CASE_STATUSES = Set.of("OPEN", "IN_REVIEW", "RESOLVED");
    public static final Set<String> VALID_ACTION_TAGS = Set.of("BENIGN", "NEEDS_REVIEW", "BLOCK_CANDIDATE", "BLOCKED");

    private final AccessLogParser parser = new AccessLogParser();
    private final ThreatEnrichmentService enrichmentService = new ThreatEnrichmentService();
    private final RiskScoringService riskScoringService = new RiskScoringService();
    private final AnalysisCaseDao analysisCaseDao = new AnalysisCaseDao();
    private final IpIntelCacheDao ipIntelCacheDao = new IpIntelCacheDao();
    private final CaseIpFindingDao caseIpFindingDao = new CaseIpFindingDao();
    private final LogEventDao logEventDao = new LogEventDao();
    private final StatsDao statsDao = new StatsDao();

    public long analyzeAndSaveCase(String title,
                                   String logFormat,
                                   String originalFilename,
                                   String analystMemo,
                                   String rawLogContent) {
        if (StringUtil.isBlank(rawLogContent)) {
            throw new IllegalArgumentException("점검할 로그 내용이 비어 있습니다.");
        }
        return analyzeAndSaveCase(
                title,
                logFormat,
                originalFilename,
                analystMemo,
                rawLogContent,
                AccessLogParser.sha256Hex(rawLogContent)
        );
    }

    public long analyzeAndSaveCase(String title,
                                   String logFormat,
                                   String originalFilename,
                                   String analystMemo,
                                   String rawLogContent,
                                   String fileSha256) {
        if (StringUtil.isBlank(rawLogContent)) {
            throw new IllegalArgumentException("점검할 로그 내용이 비어 있습니다.");
        }
        AccessLogParser.ParseResult parseResult = parser.parse(rawLogContent);
        String effectiveSha = StringUtil.isBlank(fileSha256)
                ? AccessLogParser.sha256Hex(rawLogContent)
                : fileSha256.trim().toLowerCase(Locale.ROOT);
        return enrichScoreAndPersist(title, logFormat, originalFilename, analystMemo, parseResult, effectiveSha);
    }

    public long analyzeAndSaveCase(String title,
                                   String logFormat,
                                   String originalFilename,
                                   String analystMemo,
                                   InputStream rawLogStream) throws IOException {
        if (rawLogStream == null) {
            throw new IllegalArgumentException("점검할 로그 스트림이 비어 있습니다.");
        }
        AccessLogParser.StreamParseResult streamResult = parser.parseAndHash(rawLogStream);
        if (streamResult.parseResult().getTotalLines() == 0) {
            throw new IllegalArgumentException("점검할 로그 내용이 비어 있습니다.");
        }
        return enrichScoreAndPersist(
                title,
                logFormat,
                originalFilename,
                analystMemo,
                streamResult.parseResult(),
                streamResult.sha256Hex()
        );
    }

    private long enrichScoreAndPersist(String title,
                                       String logFormat,
                                       String originalFilename,
                                       String analystMemo,
                                       AccessLogParser.ParseResult parseResult,
                                       String fileSha256) {
        if (parseResult.getParsedLines() == 0) {
            throw new IllegalArgumentException("유효한 Apache·Nginx 접속 로그 형식을 찾을 수 없습니다.");
        }

        String effectiveTitle = StringUtil.truncate(
                StringUtil.firstNonBlank(title, originalFilename, "접속 로그 점검"), 150);
        String effectiveFormat = StringUtil.defaultIfBlank(logFormat, "AUTO").toUpperCase(Locale.ROOT);

        List<AccessLogParser.IpLogSummary> orderedSummaries = new ArrayList<>(parseResult.getIpSummaries().values());
        orderedSummaries.sort(Comparator
                .comparingInt(AccessLogParser.IpLogSummary::getSuspiciousRequests).reversed()
                .thenComparing(Comparator.comparingInt(AccessLogParser.IpLogSummary::getTotalRequests).reversed())
                .thenComparing(AccessLogParser.IpLogSummary::getIpAddress));

        BatchEnrichmentResult batchEnrichment = enrichIpsInOrder(orderedSummaries);

        List<CaseIpFinding> findings = new ArrayList<>(orderedSummaries.size());
        int highRiskIpsCount = 0;

        for (AccessLogParser.IpLogSummary summary : orderedSummaries) {
            IpIntel intel = batchEnrichment.intelByRawIp.get(summary.getIpAddress());
            RiskScoringService.RiskResult risk = riskScoringService.score(summary, intel);
            if (RiskScoringService.LEVEL_HIGH.equals(risk.getLevel())) {
                highRiskIpsCount++;
            }

            CaseIpFinding finding = new CaseIpFinding();
            finding.setIpAddress(summary.getIpAddress());
            finding.setTotalRequests(summary.getTotalRequests());
            finding.setSuspiciousRequests(summary.getSuspiciousRequests());
            finding.setErrorStatusCount(summary.getErrorStatusCount());
            finding.setMainAttackTypes(summary.getMainAttackTypesCsv());
            finding.setFirstSeenAt(summary.getFirstSeenAt());
            finding.setLastSeenAt(summary.getLastSeenAt());
            finding.applyIntelSnapshot(intel);
            finding.setRiskScore(risk.getScore());
            finding.setRiskLevel(risk.getLevel());
            finding.setScoreLog(risk.getSLog());
            finding.setScoreAbuse(risk.getSAbuse());
            finding.setScoreInfra(risk.getSInfra());
            finding.setActionTag(summary.getSuspiciousRequests() == 0 && risk.getScore() == 0
                    ? "BENIGN"
                    : "NEEDS_REVIEW");
            findings.add(finding);
        }

        AnalysisCase analysisCase = new AnalysisCase();
        analysisCase.setTitle(effectiveTitle);
        analysisCase.setLogFormat(effectiveFormat);
        analysisCase.setOriginalFilename(StringUtil.trimToNull(originalFilename));
        analysisCase.setFileSha256(fileSha256);
        analysisCase.setTotalLines(parseResult.getTotalLines());
        analysisCase.setSuspiciousEventsCount(parseResult.getSuspiciousLineCount());
        analysisCase.setMatchedRulesCount(parseResult.getSuspiciousEvents().size());
        analysisCase.setUniqueIpsCount(orderedSummaries.size());
        analysisCase.setHighRiskIpsCount(highRiskIpsCount);
        analysisCase.setStatus("OPEN");
        analysisCase.setAnalystMemo(analystMemo);

        return persistCaseTransactionally(
                analysisCase,
                batchEnrichment.freshlyFetchedIntel,
                findings,
                parseResult.getSuspiciousEvents()
        );
    }

    private record BatchEnrichmentResult(
            Map<String, IpIntel> intelByRawIp,
            List<IpIntel> freshlyFetchedIntel
    ) {
    }

    private BatchEnrichmentResult enrichIpsInOrder(List<AccessLogParser.IpLogSummary> orderedSummaries) {
        int maxEnrichIps = Math.max(0, AppConfig.getEnrichmentMaxIps());
        Map<String, IpIntel> localIntel = new LinkedHashMap<>();
        List<String> externalCanonicalIps = new ArrayList<>();
        Map<String, String> rawToCanonical = new LinkedHashMap<>();

        for (AccessLogParser.IpLogSummary summary : orderedSummaries) {
            String rawIp = summary.getIpAddress();
            if (!"localhost".equalsIgnoreCase(rawIp) && !ThreatEnrichmentService.isValidIpLiteral(rawIp)) {
                localIntel.put(rawIp, ThreatEnrichmentService.buildInvalidIpIntel(rawIp));
            } else if (ThreatEnrichmentService.isPrivateOrReservedIp(rawIp)) {
                localIntel.put(rawIp, ThreatEnrichmentService.buildPrivateIntel(rawIp));
            } else {
                String canonical = ThreatEnrichmentService.canonicalizeIp(rawIp);
                rawToCanonical.put(rawIp, canonical);
                if (externalCanonicalIps.size() < maxEnrichIps && !externalCanonicalIps.contains(canonical)) {
                    externalCanonicalIps.add(canonical);
                }
            }
        }

        Map<String, ThreatEnrichmentService.EnrichmentResolution> externalResolutions =
                enrichExternalBatch(externalCanonicalIps);

        Map<String, IpIntel> intelByRawIp = new LinkedHashMap<>(orderedSummaries.size());
        Map<String, IpIntel> freshByCanonical = new LinkedHashMap<>();

        for (AccessLogParser.IpLogSummary summary : orderedSummaries) {
            String rawIp = summary.getIpAddress();
            IpIntel resolved = localIntel.get(rawIp);
            if (resolved == null) {
                String canonical = rawToCanonical.getOrDefault(rawIp, rawIp);
                ThreatEnrichmentService.EnrichmentResolution extRes = externalResolutions.get(canonical);
                if (extRes != null) {
                    resolved = extRes.intel();
                    if (extRes.persistToCache() && resolved != null && !resolved.isInvalidIp()) {
                        freshByCanonical.putIfAbsent(canonical, resolved);
                    }
                } else {
                    resolved = enrichmentService.resolveForBatch(canonical, false).intel();
                }
            }
            intelByRawIp.put(rawIp, resolved);
        }

        return new BatchEnrichmentResult(intelByRawIp, new ArrayList<>(freshByCanonical.values()));
    }

    private static ExecutorService getEnrichmentExecutor() {
        ExecutorService exec = sharedEnrichmentExecutor;
        if (exec == null || exec.isShutdown()) {
            synchronized (CaseAnalysisService.class) {
                exec = sharedEnrichmentExecutor;
                if (exec == null || exec.isShutdown()) {
                    exec = Executors.newFixedThreadPool(MAX_ENRICHMENT_THREADS, r -> {
                        Thread t = new Thread(r, "LogTrace-Enrich-" + THREAD_SEQ.getAndIncrement());
                        t.setDaemon(true);
                        return t;
                    });
                    sharedEnrichmentExecutor = exec;
                }
            }
        }
        return exec;
    }

    public static void shutdownExecutor() {
        synchronized (CaseAnalysisService.class) {
            ExecutorService exec = sharedEnrichmentExecutor;
            sharedEnrichmentExecutor = null;
            if (exec != null && !exec.isShutdown()) {
                exec.shutdownNow();
            }
        }
    }

    private Map<String, ThreatEnrichmentService.EnrichmentResolution> enrichExternalBatch(List<String> canonicalIps) {
        Map<String, ThreatEnrichmentService.EnrichmentResolution> results = new LinkedHashMap<>(canonicalIps.size());
        if (canonicalIps.isEmpty()) {
            return results;
        }
        if (canonicalIps.size() == 1) {
            String ip = canonicalIps.get(0);
            results.put(ip, enrichmentService.resolveForBatch(ip, true));
            return results;
        }

        ExecutorService executor = getEnrichmentExecutor();
        Map<String, CompletableFuture<ThreatEnrichmentService.EnrichmentResolution>> futures =
                new LinkedHashMap<>(canonicalIps.size());
        for (String ip : canonicalIps) {
            futures.put(ip, CompletableFuture.supplyAsync(
                    () -> enrichmentService.resolveForBatch(ip, true), executor));
        }

        CompletableFuture<?>[] allFutures = futures.values().toArray(new CompletableFuture<?>[0]);
        CompletableFuture.allOf(allFutures)
                .orTimeout(BATCH_ENRICHMENT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                .exceptionally(ex -> null)
                .join();

        for (Map.Entry<String, CompletableFuture<ThreatEnrichmentService.EnrichmentResolution>> entry : futures.entrySet()) {
            String ip = entry.getKey();
            CompletableFuture<ThreatEnrichmentService.EnrichmentResolution> future = entry.getValue();
            if (future.isDone() && !future.isCompletedExceptionally() && !future.isCancelled()) {
                ThreatEnrichmentService.EnrichmentResolution res = future.getNow(null);
                if (res != null) {
                    results.put(ip, res);
                    continue;
                }
            }
            future.cancel(true);
            LOG.warn("Batch IP enrichment timed out or failed within {}s deadline for {}; using cache fallback.",
                    BATCH_ENRICHMENT_TIMEOUT_SECONDS, ip);
            results.put(ip, new ThreatEnrichmentService.EnrichmentResolution(
                    enrichmentService.fallbackToCacheOrUnavailable(ip), false));
        }
        return results;
    }

    private long persistCaseTransactionally(AnalysisCase analysisCase,
                                            List<IpIntel> freshlyFetchedIntel,
                                            List<CaseIpFinding> findings,
                                            List<LogEvent> events) {
        try (Connection conn = DataSourceProvider.getDataSource().getConnection()) {
            boolean previousAutoCommit = conn.getAutoCommit();
            conn.setAutoCommit(false);
            try {
                long caseId = analysisCaseDao.insert(conn, analysisCase);

                for (IpIntel intel : freshlyFetchedIntel) {
                    ipIntelCacheDao.upsert(conn, intel);
                }
                for (CaseIpFinding finding : findings) {
                    finding.setCaseId(caseId);
                }
                caseIpFindingDao.insertBatch(conn, findings);

                for (LogEvent event : events) {
                    event.setCaseId(caseId);
                }
                logEventDao.insertBatch(conn, events);

                conn.commit();
                LOG.info("Saved analysis case {} (lines={}, suspiciousLines={}, matchedRules={}, uniqueIps={}, highRisk={}, freshCacheWrites={})",
                        caseId, analysisCase.getTotalLines(), analysisCase.getSuspiciousEventsCount(),
                        analysisCase.getMatchedRulesCount(), analysisCase.getUniqueIpsCount(),
                        analysisCase.getHighRiskIpsCount(), freshlyFetchedIntel.size());
                if (!freshlyFetchedIntel.isEmpty()) {
                    enrichmentService.pruneStaleCacheQuietly();
                }
                return caseId;
            } catch (Exception ex) {
                try {
                    conn.rollback();
                } catch (SQLException rollbackEx) {
                    LOG.error("Rollback failed after case persistence error", rollbackEx);
                }
                if (ex instanceof RuntimeException runtimeEx) {
                    throw runtimeEx;
                }
                throw new IllegalStateException("점검 결과를 저장하는 중 데이터베이스 오류가 발생했습니다.", ex);
            } finally {
                try {
                    conn.setAutoCommit(previousAutoCommit);
                } catch (SQLException ignored) {
                    // connection is closing
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("데이터베이스 연결 중 오류가 발생했습니다.", e);
        }
    }

    public List<AnalysisCase> listCases(String keyword, String status, String sortBy) {
        try {
            return analysisCaseDao.findAll(keyword, status, sortBy);
        } catch (SQLException e) {
            throw new IllegalStateException("점검 기록 목록을 조회하지 못했습니다.", e);
        }
    }

    public List<AnalysisCase> listCases(String keyword, String status, String sortBy, int page, int pageSize) {
        try {
            return analysisCaseDao.findAll(keyword, status, sortBy, page, pageSize);
        } catch (SQLException e) {
            throw new IllegalStateException("점검 기록 목록을 조회하지 못했습니다.", e);
        }
    }

    public int countCases(String keyword, String status) {
        try {
            return analysisCaseDao.countAll(keyword, status);
        } catch (SQLException e) {
            throw new IllegalStateException("점검 기록 건수를 조회하지 못했습니다.", e);
        }
    }

    public Optional<AnalysisCase> getCase(long caseId) {
        try {
            return analysisCaseDao.findById(caseId);
        } catch (SQLException e) {
            throw new IllegalStateException("점검 기록 정보를 조회하지 못했습니다. caseId=" + caseId, e);
        }
    }

    public boolean updateCase(long caseId, String title, String status, String analystMemo) {
        if (StringUtil.isBlank(title)) {
            throw new IllegalArgumentException("점검 제목을 입력해 주세요.");
        }
        String normalizedStatus = validateCaseStatus(status);
        try {
            return analysisCaseDao.updateMeta(caseId, title.trim(), normalizedStatus, analystMemo);
        } catch (SQLException e) {
            throw new IllegalStateException("점검 기록을 수정하지 못했습니다. caseId=" + caseId, e);
        }
    }

    public boolean deleteCase(long caseId) {
        try {
            return analysisCaseDao.deleteById(caseId);
        } catch (SQLException e) {
            throw new IllegalStateException("점검 기록을 삭제하지 못했습니다. caseId=" + caseId, e);
        }
    }

    public List<CaseIpFinding> getCaseFindings(long caseId, FindingFilter filter) {
        try {
            List<CaseIpFinding> findings = caseIpFindingDao.findByCaseId(caseId, filter);
            for (CaseIpFinding finding : findings) {
                riskScoringService.populateBreakdown(finding);
            }
            return findings;
        } catch (SQLException e) {
            throw new IllegalStateException("IP 점검 결과를 조회하지 못했습니다. caseId=" + caseId, e);
        }
    }

    public boolean updateFindingAction(long caseId, long findingId, String actionTag, String analystNote) {
        String normalizedTag = validateActionTag(actionTag);
        try {
            return caseIpFindingDao.updateAction(caseId, findingId, normalizedTag, analystNote);
        } catch (SQLException e) {
            throw new IllegalStateException("IP 조치 상태를 수정하지 못했습니다. findingId=" + findingId, e);
        }
    }

    public String exportFindingsCsv(long caseId, FindingFilter filter) {
        return CaseExportService.buildFindingsCsv(getCaseFindings(caseId, filter));
    }

    public String exportBlocklist(long caseId, FindingFilter filter, String format) {
        return CaseExportService.buildBlocklist(caseId, getCaseFindings(caseId, filter), format, filter);
    }

    public List<LogEvent> getCaseEvents(long caseId, EventFilter filter) {
        try {
            return logEventDao.findByCaseId(caseId, filter);
        } catch (SQLException e) {
            throw new IllegalStateException("의심 접속 상세 기록을 조회하지 못했습니다. caseId=" + caseId, e);
        }
    }

    public int countCaseEvents(long caseId, EventFilter filter) {
        try {
            return logEventDao.countByCaseId(caseId, filter);
        } catch (SQLException e) {
            throw new IllegalStateException("의심 접속 상세 건수를 조회하지 못했습니다. caseId=" + caseId, e);
        }
    }

    public Map<Integer, Long> getCaseHourlyStats(long caseId) {
        try {
            return logEventDao.countHourlyByCaseId(caseId);
        } catch (SQLException e) {
            throw new IllegalStateException("시간대별 통계를 조회하지 못했습니다. caseId=" + caseId, e);
        }
    }

    public DashboardStats getDashboardStats() {
        try {
            return statsDao.getDashboardStats();
        } catch (SQLException e) {
            throw new IllegalStateException("대시보드 통계를 조회하지 못했습니다.", e);
        }
    }

    public static String validateCaseStatus(String status) {
        if (StringUtil.isBlank(status)) {
            throw new IllegalArgumentException("점검 상태값이 비어 있습니다.");
        }
        String normalized = status.trim().toUpperCase(Locale.ROOT);
        if (!VALID_CASE_STATUSES.contains(normalized)) {
            throw new IllegalArgumentException("허용되지 않은 점검 상태입니다: " + status);
        }
        return normalized;
    }

    public static String validateActionTag(String actionTag) {
        if (StringUtil.isBlank(actionTag)) {
            throw new IllegalArgumentException("조치 상태값이 비어 있습니다.");
        }
        String normalized = actionTag.trim().toUpperCase(Locale.ROOT);
        if (!VALID_ACTION_TAGS.contains(normalized)) {
            throw new IllegalArgumentException("허용되지 않은 조치 상태입니다: " + actionTag);
        }
        return normalized;
    }
}
