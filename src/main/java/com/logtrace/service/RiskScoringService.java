package com.logtrace.service;

import com.logtrace.model.CaseIpFinding;
import com.logtrace.model.IpIntel;
import com.logtrace.model.RiskLevel;
import com.logtrace.util.StringUtil;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;

/**
 * Rule-based 0..100 risk scoring engine:
 * {@code min(100, S_log(<=50) + S_abuse(<=40) + S_infra(<=10))}.
 *
 * <ul>
 *   <li>{@code S_log} (&lt;=50): base (25 for direct payload attacks SQLI/PATH_TRAVERSAL/XSS/CMD_RCE;
 *       15 for scan/bruteforce attacks SCANNER_UA/SENSITIVE_FILE_SCAN/BRUTE_FORCE_AUTH/EXCESSIVE_404)
 *       + volume bonus {@code min(25, suspiciousRequests * 2)}
 *       + {@code 5} when a direct payload request received a {@code 2xx} status code, capped at 50.</li>
 *   <li>{@code S_abuse} (&lt;=40): {@code min(40, abuseApiScore + diversityScore)} where
 *       {@code abuseApiScore = round(confidence * 0.4)} when {@code ABUSEIPDB} was queried (else 0),
 *       and {@code diversityScore = 15} for &gt;=3 attack types or {@code 8} for 2 attack types (else 0).
 *       Monotonic: enabling AbuseIPDB never lowers the score relative to unconfigured API keys.</li>
 *   <li>{@code S_infra} (&lt;=10): {@code +5} if {@code exposedVulnsCount > 0} + {@code +5} if high-risk port
 *       ({@code 22, 23, 3389, 3128, 8080}) is open.</li>
 * </ul>
 */
public class RiskScoringService {

    public static final String LEVEL_HIGH = RiskLevel.HIGH.name();
    public static final String LEVEL_MEDIUM = RiskLevel.MEDIUM.name();
    public static final String LEVEL_LOW = RiskLevel.LOW.name();

    private static final Set<String> DIRECT_PAYLOAD_ATTACKS = Set.of(
            AccessLogParser.ATTACK_SQLI,
            AccessLogParser.ATTACK_PATH_TRAVERSAL,
            AccessLogParser.ATTACK_XSS,
            AccessLogParser.ATTACK_CMD_RCE
    );

    private static final Set<String> SCAN_OR_BRUTEFORCE_ATTACKS = Set.of(
            AccessLogParser.ATTACK_SCANNER_UA,
            AccessLogParser.ATTACK_SENSITIVE_FILE_SCAN,
            AccessLogParser.ATTACK_BRUTE_FORCE_AUTH,
            AccessLogParser.ATTACK_EXCESSIVE_404
    );

    private static final Set<String> HIGH_RISK_PORTS = Set.of("22", "23", "3389", "3128", "8080");

    public RiskResult score(AccessLogParser.IpLogSummary summary, IpIntel intel) {
        if (summary == null) {
            return score(0, Collections.emptySet(), false, intel);
        }
        return score(
                summary.getSuspiciousRequests(),
                summary.getAttackTypes(),
                summary.isHas2xxDirectPayload(),
                intel
        );
    }

    public RiskResult score(int suspiciousRequests, Set<String> attackTypes, IpIntel intel) {
        return score(suspiciousRequests, attackTypes, false, intel);
    }

    public RiskResult score(int suspiciousRequests,
                            Set<String> attackTypes,
                            boolean has2xxDirectPayload,
                            IpIntel intel) {
        return scoreComponents(
                suspiciousRequests,
                attackTypes,
                has2xxDirectPayload,
                intel != null ? intel.getSourceApis() : null,
                intel != null ? intel.getAbuseConfidenceScore() : 0,
                intel != null ? intel.getExposedVulnsCount() : 0,
                intel != null ? intel.getOpenPorts() : null
        );
    }

    private RiskResult scoreComponents(int suspiciousRequests,
                                       Set<String> attackTypes,
                                       boolean has2xxDirectPayload,
                                       String sourceApis,
                                       int abuseConfidenceScore,
                                       int exposedVulnsCount,
                                       String openPorts) {
        Set<String> safeTypes = attackTypes == null ? Collections.emptySet() : attackTypes;
        int safeSuspicious = Math.max(0, suspiciousRequests);

        int sLog = calculateLogScore(safeSuspicious, safeTypes, has2xxDirectPayload);
        int sAbuse = calculateAbuseScore(safeTypes, sourceApis, abuseConfidenceScore);
        int sInfra = calculateInfraScore(exposedVulnsCount, openPorts);

        int total = Math.min(100, sLog + sAbuse + sInfra);
        return new RiskResult(total, resolveRiskLevel(total), sLog, sAbuse, sInfra);
    }

    /**
     * Uses persisted snapshot component scores ({@code scoreLog}, {@code scoreAbuse}, {@code scoreInfra})
     * when already stored on {@link CaseIpFinding} so breakdown sum always matches {@code riskScore},
     * or computes them when uninitialized, then populates plain-Korean explanations.
     */
    public void populateBreakdown(CaseIpFinding finding) {
        if (finding == null) {
            return;
        }
        Set<String> attackTypes = StringUtil.splitCsvSet(finding.getMainAttackTypes());
        int storedComponentSum = finding.getScoreLog() + finding.getScoreAbuse() + finding.getScoreInfra();

        RiskResult effectiveResult;
        if (finding.getRiskScore() > 0 && storedComponentSum > 0) {
            String storedLevel = StringUtil.isBlank(finding.getRiskLevel())
                    ? resolveRiskLevel(finding.getRiskScore())
                    : finding.getRiskLevel();
            effectiveResult = new RiskResult(
                    finding.getRiskScore(),
                    storedLevel,
                    finding.getScoreLog(),
                    finding.getScoreAbuse(),
                    finding.getScoreInfra()
            );
        } else {
            effectiveResult = scoreComponents(
                    finding.getSuspiciousRequests(),
                    attackTypes,
                    false,
                    finding.getSourceApis(),
                    finding.getAbuseConfidenceScore(),
                    finding.getExposedVulnsCount(),
                    finding.getOpenPorts()
            );
            finding.setScoreLog(effectiveResult.getSLog());
            finding.setScoreAbuse(effectiveResult.getSAbuse());
            finding.setScoreInfra(effectiveResult.getSInfra());
            if (finding.getRiskScore() <= 0 && effectiveResult.getScore() > 0) {
                finding.setRiskScore(effectiveResult.getScore());
                finding.setRiskLevel(effectiveResult.getLevel());
            }
        }

        finding.setRiskReasonSummary(buildRiskReasonSummary(finding, attackTypes, effectiveResult));
        finding.setRecommendedAction(buildRecommendedAction(finding, effectiveResult));
    }

    private static String buildRiskReasonSummary(CaseIpFinding finding,
                                                 Set<String> attackTypes,
                                                 RiskResult result) {
        if (finding.getSuspiciousRequests() <= 0 && result.getScore() == 0) {
            return "공격 의심 요청이 발견되지 않은 일반 접속입니다.";
        }

        List<String> parts = new ArrayList<>(3);
        if (result.getSLog() > 0) {
            parts.add("공격 의심 요청 " + finding.getSuspiciousRequests() + "건(" + result.getSLog() + "점)");
        }
        if (result.getSAbuse() > 0) {
            boolean abuseChecked = finding.isAbuseChecked();
            boolean hasAbuseSignal = abuseChecked && finding.getAbuseConfidenceScore() > 0;
            boolean hasDiversity = attackTypes.size() >= 2;
            if (hasAbuseSignal && hasDiversity) {
                parts.add("외부 악성 신고 신뢰도 " + finding.getAbuseConfidenceScore()
                        + "%·복합 공격 " + attackTypes.size() + "종(" + result.getSAbuse() + "점)");
            } else if (hasAbuseSignal) {
                parts.add("외부 악성 신고 신뢰도 " + finding.getAbuseConfidenceScore() + "%(" + result.getSAbuse() + "점)");
            } else {
                parts.add("복합 공격 유형 " + attackTypes.size() + "종 감지(" + result.getSAbuse() + "점)");
            }
        }
        if (result.getSInfra() > 0) {
            boolean hasVulns = finding.getExposedVulnsCount() > 0;
            boolean hasRiskyPort = hasHighRiskOpenPort(finding.getOpenPorts());
            if (hasVulns && hasRiskyPort) {
                parts.add("원격 포트·알려진 취약점 " + finding.getExposedVulnsCount() + "건 노출(" + result.getSInfra() + "점)");
            } else if (hasVulns) {
                parts.add("알려진 취약점 " + finding.getExposedVulnsCount() + "건 노출(" + result.getSInfra() + "점)");
            } else {
                parts.add("원격·관리 포트 노출(" + result.getSInfra() + "점)");
            }
        }
        if (parts.isEmpty()) {
            return "경미한 이상 징후가 기록되었습니다.";
        }
        return String.join(" + ", parts);
    }

    private static String buildRecommendedAction(CaseIpFinding finding, RiskResult result) {
        if (finding.isInvalidIp()) {
            return "표준 IP 형식이 아니므로 웹 서버 로그의 클라이언트 주소 기록 설정을 확인하세요";
        }
        boolean isPrivate = finding.isPrivateIp()
                || ThreatEnrichmentService.isPrivateOrReservedIp(finding.getIpAddress());
        if (finding.getSuspiciousRequests() <= 0 && result.getScore() == 0) {
            return "특이 위험이 없어 별도 조치가 필요하지 않습니다";
        }
        if (isPrivate) {
            return "내부 사설망 기기이므로 본인·팀의 테스트 접속인지 확인하세요";
        }
        String level = !StringUtil.isBlank(finding.getRiskLevel())
                ? finding.getRiskLevel()
                : result.getLevel();
        if (LEVEL_HIGH.equals(level)) {
            return "방화벽 차단 후보로 등록하는 것을 권장합니다";
        }
        if (LEVEL_MEDIUM.equals(level)) {
            return "반복 접속 여부를 확인한 뒤 차단을 검토하세요";
        }
        return "즉시 차단할 수준은 아니며 경과를 지켜보세요";
    }

    private int calculateLogScore(int suspiciousRequests, Set<String> attackTypes, boolean has2xxDirectPayload) {
        boolean hasDirectPayload = containsAny(attackTypes, DIRECT_PAYLOAD_ATTACKS);
        int base = 0;
        if (hasDirectPayload) {
            base = 25;
        } else if (containsAny(attackTypes, SCAN_OR_BRUTEFORCE_ATTACKS)) {
            base = 15;
        }
        int volumeBonus = suspiciousRequests > 0 ? Math.min(25, suspiciousRequests * 2) : 0;
        int statusBonus = (hasDirectPayload && has2xxDirectPayload) ? 5 : 0;
        return Math.min(50, base + volumeBonus + statusBonus);
    }

    private int calculateAbuseScore(Set<String> attackTypes, String sourceApis, int abuseConfidenceScore) {
        int abuseApiScore = 0;
        if (StringUtil.containsCsvTokenIgnoreCase(sourceApis, "ABUSEIPDB")) {
            int confidence = Math.max(0, Math.min(100, abuseConfidenceScore));
            abuseApiScore = Math.min(40, Math.round(confidence * 0.4f));
        }
        int diversity = attackTypes.size();
        int diversityScore = diversity >= 3 ? 15 : (diversity == 2 ? 8 : 0);
        return Math.min(40, abuseApiScore + diversityScore);
    }

    private int calculateInfraScore(int exposedVulnsCount, String openPorts) {
        int score = 0;
        if (exposedVulnsCount > 0) {
            score += 5;
        }
        if (hasHighRiskOpenPort(openPorts)) {
            score += 5;
        }
        return score;
    }

    private static boolean containsAny(Set<String> target, Set<String> candidates) {
        for (String candidate : candidates) {
            if (target.contains(candidate)) {
                return true;
            }
        }
        return false;
    }

    static boolean hasHighRiskOpenPort(String openPorts) {
        Set<String> ports = StringUtil.splitCsvSet(openPorts);
        return !ports.isEmpty() && containsAny(ports, HIGH_RISK_PORTS);
    }

    public static String resolveRiskLevel(int riskScore) {
        return RiskLevel.resolveCode(riskScore);
    }

    public static class RiskResult {
        private final int score;
        private final String level;
        private final int sLog;
        private final int sAbuse;
        private final int sInfra;

        public RiskResult(int score, String level, int sLog, int sAbuse, int sInfra) {
            this.score = score;
            this.level = level;
            this.sLog = sLog;
            this.sAbuse = sAbuse;
            this.sInfra = sInfra;
        }

        public int getScore() {
            return score;
        }

        public String getLevel() {
            return level;
        }

        public int getSLog() {
            return sLog;
        }

        public int getSAbuse() {
            return sAbuse;
        }

        public int getSInfra() {
            return sInfra;
        }
    }
}
