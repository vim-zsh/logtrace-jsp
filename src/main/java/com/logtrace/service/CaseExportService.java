package com.logtrace.service;

import com.logtrace.model.CaseIpFinding;
import com.logtrace.model.FindingFilter;
import com.logtrace.model.RiskLevel;
import com.logtrace.util.StringUtil;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Formats case IP findings into formula-injection-safe CSV reports and safe firewall blocklists
 * (Nginx, Ubuntu UFW, and plain IP lists).
 */
public class CaseExportService {

    private static final String CSV_HEADER =
            "ip_address,country_code,org_name,risk_score,risk_level,score_log,score_abuse,score_infra,"
                    + "total_requests,suspicious_requests,error_status_count,main_attack_types,"
                    + "abuse_confidence_score,total_reports,open_ports,exposed_vulns_count,"
                    + "action_tag,analyst_note";

    public static String buildFindingsCsv(List<CaseIpFinding> findings) {
        StringBuilder sb = new StringBuilder();
        sb.append(CSV_HEADER).append("\r\n");
        if (findings != null) {
            for (CaseIpFinding f : findings) {
                if (f == null) {
                    continue;
                }
                sb.append(formatCsvCell(f.getIpAddress())).append(',')
                        .append(formatCsvCell(f.getCountryCode())).append(',')
                        .append(formatCsvCell(f.getOrgName())).append(',')
                        .append(f.getRiskScore()).append(',')
                        .append(formatCsvCell(f.getRiskLevel())).append(',')
                        .append(f.getScoreLog()).append(',')
                        .append(f.getScoreAbuse()).append(',')
                        .append(f.getScoreInfra()).append(',')
                        .append(f.getTotalRequests()).append(',')
                        .append(f.getSuspiciousRequests()).append(',')
                        .append(f.getErrorStatusCount()).append(',')
                        .append(formatCsvCell(f.getMainAttackTypes())).append(',')
                        .append(f.getAbuseConfidenceScore()).append(',')
                        .append(f.getTotalReports()).append(',')
                        .append(formatCsvCell(f.getOpenPorts())).append(',')
                        .append(f.getExposedVulnsCount()).append(',')
                        .append(formatCsvCell(f.getActionTag())).append(',')
                        .append(formatCsvCell(f.getAnalystNote()))
                        .append("\r\n");
            }
        }
        return sb.toString();
    }

    public static String formatCsvCell(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String value = raw;
        char first = value.charAt(0);
        if (first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r') {
            value = "'" + value;
        }
        boolean needsQuotes = value.indexOf(',') >= 0
                || value.indexOf('"') >= 0
                || value.indexOf('\n') >= 0
                || value.indexOf('\r') >= 0;
        if (!needsQuotes) {
            return value;
        }
        return "\"" + value.replace("\"", "\"\"") + "\"";
    }

    public static String buildBlocklist(long caseId, List<CaseIpFinding> findings, String format) {
        return buildBlocklist(caseId, findings, format, null);
    }

    /**
     * Builds a public-IP firewall blocklist.
     * When {@code filter} does NOT explicitly specify {@code riskLevel} or {@code actionTag},
     * ONLY includes public IPs where {@code riskLevel == HIGH} (unless marked {@code BENIGN})
     * OR {@code actionTag} is {@code BLOCK_CANDIDATE} / {@code BLOCKED}, preventing accidental
     * blocking of benign or low-risk visitors.
     */
    public static String buildBlocklist(long caseId,
                                        List<CaseIpFinding> findings,
                                        String format,
                                        FindingFilter filter) {
        String normalizedFormat = format == null ? "ips" : format.trim().toLowerCase(Locale.ROOT);
        if (!"nginx".equals(normalizedFormat) && !"ufw".equals(normalizedFormat)) {
            normalizedFormat = "ips";
        }

        boolean explicitTargetFilter = filter != null && filter.hasExplicitTargetFilter();
        Set<String> publicIps = new LinkedHashSet<>();

        if (findings != null) {
            for (CaseIpFinding f : findings) {
                if (f == null || f.isPrivateIp() || f.isInvalidIp()) {
                    continue;
                }
                String ip = StringUtil.trimToEmpty(f.getIpAddress());
                if (!ThreatEnrichmentService.isValidIpLiteral(ip)
                        || ThreatEnrichmentService.isPrivateOrReservedIp(ip)) {
                    continue;
                }
                if (!matchesBlocklistCriteria(f, filter, explicitTargetFilter)) {
                    continue;
                }
                publicIps.add(ThreatEnrichmentService.canonicalizeIp(ip));
            }
        }

        StringBuilder sb = new StringBuilder();
        sb.append("# LogTrace Blocklist - Case #").append(caseId)
                .append(" (format=").append(normalizedFormat)
                .append(", count=").append(publicIps.size()).append(")\n");
        if (explicitTargetFilter) {
            sb.append("# Inclusion criteria: public IPs matching explicit filter (riskLevel=")
                    .append(StringUtil.defaultIfBlank(filter.getRiskLevel(), "ANY"))
                    .append(", actionTag=")
                    .append(StringUtil.defaultIfBlank(filter.getActionTag(), "ANY"))
                    .append("), excluding private/reserved ranges\n");
        } else {
            sb.append("# Inclusion criteria: public IPs with riskLevel=HIGH or actionTag in (BLOCK_CANDIDATE, BLOCKED), ")
                    .append("excluding BENIGN and private/reserved ranges\n");
        }

        for (String ip : publicIps) {
            if ("nginx".equals(normalizedFormat)) {
                sb.append("deny ").append(ip).append(";\n");
            } else if ("ufw".equals(normalizedFormat)) {
                sb.append("ufw deny from ").append(ip).append(" to any\n");
            } else {
                sb.append(ip).append('\n');
            }
        }
        return sb.toString();
    }

    private static boolean matchesBlocklistCriteria(CaseIpFinding f,
                                                    FindingFilter filter,
                                                    boolean explicitTargetFilter) {
        String riskLevel = StringUtil.trimToEmpty(f.getRiskLevel());
        String actionTag = StringUtil.trimToEmpty(f.getActionTag());

        if (explicitTargetFilter) {
            if (!StringUtil.isBlank(filter.getRiskLevel())
                    && !filter.getRiskLevel().trim().equalsIgnoreCase(riskLevel)) {
                return false;
            }
            if (!StringUtil.isBlank(filter.getActionTag())
                    && !filter.getActionTag().trim().equalsIgnoreCase(actionTag)) {
                return false;
            }
            // If user filtered only by riskLevel (without explicitly asking for BENIGN), never block BENIGN
            return !StringUtil.isBlank(filter.getActionTag()) || !"BENIGN".equalsIgnoreCase(actionTag);
        }

        if ("BENIGN".equalsIgnoreCase(actionTag)) {
            return false;
        }
        return RiskLevel.HIGH.name().equalsIgnoreCase(riskLevel)
                || "BLOCK_CANDIDATE".equalsIgnoreCase(actionTag)
                || "BLOCKED".equalsIgnoreCase(actionTag);
    }
}
