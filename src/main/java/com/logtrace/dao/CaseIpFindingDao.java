package com.logtrace.dao;

import com.logtrace.config.DataSourceProvider;
import com.logtrace.model.CaseIpFinding;
import com.logtrace.model.FindingFilter;
import com.logtrace.util.StringUtil;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class CaseIpFindingDao {

    private static final String DEFAULT_SORT_COLUMN = "f.risk_score";
    private static final Map<String, String> SORT_COLUMN_WHITELIST = Map.of(
            "risk_score", "f.risk_score",
            "suspicious_requests", "f.suspicious_requests",
            "total_requests", "f.total_requests",
            "abuse_score", "f.abuse_confidence_score",
            "last_seen", "f.last_seen_at"
    );

    private static final String SELECT_BASE =
            "SELECT "
                    + "f.finding_id, f.case_id, f.ip_address, "
                    + "f.total_requests, f.suspicious_requests, f.error_status_count, "
                    + "f.main_attack_types, f.first_seen_at, f.last_seen_at, "
                    + "f.risk_score, f.score_log, f.score_abuse, f.score_infra, "
                    + "f.risk_level, f.action_tag, f.analyst_note, "
                    + "f.is_private, f.country_code, f.org_name, f.network_range, f.usage_type, "
                    + "f.abuse_confidence_score, f.total_reports, "
                    + "f.open_ports, f.exposed_vulns_count, f.source_apis "
                    + "FROM case_ip_findings f ";

    public static String resolveSortColumn(String sortBy) {
        if (sortBy == null) {
            return DEFAULT_SORT_COLUMN;
        }
        return SORT_COLUMN_WHITELIST.getOrDefault(sortBy.trim().toLowerCase(Locale.ROOT), DEFAULT_SORT_COLUMN);
    }

    public static String resolveSortDir(String sortDir) {
        return (sortDir != null && "asc".equalsIgnoreCase(sortDir.trim())) ? "ASC" : "DESC";
    }

    public void insertBatch(Connection conn, List<CaseIpFinding> findings) throws SQLException {
        if (findings == null || findings.isEmpty()) {
            return;
        }
        String sql = "INSERT INTO case_ip_findings ("
                + "case_id, ip_address, total_requests, suspicious_requests, error_status_count, "
                + "main_attack_types, first_seen_at, last_seen_at, "
                + "risk_score, score_log, score_abuse, score_infra, "
                + "risk_level, action_tag, analyst_note, "
                + "is_private, country_code, org_name, network_range, usage_type, "
                + "abuse_confidence_score, total_reports, open_ports, exposed_vulns_count, source_apis"
                + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            int count = 0;
            for (CaseIpFinding f : findings) {
                String countryCode = StringUtil.normalizeCountryCode(f.getCountryCode());
                ps.setLong(1, f.getCaseId());
                ps.setString(2, StringUtil.truncate(StringUtil.nonNull(f.getIpAddress()), 45));
                ps.setInt(3, f.getTotalRequests());
                ps.setInt(4, f.getSuspiciousRequests());
                ps.setInt(5, f.getErrorStatusCount());
                ps.setString(6, StringUtil.truncate(f.getMainAttackTypes(), 200));
                JdbcHelper.setTimestamp(ps, 7, f.getFirstSeenAt());
                JdbcHelper.setTimestamp(ps, 8, f.getLastSeenAt());
                ps.setInt(9, f.getRiskScore());
                ps.setInt(10, f.getScoreLog());
                ps.setInt(11, f.getScoreAbuse());
                ps.setInt(12, f.getScoreInfra());
                ps.setString(13, StringUtil.truncate(
                        StringUtil.defaultIfBlank(f.getRiskLevel(), "LOW").toUpperCase(Locale.ROOT), 15));
                ps.setString(14, StringUtil.truncate(
                        StringUtil.defaultIfBlank(f.getActionTag(), "NEEDS_REVIEW").toUpperCase(Locale.ROOT), 20));
                ps.setString(15, StringUtil.truncate(f.getAnalystNote(), 500));
                ps.setBoolean(16, f.isPrivateIp());
                if (countryCode != null) {
                    ps.setString(17, countryCode);
                } else {
                    ps.setNull(17, Types.CHAR);
                }
                ps.setString(18, StringUtil.truncate(f.getOrgName(), 200));
                ps.setString(19, StringUtil.truncate(f.getNetworkRange(), 100));
                ps.setString(20, StringUtil.truncate(f.getUsageType(), 100));
                ps.setInt(21, f.getAbuseConfidenceScore());
                ps.setInt(22, f.getTotalReports());
                ps.setString(23, StringUtil.truncate(f.getOpenPorts(), 255));
                ps.setInt(24, f.getExposedVulnsCount());
                ps.setString(25, StringUtil.truncate(StringUtil.trimToEmpty(f.getSourceApis()), 100));

                ps.addBatch();
                if (++count % JdbcHelper.BATCH_SIZE == 0) {
                    ps.executeBatch();
                }
            }
            if (count % JdbcHelper.BATCH_SIZE != 0) {
                ps.executeBatch();
            }
        }
    }

    public List<CaseIpFinding> findByCaseId(long caseId, FindingFilter filter) throws SQLException {
        StringBuilder sql = new StringBuilder(SELECT_BASE)
                .append("WHERE f.case_id = ?");
        List<Object> params = new ArrayList<>();
        params.add(caseId);

        if (filter != null) {
            if (!StringUtil.isBlank(filter.getKeyword())) {
                String like = JdbcHelper.likePattern(filter.getKeyword());
                sql.append(" AND (f.ip_address LIKE ?").append(JdbcHelper.LIKE_ESCAPE)
                        .append(" OR f.org_name LIKE ?").append(JdbcHelper.LIKE_ESCAPE)
                        .append(" OR f.main_attack_types LIKE ?").append(JdbcHelper.LIKE_ESCAPE)
                        .append(" OR f.open_ports LIKE ?").append(JdbcHelper.LIKE_ESCAPE)
                        .append(" OR f.analyst_note LIKE ?").append(JdbcHelper.LIKE_ESCAPE)
                        .append(")");
                params.add(like);
                params.add(like);
                params.add(like);
                params.add(like);
                params.add(like);
            }
            if (JdbcHelper.isActiveFilter(filter.getRiskLevel())) {
                sql.append(" AND f.risk_level = ?");
                params.add(filter.getRiskLevel().trim().toUpperCase(Locale.ROOT));
            }
            if (JdbcHelper.isActiveFilter(filter.getCountryCode())) {
                sql.append(" AND f.country_code = ?");
                params.add(filter.getCountryCode().trim().toUpperCase(Locale.ROOT));
            }
            if (JdbcHelper.isActiveFilter(filter.getActionTag())) {
                sql.append(" AND f.action_tag = ?");
                params.add(filter.getActionTag().trim().toUpperCase(Locale.ROOT));
            }
        }

        String sortColumn = resolveSortColumn(filter != null ? filter.getSortBy() : null);
        String sortDir = resolveSortDir(filter != null ? filter.getSortDir() : null);
        sql.append(" ORDER BY ").append(sortColumn).append(" ").append(sortDir).append(", f.finding_id ASC");

        return JdbcHelper.queryList(sql.toString(), params, CaseIpFindingDao::mapRow);
    }

    public boolean updateAction(long caseId, long findingId, String actionTag, String analystNote) throws SQLException {
        String sql = "UPDATE case_ip_findings SET action_tag = ?, analyst_note = ? WHERE finding_id = ? AND case_id = ?";
        try (Connection conn = DataSourceProvider.getDataSource().getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, StringUtil.truncate(
                    StringUtil.defaultIfBlank(actionTag, "NEEDS_REVIEW").toUpperCase(Locale.ROOT), 20));
            ps.setString(2, StringUtil.truncate(analystNote, 500));
            ps.setLong(3, findingId);
            ps.setLong(4, caseId);
            return ps.executeUpdate() > 0;
        }
    }

    private static CaseIpFinding mapRow(ResultSet rs) throws SQLException {
        CaseIpFinding f = new CaseIpFinding();
        f.setFindingId(rs.getLong("finding_id"));
        f.setCaseId(rs.getLong("case_id"));
        f.setIpAddress(rs.getString("ip_address"));
        f.setTotalRequests(rs.getInt("total_requests"));
        f.setSuspiciousRequests(rs.getInt("suspicious_requests"));
        f.setErrorStatusCount(rs.getInt("error_status_count"));
        f.setMainAttackTypes(rs.getString("main_attack_types"));
        f.setFirstSeenAt(JdbcHelper.toLocalDateTime(rs, "first_seen_at"));
        f.setLastSeenAt(JdbcHelper.toLocalDateTime(rs, "last_seen_at"));
        f.setRiskScore(rs.getInt("risk_score"));
        f.setScoreLog(rs.getInt("score_log"));
        f.setScoreAbuse(rs.getInt("score_abuse"));
        f.setScoreInfra(rs.getInt("score_infra"));
        f.setRiskLevel(rs.getString("risk_level"));
        f.setActionTag(rs.getString("action_tag"));
        f.setAnalystNote(rs.getString("analyst_note"));
        f.setPrivateIp(rs.getBoolean("is_private"));
        f.setCountryCode(rs.getString("country_code"));
        f.setOrgName(rs.getString("org_name"));
        f.setNetworkRange(rs.getString("network_range"));
        f.setUsageType(rs.getString("usage_type"));
        f.setAbuseConfidenceScore(rs.getInt("abuse_confidence_score"));
        f.setTotalReports(rs.getInt("total_reports"));
        f.setOpenPorts(rs.getString("open_ports"));
        f.setExposedVulnsCount(rs.getInt("exposed_vulns_count"));
        f.setSourceApis(StringUtil.nonNull(rs.getString("source_apis")));
        return f;
    }
}
