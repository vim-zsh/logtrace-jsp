package com.logtrace.dao;

import com.logtrace.config.DataSourceProvider;
import com.logtrace.model.AnalysisCase;
import com.logtrace.model.DashboardStats;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class StatsDao {

    private static final String CASE_TOTALS_SQL =
            "SELECT COUNT(*) AS total_cases, COALESCE(SUM(suspicious_events_count), 0) AS total_suspicious_events "
                    + "FROM analysis_cases";

    private static final String IP_AND_HIGH_RISK_SQL =
            "SELECT "
                    + "(SELECT COUNT(*) FROM ("
                    + "SELECT ip_address FROM ip_intel_cache "
                    + "UNION "
                    + "SELECT ip_address FROM case_ip_findings WHERE source_apis <> 'INVALID_IP'"
                    + ") AS tracked_ips) AS total_tracked_ips, "
                    + "(SELECT COUNT(*) FROM case_ip_findings WHERE risk_level = 'HIGH') AS high_risk_findings_count";

    public DashboardStats getDashboardStats() throws SQLException {
        DashboardStats stats = new DashboardStats();

        try (Connection conn = DataSourceProvider.getDataSource().getConnection()) {
            populateCaseTotals(conn, stats);
            if (stats.getTotalCases() == 0) {
                stats.setTotalTrackedIps(countCachedIps(conn));
                stats.setHourlyCounts(JdbcHelper.emptyHourlyCounts());
                stats.setRecentCases(Collections.emptyList());
                return stats;
            }

            populateIpAndHighRiskCounts(conn, stats);
            stats.setRecentCases(queryRecentCases(conn));

            if (stats.getTotalSuspiciousEvents() > 0) {
                stats.setAttackTypeCounts(queryAttackTypeCounts(conn));
                stats.setCountryCounts(queryTopCountryCounts(conn));
                stats.setHourlyCounts(queryHourlyCounts(conn));
            } else {
                stats.setHourlyCounts(JdbcHelper.emptyHourlyCounts());
            }
        }

        return stats;
    }

    private static void populateCaseTotals(Connection conn, DashboardStats stats) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(CASE_TOTALS_SQL);
             ResultSet rs = ps.executeQuery()) {
            if (rs.next()) {
                stats.setTotalCases(rs.getInt("total_cases"));
                stats.setTotalSuspiciousEvents(rs.getLong("total_suspicious_events"));
            }
        }
    }

    private static int countCachedIps(Connection conn) throws SQLException {
        return JdbcHelper.queryInt(conn, "SELECT COUNT(*) FROM ip_intel_cache", Collections.emptyList());
    }

    private static void populateIpAndHighRiskCounts(Connection conn, DashboardStats stats) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(IP_AND_HIGH_RISK_SQL);
             ResultSet rs = ps.executeQuery()) {
            if (rs.next()) {
                stats.setTotalTrackedIps(rs.getInt("total_tracked_ips"));
                stats.setHighRiskFindingsCount(rs.getInt("high_risk_findings_count"));
            }
        }
    }

    private static Map<String, Long> queryAttackTypeCounts(Connection conn) throws SQLException {
        Map<String, Long> counts = new LinkedHashMap<>();
        String sql = "SELECT attack_type, COUNT(*) AS cnt "
                + "FROM log_events "
                + "GROUP BY attack_type "
                + "ORDER BY cnt DESC, attack_type ASC";
        try (PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                counts.put(rs.getString("attack_type"), rs.getLong("cnt"));
            }
        }
        return counts;
    }

    private static Map<String, Long> queryTopCountryCounts(Connection conn) throws SQLException {
        Map<String, Long> counts = new LinkedHashMap<>();
        String sql = "SELECT country_code, COUNT(DISTINCT ip_address) AS cnt "
                + "FROM case_ip_findings "
                + "WHERE is_private = 0 "
                + "AND suspicious_requests > 0 "
                + "AND country_code IS NOT NULL "
                + "AND country_code <> 'LO' "
                + "GROUP BY country_code "
                + "ORDER BY cnt DESC, country_code ASC "
                + "LIMIT 8";
        try (PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                counts.put(rs.getString("country_code"), rs.getLong("cnt"));
            }
        }
        return counts;
    }

    private static Map<Integer, Long> queryHourlyCounts(Connection conn) throws SQLException {
        String sql = "SELECT HOUR(event_time) AS hr, COUNT(*) AS cnt "
                + "FROM log_events "
                + "WHERE event_time IS NOT NULL "
                + "GROUP BY HOUR(event_time) "
                + "ORDER BY hr ASC";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            return JdbcHelper.readHourlyCounts(ps);
        }
    }

    private static List<AnalysisCase> queryRecentCases(Connection conn) throws SQLException {
        String sql = "SELECT " + AnalysisCaseDao.LIST_COLUMNS
                + " FROM analysis_cases "
                + "ORDER BY created_at DESC, case_id DESC "
                + "LIMIT 5";
        return JdbcHelper.queryList(conn, sql, Collections.emptyList(), AnalysisCaseDao::mapListRow);
    }
}
