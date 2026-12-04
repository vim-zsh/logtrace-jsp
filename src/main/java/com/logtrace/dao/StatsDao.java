package com.logtrace.dao;

import com.logtrace.config.DataSourceProvider;
import com.logtrace.model.AnalysisCase;
import com.logtrace.model.DashboardStats;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class StatsDao {

    private static final String SUMMARY_COUNTS_SQL =
            "SELECT "
                    + "(SELECT COUNT(*) FROM analysis_cases) AS total_cases, "
                    + "(SELECT COALESCE(SUM(suspicious_events_count), 0) FROM analysis_cases) AS total_suspicious_events, "
                    + "(SELECT COUNT(*) FROM ("
                    + "SELECT ip_address FROM ip_intel_cache WHERE source_apis <> 'INVALID_IP' "
                    + "UNION "
                    + "SELECT ip_address FROM case_ip_findings WHERE source_apis <> 'INVALID_IP'"
                    + ") AS tracked_ips) AS total_tracked_ips, "
                    + "(SELECT COUNT(*) FROM case_ip_findings WHERE risk_level = 'HIGH') AS high_risk_findings_count";

    public DashboardStats getDashboardStats() throws SQLException {
        DashboardStats stats = new DashboardStats();

        try (Connection conn = DataSourceProvider.getDataSource().getConnection()) {
            populateSummaryCounts(conn, stats);
            stats.setAttackTypeCounts(queryAttackTypeCounts(conn));
            stats.setCountryCounts(queryTopCountryCounts(conn));
            stats.setHourlyCounts(queryHourlyCounts(conn));
            stats.setRecentCases(queryRecentCases(conn));
        }

        return stats;
    }

    private static void populateSummaryCounts(Connection conn, DashboardStats stats) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(SUMMARY_COUNTS_SQL);
             ResultSet rs = ps.executeQuery()) {
            if (rs.next()) {
                stats.setTotalCases(rs.getInt("total_cases"));
                stats.setTotalSuspiciousEvents(rs.getLong("total_suspicious_events"));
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
                + "AND country_code <> '' "
                + "AND country_code <> 'LO' "
                + "AND source_apis <> 'INVALID_IP' "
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
        List<AnalysisCase> cases = new ArrayList<>();
        String sql = "SELECT " + AnalysisCaseDao.SELECT_COLUMNS
                + " FROM analysis_cases "
                + "ORDER BY created_at DESC, case_id DESC "
                + "LIMIT 5";
        try (PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                cases.add(AnalysisCaseDao.mapRow(rs));
            }
        }
        return cases;
    }
}
