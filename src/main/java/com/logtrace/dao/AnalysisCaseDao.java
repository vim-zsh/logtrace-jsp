package com.logtrace.dao;

import com.logtrace.model.AnalysisCase;
import com.logtrace.util.StringUtil;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

public class AnalysisCaseDao {

    private static final int DEFAULT_PAGE_SIZE = 20;
    private static final int MAX_PAGE_SIZE = 200;
    private static final String DEFAULT_SORT_CLAUSE = "created_at DESC";
    private static final Map<String, String> SORT_WHITELIST = Map.of(
            "newest", "created_at DESC",
            "high_risk", "high_risk_ips_count DESC, created_at DESC",
            "events", "suspicious_events_count DESC, created_at DESC"
    );

    static final String LIST_COLUMNS =
            "case_id, title, original_filename, total_lines, "
                    + "suspicious_events_count, high_risk_ips_count, status, created_at";

    private static final String DETAIL_COLUMNS =
            LIST_COLUMNS + ", log_format, file_sha256, matched_rules_count, unique_ips_count, analyst_memo";

    public static String resolveSortClause(String sortBy) {
        if (sortBy == null) {
            return DEFAULT_SORT_CLAUSE;
        }
        return SORT_WHITELIST.getOrDefault(sortBy.trim().toLowerCase(Locale.ROOT), DEFAULT_SORT_CLAUSE);
    }

    public long insert(Connection conn, AnalysisCase c) throws SQLException {
        String sql = "INSERT INTO analysis_cases ("
                + "title, log_format, original_filename, file_sha256, "
                + "total_lines, suspicious_events_count, matched_rules_count, "
                + "unique_ips_count, high_risk_ips_count, status, analyst_memo"
                + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

        try (PreparedStatement ps = conn.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, StringUtil.truncate(StringUtil.defaultIfBlank(c.getTitle(), "Untitled Case"), 150));
            ps.setString(2, StringUtil.truncate(StringUtil.defaultIfBlank(c.getLogFormat(), "AUTO"), 30));
            ps.setString(3, StringUtil.truncate(c.getOriginalFilename(), 255));
            ps.setString(4, StringUtil.truncate(c.getFileSha256(), 64));
            ps.setInt(5, c.getTotalLines());
            ps.setInt(6, c.getSuspiciousEventsCount());
            ps.setInt(7, c.getMatchedRulesCount());
            ps.setInt(8, c.getUniqueIpsCount());
            ps.setInt(9, c.getHighRiskIpsCount());
            ps.setString(10, StringUtil.truncate(StringUtil.defaultIfBlank(c.getStatus(), "OPEN"), 20));
            ps.setString(11, c.getAnalystMemo());

            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                if (keys.next()) {
                    long generatedId = keys.getLong(1);
                    c.setCaseId(generatedId);
                    return generatedId;
                }
            }
            throw new SQLException("Failed to retrieve generated case_id after insert.");
        }
    }

    public Optional<AnalysisCase> findById(Connection conn, long caseId) throws SQLException {
        String sql = "SELECT " + DETAIL_COLUMNS + " FROM analysis_cases WHERE case_id = ?";
        return JdbcHelper.queryOne(conn, sql, List.of(caseId), AnalysisCaseDao::mapDetailRow);
    }

    public boolean existsById(Connection conn, long caseId) throws SQLException {
        return JdbcHelper.queryOne(conn, "SELECT 1 FROM analysis_cases WHERE case_id = ?",
                List.of(caseId), rs -> Boolean.TRUE).isPresent();
    }

    public List<AnalysisCase> findAll(Connection conn, String keyword, String status, String sortBy,
                                      int page, int pageSize) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT ")
                .append(LIST_COLUMNS)
                .append(" FROM analysis_cases WHERE 1=1");
        List<Object> params = new ArrayList<>();
        appendFilterClauses(sql, params, keyword, status);

        sql.append(" ORDER BY ").append(resolveSortClause(sortBy)).append(", case_id DESC");
        JdbcHelper.appendLimitOffset(sql, params, page, pageSize, DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE);
        return JdbcHelper.queryList(conn, sql.toString(), params, AnalysisCaseDao::mapListRow);
    }

    public int countAll(Connection conn, String keyword, String status) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT COUNT(*) FROM analysis_cases WHERE 1=1");
        List<Object> params = new ArrayList<>();
        appendFilterClauses(sql, params, keyword, status);
        return JdbcHelper.queryInt(conn, sql.toString(), params);
    }

    private static void appendFilterClauses(StringBuilder sql, List<Object> params, String keyword, String status) {
        JdbcHelper.appendKeywordFilter(sql, params, keyword, "title", "original_filename", "analyst_memo");
        JdbcHelper.appendUpperEqualsFilter(sql, params, "status", status);
    }

    public boolean updateMeta(long caseId, String title, String status, String analystMemo) throws SQLException {
        String sql = "UPDATE analysis_cases "
                + "SET title = ?, status = ?, analyst_memo = ?, updated_at = CURRENT_TIMESTAMP "
                + "WHERE case_id = ?";
        List<Object> params = Arrays.asList(
                StringUtil.truncate(StringUtil.defaultIfBlank(title, "Untitled Case"), 150),
                StringUtil.truncate(StringUtil.defaultIfBlank(status, "OPEN").toUpperCase(Locale.ROOT), 20),
                analystMemo,
                caseId
        );
        return JdbcHelper.executeUpdate(sql, params) > 0;
    }

    public boolean deleteById(long caseId) throws SQLException {
        return JdbcHelper.executeUpdate("DELETE FROM analysis_cases WHERE case_id = ?", List.of(caseId)) > 0;
    }

    static AnalysisCase mapListRow(ResultSet rs) throws SQLException {
        AnalysisCase c = new AnalysisCase();
        c.setCaseId(rs.getLong("case_id"));
        c.setTitle(rs.getString("title"));
        c.setOriginalFilename(rs.getString("original_filename"));
        c.setTotalLines(rs.getInt("total_lines"));
        c.setSuspiciousEventsCount(rs.getInt("suspicious_events_count"));
        c.setHighRiskIpsCount(rs.getInt("high_risk_ips_count"));
        c.setStatus(rs.getString("status"));
        c.setCreatedAt(JdbcHelper.toLocalDateTime(rs, "created_at"));
        return c;
    }

    private static AnalysisCase mapDetailRow(ResultSet rs) throws SQLException {
        AnalysisCase c = mapListRow(rs);
        c.setLogFormat(rs.getString("log_format"));
        c.setFileSha256(rs.getString("file_sha256"));
        c.setMatchedRulesCount(rs.getInt("matched_rules_count"));
        c.setUniqueIpsCount(rs.getInt("unique_ips_count"));
        c.setAnalystMemo(rs.getString("analyst_memo"));
        return c;
    }
}
