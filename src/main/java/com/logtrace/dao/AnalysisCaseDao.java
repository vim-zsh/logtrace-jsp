package com.logtrace.dao;

import com.logtrace.config.DataSourceProvider;
import com.logtrace.model.AnalysisCase;
import com.logtrace.util.StringUtil;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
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

    static final String SELECT_COLUMNS =
            "case_id, title, log_format, original_filename, file_sha256, "
                    + "total_lines, suspicious_events_count, matched_rules_count, "
                    + "unique_ips_count, high_risk_ips_count, "
                    + "status, analyst_memo, created_at, updated_at";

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

    public Optional<AnalysisCase> findById(long caseId) throws SQLException {
        String sql = "SELECT " + SELECT_COLUMNS + " FROM analysis_cases WHERE case_id = ?";
        return JdbcHelper.queryOne(sql, List.of(caseId), AnalysisCaseDao::mapRow);
    }

    public List<AnalysisCase> findAll(String keyword, String status, String sortBy) throws SQLException {
        return findAll(keyword, status, sortBy, 1, MAX_PAGE_SIZE);
    }

    public List<AnalysisCase> findAll(String keyword, String status, String sortBy, int page, int pageSize)
            throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT ")
                .append(SELECT_COLUMNS)
                .append(" FROM analysis_cases WHERE 1=1");
        List<Object> params = new ArrayList<>();
        appendFilterClauses(sql, params, keyword, status);

        int safePage = Math.max(1, page);
        int safeSize = pageSize > 0 ? Math.min(pageSize, MAX_PAGE_SIZE) : DEFAULT_PAGE_SIZE;
        long offset = (long) (safePage - 1) * safeSize;

        sql.append(" ORDER BY ").append(resolveSortClause(sortBy)).append(", case_id DESC LIMIT ? OFFSET ?");
        params.add(safeSize);
        params.add(offset);
        return JdbcHelper.queryList(sql.toString(), params, AnalysisCaseDao::mapRow);
    }

    public int countAll(String keyword, String status) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT COUNT(*) FROM analysis_cases WHERE 1=1");
        List<Object> params = new ArrayList<>();
        appendFilterClauses(sql, params, keyword, status);
        return JdbcHelper.queryOne(sql.toString(), params, rs -> rs.getInt(1)).orElse(0);
    }

    private static void appendFilterClauses(StringBuilder sql, List<Object> params, String keyword, String status) {
        if (!StringUtil.isBlank(keyword)) {
            String like = JdbcHelper.likePattern(keyword);
            sql.append(" AND (title LIKE ?").append(JdbcHelper.LIKE_ESCAPE)
                    .append(" OR original_filename LIKE ?").append(JdbcHelper.LIKE_ESCAPE)
                    .append(" OR analyst_memo LIKE ?").append(JdbcHelper.LIKE_ESCAPE)
                    .append(")");
            params.add(like);
            params.add(like);
            params.add(like);
        }

        if (JdbcHelper.isActiveFilter(status)) {
            sql.append(" AND status = ?");
            params.add(status.trim().toUpperCase(Locale.ROOT));
        }
    }

    public boolean updateMeta(long caseId, String title, String status, String analystMemo) throws SQLException {
        String sql = "UPDATE analysis_cases "
                + "SET title = ?, status = ?, analyst_memo = ?, updated_at = CURRENT_TIMESTAMP "
                + "WHERE case_id = ?";

        try (Connection conn = DataSourceProvider.getDataSource().getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, StringUtil.truncate(StringUtil.defaultIfBlank(title, "Untitled Case"), 150));
            ps.setString(2, StringUtil.truncate(StringUtil.defaultIfBlank(status, "OPEN").toUpperCase(Locale.ROOT), 20));
            ps.setString(3, analystMemo);
            ps.setLong(4, caseId);
            return ps.executeUpdate() > 0;
        }
    }

    public boolean deleteById(long caseId) throws SQLException {
        String sql = "DELETE FROM analysis_cases WHERE case_id = ?";
        try (Connection conn = DataSourceProvider.getDataSource().getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, caseId);
            return ps.executeUpdate() > 0;
        }
    }

    static AnalysisCase mapRow(ResultSet rs) throws SQLException {
        AnalysisCase c = new AnalysisCase();
        c.setCaseId(rs.getLong("case_id"));
        c.setTitle(rs.getString("title"));
        c.setLogFormat(rs.getString("log_format"));
        c.setOriginalFilename(rs.getString("original_filename"));
        c.setFileSha256(rs.getString("file_sha256"));
        c.setTotalLines(rs.getInt("total_lines"));
        c.setSuspiciousEventsCount(rs.getInt("suspicious_events_count"));
        c.setMatchedRulesCount(rs.getInt("matched_rules_count"));
        c.setUniqueIpsCount(rs.getInt("unique_ips_count"));
        c.setHighRiskIpsCount(rs.getInt("high_risk_ips_count"));
        c.setStatus(rs.getString("status"));
        c.setAnalystMemo(rs.getString("analyst_memo"));
        c.setCreatedAt(JdbcHelper.toLocalDateTime(rs, "created_at"));
        c.setUpdatedAt(JdbcHelper.toLocalDateTime(rs, "updated_at"));
        return c;
    }
}
