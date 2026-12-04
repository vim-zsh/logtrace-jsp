package com.logtrace.dao;

import com.logtrace.config.DataSourceProvider;
import com.logtrace.model.EventFilter;
import com.logtrace.model.LogEvent;
import com.logtrace.util.StringUtil;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class LogEventDao {

    private static final int DEFAULT_PAGE_SIZE = 25;
    private static final int MAX_PAGE_SIZE = 500;

    private static final String SELECT_COLUMNS =
            "event_id, case_id, ip_address, event_time, http_method, request_uri, "
                    + "status_code, response_bytes, user_agent, attack_type, matched_rule, raw_line";

    public void insertBatch(Connection conn, List<LogEvent> events) throws SQLException {
        if (events == null || events.isEmpty()) {
            return;
        }
        String sql = "INSERT INTO log_events ("
                + "case_id, ip_address, event_time, http_method, request_uri, "
                + "status_code, response_bytes, user_agent, attack_type, matched_rule, raw_line"
                + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            int count = 0;
            for (LogEvent e : events) {
                ps.setLong(1, e.getCaseId());
                ps.setString(2, StringUtil.truncate(StringUtil.nonNull(e.getIpAddress()), 45));
                JdbcHelper.setTimestamp(ps, 3, e.getEventTime());
                ps.setString(4, StringUtil.truncate(e.getHttpMethod(), 10));
                ps.setString(5, StringUtil.truncate(StringUtil.nonNull(e.getRequestUri()), 1000));
                ps.setInt(6, e.getStatusCode());
                ps.setLong(7, e.getResponseBytes());
                ps.setString(8, StringUtil.truncate(e.getUserAgent(), 500));
                ps.setString(9, StringUtil.truncate(
                        StringUtil.defaultIfBlank(e.getAttackType(), "UNKNOWN").toUpperCase(Locale.ROOT), 40));
                ps.setString(10, StringUtil.truncate(e.getMatchedRule(), 120));
                ps.setString(11, StringUtil.nonNull(e.getRawLine()));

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

    public List<LogEvent> findByCaseId(long caseId, EventFilter filter) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT ")
                .append(SELECT_COLUMNS)
                .append(" FROM log_events WHERE case_id = ?");
        List<Object> params = new ArrayList<>();
        params.add(caseId);

        appendFilterClauses(sql, params, filter);

        int page = (filter != null && filter.getPage() > 0) ? filter.getPage() : 1;
        int pageSize = (filter != null && filter.getPageSize() > 0)
                ? Math.min(filter.getPageSize(), MAX_PAGE_SIZE)
                : DEFAULT_PAGE_SIZE;
        long offset = (long) (page - 1) * pageSize;

        sql.append(" ORDER BY event_time DESC, event_id DESC LIMIT ? OFFSET ?");
        params.add(pageSize);
        params.add(offset);

        return JdbcHelper.queryList(sql.toString(), params, LogEventDao::mapRow);
    }

    public int countByCaseId(long caseId, EventFilter filter) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT COUNT(*) FROM log_events WHERE case_id = ?");
        List<Object> params = new ArrayList<>();
        params.add(caseId);

        appendFilterClauses(sql, params, filter);

        return JdbcHelper.queryOne(sql.toString(), params, rs -> rs.getInt(1)).orElse(0);
    }

    public Map<Integer, Long> countHourlyByCaseId(long caseId) throws SQLException {
        String sql = "SELECT HOUR(event_time) AS hr, COUNT(*) AS cnt "
                + "FROM log_events "
                + "WHERE case_id = ? AND event_time IS NOT NULL "
                + "GROUP BY HOUR(event_time) "
                + "ORDER BY hr ASC";

        try (Connection conn = DataSourceProvider.getDataSource().getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, caseId);
            return JdbcHelper.readHourlyCounts(ps);
        }
    }

    private static void appendFilterClauses(StringBuilder sql, List<Object> params, EventFilter filter) {
        if (filter == null) {
            return;
        }
        if (!StringUtil.isBlank(filter.getKeyword())) {
            String like = JdbcHelper.likePattern(filter.getKeyword());
            sql.append(" AND (ip_address LIKE ?").append(JdbcHelper.LIKE_ESCAPE)
                    .append(" OR request_uri LIKE ?").append(JdbcHelper.LIKE_ESCAPE)
                    .append(" OR user_agent LIKE ?").append(JdbcHelper.LIKE_ESCAPE)
                    .append(" OR matched_rule LIKE ?").append(JdbcHelper.LIKE_ESCAPE)
                    .append(" OR raw_line LIKE ?").append(JdbcHelper.LIKE_ESCAPE)
                    .append(")");
            params.add(like);
            params.add(like);
            params.add(like);
            params.add(like);
            params.add(like);
        }
        if (JdbcHelper.isActiveFilter(filter.getAttackType())) {
            sql.append(" AND attack_type = ?");
            params.add(filter.getAttackType().trim().toUpperCase(Locale.ROOT));
        }
        if (!StringUtil.isBlank(filter.getIpAddress())) {
            sql.append(" AND ip_address = ?");
            params.add(filter.getIpAddress().trim());
        }
    }

    private static LogEvent mapRow(ResultSet rs) throws SQLException {
        LogEvent e = new LogEvent();
        e.setEventId(rs.getLong("event_id"));
        e.setCaseId(rs.getLong("case_id"));
        e.setIpAddress(rs.getString("ip_address"));
        e.setEventTime(JdbcHelper.toLocalDateTime(rs, "event_time"));
        e.setHttpMethod(rs.getString("http_method"));
        e.setRequestUri(rs.getString("request_uri"));
        e.setStatusCode(rs.getInt("status_code"));
        e.setResponseBytes(rs.getLong("response_bytes"));
        e.setUserAgent(rs.getString("user_agent"));
        e.setAttackType(rs.getString("attack_type"));
        e.setMatchedRule(rs.getString("matched_rule"));
        e.setRawLine(rs.getString("raw_line"));
        return e;
    }
}
