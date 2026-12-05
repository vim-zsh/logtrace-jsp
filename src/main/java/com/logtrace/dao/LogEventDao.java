package com.logtrace.dao;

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
            "case_id, ip_address, event_time, http_method, request_uri, "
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

    public List<LogEvent> findByCaseId(Connection conn, long caseId, EventFilter filter) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT ")
                .append(SELECT_COLUMNS)
                .append(" FROM log_events WHERE case_id = ?");
        List<Object> params = new ArrayList<>();
        params.add(caseId);

        appendFilterClauses(sql, params, filter);

        int page = filter != null ? filter.getPage() : 1;
        int pageSize = filter != null ? filter.getPageSize() : DEFAULT_PAGE_SIZE;
        sql.append(" ORDER BY event_time DESC, event_id DESC");
        JdbcHelper.appendLimitOffset(sql, params, page, pageSize, DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE);

        return JdbcHelper.queryList(conn, sql.toString(), params, LogEventDao::mapRow);
    }

    public int countByCaseId(Connection conn, long caseId, EventFilter filter) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT COUNT(*) FROM log_events WHERE case_id = ?");
        List<Object> params = new ArrayList<>();
        params.add(caseId);
        appendFilterClauses(sql, params, filter);
        return JdbcHelper.queryInt(conn, sql.toString(), params);
    }

    public Map<Integer, Long> countHourlyByCaseId(Connection conn, long caseId) throws SQLException {
        String sql = "SELECT HOUR(event_time) AS hr, COUNT(*) AS cnt "
                + "FROM log_events "
                + "WHERE case_id = ? AND event_time IS NOT NULL "
                + "GROUP BY HOUR(event_time) "
                + "ORDER BY hr ASC";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, caseId);
            return JdbcHelper.readHourlyCounts(ps);
        }
    }

    private static void appendFilterClauses(StringBuilder sql, List<Object> params, EventFilter filter) {
        if (filter == null) {
            return;
        }
        JdbcHelper.appendKeywordFilter(sql, params, filter.getKeyword(),
                "ip_address", "request_uri", "user_agent", "matched_rule", "raw_line");
        JdbcHelper.appendUpperEqualsFilter(sql, params, "attack_type", filter.getAttackType());
        if (!StringUtil.isBlank(filter.getIpAddress())) {
            sql.append(" AND ip_address = ?");
            params.add(filter.getIpAddress().trim());
        }
    }

    private static LogEvent mapRow(ResultSet rs) throws SQLException {
        LogEvent e = new LogEvent();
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
