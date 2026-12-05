package com.logtrace.dao;

import com.logtrace.config.DataSourceProvider;
import com.logtrace.util.StringUtil;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

public final class JdbcHelper {

    static final int BATCH_SIZE = 500;
    static final String LIKE_ESCAPE = " ESCAPE '\\\\'";

    @FunctionalInterface
    interface RowMapper<T> {
        T map(ResultSet rs) throws SQLException;
    }

    private JdbcHelper() {
    }

    static <T> List<T> queryList(Connection conn, String sql, List<Object> params, RowMapper<T> mapper)
            throws SQLException {
        List<T> results = new ArrayList<>();
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            bindParams(ps, params);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    results.add(mapper.map(rs));
                }
            }
        }
        return results;
    }

    static <T> Optional<T> queryOne(Connection conn, String sql, List<Object> params, RowMapper<T> mapper)
            throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            bindParams(ps, params);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? Optional.of(mapper.map(rs)) : Optional.empty();
            }
        }
    }

    static int queryInt(Connection conn, String sql, List<Object> params) throws SQLException {
        return queryOne(conn, sql, params, rs -> rs.getInt(1)).orElse(0);
    }

    static int executeUpdate(String sql, List<Object> params) throws SQLException {
        try (Connection conn = DataSourceProvider.getDataSource().getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            bindParams(ps, params);
            return ps.executeUpdate();
        }
    }

    static void bindParams(PreparedStatement ps, List<Object> params) throws SQLException {
        for (int i = 0; i < params.size(); i++) {
            Object value = params.get(i);
            int idx = i + 1;
            if (value == null) {
                ps.setObject(idx, null);
            } else if (value instanceof String s) {
                ps.setString(idx, s);
            } else if (value instanceof Long l) {
                ps.setLong(idx, l);
            } else if (value instanceof Integer n) {
                ps.setInt(idx, n);
            } else if (value instanceof Boolean b) {
                ps.setBoolean(idx, b);
            } else if (value instanceof LocalDateTime dt) {
                ps.setObject(idx, dt);
            } else {
                ps.setObject(idx, value);
            }
        }
    }

    static LocalDateTime toLocalDateTime(ResultSet rs, String column) throws SQLException {
        return rs.getObject(column, LocalDateTime.class);
    }

    static void setTimestamp(PreparedStatement ps, int index, LocalDateTime value) throws SQLException {
        if (value != null) {
            ps.setObject(index, value);
        } else {
            ps.setNull(index, Types.TIMESTAMP);
        }
    }

    public static Map<Integer, Long> emptyHourlyCounts() {
        Map<Integer, Long> hourly = new LinkedHashMap<>(24);
        for (int h = 0; h < 24; h++) {
            hourly.put(h, 0L);
        }
        return hourly;
    }

    static Map<Integer, Long> readHourlyCounts(PreparedStatement ps) throws SQLException {
        Map<Integer, Long> hourly = emptyHourlyCounts();
        try (ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                int hour = rs.getInt("hr");
                if (hour >= 0 && hour <= 23) {
                    hourly.put(hour, rs.getLong("cnt"));
                }
            }
        }
        return hourly;
    }

    static void appendKeywordFilter(StringBuilder sql, List<Object> params, String keyword, String... columns) {
        if (StringUtil.isBlank(keyword) || columns == null || columns.length == 0) {
            return;
        }
        String like = likePattern(keyword);
        sql.append(" AND (");
        for (int i = 0; i < columns.length; i++) {
            if (i > 0) {
                sql.append(" OR ");
            }
            sql.append(columns[i]).append(" LIKE ?").append(LIKE_ESCAPE);
            params.add(like);
        }
        sql.append(')');
    }

    static void appendUpperEqualsFilter(StringBuilder sql, List<Object> params, String column, String value) {
        if (!StringUtil.isBlank(value)) {
            sql.append(" AND ").append(column).append(" = ?");
            params.add(value.trim().toUpperCase(Locale.ROOT));
        }
    }

    static void appendLimitOffset(StringBuilder sql, List<Object> params,
                                  int page, int pageSize, int defaultSize, int maxSize) {
        int safePage = Math.max(1, page);
        int safeSize = pageSize > 0 ? Math.min(pageSize, maxSize) : defaultSize;
        long offset = (long) (safePage - 1) * safeSize;
        sql.append(" LIMIT ? OFFSET ?");
        params.add(safeSize);
        params.add(offset);
    }

    public static String likePattern(String keyword) {
        if (keyword == null) {
            return "%%";
        }
        String escaped = keyword.trim()
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_");
        return "%" + escaped + "%";
    }
}
