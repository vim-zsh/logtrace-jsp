package com.logtrace.dao;

import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import com.logtrace.config.DataSourceProvider;
import com.logtrace.model.IpIntel;
import com.logtrace.util.DateTimeUtil;
import com.logtrace.util.StringUtil;

import java.io.StringReader;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

public class IpIntelCacheDao {

    private static final int DEFAULT_PAGE_SIZE = 50;
    private static final int MAX_PAGE_SIZE = 200;
    private static final String DEFAULT_SORT_CLAUSE = "fetched_at DESC";
    private static final Map<String, String> SORT_WHITELIST = Map.of(
            "abuse_desc", "abuse_confidence_score DESC, total_reports DESC, fetched_at DESC",
            "reports_desc", "total_reports DESC, abuse_confidence_score DESC, fetched_at DESC",
            "recent", "fetched_at DESC"
    );

    private static final String SUMMARY_COLUMNS =
            "ip_address, is_private, country_code, org_name, network_range, "
                    + "abuse_confidence_score, total_reports, usage_type, open_ports, "
                    + "exposed_vulns_count, hostnames, source_apis, fetched_at";

    private static final String DETAIL_COLUMNS = SUMMARY_COLUMNS + ", raw_json";

    private static final String UPSERT_SQL =
            "INSERT INTO ip_intel_cache ("
                    + "ip_address, is_private, country_code, org_name, network_range, "
                    + "abuse_confidence_score, total_reports, usage_type, open_ports, "
                    + "exposed_vulns_count, hostnames, source_apis, raw_json, fetched_at"
                    + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) AS new_row "
                    + "ON DUPLICATE KEY UPDATE "
                    + "is_private = new_row.is_private, "
                    + "country_code = new_row.country_code, "
                    + "org_name = new_row.org_name, "
                    + "network_range = new_row.network_range, "
                    + "abuse_confidence_score = new_row.abuse_confidence_score, "
                    + "total_reports = new_row.total_reports, "
                    + "usage_type = new_row.usage_type, "
                    + "open_ports = new_row.open_ports, "
                    + "exposed_vulns_count = new_row.exposed_vulns_count, "
                    + "hostnames = new_row.hostnames, "
                    + "source_apis = new_row.source_apis, "
                    + "raw_json = new_row.raw_json, "
                    + "fetched_at = new_row.fetched_at";

    public static String resolveSortClause(String sortBy) {
        if (sortBy == null) {
            return DEFAULT_SORT_CLAUSE;
        }
        return SORT_WHITELIST.getOrDefault(sortBy.trim().toLowerCase(Locale.ROOT), DEFAULT_SORT_CLAUSE);
    }

    public Optional<IpIntel> findByIp(String ipAddress) throws SQLException {
        if (StringUtil.isBlank(ipAddress)) {
            return Optional.empty();
        }
        try (Connection conn = DataSourceProvider.getDataSource().getConnection()) {
            return findByIp(conn, ipAddress);
        }
    }

    public Optional<IpIntel> findByIp(Connection conn, String ipAddress) throws SQLException {
        if (StringUtil.isBlank(ipAddress)) {
            return Optional.empty();
        }
        String sql = "SELECT " + DETAIL_COLUMNS + " FROM ip_intel_cache WHERE ip_address = ?";
        return JdbcHelper.queryOne(conn, sql, List.of(ipAddress.trim()), IpIntelCacheDao::mapDetailRow);
    }

    public Map<String, IpIntel> findByIps(Collection<String> ipAddresses) throws SQLException {
        if (ipAddresses == null || ipAddresses.isEmpty()) {
            return Collections.emptyMap();
        }
        List<String> validIps = new ArrayList<>(ipAddresses.size());
        for (String ip : ipAddresses) {
            String trimmed = StringUtil.trimToNull(ip);
            if (trimmed != null) {
                validIps.add(trimmed);
            }
        }
        if (validIps.isEmpty()) {
            return Collections.emptyMap();
        }

        Map<String, IpIntel> found = new LinkedHashMap<>(validIps.size());
        try (Connection conn = DataSourceProvider.getDataSource().getConnection()) {
            for (int start = 0; start < validIps.size(); start += JdbcHelper.BATCH_SIZE) {
                int end = Math.min(validIps.size(), start + JdbcHelper.BATCH_SIZE);
                List<String> chunk = validIps.subList(start, end);
                StringBuilder sql = new StringBuilder("SELECT ")
                        .append(SUMMARY_COLUMNS)
                        .append(" FROM ip_intel_cache WHERE ip_address IN (");
                for (int i = 0; i < chunk.size(); i++) {
                    if (i > 0) {
                        sql.append(',');
                    }
                    sql.append('?');
                }
                sql.append(')');

                try (PreparedStatement ps = conn.prepareStatement(sql.toString())) {
                    for (int i = 0; i < chunk.size(); i++) {
                        ps.setString(i + 1, chunk.get(i));
                    }
                    try (ResultSet rs = ps.executeQuery()) {
                        while (rs.next()) {
                            IpIntel intel = mapSummaryRow(rs);
                            found.put(intel.getIpAddress(), intel);
                        }
                    }
                }
            }
        }
        return found;
    }

    public void upsert(IpIntel intel) throws SQLException {
        if (intel == null || intel.isInvalidIp()) {
            return;
        }
        try (Connection conn = DataSourceProvider.getDataSource().getConnection()) {
            upsert(conn, intel);
        }
    }

    public void upsert(Connection conn, IpIntel intel) throws SQLException {
        if (intel == null || intel.isInvalidIp()) {
            return;
        }
        upsertBatch(conn, List.of(intel));
    }

    public void upsertBatch(Connection conn, List<IpIntel> items) throws SQLException {
        if (items == null || items.isEmpty()) {
            return;
        }
        try (PreparedStatement ps = conn.prepareStatement(UPSERT_SQL)) {
            int count = 0;
            for (IpIntel intel : items) {
                if (intel == null || intel.isInvalidIp()) {
                    continue;
                }
                bindUpsertParams(ps, intel);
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

    private static void bindUpsertParams(PreparedStatement ps, IpIntel intel) throws SQLException {
        String ip = StringUtil.truncate(StringUtil.trimToEmpty(intel.getIpAddress()), 45);
        String countryCode = StringUtil.normalizeCountryCode(intel.getCountryCode());
        String sourceApis = StringUtil.truncate(StringUtil.trimToEmpty(intel.getSourceApis()), 100);
        String validJson = normalizeJsonOrNull(intel.getRawJson());
        LocalDateTime fetchedAt = intel.getFetchedAt() != null ? intel.getFetchedAt() : DateTimeUtil.now();

        ps.setString(1, ip);
        ps.setBoolean(2, intel.isPrivateIp());
        if (countryCode != null) {
            ps.setString(3, countryCode);
        } else {
            ps.setNull(3, Types.CHAR);
        }
        ps.setString(4, StringUtil.truncate(intel.getOrgName(), 200));
        ps.setString(5, StringUtil.truncate(intel.getNetworkRange(), 100));
        ps.setInt(6, intel.getAbuseConfidenceScore());
        ps.setInt(7, intel.getTotalReports());
        ps.setString(8, StringUtil.truncate(intel.getUsageType(), 100));
        ps.setString(9, StringUtil.truncate(intel.getOpenPorts(), 255));
        ps.setInt(10, intel.getExposedVulnsCount());
        ps.setString(11, StringUtil.truncate(intel.getHostnames(), 255));
        ps.setString(12, sourceApis);
        if (validJson != null) {
            ps.setString(13, validJson);
        } else {
            ps.setNull(13, Types.VARCHAR);
        }
        JdbcHelper.setTimestamp(ps, 14, fetchedAt);
    }

    public List<IpIntel> findAll(Connection conn, String keyword, String countryCode, String sortBy,
                                 int page, int pageSize) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT ")
                .append(SUMMARY_COLUMNS)
                .append(" FROM ip_intel_cache WHERE 1=1");
        List<Object> params = new ArrayList<>();
        appendFilterClauses(sql, params, keyword, countryCode);

        sql.append(" ORDER BY ").append(resolveSortClause(sortBy)).append(", ip_address DESC");
        JdbcHelper.appendLimitOffset(sql, params, page, pageSize, DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE);
        return JdbcHelper.queryList(conn, sql.toString(), params, IpIntelCacheDao::mapSummaryRow);
    }

    public int countAll(Connection conn, String keyword, String countryCode) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT COUNT(*) FROM ip_intel_cache WHERE 1=1");
        List<Object> params = new ArrayList<>();
        appendFilterClauses(sql, params, keyword, countryCode);
        return JdbcHelper.queryInt(conn, sql.toString(), params);
    }

    public int pruneExpired(int ttlHours) throws SQLException {
        LocalDateTime cutoff = DateTimeUtil.now().minusHours(Math.max(1, ttlHours));
        return JdbcHelper.executeUpdate("DELETE FROM ip_intel_cache WHERE fetched_at < ?", List.of(cutoff));
    }

    private static void appendFilterClauses(StringBuilder sql, List<Object> params,
                                            String keyword, String countryCode) {
        JdbcHelper.appendKeywordFilter(sql, params, keyword,
                "ip_address", "org_name", "hostnames", "usage_type");
        JdbcHelper.appendUpperEqualsFilter(sql, params, "country_code", countryCode);
    }

    private static IpIntel mapSummaryRow(ResultSet rs) throws SQLException {
        IpIntel intel = new IpIntel();
        intel.setIpAddress(rs.getString("ip_address"));
        intel.setPrivateIp(rs.getBoolean("is_private"));
        intel.setCountryCode(rs.getString("country_code"));
        intel.setOrgName(rs.getString("org_name"));
        intel.setNetworkRange(rs.getString("network_range"));
        intel.setAbuseConfidenceScore(rs.getInt("abuse_confidence_score"));
        intel.setTotalReports(rs.getInt("total_reports"));
        intel.setUsageType(rs.getString("usage_type"));
        intel.setOpenPorts(rs.getString("open_ports"));
        intel.setExposedVulnsCount(rs.getInt("exposed_vulns_count"));
        intel.setHostnames(rs.getString("hostnames"));
        intel.setSourceApis(rs.getString("source_apis"));
        intel.setFetchedAt(JdbcHelper.toLocalDateTime(rs, "fetched_at"));
        return intel;
    }

    private static IpIntel mapDetailRow(ResultSet rs) throws SQLException {
        IpIntel intel = mapSummaryRow(rs);
        intel.setRawJson(rs.getString("raw_json"));
        return intel;
    }

    private static String normalizeJsonOrNull(String rawJson) {
        if (StringUtil.isBlank(rawJson)) {
            return null;
        }
        String trimmed = rawJson.trim();
        try (JsonReader reader = new JsonReader(new StringReader(trimmed))) {
            reader.setStrictness(Strictness.STRICT);
            JsonToken first = reader.peek();
            if (first != JsonToken.BEGIN_OBJECT && first != JsonToken.BEGIN_ARRAY) {
                return null;
            }
            reader.skipValue();
            return reader.peek() == JsonToken.END_DOCUMENT ? trimmed : null;
        } catch (Exception e) {
            return null;
        }
    }
}
