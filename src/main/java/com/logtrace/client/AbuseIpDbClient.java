package com.logtrace.client;

import com.google.gson.JsonObject;
import com.logtrace.util.StringUtil;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

/**
 * AbuseIPDB v2 Check Open JSON API client (optional API key).
 */
public class AbuseIpDbClient {

    private static final String BASE_URL = "https://api.abuseipdb.com/api/v2/check";

    public CompletableFuture<Optional<AbuseIpDbResult>> lookupAsync(String ipAddress, String apiKey) {
        if (StringUtil.isBlank(ipAddress) || StringUtil.isBlank(apiKey)) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
        String url = BASE_URL + "?ipAddress=" + ApiClientSupport.urlEncode(ipAddress.trim()) + "&maxAgeInDays=90";
        Map<String, String> headers = Map.of("Key", apiKey.trim(), "Accept", "application/json");
        return ApiClientSupport.getJsonBodyAsync(url, headers, "AbuseIPDB", ipAddress, false)
                .thenApply(bodyOpt -> bodyOpt.flatMap(this::parseResponse));
    }

    public Optional<AbuseIpDbResult> parseResponse(String json) {
        Optional<JsonObject> objOpt = ApiClientSupport.parseJsonObject(json);
        if (objOpt.isEmpty()) {
            return Optional.empty();
        }
        JsonObject data = ApiClientSupport.optObject(objOpt.get(), "data");
        if (data == null) {
            return Optional.empty();
        }

        int score = Math.max(0, Math.min(100, ApiClientSupport.optInt(data, "abuseConfidenceScore", 0)));
        int totalReports = Math.max(0, ApiClientSupport.optInt(data, "totalReports", 0));
        String countryCode = StringUtil.normalizeCountryCode(ApiClientSupport.optString(data, "countryCode"));
        String isp = StringUtil.truncate(ApiClientSupport.optString(data, "isp"), 200);
        String usageType = StringUtil.truncate(ApiClientSupport.optString(data, "usageType"), 100);

        return Optional.of(new AbuseIpDbResult(score, totalReports, countryCode, isp, usageType));
    }

    public static class AbuseIpDbResult {
        private final int abuseConfidenceScore;
        private final int totalReports;
        private final String countryCode;
        private final String isp;
        private final String usageType;

        public AbuseIpDbResult(int abuseConfidenceScore,
                               int totalReports,
                               String countryCode,
                               String isp,
                               String usageType) {
            this.abuseConfidenceScore = abuseConfidenceScore;
            this.totalReports = totalReports;
            this.countryCode = countryCode;
            this.isp = isp;
            this.usageType = usageType;
        }

        public int getAbuseConfidenceScore() {
            return abuseConfidenceScore;
        }

        public int getTotalReports() {
            return totalReports;
        }

        public String getCountryCode() {
            return countryCode;
        }

        public String getIsp() {
            return isp;
        }

        public String getUsageType() {
            return usageType;
        }
    }
}
