package com.logtrace.client;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.logtrace.util.StringUtil;

import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

public class RdapClient {

    private static final String BASE_URL = "https://rdap.org/ip/";
    private static final Map<String, String> HEADERS = Map.of("Accept", "application/rdap+json, application/json");
    private static final int MAX_ENTITY_DEPTH = 4;

    public CompletableFuture<Optional<RdapResult>> lookupAsync(String ipAddress) {
        if (StringUtil.isBlank(ipAddress)) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
        String url = BASE_URL + StringUtil.urlEncode(ipAddress.trim());
        return ApiClientSupport.getJsonBodyAsync(url, HEADERS, "RDAP", ipAddress, false)
                .thenApply(bodyOpt -> bodyOpt.flatMap(this::parseResponse));
    }

    public Optional<RdapResult> parseResponse(String json) {
        Optional<JsonObject> objOpt = ApiClientSupport.parseJsonObject(json);
        if (objOpt.isEmpty()) {
            return Optional.empty();
        }
        JsonObject root = objOpt.get();

        String country = StringUtil.normalizeCountryCode(ApiClientSupport.optString(root, "country"));
        String startAddress = ApiClientSupport.optString(root, "startAddress");
        String endAddress = ApiClientSupport.optString(root, "endAddress");
        String networkRange = (!StringUtil.isBlank(startAddress) && !StringUtil.isBlank(endAddress))
                ? startAddress + " - " + endAddress
                : extractCidrFallback(root);

        String orgName = StringUtil.firstNonBlank(
                extractOrgFromEntities(root, 0),
                ApiClientSupport.optString(root, "name")
        );

        if (StringUtil.isBlank(country)
                && StringUtil.isBlank(orgName)
                && StringUtil.isBlank(networkRange)) {
            return Optional.empty();
        }

        return Optional.of(new RdapResult(
                country,
                StringUtil.truncate(orgName, 200),
                StringUtil.truncate(networkRange, 100)
        ));
    }

    private static String extractCidrFallback(JsonObject root) {
        JsonArray cidrs = ApiClientSupport.optArray(root, "cidr0_cidrs");
        if (cidrs != null) {
            for (JsonElement el : cidrs) {
                if (el != null && el.isJsonObject()) {
                    JsonObject c = el.getAsJsonObject();
                    String prefix = StringUtil.firstNonBlank(
                            ApiClientSupport.optString(c, "v4prefix"),
                            ApiClientSupport.optString(c, "v6prefix")
                    );
                    int len = ApiClientSupport.optInt(c, "length", -1);
                    if (prefix != null && len >= 0) {
                        return prefix + "/" + len;
                    }
                }
            }
        }
        return ApiClientSupport.optString(root, "handle");
    }

    private static String extractOrgFromEntities(JsonObject root, int depth) {
        if (depth > MAX_ENTITY_DEPTH) {
            return null;
        }
        JsonArray entities = ApiClientSupport.optArray(root, "entities");
        if (entities == null) {
            return null;
        }
        String fallback = null;
        for (JsonElement el : entities) {
            if (el == null || !el.isJsonObject()) {
                continue;
            }
            JsonObject entity = el.getAsJsonObject();
            String fn = StringUtil.firstNonBlank(
                    extractVcardField(entity, "fn"),
                    extractVcardField(entity, "org"),
                    extractOrgFromEntities(entity, depth + 1)
            );
            if (fn != null) {
                if (hasPreferredRole(entity)) {
                    return fn;
                }
                if (fallback == null) {
                    fallback = fn;
                }
            }
        }
        return fallback;
    }

    private static boolean hasPreferredRole(JsonObject entity) {
        JsonArray roles = ApiClientSupport.optArray(entity, "roles");
        if (roles == null) {
            return false;
        }
        for (JsonElement roleEl : roles) {
            if (roleEl != null && roleEl.isJsonPrimitive()) {
                String role = roleEl.getAsString().toLowerCase(Locale.ROOT);
                if ("registrant".equals(role) || "administrative".equals(role)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static String extractVcardField(JsonObject entity, String fieldName) {
        JsonArray vcardArray = ApiClientSupport.optArray(entity, "vcardArray");
        if (vcardArray == null || vcardArray.size() < 2 || !vcardArray.get(1).isJsonArray()) {
            return null;
        }
        for (JsonElement propEl : vcardArray.get(1).getAsJsonArray()) {
            if (propEl == null || !propEl.isJsonArray()) {
                continue;
            }
            JsonArray prop = propEl.getAsJsonArray();
            if (prop.size() < 4 || !prop.get(0).isJsonPrimitive()
                    || !fieldName.equalsIgnoreCase(prop.get(0).getAsString())) {
                continue;
            }
            JsonElement val = prop.get(3);
            if (val != null && val.isJsonPrimitive() && !val.getAsString().isBlank()) {
                return val.getAsString().trim();
            }
            if (val != null && val.isJsonArray()) {
                for (JsonElement item : val.getAsJsonArray()) {
                    if (item != null && item.isJsonPrimitive() && !item.getAsString().isBlank()) {
                        return item.getAsString().trim();
                    }
                }
            }
        }
        return null;
    }

    public static class RdapResult {
        private final String countryCode;
        private final String orgName;
        private final String networkRange;

        public RdapResult(String countryCode, String orgName, String networkRange) {
            this.countryCode = countryCode;
            this.orgName = orgName;
            this.networkRange = networkRange;
        }

        public String getCountryCode() {
            return countryCode;
        }

        public String getOrgName() {
            return orgName;
        }

        public String getNetworkRange() {
            return networkRange;
        }
    }
}
