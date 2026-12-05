package com.logtrace.client;

import com.google.gson.JsonObject;
import com.logtrace.util.StringUtil;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.regex.Pattern;

public class KisaWhoisClient {

    public static final String BASE_URL = "https://apis.data.go.kr/B551505/whois/ip_address";
    private static final Map<String, String> HEADERS = Map.of("Accept", "application/json");
    private static final Pattern PERCENT_ENCODED_PATTERN = Pattern.compile("%[0-9a-fA-F]{2}");
    private static final String[] LANG_KEYS = {"korean", "english"};
    private static final String[] BLOCK_KEYS = {"PI", "ISP", "user"};
    private static final String[] IP_FAMILY_KEYS = {"ipv4", "ipv6"};

    public CompletableFuture<Optional<KisaWhoisResult>> lookupAsync(String ipAddress, String serviceKey) {
        if (StringUtil.isBlank(ipAddress) || StringUtil.isBlank(serviceKey)) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
        String url = buildUrl(ipAddress, serviceKey);
        return ApiClientSupport.getJsonBodyAsync(url, HEADERS, "KISA WHOIS", ipAddress, false)
                .thenApply(bodyOpt -> bodyOpt.flatMap(this::parseResponse));
    }

    public static String buildUrl(String ipAddress, String serviceKey) {
        String trimmedKey = StringUtil.trimToEmpty(serviceKey);
        String encodedKey = PERCENT_ENCODED_PATTERN.matcher(trimmedKey).find()
                ? trimmedKey
                : StringUtil.urlEncode(trimmedKey);
        return BASE_URL
                + "?serviceKey=" + encodedKey
                + "&query=" + StringUtil.urlEncode(StringUtil.trimToEmpty(ipAddress))
                + "&answer=json";
    }

    public Optional<KisaWhoisResult> parseResponse(String json) {
        Optional<JsonObject> objOpt = ApiClientSupport.parseJsonObject(json);
        if (objOpt.isEmpty()) {
            return Optional.empty();
        }
        JsonObject root = objOpt.get();
        JsonObject whois = unwrapWhoisObject(root);
        if (whois == null || (whois.get("error") != null && whois.get("countryCode") == null)) {
            return Optional.empty();
        }

        String countryCode = StringUtil.normalizeCountryCode(ApiClientSupport.optString(whois, "countryCode"));
        String orgName = null;
        String networkRange = null;

        JsonObject directNetinfo = ApiClientSupport.optObject(whois, "netinfo");
        if (directNetinfo != null) {
            orgName = StringUtil.firstNonBlank(
                    orgName,
                    ApiClientSupport.optString(directNetinfo, "orgName"),
                    ApiClientSupport.optString(directNetinfo, "servName")
            );
            networkRange = StringUtil.firstNonBlank(networkRange, extractRange(directNetinfo));
        }

        outer:
        for (String lang : LANG_KEYS) {
            if (orgName != null && networkRange != null) {
                break;
            }
            JsonObject langObj = ApiClientSupport.optObject(whois, lang);
            if (langObj == null) {
                continue;
            }
            for (String block : BLOCK_KEYS) {
                JsonObject blockObj = ApiClientSupport.optObject(langObj, block);
                JsonObject netinfo = ApiClientSupport.optObject(blockObj, "netinfo");
                if (netinfo == null && blockObj != null && blockObj.get("orgName") != null) {
                    netinfo = blockObj;
                }
                if (netinfo != null) {
                    orgName = StringUtil.firstNonBlank(
                            orgName,
                            ApiClientSupport.optString(netinfo, "orgName"),
                            ApiClientSupport.optString(netinfo, "servName")
                    );
                    networkRange = StringUtil.firstNonBlank(networkRange, extractRange(netinfo));
                    if (orgName != null && networkRange != null) {
                        break outer;
                    }
                }
            }
        }

        if (StringUtil.isBlank(countryCode)
                && StringUtil.isBlank(orgName)
                && StringUtil.isBlank(networkRange)) {
            return Optional.empty();
        }

        return Optional.of(new KisaWhoisResult(
                countryCode,
                StringUtil.truncate(orgName, 200),
                StringUtil.truncate(networkRange, 100),
                json,
                root
        ));
    }

    private static JsonObject unwrapWhoisObject(JsonObject root) {
        JsonObject directWhois = ApiClientSupport.optObject(root, "whois");
        if (directWhois != null) {
            return directWhois;
        }
        JsonObject response = ApiClientSupport.optObject(root, "response");
        if (response == null) {
            return root.get("countryCode") != null ? root : null;
        }
        JsonObject responseWhois = ApiClientSupport.optObject(response, "whois");
        if (responseWhois != null) {
            return responseWhois;
        }
        JsonObject result = ApiClientSupport.optObject(response, "result");
        if (result != null) {
            JsonObject resultWhois = ApiClientSupport.optObject(result, "whois");
            if (resultWhois != null) {
                return resultWhois;
            }
            String resultCode = StringUtil.firstNonBlank(
                    ApiClientSupport.optString(result, "result_code"),
                    ApiClientSupport.optString(result, "resultCode")
            );
            if (resultCode != null && !resultCode.startsWith("100") && !"00".equals(resultCode)
                    && response.get("countryCode") == null && result.get("countryCode") == null) {
                return null;
            }
            if (result.get("countryCode") != null || result.get("korean") != null || result.get("netinfo") != null) {
                return result;
            }
        }
        JsonObject body = ApiClientSupport.optObject(response, "body");
        if (body != null) {
            JsonObject bodyWhois = ApiClientSupport.optObject(body, "whois");
            if (bodyWhois != null) {
                return bodyWhois;
            }
            if (body.get("countryCode") != null || body.get("korean") != null || body.get("netinfo") != null) {
                return body;
            }
        }
        return response.get("countryCode") != null ? response : null;
    }

    private static String extractRange(JsonObject netinfo) {
        for (String family : IP_FAMILY_KEYS) {
            JsonObject familyBlock = ApiClientSupport.optObject(netinfo, family);
            if (familyBlock != null) {
                String start = ApiClientSupport.optString(familyBlock, "startAddress");
                String end = ApiClientSupport.optString(familyBlock, "endAddress");
                if (!StringUtil.isBlank(start) && !StringUtil.isBlank(end)) {
                    return start + " - " + end;
                }
                String range = ApiClientSupport.optString(familyBlock, "range");
                if (!StringUtil.isBlank(range)) {
                    return range;
                }
            }
        }
        String start = ApiClientSupport.optString(netinfo, "startAddress");
        String end = ApiClientSupport.optString(netinfo, "endAddress");
        if (!StringUtil.isBlank(start) && !StringUtil.isBlank(end)) {
            return start + " - " + end;
        }
        return ApiClientSupport.optString(netinfo, "range");
    }

    public static class KisaWhoisResult {
        private final String countryCode;
        private final String orgName;
        private final String networkRange;
        private final String rawJson;
        private final JsonObject parsedJson;

        public KisaWhoisResult(String countryCode, String orgName, String networkRange, String rawJson) {
            this(countryCode, orgName, networkRange, rawJson, null);
        }

        public KisaWhoisResult(String countryCode,
                               String orgName,
                               String networkRange,
                               String rawJson,
                               JsonObject parsedJson) {
            this.countryCode = countryCode;
            this.orgName = orgName;
            this.networkRange = networkRange;
            this.rawJson = rawJson;
            this.parsedJson = parsedJson;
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

        public String getRawJson() {
            return rawJson;
        }

        public JsonObject getParsedJson() {
            return parsedJson;
        }
    }
}
