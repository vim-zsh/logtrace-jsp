package com.logtrace.client;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.logtrace.util.StringUtil;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

/**
 * Shodan InternetDB Open JSON API client (GET https://internetdb.shodan.io/{ip}).
 */
public class InternetDbClient {

    private static final String BASE_URL = "https://internetdb.shodan.io/";
    private static final Map<String, String> HEADERS = Map.of("Accept", "application/json");

    public CompletableFuture<Optional<InternetDbResult>> lookupAsync(String ipAddress) {
        if (StringUtil.isBlank(ipAddress)) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
        String url = BASE_URL + ApiClientSupport.urlEncode(ipAddress.trim());
        return ApiClientSupport.getJsonBodyAsync(url, HEADERS, "InternetDB", ipAddress, true)
                .thenApply(bodyOpt -> bodyOpt.flatMap(this::parseResponse));
    }

    public Optional<InternetDbResult> parseResponse(String json) {
        Optional<JsonObject> objOpt = ApiClientSupport.parseJsonObject(json);
        if (objOpt.isEmpty()) {
            return Optional.empty();
        }
        JsonObject root = objOpt.get();
        if (root.has("detail") && !root.has("ports") && !root.has("ip")) {
            return Optional.empty();
        }

        List<Integer> ports = new ArrayList<>();
        if (root.has("ports") && root.get("ports").isJsonArray()) {
            for (JsonElement el : root.getAsJsonArray("ports")) {
                if (el != null && el.isJsonPrimitive()) {
                    try {
                        ports.add(el.getAsInt());
                    } catch (NumberFormatException ignored) {
                        // ignore non-numeric port
                    }
                }
            }
        }
        Collections.sort(ports);

        StringBuilder portCsv = new StringBuilder();
        for (int i = 0; i < ports.size(); i++) {
            if (i > 0) {
                portCsv.append(',');
            }
            portCsv.append(ports.get(i));
        }

        int vulnsCount = (root.has("vulns") && root.get("vulns").isJsonArray())
                ? root.getAsJsonArray("vulns").size()
                : 0;

        List<String> hostnames = new ArrayList<>();
        if (root.has("hostnames") && root.get("hostnames").isJsonArray()) {
            for (JsonElement el : root.getAsJsonArray("hostnames")) {
                if (el != null && el.isJsonPrimitive()) {
                    String host = el.getAsString().trim();
                    if (!host.isEmpty()) {
                        hostnames.add(host);
                    }
                }
            }
        }

        return Optional.of(new InternetDbResult(
                StringUtil.truncate(portCsv.toString(), 255),
                vulnsCount,
                StringUtil.truncate(String.join(",", hostnames), 255),
                json
        ));
    }

    public static class InternetDbResult {
        private final String openPorts;
        private final int exposedVulnsCount;
        private final String hostnames;
        private final String rawJson;

        public InternetDbResult(String openPorts, int exposedVulnsCount, String hostnames, String rawJson) {
            this.openPorts = openPorts == null ? "" : openPorts;
            this.exposedVulnsCount = Math.max(0, exposedVulnsCount);
            this.hostnames = hostnames == null ? "" : hostnames;
            this.rawJson = rawJson;
        }

        public String getOpenPorts() {
            return openPorts;
        }

        public int getExposedVulnsCount() {
            return exposedVulnsCount;
        }

        public String getHostnames() {
            return hostnames;
        }

        public String getRawJson() {
            return rawJson;
        }
    }
}
