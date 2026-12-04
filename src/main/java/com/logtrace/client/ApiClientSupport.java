package com.logtrace.client;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import com.logtrace.config.AppConfig;
import com.logtrace.util.StringUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * Shared HTTP client, Gson instance, and safe JSON extraction helpers for external API clients.
 */
public final class ApiClientSupport {

    private static final Logger LOG = LoggerFactory.getLogger(ApiClientSupport.class);
    private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();
    private static final Pattern SECRET_PARAM_PATTERN =
            Pattern.compile("(?i)(serviceKey|apiKey|key|token)=[^&\\s]+");

    private static volatile HttpClient sharedHttpClient;

    private ApiClientSupport() {
    }

    public static Gson gson() {
        return GSON;
    }

    public static HttpClient sharedHttpClient() {
        HttpClient client = sharedHttpClient;
        if (client == null) {
            synchronized (ApiClientSupport.class) {
                client = sharedHttpClient;
                if (client == null) {
                    int timeout = Math.max(1, AppConfig.getApiTimeoutSeconds());
                    client = HttpClient.newBuilder()
                            .connectTimeout(Duration.ofSeconds(timeout))
                            .followRedirects(HttpClient.Redirect.NORMAL)
                            .build();
                    sharedHttpClient = client;
                }
            }
        }
        return client;
    }

    public static CompletableFuture<Optional<String>> getJsonBodyAsync(String url,
                                                                       Map<String, String> headers,
                                                                       String apiName,
                                                                       String ipAddress,
                                                                       boolean quietOn404) {
        int timeout = Math.max(1, AppConfig.getApiTimeoutSeconds());
        try {
            HttpRequest request = buildGetRequest(url, headers, timeout);
            return sharedHttpClient()
                    .sendAsync(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
                    .orTimeout(timeout + 1L, TimeUnit.SECONDS)
                    .thenApply(resp -> extractBodyFromResponse(resp, apiName, ipAddress, quietOn404))
                    .exceptionally(ex -> {
                        Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                        LOG.warn("{} async lookup failed for {} ({}): {}",
                                apiName, ipAddress, sanitizeUrlForLog(url), cause.getMessage());
                        return Optional.empty();
                    });
        } catch (IllegalArgumentException e) {
            LOG.warn("{} invalid request URL for {} ({}): {}",
                    apiName, ipAddress, sanitizeUrlForLog(url), e.getMessage());
            return CompletableFuture.completedFuture(Optional.empty());
        }
    }

    private static HttpRequest buildGetRequest(String url, Map<String, String> headers, int timeoutSeconds) {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(timeoutSeconds))
                .header("User-Agent", "LogTrace/1.0")
                .GET();
        if (headers != null) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                if (entry.getKey() != null && entry.getValue() != null) {
                    builder.header(entry.getKey(), entry.getValue());
                }
            }
        }
        return builder.build();
    }

    private static Optional<String> extractBodyFromResponse(HttpResponse<String> response,
                                                            String apiName,
                                                            String ipAddress,
                                                            boolean quietOn404) {
        int status = response.statusCode();
        if (status == 200) {
            return Optional.ofNullable(response.body());
        }
        if (status == 404 && quietOn404) {
            LOG.debug("{} returned 404 for {}", apiName, ipAddress);
        } else {
            LOG.warn("{} returned HTTP {} for {}", apiName, status, ipAddress);
        }
        return Optional.empty();
    }

    public static Optional<JsonObject> parseJsonObject(String json) {
        if (StringUtil.isBlank(json)) {
            return Optional.empty();
        }
        try {
            JsonElement element = JsonParser.parseString(json);
            return (element != null && element.isJsonObject())
                    ? Optional.of(element.getAsJsonObject())
                    : Optional.empty();
        } catch (JsonSyntaxException | IllegalStateException e) {
            LOG.debug("Failed to parse JSON payload: {}", e.getMessage());
            return Optional.empty();
        }
    }

    public static String optString(JsonObject obj, String key) {
        if (obj == null || key == null || !obj.has(key)) {
            return null;
        }
        JsonElement el = obj.get(key);
        if (el == null || el.isJsonNull() || !el.isJsonPrimitive()) {
            return null;
        }
        String value = el.getAsString();
        return value != null ? value.trim() : null;
    }

    public static int optInt(JsonObject obj, String key, int defaultValue) {
        if (obj == null || key == null || !obj.has(key)) {
            return defaultValue;
        }
        JsonElement el = obj.get(key);
        if (el == null || el.isJsonNull() || !el.isJsonPrimitive()) {
            return defaultValue;
        }
        try {
            return el.getAsInt();
        } catch (NumberFormatException | UnsupportedOperationException e) {
            return defaultValue;
        }
    }

    public static JsonObject optObject(JsonObject obj, String key) {
        if (obj == null || key == null || !obj.has(key)) {
            return null;
        }
        JsonElement el = obj.get(key);
        return (el != null && el.isJsonObject()) ? el.getAsJsonObject() : null;
    }

    public static String urlEncode(String value) {
        return value == null ? "" : URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    public static String sanitizeUrlForLog(String url) {
        return url == null ? "" : SECRET_PARAM_PATTERN.matcher(url).replaceAll("$1=***");
    }
}
