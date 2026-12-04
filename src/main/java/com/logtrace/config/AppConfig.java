package com.logtrace.config;

import com.logtrace.util.StringUtil;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Loads configuration once at startup from {@code config.example.properties}, optional external
 * {@code config.properties} (excluded from WAR packaging), and environment variable overrides.
 */
public final class AppConfig {

    private static final Logger LOG = LoggerFactory.getLogger(AppConfig.class);

    private static final String DEFAULT_DB_URL =
            "jdbc:mysql://127.0.0.1:3316/logtrace?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=Asia/Seoul&characterEncoding=UTF-8";
    private static final String DEFAULT_DB_USER = "logtrace";
    private static final String DEFAULT_DB_PASSWORD = "";
    private static final int DEFAULT_API_TIMEOUT_SECONDS = 4;
    private static final int DEFAULT_CACHE_TTL_HOURS = 24;
    private static final int DEFAULT_ENRICHMENT_MAX_IPS = 25;

    private static final String DB_URL;
    private static final String DB_USER;
    private static final String DB_PASSWORD;
    private static final String KISA_WHOIS_API_KEY;
    private static final String ABUSEIPDB_API_KEY;
    private static final int API_TIMEOUT_SECONDS;
    private static final int CACHE_TTL_HOURS;
    private static final int ENRICHMENT_MAX_IPS;
    private static final String ASSET_VERSION = Long.toString(System.currentTimeMillis());

    static {
        Properties props = loadProperties();
        DB_URL = resolveString(props, "db.url", DEFAULT_DB_URL, "LOGTRACE_DB_URL");
        DB_USER = resolveString(props, "db.user", DEFAULT_DB_USER, "LOGTRACE_DB_USER");
        DB_PASSWORD = resolvePassword(props);
        KISA_WHOIS_API_KEY = resolveString(
                props, "kisa.whois.api.key", "", "KISA_DATA_GO_KR_SERVICE_KEY", "KISA_WHOIS_API_KEY");
        ABUSEIPDB_API_KEY = resolveString(props, "abuseipdb.api.key", "", "ABUSEIPDB_API_KEY");
        API_TIMEOUT_SECONDS = resolveInt(
                props, "api.timeout.seconds", DEFAULT_API_TIMEOUT_SECONDS, "LOGTRACE_API_TIMEOUT_SECONDS");
        CACHE_TTL_HOURS = resolveInt(
                props, "cache.ttl.hours", DEFAULT_CACHE_TTL_HOURS, "LOGTRACE_CACHE_TTL_HOURS");
        ENRICHMENT_MAX_IPS = resolveInt(
                props, "enrichment.max.ips", DEFAULT_ENRICHMENT_MAX_IPS, "LOGTRACE_ENRICHMENT_MAX_IPS");
    }

    private AppConfig() {
    }

    private static Properties loadProperties() {
        Properties props = new Properties();
        ClassLoader cl = Thread.currentThread().getContextClassLoader();
        if (cl == null) {
            cl = AppConfig.class.getClassLoader();
        }
        loadResource(cl, "config.example.properties", props, false);

        boolean loadedLocal = false;
        for (Path candidate : buildExternalConfigCandidates()) {
            if (loadExternalFile(candidate, props)) {
                loadedLocal = true;
                break;
            }
        }
        if (!loadedLocal && loadResource(cl, "config.properties", props, true)) {
            loadedLocal = true;
        }
        if (!loadedLocal) {
            LOG.info("External config.properties not found; using config.example.properties and environment variables.");
        }
        return props;
    }

    private static List<Path> buildExternalConfigCandidates() {
        List<Path> candidates = new ArrayList<>(3);
        String explicitFile = StringUtil.firstNonBlank(
                System.getenv("LOGTRACE_CONFIG_FILE"),
                System.getProperty("logtrace.config.file")
        );
        if (explicitFile != null) {
            candidates.add(Path.of(explicitFile));
        }
        String catalinaBase = StringUtil.trimToNull(System.getProperty("catalina.base"));
        if (catalinaBase != null) {
            candidates.add(Path.of(catalinaBase, "conf", "logtrace.properties"));
        }
        candidates.add(Path.of("src", "main", "resources", "config.properties"));
        return candidates;
    }

    private static boolean loadExternalFile(Path path, Properties target) {
        if (path == null || !Files.isRegularFile(path)) {
            return false;
        }
        try (Reader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            target.load(reader);
            LOG.info("Loaded external configuration from {}", path.toAbsolutePath());
            return true;
        } catch (IOException e) {
            LOG.warn("Failed to read external configuration {}: {}", path, e.getMessage());
            return false;
        }
    }

    private static boolean loadResource(ClassLoader cl, String resourceName, Properties target, boolean logLoaded) {
        if (cl == null) {
            return false;
        }
        try (InputStream is = cl.getResourceAsStream(resourceName)) {
            if (is == null) {
                return false;
            }
            try (InputStreamReader reader = new InputStreamReader(is, StandardCharsets.UTF_8)) {
                target.load(reader);
                if (logLoaded) {
                    LOG.info("Loaded configuration from classpath:{}", resourceName);
                }
                return true;
            }
        } catch (IOException e) {
            LOG.warn("Failed to read {}: {}", resourceName, e.getMessage());
            return false;
        }
    }

    private static String resolveString(Properties props, String propKey, String defaultValue, String... envKeys) {
        if (envKeys != null) {
            for (String envKey : envKeys) {
                String envVal = System.getenv(envKey);
                if (!StringUtil.isBlank(envVal)) {
                    return envVal.trim();
                }
            }
        }
        String propVal = props.getProperty(propKey);
        if (!StringUtil.isBlank(propVal)) {
            return propVal.trim();
        }
        return defaultValue;
    }

    private static String resolvePassword(Properties props) {
        String envVal = System.getenv("LOGTRACE_DB_PASSWORD");
        if (envVal != null) {
            return envVal;
        }
        String propVal = props.getProperty("db.password");
        return propVal != null ? propVal : DEFAULT_DB_PASSWORD;
    }

    private static int resolveInt(Properties props, String propKey, int defaultValue, String... envKeys) {
        String raw = resolveString(props, propKey, null, envKeys);
        if (StringUtil.isBlank(raw)) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(raw);
        } catch (NumberFormatException e) {
            LOG.warn("Invalid integer for {}='{}'; using default {}", propKey, raw, defaultValue);
            return defaultValue;
        }
    }

    public static String getDbUrl() {
        return DB_URL;
    }

    public static String getDbUser() {
        return DB_USER;
    }

    public static String getDbPassword() {
        return DB_PASSWORD;
    }

    public static String getKisaWhoisApiKey() {
        return KISA_WHOIS_API_KEY;
    }

    public static String getAbuseIpDbApiKey() {
        return ABUSEIPDB_API_KEY;
    }

    public static int getApiTimeoutSeconds() {
        return API_TIMEOUT_SECONDS;
    }

    public static int getCacheTtlHours() {
        return CACHE_TTL_HOURS;
    }

    public static int getEnrichmentMaxIps() {
        return ENRICHMENT_MAX_IPS;
    }

    public static String getAssetVersion() {
        return ASSET_VERSION;
    }
}
