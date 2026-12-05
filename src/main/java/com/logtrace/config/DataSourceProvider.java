package com.logtrace.config;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import javax.sql.DataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public final class DataSourceProvider {

    private static final Logger LOG = LoggerFactory.getLogger(DataSourceProvider.class);
    private static volatile HikariDataSource dataSource;
    private static volatile boolean shuttingDown = false;

    private DataSourceProvider() {
    }

    public static DataSource getDataSource() {
        if (shuttingDown) {
            throw new IllegalStateException("애플리케이션이 종료 중이므로 데이터베이스 연결 풀을 사용할 수 없습니다.");
        }
        HikariDataSource ds = dataSource;
        if (ds == null || ds.isClosed()) {
            synchronized (DataSourceProvider.class) {
                if (shuttingDown) {
                    throw new IllegalStateException("애플리케이션이 종료 중이므로 데이터베이스 연결 풀을 사용할 수 없습니다.");
                }
                ds = dataSource;
                if (ds == null || ds.isClosed()) {
                    ds = createDataSource();
                    dataSource = ds;
                }
            }
        }
        return ds;
    }

    public static void markRunning() {
        synchronized (DataSourceProvider.class) {
            shuttingDown = false;
        }
    }

    private static HikariDataSource createDataSource() {
        String jdbcUrl = AppConfig.getDbUrl();
        HikariConfig config = new HikariConfig();
        config.setDriverClassName("com.mysql.cj.jdbc.Driver");
        config.setJdbcUrl(jdbcUrl);
        config.setUsername(AppConfig.getDbUser());
        config.setPassword(AppConfig.getDbPassword());
        config.setPoolName("LogTraceHikariPool");
        config.setMaximumPoolSize(8);
        config.setMinimumIdle(2);
        config.setConnectionTimeout(5000);
        config.setIdleTimeout(180000);
        config.setMaxLifetime(600000);
        config.setKeepaliveTime(60000);
        config.addDataSourceProperty("cachePrepStmts", "true");
        config.addDataSourceProperty("prepStmtCacheSize", "250");
        config.addDataSourceProperty("prepStmtCacheSqlLimit", "2048");
        config.addDataSourceProperty("useServerPrepStmts", "true");
        config.addDataSourceProperty("rewriteBatchedStatements", "true");
        config.addDataSourceProperty("useLocalSessionState", "true");
        config.addDataSourceProperty("useLocalTransactionState", "true");
        config.addDataSourceProperty("elideSetAutoCommits", "true");
        config.addDataSourceProperty("cacheResultSetMetadata", "true");
        config.addDataSourceProperty("cacheServerConfiguration", "true");
        config.addDataSourceProperty("maintainTimeStats", "false");
        LOG.info("Initializing HikariCP pool for {}", jdbcUrl);
        try {
            return new HikariDataSource(config);
        } catch (RuntimeException e) {
            throw new IllegalStateException(
                    "MySQL 데이터베이스(" + jdbcUrl + ")에 연결할 수 없습니다. "
                            + "./scripts/start-local-mysql.sh 로 포트 3316 독립 MySQL이 실행 중인지 확인해 주세요.",
                    e);
        }
    }

    public static void close() {
        synchronized (DataSourceProvider.class) {
            shuttingDown = true;
            if (dataSource != null && !dataSource.isClosed()) {
                LOG.info("Closing HikariCP pool.");
                dataSource.close();
            }
            dataSource = null;
        }
    }
}
