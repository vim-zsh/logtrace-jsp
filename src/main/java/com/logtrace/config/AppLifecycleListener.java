package com.logtrace.config;

import com.logtrace.client.ApiClientSupport;
import com.logtrace.service.CaseAnalysisService;
import com.mysql.cj.jdbc.AbandonedConnectionCleanupThread;
import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;
import jakarta.servlet.annotation.WebListener;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Enumeration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@WebListener
public class AppLifecycleListener implements ServletContextListener {

    private static final Logger LOG = LoggerFactory.getLogger(AppLifecycleListener.class);

    @Override
    public void contextInitialized(ServletContextEvent sce) {
        DataSourceProvider.markRunning();
    }

    @Override
    public void contextDestroyed(ServletContextEvent sce) {
        CaseAnalysisService.shutdownExecutor();
        ApiClientSupport.shutdown();
        DataSourceProvider.close();

        try {
            AbandonedConnectionCleanupThread.checkedShutdown();
        } catch (Throwable t) {
            LOG.warn("Failed to shut down MySQL AbandonedConnectionCleanupThread: {}", t.getMessage());
        }

        ClassLoader webappClassLoader = AppLifecycleListener.class.getClassLoader();
        Enumeration<Driver> drivers = DriverManager.getDrivers();
        while (drivers.hasMoreElements()) {
            Driver driver = drivers.nextElement();
            if (driver.getClass().getClassLoader() == webappClassLoader) {
                try {
                    DriverManager.deregisterDriver(driver);
                    LOG.info("Deregistered JDBC driver: {}", driver.getClass().getName());
                } catch (SQLException e) {
                    LOG.warn("Failed to deregister JDBC driver {}: {}", driver.getClass().getName(), e.getMessage());
                }
            }
        }
    }
}
