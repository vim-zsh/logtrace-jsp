package com.logtrace.model;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class DashboardStats {

    private int totalCases;
    private long totalSuspiciousEvents;
    private int totalTrackedIps;
    private int highRiskFindingsCount;
    private Map<String, Long> attackTypeCounts = new LinkedHashMap<>();
    private Map<String, Long> countryCounts = new LinkedHashMap<>();
    private Map<Integer, Long> hourlyCounts = new LinkedHashMap<>();
    private List<AnalysisCase> recentCases = new ArrayList<>();

    public int getTotalCases() {
        return totalCases;
    }

    public void setTotalCases(int totalCases) {
        this.totalCases = totalCases;
    }

    public long getTotalSuspiciousEvents() {
        return totalSuspiciousEvents;
    }

    public void setTotalSuspiciousEvents(long totalSuspiciousEvents) {
        this.totalSuspiciousEvents = totalSuspiciousEvents;
    }

    public int getTotalTrackedIps() {
        return totalTrackedIps;
    }

    public void setTotalTrackedIps(int totalTrackedIps) {
        this.totalTrackedIps = totalTrackedIps;
    }

    public int getHighRiskFindingsCount() {
        return highRiskFindingsCount;
    }

    public void setHighRiskFindingsCount(int highRiskFindingsCount) {
        this.highRiskFindingsCount = highRiskFindingsCount;
    }

    public Map<String, Long> getAttackTypeCounts() {
        return attackTypeCounts;
    }

    public void setAttackTypeCounts(Map<String, Long> attackTypeCounts) {
        this.attackTypeCounts = attackTypeCounts != null ? attackTypeCounts : new LinkedHashMap<>();
    }

    public Map<String, Long> getCountryCounts() {
        return countryCounts;
    }

    public void setCountryCounts(Map<String, Long> countryCounts) {
        this.countryCounts = countryCounts != null ? countryCounts : new LinkedHashMap<>();
    }

    public Map<Integer, Long> getHourlyCounts() {
        return hourlyCounts;
    }

    public void setHourlyCounts(Map<Integer, Long> hourlyCounts) {
        this.hourlyCounts = hourlyCounts != null ? hourlyCounts : new LinkedHashMap<>();
    }

    public List<AnalysisCase> getRecentCases() {
        return recentCases;
    }

    public void setRecentCases(List<AnalysisCase> recentCases) {
        this.recentCases = recentCases != null ? recentCases : new ArrayList<>();
    }
}
