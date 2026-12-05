package com.logtrace.model;

import com.logtrace.util.DateTimeUtil;
import com.logtrace.util.StringUtil;

import java.time.LocalDateTime;

public class IpIntel {

    private String ipAddress;
    private boolean privateIp;
    private String countryCode;
    private String orgName;
    private String networkRange;
    private int abuseConfidenceScore;
    private int totalReports;
    private String usageType;
    private String openPorts;
    private int exposedVulnsCount;
    private String hostnames;
    private String sourceApis = "";
    private String rawJson;
    private LocalDateTime fetchedAt;

    public String getIpAddress() {
        return ipAddress;
    }

    public void setIpAddress(String ipAddress) {
        this.ipAddress = ipAddress;
    }

    public boolean isPrivateIp() {
        return privateIp;
    }

    public void setPrivateIp(boolean privateIp) {
        this.privateIp = privateIp;
    }

    public String getCountryCode() {
        return countryCode;
    }

    public void setCountryCode(String countryCode) {
        this.countryCode = countryCode;
    }

    public String getOrgName() {
        return orgName;
    }

    public void setOrgName(String orgName) {
        this.orgName = orgName;
    }

    public String getNetworkRange() {
        return networkRange;
    }

    public void setNetworkRange(String networkRange) {
        this.networkRange = networkRange;
    }

    public int getAbuseConfidenceScore() {
        return abuseConfidenceScore;
    }

    public void setAbuseConfidenceScore(int abuseConfidenceScore) {
        this.abuseConfidenceScore = abuseConfidenceScore;
    }

    public int getTotalReports() {
        return totalReports;
    }

    public void setTotalReports(int totalReports) {
        this.totalReports = totalReports;
    }

    public String getUsageType() {
        return usageType;
    }

    public void setUsageType(String usageType) {
        this.usageType = usageType;
    }

    public String getOpenPorts() {
        return openPorts;
    }

    public void setOpenPorts(String openPorts) {
        this.openPorts = openPorts;
    }

    public int getExposedVulnsCount() {
        return exposedVulnsCount;
    }

    public void setExposedVulnsCount(int exposedVulnsCount) {
        this.exposedVulnsCount = exposedVulnsCount;
    }

    public String getHostnames() {
        return hostnames;
    }

    public void setHostnames(String hostnames) {
        this.hostnames = hostnames;
    }

    public String getSourceApis() {
        return sourceApis;
    }

    public void setSourceApis(String sourceApis) {
        this.sourceApis = sourceApis;
    }

    public String getRawJson() {
        return rawJson;
    }

    public void setRawJson(String rawJson) {
        this.rawJson = rawJson;
    }

    public LocalDateTime getFetchedAt() {
        return fetchedAt;
    }

    public void setFetchedAt(LocalDateTime fetchedAt) {
        this.fetchedAt = fetchedAt;
    }

    public String getFetchedAtFormatted() {
        return DateTimeUtil.formatDateTime(fetchedAt);
    }

    public boolean isAbuseChecked() {
        return isAbuseCheckedSource(sourceApis);
    }

    public boolean isInvalidIp() {
        return isInvalidIpSource(sourceApis);
    }

    public static boolean isAbuseCheckedSource(String sourceApis) {
        return StringUtil.containsCsvTokenIgnoreCase(sourceApis, "ABUSEIPDB");
    }

    public static boolean isInvalidIpSource(String sourceApis) {
        return "INVALID_IP".equalsIgnoreCase(StringUtil.trimToEmpty(sourceApis));
    }
}
