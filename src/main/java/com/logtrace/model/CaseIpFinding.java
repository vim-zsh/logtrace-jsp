package com.logtrace.model;

import com.logtrace.util.DateTimeUtil;
import com.logtrace.util.StringUtil;

import java.time.LocalDateTime;

public class CaseIpFinding {

    private Long findingId;
    private Long caseId;
    private String ipAddress;
    private int totalRequests;
    private int suspiciousRequests;
    private int errorStatusCount;
    private String mainAttackTypes;
    private LocalDateTime firstSeenAt;
    private LocalDateTime lastSeenAt;
    private int riskScore;
    private int scoreLog;
    private int scoreAbuse;
    private int scoreInfra;
    private String riskReasonSummary;
    private String recommendedAction;
    private String riskLevel = "LOW";
    private String actionTag = "NEEDS_REVIEW";
    private String analystNote;

    private boolean privateIp;
    private String countryCode;
    private String orgName;
    private String networkRange;
    private String usageType;
    private int abuseConfidenceScore;
    private int totalReports;
    private String openPorts;
    private int exposedVulnsCount;
    private String sourceApis = "";

    public void applyIntelSnapshot(IpIntel intel) {
        if (intel == null) {
            return;
        }
        this.privateIp = intel.isPrivateIp();
        this.countryCode = intel.getCountryCode();
        this.orgName = intel.getOrgName();
        this.networkRange = intel.getNetworkRange();
        this.usageType = intel.getUsageType();
        this.abuseConfidenceScore = intel.getAbuseConfidenceScore();
        this.totalReports = intel.getTotalReports();
        this.openPorts = intel.getOpenPorts();
        this.exposedVulnsCount = intel.getExposedVulnsCount();
        this.sourceApis = StringUtil.nonNull(intel.getSourceApis());
    }

    public Long getFindingId() {
        return findingId;
    }

    public void setFindingId(Long findingId) {
        this.findingId = findingId;
    }

    public Long getCaseId() {
        return caseId;
    }

    public void setCaseId(Long caseId) {
        this.caseId = caseId;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public void setIpAddress(String ipAddress) {
        this.ipAddress = ipAddress;
    }

    public int getTotalRequests() {
        return totalRequests;
    }

    public void setTotalRequests(int totalRequests) {
        this.totalRequests = totalRequests;
    }

    public int getSuspiciousRequests() {
        return suspiciousRequests;
    }

    public void setSuspiciousRequests(int suspiciousRequests) {
        this.suspiciousRequests = suspiciousRequests;
    }

    public int getErrorStatusCount() {
        return errorStatusCount;
    }

    public void setErrorStatusCount(int errorStatusCount) {
        this.errorStatusCount = errorStatusCount;
    }

    public String getMainAttackTypes() {
        return mainAttackTypes;
    }

    public void setMainAttackTypes(String mainAttackTypes) {
        this.mainAttackTypes = mainAttackTypes;
    }

    public LocalDateTime getFirstSeenAt() {
        return firstSeenAt;
    }

    public void setFirstSeenAt(LocalDateTime firstSeenAt) {
        this.firstSeenAt = firstSeenAt;
    }

    public LocalDateTime getLastSeenAt() {
        return lastSeenAt;
    }

    public void setLastSeenAt(LocalDateTime lastSeenAt) {
        this.lastSeenAt = lastSeenAt;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public void setRiskScore(int riskScore) {
        this.riskScore = riskScore;
    }

    public int getScoreLog() {
        return scoreLog;
    }

    public void setScoreLog(int scoreLog) {
        this.scoreLog = scoreLog;
    }

    public int getScoreAbuse() {
        return scoreAbuse;
    }

    public void setScoreAbuse(int scoreAbuse) {
        this.scoreAbuse = scoreAbuse;
    }

    public int getScoreInfra() {
        return scoreInfra;
    }

    public void setScoreInfra(int scoreInfra) {
        this.scoreInfra = scoreInfra;
    }

    public String getRiskReasonSummary() {
        return riskReasonSummary;
    }

    public void setRiskReasonSummary(String riskReasonSummary) {
        this.riskReasonSummary = riskReasonSummary;
    }

    public String getRecommendedAction() {
        return recommendedAction;
    }

    public void setRecommendedAction(String recommendedAction) {
        this.recommendedAction = recommendedAction;
    }

    public String getRiskLevel() {
        return riskLevel;
    }

    public void setRiskLevel(String riskLevel) {
        this.riskLevel = riskLevel;
    }

    public String getActionTag() {
        return actionTag;
    }

    public void setActionTag(String actionTag) {
        this.actionTag = actionTag;
    }

    public String getAnalystNote() {
        return analystNote;
    }

    public void setAnalystNote(String analystNote) {
        this.analystNote = analystNote;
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

    public String getUsageType() {
        return usageType;
    }

    public void setUsageType(String usageType) {
        this.usageType = usageType;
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

    public String getSourceApis() {
        return sourceApis;
    }

    public void setSourceApis(String sourceApis) {
        this.sourceApis = sourceApis;
    }

    public boolean isAbuseChecked() {
        return StringUtil.containsCsvTokenIgnoreCase(sourceApis, "ABUSEIPDB");
    }

    public boolean isInvalidIp() {
        return "INVALID_IP".equalsIgnoreCase(StringUtil.trimToEmpty(sourceApis));
    }

    public String getFirstSeenAtFormatted() {
        return DateTimeUtil.formatDateTime(firstSeenAt);
    }

    public String getLastSeenAtFormatted() {
        return DateTimeUtil.formatDateTime(lastSeenAt);
    }
}
