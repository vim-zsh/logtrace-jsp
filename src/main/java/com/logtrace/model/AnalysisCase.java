package com.logtrace.model;

import com.logtrace.util.DateTimeUtil;

import java.time.LocalDateTime;

public class AnalysisCase {

    private Long caseId;
    private String title;
    private String logFormat = "AUTO";
    private String originalFilename;
    private String fileSha256;
    private int totalLines;
    private int suspiciousEventsCount;
    private int matchedRulesCount;
    private int uniqueIpsCount;
    private int highRiskIpsCount;
    private String status = "OPEN";
    private String analystMemo;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    public Long getCaseId() {
        return caseId;
    }

    public void setCaseId(Long caseId) {
        this.caseId = caseId;
    }

    public String getTitle() {
        return title;
    }

    public void setTitle(String title) {
        this.title = title;
    }

    public String getLogFormat() {
        return logFormat;
    }

    public void setLogFormat(String logFormat) {
        this.logFormat = logFormat;
    }

    public String getOriginalFilename() {
        return originalFilename;
    }

    public void setOriginalFilename(String originalFilename) {
        this.originalFilename = originalFilename;
    }

    public String getFileSha256() {
        return fileSha256;
    }

    public void setFileSha256(String fileSha256) {
        this.fileSha256 = fileSha256;
    }

    public int getTotalLines() {
        return totalLines;
    }

    public void setTotalLines(int totalLines) {
        this.totalLines = totalLines;
    }

    public int getSuspiciousEventsCount() {
        return suspiciousEventsCount;
    }

    public void setSuspiciousEventsCount(int suspiciousEventsCount) {
        this.suspiciousEventsCount = suspiciousEventsCount;
    }

    public int getMatchedRulesCount() {
        return matchedRulesCount;
    }

    public void setMatchedRulesCount(int matchedRulesCount) {
        this.matchedRulesCount = matchedRulesCount;
    }

    public int getUniqueIpsCount() {
        return uniqueIpsCount;
    }

    public void setUniqueIpsCount(int uniqueIpsCount) {
        this.uniqueIpsCount = uniqueIpsCount;
    }

    public int getHighRiskIpsCount() {
        return highRiskIpsCount;
    }

    public void setHighRiskIpsCount(int highRiskIpsCount) {
        this.highRiskIpsCount = highRiskIpsCount;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public String getAnalystMemo() {
        return analystMemo;
    }

    public void setAnalystMemo(String analystMemo) {
        this.analystMemo = analystMemo;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }

    public LocalDateTime getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(LocalDateTime updatedAt) {
        this.updatedAt = updatedAt;
    }

    public String getCreatedAtFormatted() {
        return DateTimeUtil.formatDateTime(createdAt);
    }

    public String getUpdatedAtFormatted() {
        return DateTimeUtil.formatDateTime(updatedAt);
    }
}
