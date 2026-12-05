package com.logtrace.model;

import com.logtrace.util.StringUtil;
import java.util.Locale;

public class FindingFilter {

    private String keyword;
    private String riskLevel;
    private String countryCode;
    private String actionTag;
    private String sortBy;
    private String sortDir;

    public String getKeyword() {
        return keyword;
    }

    public void setKeyword(String keyword) {
        this.keyword = keyword;
    }

    public String getRiskLevel() {
        return riskLevel;
    }

    public void setRiskLevel(String riskLevel) {
        this.riskLevel = riskLevel;
    }

    public String getCountryCode() {
        return countryCode;
    }

    public void setCountryCode(String countryCode) {
        this.countryCode = countryCode;
    }

    public String getActionTag() {
        return actionTag;
    }

    public void setActionTag(String actionTag) {
        this.actionTag = actionTag;
    }

    public String getSortBy() {
        return sortBy;
    }

    public void setSortBy(String sortBy) {
        this.sortBy = sortBy;
    }

    public String getSortDir() {
        return sortDir;
    }

    public void setSortDir(String sortDir) {
        this.sortDir = sortDir;
    }

    public boolean hasExplicitTargetFilter() {
        return !StringUtil.isBlank(riskLevel) || !StringUtil.isBlank(actionTag);
    }

    public boolean isUnfiltered() {
        return StringUtil.isBlank(keyword)
                && StringUtil.isBlank(riskLevel)
                && StringUtil.isBlank(countryCode)
                && StringUtil.isBlank(actionTag);
    }

    public boolean matches(CaseIpFinding f) {
        if (f == null) {
            return false;
        }
        if (!StringUtil.isBlank(riskLevel)
                && !riskLevel.trim().equalsIgnoreCase(StringUtil.trimToEmpty(f.getRiskLevel()))) {
            return false;
        }
        if (!StringUtil.isBlank(countryCode)
                && !countryCode.trim().equalsIgnoreCase(StringUtil.trimToEmpty(f.getCountryCode()))) {
            return false;
        }
        if (!StringUtil.isBlank(actionTag)
                && !actionTag.trim().equalsIgnoreCase(StringUtil.trimToEmpty(f.getActionTag()))) {
            return false;
        }
        if (!StringUtil.isBlank(keyword)) {
            String kw = keyword.trim().toLowerCase(Locale.ROOT);
            return containsLower(f.getIpAddress(), kw)
                    || containsLower(f.getOrgName(), kw)
                    || containsLower(f.getMainAttackTypes(), kw)
                    || containsLower(f.getOpenPorts(), kw)
                    || containsLower(f.getAnalystNote(), kw);
        }
        return true;
    }

    private static boolean containsLower(String value, String keywordLower) {
        return value != null && value.toLowerCase(Locale.ROOT).contains(keywordLower);
    }
}
