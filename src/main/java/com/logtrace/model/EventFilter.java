package com.logtrace.model;

import com.logtrace.util.StringUtil;

public class EventFilter {

    private String keyword;
    private String attackType;
    private String ipAddress;
    private int page = 1;
    private int pageSize = 25;

    public String getKeyword() {
        return keyword;
    }

    public void setKeyword(String keyword) {
        this.keyword = keyword;
    }

    public String getAttackType() {
        return attackType;
    }

    public void setAttackType(String attackType) {
        this.attackType = attackType;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public void setIpAddress(String ipAddress) {
        this.ipAddress = ipAddress;
    }

    public int getPage() {
        return page;
    }

    public void setPage(int page) {
        this.page = page < 1 ? 1 : page;
    }

    public int getPageSize() {
        return pageSize;
    }

    public void setPageSize(int pageSize) {
        this.pageSize = pageSize < 1 ? 25 : pageSize;
    }

    public boolean isUnfiltered() {
        return StringUtil.isBlank(keyword)
                && StringUtil.isBlank(attackType)
                && StringUtil.isBlank(ipAddress);
    }
}
