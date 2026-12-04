package com.logtrace.model;

public class LogEvent extends ParsedLogLine {

    private Long eventId;
    private Long caseId;
    private String attackType;
    private String matchedRule;

    public static LogEvent fromParsedLine(ParsedLogLine line, String attackType, String matchedRule) {
        LogEvent event = new LogEvent();
        if (line != null) {
            event.setIpAddress(line.getIpAddress());
            event.setEventTime(line.getEventTime());
            event.setHttpMethod(line.getHttpMethod());
            event.setRequestUri(line.getRequestUri());
            event.setStatusCode(line.getStatusCode());
            event.setResponseBytes(line.getResponseBytes());
            event.setUserAgent(line.getUserAgent());
            event.setRawLine(line.getRawLine());
        }
        event.setAttackType(attackType);
        event.setMatchedRule(matchedRule);
        return event;
    }

    public Long getEventId() {
        return eventId;
    }

    public void setEventId(Long eventId) {
        this.eventId = eventId;
    }

    public Long getCaseId() {
        return caseId;
    }

    public void setCaseId(Long caseId) {
        this.caseId = caseId;
    }

    public String getAttackType() {
        return attackType;
    }

    public void setAttackType(String attackType) {
        this.attackType = attackType;
    }

    public String getMatchedRule() {
        return matchedRule;
    }

    public void setMatchedRule(String matchedRule) {
        this.matchedRule = matchedRule;
    }
}
