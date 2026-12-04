package com.logtrace.model;

/**
 * Canonical risk level thresholds (HIGH &gt;= 70, MEDIUM &gt;= 35, LOW &lt; 35).
 */
public enum RiskLevel {
    HIGH(70),
    MEDIUM(35),
    LOW(0);

    private final int minScore;

    RiskLevel(int minScore) {
        this.minScore = minScore;
    }

    public int getMinScore() {
        return minScore;
    }

    public static RiskLevel fromScore(int riskScore) {
        if (riskScore >= HIGH.minScore) {
            return HIGH;
        }
        if (riskScore >= MEDIUM.minScore) {
            return MEDIUM;
        }
        return LOW;
    }

    public static String resolveCode(int riskScore) {
        return fromScore(riskScore).name();
    }
}
