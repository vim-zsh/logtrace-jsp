package com.logtrace.model;

public enum RiskLevel {
    HIGH(70),
    MEDIUM(35),
    LOW(0);

    private final int minScore;

    RiskLevel(int minScore) {
        this.minScore = minScore;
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
