package com.logtrace;

import com.logtrace.model.AnalysisCase;
import com.logtrace.model.CaseIpFinding;
import com.logtrace.model.DashboardStats;
import com.logtrace.model.IpIntel;
import com.logtrace.service.AccessLogParser;
import com.logtrace.service.RiskScoringService;
import com.logtrace.service.ThreatEnrichmentService;
import com.logtrace.service.ThreatGuide;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class ThreatGuideTest {

    @Test
    void attackCatalogCoversAllEightRulesWithPlainKoreanMetadataAndActionHints() {
        Map<String, ThreatGuide.AttackMeta> catalog = ThreatGuide.getAttackCatalog();
        assertEquals(8, catalog.size());

        List<String> expectedCodes = List.of(
                AccessLogParser.ATTACK_SQLI,
                AccessLogParser.ATTACK_PATH_TRAVERSAL,
                AccessLogParser.ATTACK_XSS,
                AccessLogParser.ATTACK_CMD_RCE,
                AccessLogParser.ATTACK_SCANNER_UA,
                AccessLogParser.ATTACK_BRUTE_FORCE_AUTH,
                AccessLogParser.ATTACK_SENSITIVE_FILE_SCAN,
                AccessLogParser.ATTACK_EXCESSIVE_404
        );

        for (String code : expectedCodes) {
            ThreatGuide.AttackMeta meta = catalog.get(code);
            assertNotNull(meta, "Missing catalog entry for " + code);
            assertFalse(meta.getLabel().isBlank());
            assertFalse(meta.getSummary().isBlank());
            assertFalse(meta.getActionHint().isBlank());
            assertFalse(meta.getSummary().contains("~"));
            assertFalse(meta.getActionHint().contains("~"));
        }

        assertEquals("DB 조회·조작 시도", ThreatGuide.getAttackLabel("SQLI"));
        assertEquals("원격 명령·코드 실행 시도", ThreatGuide.getAttackLabel("cmd_rce"));
        assertEquals("CUSTOM_RULE", ThreatGuide.getAttackLabel("CUSTOM_RULE"));
        assertEquals("기타 이상 요청", ThreatGuide.getAttackLabel(" "));
    }

    @Test
    void buildDashboardVerdictHandlesEmptyHighMediumAndCleanStatesWithUnifiedTerminology() {
        DashboardStats empty = new DashboardStats();
        ThreatGuide.Verdict emptyVerdict = ThreatGuide.buildDashboardVerdict(empty);
        assertEquals(ThreatGuide.LEVEL_CLEAN, emptyVerdict.getLevel());
        assertTrue(emptyVerdict.getHeadline().contains("로그가 없습니다"));

        DashboardStats high = new DashboardStats();
        high.setTotalCases(2);
        high.setTotalSuspiciousEvents(57);
        high.setHighRiskFindingsCount(3);
        Map<String, Long> attacks = new LinkedHashMap<>();
        attacks.put(AccessLogParser.ATTACK_SQLI, 20L);
        attacks.put(AccessLogParser.ATTACK_CMD_RCE, 5L);
        high.setAttackTypeCounts(attacks);

        ThreatGuide.Verdict highVerdict = ThreatGuide.buildDashboardVerdict(high);
        assertEquals(ThreatGuide.LEVEL_HIGH, highVerdict.getLevel());
        assertTrue(highVerdict.getSummary().contains("점검 기록"));
        assertFalse(highVerdict.getSummary().contains("케이스"));
        assertTrue(highVerdict.getSummary().contains("DB 조회·조작 시도"));

        DashboardStats medium = new DashboardStats();
        medium.setTotalCases(1);
        medium.setTotalSuspiciousEvents(5);
        medium.setHighRiskFindingsCount(0);
        assertEquals(ThreatGuide.LEVEL_MEDIUM, ThreatGuide.buildDashboardVerdict(medium).getLevel());

        DashboardStats clean = new DashboardStats();
        clean.setTotalCases(1);
        clean.setTotalSuspiciousEvents(0);
        clean.setHighRiskFindingsCount(0);
        assertEquals(ThreatGuide.LEVEL_CLEAN, ThreatGuide.buildDashboardVerdict(clean).getLevel());
    }

    @Test
    void buildCaseVerdictHandlesHighMediumLowAndCleanCases() {
        AnalysisCase highCase = new AnalysisCase();
        highCase.setTotalLines(95);
        highCase.setSuspiciousEventsCount(57);
        highCase.setUniqueIpsCount(6);
        highCase.setHighRiskIpsCount(2);

        CaseIpFinding fHigh = new CaseIpFinding();
        fHigh.setIpAddress("45.33.32.156");
        fHigh.setPrivateIp(false);
        fHigh.setRiskLevel(RiskScoringService.LEVEL_HIGH);
        fHigh.setSuspiciousRequests(20);
        fHigh.setMainAttackTypes("SCANNER_UA,PATH_TRAVERSAL");

        CaseIpFinding fPrivate = new CaseIpFinding();
        fPrivate.setIpAddress("192.168.1.50");
        fPrivate.setPrivateIp(true);
        fPrivate.setRiskLevel(RiskScoringService.LEVEL_LOW);
        fPrivate.setSuspiciousRequests(1);
        fPrivate.setMainAttackTypes("SENSITIVE_FILE_SCAN");

        ThreatGuide.Verdict highVerdict = ThreatGuide.buildCaseVerdict(highCase, List.of(fHigh, fPrivate));
        assertEquals(ThreatGuide.LEVEL_HIGH, highVerdict.getLevel());
        assertTrue(highVerdict.getSummary().contains("자동 취약점 스캐너 탐지"));
        assertTrue(highVerdict.getSummary().contains("내부 사설 IP"));

        AnalysisCase mediumCase = new AnalysisCase();
        mediumCase.setTotalLines(40);
        mediumCase.setSuspiciousEventsCount(6);
        mediumCase.setHighRiskIpsCount(0);
        CaseIpFinding fMed = new CaseIpFinding();
        fMed.setIpAddress("198.235.24.130");
        fMed.setRiskLevel(RiskScoringService.LEVEL_MEDIUM);
        fMed.setSuspiciousRequests(6);
        fMed.setMainAttackTypes("SQLI");
        assertEquals(ThreatGuide.LEVEL_MEDIUM, ThreatGuide.buildCaseVerdict(mediumCase, List.of(fMed)).getLevel());

        AnalysisCase lowCase = new AnalysisCase();
        lowCase.setTotalLines(20);
        lowCase.setSuspiciousEventsCount(1);
        lowCase.setHighRiskIpsCount(0);
        assertEquals(ThreatGuide.LEVEL_LOW, ThreatGuide.buildCaseVerdict(lowCase, List.of(fPrivate)).getLevel());

        AnalysisCase cleanCase = new AnalysisCase();
        cleanCase.setTotalLines(50);
        cleanCase.setSuspiciousEventsCount(0);
        cleanCase.setUniqueIpsCount(3);
        cleanCase.setHighRiskIpsCount(0);
        ThreatGuide.Verdict cleanVerdict = ThreatGuide.buildCaseVerdict(cleanCase, Collections.emptyList());
        assertEquals(ThreatGuide.LEVEL_CLEAN, cleanVerdict.getLevel());
        assertFalse(cleanVerdict.getNextAction().contains("케이스"));
    }

    @Test
    void explainIpIntelDistinguishesAbuseIpDbUncheckedFromZeroPercentReports() {
        IpIntel local = ThreatEnrichmentService.buildPrivateIntel("192.168.1.50");
        assertEquals(ThreatGuide.LEVEL_CLEAN, ThreatGuide.explainIpIntel(local).getLevel());
        assertEquals("내부 사설 IP", ThreatGuide.explainIpIntel(local).getBadgeText());

        IpIntel invalid = ThreatEnrichmentService.buildInvalidIpIntel("crawl.example.com");
        assertEquals(ThreatGuide.LEVEL_LOW, ThreatGuide.explainIpIntel(invalid).getLevel());
        assertEquals("비IP 문자열", ThreatGuide.explainIpIntel(invalid).getBadgeText());

        IpIntel unavailable = ThreatEnrichmentService.buildApiUnavailableIntel("45.33.32.156");
        assertEquals(ThreatGuide.LEVEL_LOW, ThreatGuide.explainIpIntel(unavailable).getLevel());
        assertEquals("조회 대기", ThreatGuide.explainIpIntel(unavailable).getBadgeText());

        // F-5: Without AbuseIPDB in sourceApis -> explicitly states "미조회"
        IpIntel uncheckedClean = new IpIntel();
        uncheckedClean.setIpAddress("1.1.1.1");
        uncheckedClean.setPrivateIp(false);
        uncheckedClean.setCountryCode("AU");
        uncheckedClean.setOrgName("Cloudflare");
        uncheckedClean.setSourceApis("RDAP,INTERNETDB");
        uncheckedClean.setOpenPorts("53,80,443");
        uncheckedClean.setExposedVulnsCount(0);
        ThreatGuide.Verdict uncheckedVerdict = ThreatGuide.explainIpIntel(uncheckedClean);
        assertEquals(ThreatGuide.LEVEL_CLEAN, uncheckedVerdict.getLevel());
        assertTrue(uncheckedVerdict.getSummary().contains("미조회"));

        // F-5: With AbuseIPDB in sourceApis and 0% confidence -> confirms 0% abuse reports
        IpIntel checkedClean = new IpIntel();
        checkedClean.setIpAddress("1.1.1.1");
        checkedClean.setPrivateIp(false);
        checkedClean.setCountryCode("AU");
        checkedClean.setOrgName("Cloudflare");
        checkedClean.setSourceApis("RDAP,INTERNETDB,ABUSEIPDB");
        checkedClean.setAbuseConfidenceScore(0);
        checkedClean.setOpenPorts("53,80,443");
        ThreatGuide.Verdict checkedVerdict = ThreatGuide.explainIpIntel(checkedClean);
        assertEquals(ThreatGuide.LEVEL_CLEAN, checkedVerdict.getLevel());
        assertTrue(checkedVerdict.getSummary().contains("AbuseIPDB 0%"));
        assertFalse(checkedVerdict.getSummary().contains("미조회"));

        IpIntel highExposed = new IpIntel();
        highExposed.setIpAddress("45.33.32.156");
        highExposed.setPrivateIp(false);
        highExposed.setCountryCode("US");
        highExposed.setOrgName("Linode");
        highExposed.setSourceApis("RDAP,INTERNETDB");
        highExposed.setOpenPorts("22,80");
        highExposed.setExposedVulnsCount(138);
        ThreatGuide.Verdict highVerdict = ThreatGuide.explainIpIntel(highExposed);
        assertEquals(ThreatGuide.LEVEL_HIGH, highVerdict.getLevel());
        assertTrue(highVerdict.getSummary().contains("138건"));
    }

    @Test
    void populateBreakdownSetsPlainKoreanReasonSummaryAndRecommendedAction() {
        RiskScoringService scoringService = new RiskScoringService();

        CaseIpFinding highPublic = new CaseIpFinding();
        highPublic.setIpAddress("45.33.32.156");
        highPublic.setPrivateIp(false);
        highPublic.setSuspiciousRequests(20);
        highPublic.setMainAttackTypes("SCANNER_UA,SENSITIVE_FILE_SCAN,EXCESSIVE_404,PATH_TRAVERSAL");
        highPublic.setSourceApis("RDAP,INTERNETDB");
        highPublic.setExposedVulnsCount(138);
        highPublic.setOpenPorts("22,80,9929");
        highPublic.setRiskLevel(RiskScoringService.LEVEL_HIGH);

        scoringService.populateBreakdown(highPublic);
        assertEquals(50, highPublic.getScoreLog());
        assertEquals(15, highPublic.getScoreAbuse());
        assertEquals(10, highPublic.getScoreInfra());
        assertTrue(highPublic.getRiskReasonSummary().contains("20건(50점)"));
        assertTrue(highPublic.getRiskReasonSummary().contains("138건"));
        assertTrue(highPublic.getRecommendedAction().contains("차단 후보"));

        CaseIpFinding privateAlert = new CaseIpFinding();
        privateAlert.setIpAddress("192.168.1.50");
        privateAlert.setPrivateIp(true);
        privateAlert.setSuspiciousRequests(1);
        privateAlert.setMainAttackTypes("SENSITIVE_FILE_SCAN");
        privateAlert.setSourceApis("LOCAL");
        privateAlert.setRiskLevel(RiskScoringService.LEVEL_LOW);
        scoringService.populateBreakdown(privateAlert);
        assertTrue(privateAlert.getRecommendedAction().contains("내부 사설망"));

        CaseIpFinding clean = new CaseIpFinding();
        clean.setIpAddress("1.1.1.1");
        clean.setPrivateIp(false);
        clean.setSuspiciousRequests(0);
        clean.setRiskLevel(RiskScoringService.LEVEL_LOW);
        scoringService.populateBreakdown(clean);
        assertTrue(clean.getRiskReasonSummary().contains("일반 접속"));
        assertTrue(clean.getRecommendedAction().contains("필요하지 않습니다"));
    }
}
