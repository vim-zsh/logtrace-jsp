package com.logtrace;

import com.logtrace.model.CaseIpFinding;
import com.logtrace.model.IpIntel;
import com.logtrace.service.AccessLogParser;
import com.logtrace.service.RiskScoringService;
import com.logtrace.service.ThreatEnrichmentService;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class RiskScoringServiceTest {

    private final RiskScoringService scoringService = new RiskScoringService();

    @Test
    void benignTrafficProducesZeroLowRisk() {
        RiskScoringService.RiskResult result = scoringService.score(0, Collections.emptySet(), null);
        assertEquals(0, result.getScore());
        assertEquals(RiskScoringService.LEVEL_LOW, result.getLevel());
        assertEquals(0, result.getSLog());
        assertEquals(0, result.getSAbuse());
        assertEquals(0, result.getSInfra());
    }

    @Test
    void calibratesScannerUaAsScanBaseAndAwards2xxDirectPayloadBonus() {
        // SCANNER_UA moved from 25pt direct payload to 15pt scan base (D-5)
        RiskScoringService.RiskResult scannerOnly = scoringService.score(
                1, Set.of(AccessLogParser.ATTACK_SCANNER_UA), true, null);
        assertEquals(17, scannerOnly.getSLog()); // 15 + 2 (no 2xx bonus for non-payload scan)

        // Direct payload blocked with 403 -> 25 + 2 = 27
        RiskScoringService.RiskResult blockedPayload = scoringService.score(
                1, Set.of(AccessLogParser.ATTACK_SQLI), false, null);
        assertEquals(27, blockedPayload.getSLog());

        // Direct payload answered with 2xx -> 25 + 2 + 5 = 32 (D-4)
        RiskScoringService.RiskResult acceptedPayload = scoringService.score(
                1, Set.of(AccessLogParser.ATTACK_SQLI), true, null);
        assertEquals(32, acceptedPayload.getSLog());

        // CMD_RCE is a direct payload attack (25pt base)
        RiskScoringService.RiskResult cmdRce = scoringService.score(
                2, Set.of(AccessLogParser.ATTACK_CMD_RCE), true, null);
        assertEquals(34, cmdRce.getSLog()); // 25 + 4 + 5
    }

    @Test
    void enablingAbuseIpDbIsStrictlyMonotonicAcrossAllAttackCountsAndConfidences() {
        Set<String> oneType = Set.of(AccessLogParser.ATTACK_SQLI);
        Set<String> twoTypes = Set.of(AccessLogParser.ATTACK_SQLI, AccessLogParser.ATTACK_XSS);
        Set<String> threeTypes = Set.of(
                AccessLogParser.ATTACK_SQLI,
                AccessLogParser.ATTACK_XSS,
                AccessLogParser.ATTACK_PATH_TRAVERSAL
        );

        for (Set<String> types : List.of(Collections.<String>emptySet(), oneType, twoTypes, threeTypes)) {
            IpIntel noKeyIntel = new IpIntel();
            noKeyIntel.setSourceApis("INTERNETDB,RDAP");
            RiskScoringService.RiskResult withoutKey = scoringService.score(5, types, noKeyIntel);

            for (int confidence : new int[]{0, 10, 50, 85, 100}) {
                IpIntel withKeyIntel = new IpIntel();
                withKeyIntel.setSourceApis("INTERNETDB,RDAP,ABUSEIPDB");
                withKeyIntel.setAbuseConfidenceScore(confidence);
                RiskScoringService.RiskResult withKey = scoringService.score(5, types, withKeyIntel);

                assertTrue(withKey.getSAbuse() >= withoutKey.getSAbuse(),
                        "AbuseIPDB key must never lower S_abuse (F-4); confidence=" + confidence + ", types=" + types.size());
                assertTrue(withKey.getScore() >= withoutKey.getScore(),
                        "AbuseIPDB key must never lower total score (F-4)");
            }
        }

        // Verify exact deterministic formula: 2 types -> 8, >=3 types -> 15; AbuseIPDB 85% -> round(34) = 34
        IpIntel noKey = new IpIntel();
        noKey.setSourceApis("RDAP");
        assertEquals(8, scoringService.score(4, twoTypes, noKey).getSAbuse());
        assertEquals(15, scoringService.score(4, threeTypes, noKey).getSAbuse());

        IpIntel highAbuse = new IpIntel();
        highAbuse.setSourceApis("ABUSEIPDB,INTERNETDB");
        highAbuse.setAbuseConfidenceScore(85); // 34
        highAbuse.setExposedVulnsCount(3);     // +5
        highAbuse.setOpenPorts("22,80,443");   // +5
        RiskScoringService.RiskResult highResult = scoringService.score(10, oneType, highAbuse);
        assertEquals(45, highResult.getSLog());
        assertEquals(34, highResult.getSAbuse());
        assertEquals(10, highResult.getSInfra());
        assertEquals(89, highResult.getScore());
        assertEquals(RiskScoringService.LEVEL_HIGH, highResult.getLevel());
    }

    @Test
    void totalScoreAndAbuseSubscoreRespectUpperCaps() {
        IpIntel intel = new IpIntel();
        intel.setSourceApis("ABUSEIPDB,INTERNETDB");
        intel.setAbuseConfidenceScore(100); // 40 + diversity 15 -> capped at 40
        intel.setExposedVulnsCount(5);      // +5
        intel.setOpenPorts("3389,8080");    // +5

        RiskScoringService.RiskResult result = scoringService.score(
                50,
                Set.of(AccessLogParser.ATTACK_SQLI, AccessLogParser.ATTACK_PATH_TRAVERSAL, AccessLogParser.ATTACK_XSS),
                true,
                intel
        );
        assertEquals(50, result.getSLog());
        assertEquals(40, result.getSAbuse());
        assertEquals(10, result.getSInfra());
        assertEquals(100, result.getScore());
        assertEquals(RiskScoringService.LEVEL_HIGH, result.getLevel());
    }

    @Test
    void populateBreakdownPreservesPersistedSnapshotComponentsSoSumEqualsRiskScore() {
        // Snapshot persisted with 2xx direct payload bonus (scoreLog=32, scoreAbuse=8, scoreInfra=5, riskScore=45)
        CaseIpFinding persisted = new CaseIpFinding();
        persisted.setIpAddress("198.235.24.130");
        persisted.setSuspiciousRequests(1);
        persisted.setMainAttackTypes("SQLI,SCANNER_UA");
        persisted.setSourceApis("RDAP,INTERNETDB");
        persisted.setOpenPorts("22,443");
        persisted.setRiskScore(45);
        persisted.setRiskLevel("MEDIUM");
        persisted.setScoreLog(32);
        persisted.setScoreAbuse(8);
        persisted.setScoreInfra(5);

        scoringService.populateBreakdown(persisted);

        assertEquals(32, persisted.getScoreLog());
        assertEquals(8, persisted.getScoreAbuse());
        assertEquals(5, persisted.getScoreInfra());
        assertEquals(persisted.getRiskScore(),
                persisted.getScoreLog() + persisted.getScoreAbuse() + persisted.getScoreInfra());
        assertTrue(persisted.getRiskReasonSummary().contains("32점"));
        assertTrue(persisted.getRiskReasonSummary().contains("8점"));
        assertTrue(persisted.getRiskReasonSummary().contains("5점"));
    }

    @Test
    void canonicalizesIpv6AndDetectsRfc5737TestNetsRfc2544AndInvalidIpMetadata() {
        // D-6: IPv6 compressed and expanded forms map to one canonical cache key
        String compressed = ThreatEnrichmentService.canonicalizeIp("2001:db8::1");
        String expanded = ThreatEnrichmentService.canonicalizeIp("2001:0db8:0:0:0:0:0:1");
        String upper = ThreatEnrichmentService.canonicalizeIp("2001:DB8::1");
        assertEquals(expanded, compressed);
        assertEquals(expanded, upper);
        assertEquals("8.8.8.8", ThreatEnrichmentService.canonicalizeIp("::ffff:8.8.8.8"));

        // D-6: RFC 1918, CGNAT, RFC 5737 TEST-NET-1/2/3, RFC 2544, IPv6 ULA & doc prefix
        assertTrue(ThreatEnrichmentService.isPrivateOrReservedIp("127.0.0.1"));
        assertTrue(ThreatEnrichmentService.isPrivateOrReservedIp("10.1.2.3"));
        assertTrue(ThreatEnrichmentService.isPrivateOrReservedIp("100.64.10.20"));
        assertTrue(ThreatEnrichmentService.isPrivateOrReservedIp("192.168.1.50"));
        assertTrue(ThreatEnrichmentService.isPrivateOrReservedIp("172.16.0.1"));
        assertTrue(ThreatEnrichmentService.isPrivateOrReservedIp("192.0.2.15"));      // TEST-NET-1
        assertTrue(ThreatEnrichmentService.isPrivateOrReservedIp("198.51.100.42"));   // TEST-NET-2
        assertTrue(ThreatEnrichmentService.isPrivateOrReservedIp("203.0.113.99"));    // TEST-NET-3
        assertTrue(ThreatEnrichmentService.isPrivateOrReservedIp("198.18.0.10"));     // RFC 2544
        assertTrue(ThreatEnrichmentService.isPrivateOrReservedIp("198.19.255.254"));  // RFC 2544
        assertTrue(ThreatEnrichmentService.isPrivateOrReservedIp("::1"));
        assertTrue(ThreatEnrichmentService.isPrivateOrReservedIp("fd00::1234"));
        assertTrue(ThreatEnrichmentService.isPrivateOrReservedIp("2001:db8::1"));
        assertTrue(ThreatEnrichmentService.isPrivateOrReservedIp("localhost"));

        assertFalse(ThreatEnrichmentService.isPrivateOrReservedIp("45.33.32.156"));
        assertFalse(ThreatEnrichmentService.isPrivateOrReservedIp("198.20.0.1"));
        assertFalse(ThreatEnrichmentService.isPrivateOrReservedIp("203.0.114.1"));
        assertFalse(ThreatEnrichmentService.isPrivateOrReservedIp("2606:4700:4700::1111"));

        // F-8: Invalid IP must NOT set privateIp=true or Namibia countryCode="NA"
        IpIntel invalid = ThreatEnrichmentService.buildInvalidIpIntel("scanner-host.example");
        assertFalse(invalid.isPrivateIp());
        assertNull(invalid.getCountryCode());
        assertTrue(invalid.isInvalidIp());
    }
}
