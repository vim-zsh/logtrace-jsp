package com.logtrace;

import com.logtrace.dao.AnalysisCaseDao;
import com.logtrace.dao.CaseIpFindingDao;
import com.logtrace.dao.IpIntelCacheDao;
import com.logtrace.dao.JdbcHelper;
import com.logtrace.model.CaseIpFinding;
import com.logtrace.model.EventFilter;
import com.logtrace.model.FindingFilter;
import com.logtrace.service.CaseAnalysisService;
import com.logtrace.util.StringUtil;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class DaoWhitelistTest {

    @Test
    void analysisCaseSortWhitelistBlocksSqlInjection() {
        assertEquals("created_at DESC", AnalysisCaseDao.resolveSortClause("newest"));
        assertEquals("high_risk_ips_count DESC, created_at DESC", AnalysisCaseDao.resolveSortClause("high_risk"));
        assertEquals("suspicious_events_count DESC, created_at DESC", AnalysisCaseDao.resolveSortClause("events"));

        assertEquals("created_at DESC", AnalysisCaseDao.resolveSortClause(null));
        assertEquals("created_at DESC", AnalysisCaseDao.resolveSortClause(""));
        assertEquals("created_at DESC", AnalysisCaseDao.resolveSortClause("created_at DESC; DROP TABLE analysis_cases--"));
    }

    @Test
    void ipIntelCacheSortWhitelistBlocksSqlInjection() {
        assertEquals("abuse_confidence_score DESC, total_reports DESC, fetched_at DESC",
                IpIntelCacheDao.resolveSortClause("abuse_desc"));
        assertEquals("total_reports DESC, abuse_confidence_score DESC, fetched_at DESC",
                IpIntelCacheDao.resolveSortClause("reports_desc"));
        assertEquals("fetched_at DESC", IpIntelCacheDao.resolveSortClause("recent"));

        assertEquals("fetched_at DESC", IpIntelCacheDao.resolveSortClause(null));
        assertEquals("fetched_at DESC", IpIntelCacheDao.resolveSortClause("1; DELETE FROM ip_intel_cache--"));
    }

    @Test
    void caseIpFindingSortColumnAndDirWhitelistsUseSnapshotColumnsAndBlockSqlInjection() {
        assertEquals("f.risk_score", CaseIpFindingDao.resolveSortColumn("risk_score"));
        assertEquals("f.suspicious_requests", CaseIpFindingDao.resolveSortColumn("suspicious_requests"));
        assertEquals("f.total_requests", CaseIpFindingDao.resolveSortColumn("total_requests"));
        assertEquals("f.abuse_confidence_score", CaseIpFindingDao.resolveSortColumn("abuse_score"));
        assertEquals("f.last_seen_at", CaseIpFindingDao.resolveSortColumn("last_seen"));
        assertEquals("f.risk_score", CaseIpFindingDao.resolveSortColumn("risk_score; DROP TABLE case_ip_findings--"));
        assertEquals("f.risk_score", CaseIpFindingDao.resolveSortColumn(null));

        assertEquals("ASC", CaseIpFindingDao.resolveSortDir("asc"));
        assertEquals("ASC", CaseIpFindingDao.resolveSortDir("ASC"));
        assertEquals("DESC", CaseIpFindingDao.resolveSortDir("desc"));
        assertEquals("DESC", CaseIpFindingDao.resolveSortDir(null));
        assertEquals("DESC", CaseIpFindingDao.resolveSortDir("ASC; DROP TABLE--"));
    }

    @Test
    void caseStatusAndActionTagWhitelistsRejectInvalidValues() {
        assertEquals("OPEN", CaseAnalysisService.validateCaseStatus("open"));
        assertEquals("IN_REVIEW", CaseAnalysisService.validateCaseStatus(" IN_REVIEW "));
        assertEquals("RESOLVED", CaseAnalysisService.validateCaseStatus("resolved"));
        assertThrows(IllegalArgumentException.class,
                () -> CaseAnalysisService.validateCaseStatus("CLOSED; DROP TABLE--"));

        assertEquals("BENIGN", CaseAnalysisService.validateActionTag("benign"));
        assertEquals("NEEDS_REVIEW", CaseAnalysisService.validateActionTag("needs_review"));
        assertEquals("BLOCK_CANDIDATE", CaseAnalysisService.validateActionTag("BLOCK_CANDIDATE"));
        assertEquals("BLOCKED", CaseAnalysisService.validateActionTag("blocked"));
        assertThrows(IllegalArgumentException.class,
                () -> CaseAnalysisService.validateActionTag("INVALID_TAG"));
    }

    @Test
    void jdbcLikePatternAndFilterNormalizationBehaveSafely() {
        assertEquals("%\\%\\_\\%%", JdbcHelper.likePattern("%_%"));
        assertEquals("%a\\\\b\\_c\\%%", JdbcHelper.likePattern("a\\b_c%"));
        assertEquals("%%", JdbcHelper.likePattern(null));

        assertEquals("KR", StringUtil.normalizeCountryCode(" kr "));
        assertNull(StringUtil.normalizeCountryCode("none"));
        assertNull(StringUtil.normalizeCountryCode("N/A"));

        FindingFilter findingFilter = new FindingFilter();
        assertTrue(findingFilter.isUnfiltered());
        findingFilter.setRiskLevel("HIGH");
        findingFilter.setKeyword("artikel");
        assertFalse(findingFilter.isUnfiltered());

        CaseIpFinding sampleFinding = new CaseIpFinding();
        sampleFinding.setIpAddress("185.220.101.1");
        sampleFinding.setOrgName("Artikel10 e.V.");
        sampleFinding.setRiskLevel("HIGH");
        assertTrue(findingFilter.matches(sampleFinding));
        sampleFinding.setRiskLevel("LOW");
        assertFalse(findingFilter.matches(sampleFinding));

        EventFilter eventFilter = new EventFilter();
        assertTrue(eventFilter.isUnfiltered());
        eventFilter.setAttackType("SQLI");
        assertFalse(eventFilter.isUnfiltered());
    }
}
