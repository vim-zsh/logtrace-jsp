package com.logtrace;

import com.logtrace.client.AbuseIpDbClient;
import com.logtrace.client.InternetDbClient;
import com.logtrace.client.KisaWhoisClient;
import com.logtrace.client.RdapClient;
import com.logtrace.dao.IpIntelCacheDao;
import com.logtrace.model.IpIntel;
import com.logtrace.service.ThreatEnrichmentService;
import com.logtrace.util.DateTimeUtil;
import org.junit.jupiter.api.Test;

import java.sql.Connection;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class ThreatEnrichmentTest {

    @Test
    void cacheHitSkipsExternalCallsAndRedundantWritesAndCanonicalizesIpv6() {
        InMemoryCacheDao cacheDao = new InMemoryCacheDao();
        AtomicInteger externalCalls = new AtomicInteger(0);

        InternetDbClient stubIdb = new InternetDbClient() {
            @Override
            public CompletableFuture<Optional<InternetDbResult>> lookupAsync(String ip) {
                externalCalls.incrementAndGet();
                return CompletableFuture.completedFuture(Optional.of(
                        new InternetDbResult("80,443", 0, "dns.cloudflare.com", "{\"ports\":[80,443]}")));
            }
        };
        RdapClient stubRdap = new RdapClient() {
            @Override
            public CompletableFuture<Optional<RdapResult>> lookupAsync(String ip) {
                externalCalls.incrementAndGet();
                return CompletableFuture.completedFuture(Optional.of(
                        new RdapResult("US", "Cloudflare, Inc.", "2606:4700::/32")));
            }
        };
        KisaWhoisClient stubKisa = new KisaWhoisClient() {
            @Override
            public CompletableFuture<Optional<KisaWhoisResult>> lookupAsync(String ip, String key) {
                return CompletableFuture.completedFuture(Optional.empty());
            }
        };
        AbuseIpDbClient stubAbuse = new AbuseIpDbClient() {
            @Override
            public CompletableFuture<Optional<AbuseIpDbResult>> lookupAsync(String ip, String key) {
                return CompletableFuture.completedFuture(Optional.empty());
            }
        };

        ThreatEnrichmentService service = new ThreatEnrichmentService(
                cacheDao, stubIdb, stubRdap, stubKisa, stubAbuse);

        // 1. First lookup using compressed IPv6 -> fetches externally and writes once to cache
        IpIntel fetched = service.lookupOrEnrich("2606:4700:4700::1111", false);
        assertEquals("US", fetched.getCountryCode());
        assertEquals(2, externalCalls.get());
        assertEquals(1, cacheDao.upsertCount.get());

        // 2. Batch resolution using expanded IPv6 -> hits the SAME canonical cache entry with 0 external calls & persistToCache=false (D-6, P-2)
        ThreatEnrichmentService.EnrichmentResolution batchHit =
                service.resolveForBatch("2606:4700:4700:0:0:0:0:1111", true);
        assertFalse(batchHit.persistToCache(), "Cache hit must not trigger redundant DB upsert (P-2)");
        assertEquals("Cloudflare, Inc.", batchHit.intel().getOrgName());
        assertEquals(2, externalCalls.get());

        // 3. Read-only GET /ips cache lookup -> 0 external calls and 0 DB writes on both hit and miss (S-5)
        assertTrue(service.getCachedIntel("2606:4700:4700::1111").isPresent());
        assertTrue(service.getCachedIntel("91.240.118.172").isEmpty());
        assertTrue(service.getCachedIntel("203.0.113.99").isPresent()); // RFC 5737 reserved -> local intel, 0 DB write
        assertEquals(2, externalCalls.get());
        assertEquals(1, cacheDao.upsertCount.get());
    }

    @Test
    void preservesValidCacheEntryWhenExternalApisFailDuringRefreshOrTimeout() {
        InMemoryCacheDao cacheDao = new InMemoryCacheDao();
        IpIntel existing = new IpIntel();
        existing.setIpAddress("45.33.32.156");
        existing.setCountryCode("US");
        existing.setOrgName("Linode, LLC");
        existing.setOpenPorts("22,80");
        existing.setExposedVulnsCount(5);
        existing.setSourceApis("RDAP,INTERNETDB");
        existing.setFetchedAt(DateTimeUtil.now().minusHours(48)); // expired TTL

        cacheDao.store.put("45.33.32.156", existing);

        InternetDbClient failingIdb = new InternetDbClient() {
            @Override
            public CompletableFuture<Optional<InternetDbResult>> lookupAsync(String ip) {
                return CompletableFuture.completedFuture(Optional.empty());
            }
        };
        RdapClient failingRdap = new RdapClient() {
            @Override
            public CompletableFuture<Optional<RdapResult>> lookupAsync(String ip) {
                return CompletableFuture.completedFuture(Optional.empty());
            }
        };
        KisaWhoisClient failingKisa = new KisaWhoisClient() {
            @Override
            public CompletableFuture<Optional<KisaWhoisResult>> lookupAsync(String ip, String key) {
                return CompletableFuture.completedFuture(Optional.empty());
            }
        };
        AbuseIpDbClient failingAbuse = new AbuseIpDbClient() {
            @Override
            public CompletableFuture<Optional<AbuseIpDbResult>> lookupAsync(String ip, String key) {
                return CompletableFuture.completedFuture(Optional.empty());
            }
        };

        ThreatEnrichmentService service = new ThreatEnrichmentService(
                cacheDao, failingIdb, failingRdap, failingKisa, failingAbuse);

        // F-9: Force refresh when all external APIs fail must preserve valid cached intel and NOT overwrite with API_UNAVAILABLE
        IpIntel refreshed = service.lookupOrEnrich("45.33.32.156", true);
        assertEquals("Linode, LLC", refreshed.getOrgName());
        assertEquals("RDAP,INTERNETDB", refreshed.getSourceApis());
        assertEquals(0, cacheDao.upsertCount.get());

        // F-9: Batch deadline fallback also preserves cached intel
        IpIntel fallback = service.fallbackToCacheOrUnavailable("45.33.32.156");
        assertEquals("Linode, LLC", fallback.getOrgName());

        // Uncached IP when APIs fail returns API_UNAVAILABLE without polluting cache
        ThreatEnrichmentService.EnrichmentResolution uncachedFail =
                service.resolveForBatch("91.240.118.172", true);
        assertEquals(ThreatEnrichmentService.SOURCE_API_UNAVAILABLE, uncachedFail.intel().getSourceApis());
        assertFalse(uncachedFail.persistToCache());

        // F-8: Invalid hostname never writes to cache
        ThreatEnrichmentService.EnrichmentResolution invalidRes =
                service.resolveForBatch("bad_host_name", true);
        assertTrue(invalidRes.intel().isInvalidIp());
        assertFalse(invalidRes.intel().isPrivateIp());
        assertNull(invalidRes.intel().getCountryCode());
        assertFalse(invalidRes.persistToCache());
    }

    private static final class InMemoryCacheDao extends IpIntelCacheDao {
        final Map<String, IpIntel> store = new HashMap<>();
        final AtomicInteger upsertCount = new AtomicInteger(0);

        @Override
        public Optional<IpIntel> findByIp(String ipAddress) {
            return Optional.ofNullable(store.get(ipAddress));
        }

        @Override
        public void upsert(IpIntel intel) {
            upsertCount.incrementAndGet();
            store.put(intel.getIpAddress(), intel);
        }

        @Override
        public void upsert(Connection conn, IpIntel intel) {
            upsert(intel);
        }

        @Override
        public int pruneExpired(int ttlHours) {
            return 0;
        }
    }
}
