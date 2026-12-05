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
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class ThreatEnrichmentTest {

    private static final InternetDbClient EMPTY_IDB = new InternetDbClient() {
        @Override
        public CompletableFuture<Optional<InternetDbResult>> lookupAsync(String ip) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
    };
    private static final RdapClient EMPTY_RDAP = new RdapClient() {
        @Override
        public CompletableFuture<Optional<RdapResult>> lookupAsync(String ip) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
    };
    private static final KisaWhoisClient EMPTY_KISA = new KisaWhoisClient() {
        @Override
        public CompletableFuture<Optional<KisaWhoisResult>> lookupAsync(String ip, String key) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
    };
    private static final AbuseIpDbClient EMPTY_ABUSE = new AbuseIpDbClient() {
        @Override
        public CompletableFuture<Optional<AbuseIpDbResult>> lookupAsync(String ip, String key) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
    };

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

        ThreatEnrichmentService service = new ThreatEnrichmentService(
                cacheDao, stubIdb, stubRdap, EMPTY_KISA, EMPTY_ABUSE);

        IpIntel fetched = service.lookupOrEnrich("2606:4700:4700::1111", false);
        assertEquals("US", fetched.getCountryCode());
        assertEquals(2, externalCalls.get());
        assertEquals(1, cacheDao.upsertCount.get());

        String canonicalIpv6 = ThreatEnrichmentService.canonicalizeIp("2606:4700:4700:0:0:0:0:1111");
        Map<String, IpIntel> prefetched = service.prefetchCached(List.of(canonicalIpv6));
        assertEquals(1, prefetched.size());

        ThreatEnrichmentService.EnrichmentResolution batchHit =
                service.resolveWithPrefetchedCache(canonicalIpv6, prefetched.get(canonicalIpv6), true);
        assertFalse(batchHit.persistToCache());
        assertEquals("Cloudflare, Inc.", batchHit.intel().getOrgName());
        assertEquals(2, externalCalls.get());

        assertTrue(service.getCachedIntel("2606:4700:4700::1111").isPresent());
        assertTrue(service.getCachedIntel("91.240.118.172").isEmpty());
        assertTrue(service.getCachedIntel("203.0.113.99").isPresent());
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
        existing.setFetchedAt(DateTimeUtil.now().minusHours(48));

        cacheDao.store.put("45.33.32.156", existing);

        ThreatEnrichmentService service = new ThreatEnrichmentService(
                cacheDao, EMPTY_IDB, EMPTY_RDAP, EMPTY_KISA, EMPTY_ABUSE);

        IpIntel refreshed = service.lookupOrEnrich("45.33.32.156", true);
        assertEquals("Linode, LLC", refreshed.getOrgName());
        assertEquals("RDAP,INTERNETDB", refreshed.getSourceApis());
        assertEquals(0, cacheDao.upsertCount.get());

        IpIntel fallback = service.fallbackToCacheOrUnavailable("45.33.32.156");
        assertEquals("Linode, LLC", fallback.getOrgName());

        ThreatEnrichmentService.EnrichmentResolution uncachedFail =
                service.resolveForBatch("91.240.118.172", true);
        assertEquals(ThreatEnrichmentService.SOURCE_API_UNAVAILABLE, uncachedFail.intel().getSourceApis());
        assertFalse(uncachedFail.persistToCache());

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
        public Map<String, IpIntel> findByIps(Collection<String> ipAddresses) {
            Map<String, IpIntel> found = new LinkedHashMap<>();
            if (ipAddresses != null) {
                for (String ip : ipAddresses) {
                    IpIntel intel = store.get(ip);
                    if (intel != null) {
                        found.put(ip, intel);
                    }
                }
            }
            return found;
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
        public void upsertBatch(Connection conn, List<IpIntel> items) {
            if (items != null) {
                for (IpIntel item : items) {
                    if (item != null && !item.isInvalidIp()) {
                        upsert(item);
                    }
                }
            }
        }

        @Override
        public int pruneExpired(int ttlHours) {
            return 0;
        }
    }
}
