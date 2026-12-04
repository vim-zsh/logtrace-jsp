package com.logtrace;

import com.logtrace.client.AbuseIpDbClient;
import com.logtrace.client.ApiClientSupport;
import com.logtrace.client.InternetDbClient;
import com.logtrace.client.KisaWhoisClient;
import com.logtrace.client.RdapClient;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class ApiJsonParsingTest {

    @Test
    void internetDbClientParsesValidAndNotFoundPayloads() {
        InternetDbClient client = new InternetDbClient();
        String json = """
                {
                  "ip": "45.33.32.156",
                  "ports": [80, 22, 9929],
                  "vulns": ["CVE-2021-41773", "CVE-2021-42013"],
                  "hostnames": ["scanme.nmap.org"]
                }
                """;
        Optional<InternetDbClient.InternetDbResult> resultOpt = client.parseResponse(json);
        assertTrue(resultOpt.isPresent());
        InternetDbClient.InternetDbResult result = resultOpt.get();
        assertEquals("22,80,9929", result.getOpenPorts());
        assertEquals(2, result.getExposedVulnsCount());
        assertEquals("scanme.nmap.org", result.getHostnames());

        assertTrue(client.parseResponse("{\"detail\":\"No information available\"}").isEmpty());
        assertTrue(client.parseResponse("{bad json").isEmpty());
    }

    @Test
    void rdapClientParsesVcardOrgCidrAndNameFallback() {
        RdapClient client = new RdapClient();
        String rdapWithVcard = """
                {
                  "country": "DE",
                  "name": "ZWIEBELFREUNDE",
                  "startAddress": "185.220.101.0",
                  "endAddress": "185.220.101.255",
                  "entities": [
                    {
                      "roles": ["registrant"],
                      "vcardArray": [
                        "vcard",
                        [
                          ["version", {}, "text", "4.0"],
                          ["fn", {}, "text", "Zwiebelfreunde e.V."]
                        ]
                      ]
                    }
                  ]
                }
                """;
        Optional<RdapClient.RdapResult> res = client.parseResponse(rdapWithVcard);
        assertTrue(res.isPresent());
        assertEquals("DE", res.get().getCountryCode());
        assertEquals("Zwiebelfreunde e.V.", res.get().getOrgName());
        assertEquals("185.220.101.0 - 185.220.101.255", res.get().getNetworkRange());

        String rdapCidrOnly = """
                {
                  "country": "US",
                  "name": "LINODE-US",
                  "cidr0_cidrs": [{"v4prefix": "45.33.32.0", "length": 24}]
                }
                """;
        Optional<RdapClient.RdapResult> fallbackRes = client.parseResponse(rdapCidrOnly);
        assertTrue(fallbackRes.isPresent());
        assertEquals("US", fallbackRes.get().getCountryCode());
        assertEquals("LINODE-US", fallbackRes.get().getOrgName());
        assertEquals("45.33.32.0/24", fallbackRes.get().getNetworkRange());

        assertTrue(client.parseResponse("").isEmpty());
    }

    @Test
    void kisaWhoisClientUsesDataGoKrHttpsAndParsesBothPortalAndLegacyJson() {
        // S-3: Verify HTTPS endpoint and serviceKey masking
        String rawKeyUrl = KisaWhoisClient.buildUrl("202.30.50.51", "abc+def/123==");
        assertTrue(rawKeyUrl.startsWith("https://apis.data.go.kr/B551505/whois/ip_address?serviceKey="));
        assertTrue(rawKeyUrl.contains("serviceKey=abc%2Bdef%2F123%3D%3D"));
        assertTrue(rawKeyUrl.contains("&query=202.30.50.51&answer=json"));

        // Pre-encoded portal key must not double-encode %2B into %252B
        String encodedKeyUrl = KisaWhoisClient.buildUrl("202.30.50.51", "abc%2Bdef%2F123%3D%3D");
        assertTrue(encodedKeyUrl.contains("serviceKey=abc%2Bdef%2F123%3D%3D"));

        // Secret masking in logs
        String sanitized = ApiClientSupport.sanitizeUrlForLog(rawKeyUrl);
        assertFalse(sanitized.contains("abc"));
        assertTrue(sanitized.contains("serviceKey=***"));

        KisaWhoisClient client = new KisaWhoisClient();

        String portalJson = """
                {
                  "response": {
                    "result": {
                      "result_code": "10000",
                      "result_msg": "정상 응답 입니다."
                    },
                    "whois": {
                      "query": "202.30.50.51",
                      "countryCode": "KR",
                      "korean": {
                        "ISP": {
                          "netinfo": {
                            "orgName": "한국인터넷진흥원",
                            "range": "202.30.50.0 - 202.30.50.255"
                          }
                        }
                      }
                    }
                  }
                }
                """;
        Optional<KisaWhoisClient.KisaWhoisResult> portalRes = client.parseResponse(portalJson);
        assertTrue(portalRes.isPresent());
        assertEquals("KR", portalRes.get().getCountryCode());
        assertEquals("한국인터넷진흥원", portalRes.get().getOrgName());
        assertEquals("202.30.50.0 - 202.30.50.255", portalRes.get().getNetworkRange());

        String legacyJson = """
                {
                  "whois": {
                    "countryCode": "KR",
                    "netinfo": {
                      "orgName": "케이티",
                      "ipv4": {
                        "startAddress": "211.32.0.0",
                        "endAddress": "211.63.255.255"
                      }
                    }
                  }
                }
                """;
        Optional<KisaWhoisClient.KisaWhoisResult> legacyRes = client.parseResponse(legacyJson);
        assertTrue(legacyRes.isPresent());
        assertEquals("KR", legacyRes.get().getCountryCode());
        assertEquals("케이티", legacyRes.get().getOrgName());
        assertEquals("211.32.0.0 - 211.63.255.255", legacyRes.get().getNetworkRange());

        assertTrue(client.parseResponse("{\"whois\":{\"error\":{\"error_code\":\"021\"}}}").isEmpty());
        assertTrue(client.parseResponse("{\"response\":{\"result\":{\"result_code\":\"99\",\"result_msg\":\"ERROR\"}}}").isEmpty());
    }

    @Test
    void abuseIpDbClientParsesDataFieldsAndHandlesMalformedJson() {
        AbuseIpDbClient client = new AbuseIpDbClient();
        String json = """
                {
                  "data": {
                    "ipAddress": "185.220.101.1",
                    "abuseConfidenceScore": 100,
                    "totalReports": 1542,
                    "countryCode": "DE",
                    "isp": "Zwiebelfreunde e.V.",
                    "usageType": "Data Center/Web Hosting/Transit"
                  }
                }
                """;
        Optional<AbuseIpDbClient.AbuseIpDbResult> res = client.parseResponse(json);
        assertTrue(res.isPresent());
        assertEquals(100, res.get().getAbuseConfidenceScore());
        assertEquals(1542, res.get().getTotalReports());
        assertEquals("DE", res.get().getCountryCode());
        assertEquals("Zwiebelfreunde e.V.", res.get().getIsp());
        assertEquals("Data Center/Web Hosting/Transit", res.get().getUsageType());

        assertTrue(client.parseResponse("{\"errors\":[{\"detail\":\"Unauthorized\"}]}").isEmpty());
        assertTrue(client.parseResponse("not-json").isEmpty());
    }
}
