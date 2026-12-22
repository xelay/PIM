package ru.pim.app;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.Map;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import ru.pim.app.service.IgnoreRuleService;
import ru.pim.app.service.PlaywrightScanner;
import ru.pim.app.service.ScanObservation;
import ru.pim.app.service.ScanResult;
import ru.pim.app.service.ScanService;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:scans;MODE=PostgreSQL;DB_CLOSE_DELAY=-1",
        "pim.admin.username=testadmin", "pim.admin.password=test-password",
        "pim.encryption-key=" + PimApiIntegrationTest.KEY,
        "spring.mail.host=", "spring.quartz.auto-startup=false"})
@AutoConfigureMockMvc
class ScanLifecycleTest {
    @Autowired JdbcTemplate jdbc;
    @Autowired ScanService scans;
    @Autowired IgnoreRuleService rules;
    @Autowired MockMvc mvc;
    @MockitoBean PlaywrightScanner scanner;
    private static final String URL = "https://8.8.8.8/app.js";
    private long site;

    @BeforeEach void setUp() {
        jdbc.update("DELETE FROM notification_deliveries");
        jdbc.update("DELETE FROM sites");
        jdbc.update("INSERT INTO sites(name,base_url,notification_email) VALUES('Demo','https://8.8.8.8','sec@example.com')");
        site = jdbc.queryForObject("SELECT id FROM sites", Long.class);
    }

    private ScanObservation script(String hash) {
        return new ScanObservation("JS", URL, hash, "code " + hash, "{}");
    }

    private Map<String, Object> scan(ScanObservation... items) {
        when(scanner.scan(any())).thenReturn(new ScanResult(List.of(items), 1, 1, 0, "OK"));
        return scans.run(site, null);
    }

    private int count(String table) {
        return jdbc.queryForObject("SELECT COUNT(*) FROM " + table, Integer.class);
    }

    private long eventId() {
        return jdbc.queryForObject("SELECT id FROM events WHERE status IN ('OPEN','IN_PROGRESS')", Long.class);
    }

    private void postOk(String url) throws Exception {
        mvc.perform(post(url).with(httpBasic("testadmin","test-password")).contentType("application/json")
                .content("{\"rationale\":\"Reviewed CR-7\"}")).andExpect(status().isOk());
    }

    @Test void repeatedScansPreserveVersionsAndBothApprovalsResolveInProgressEvents() throws Exception {
        scan(script("v1"));
        scan(script("v1"));
        assertEquals(1, count("events"));
        assertEquals(1, count("resource_versions"));
        assertEquals(1, count("notification_deliveries"));
        postOk("/api/events/"+eventId()+"/start");
        mvc.perform(get("/api/dashboard").with(httpBasic("testadmin","test-password")))
                .andExpect(jsonPath("$.openEvents").value(1)).andExpect(jsonPath("$.sitesList[0].openEvents").value(1));
        postOk("/api/sites/"+site+"/baseline/approve");
        assertEquals("APPROVED", jdbc.queryForObject("SELECT status FROM events",String.class));
        scan(script("v2"));
        assertEquals(2, count("events"));
        assertEquals(2, count("resource_versions"));
        assertEquals("v1", jdbc.queryForObject("SELECT approved_hash FROM resources",String.class));
        long event = eventId();
        postOk("/api/events/"+event+"/start");
        long resource = jdbc.queryForObject("SELECT id FROM resources",Long.class);
        postOk("/api/resources/"+resource+"/approve");
        assertEquals("v2", jdbc.queryForObject("SELECT approved_hash FROM resources",String.class));
        assertEquals("APPROVED", jdbc.queryForObject("SELECT status FROM events WHERE id=?",String.class,event));
    }

    @Test void aDecisionCannotApproveANewerVersionThanTheOneReviewed() throws Exception {
        var initial = scan(script("v1"));
        long event = eventId();
        scan(script("v2"));
        mvc.perform(post("/api/sites/"+site+"/baseline/approve").with(httpBasic("testadmin","test-password"))
                .contentType("application/json").content("""
                    {"expectedScanId":%s,"rationale":"Reviewed first scan"}
                    """.formatted(initial.get("id")))).andExpect(status().isConflict());
        mvc.perform(post("/api/events/"+event+"/decision").with(httpBasic("testadmin","test-password"))
                .contentType("application/json").content("""
                    {"decision":"APPROVE","expectedHash":"v1","rationale":"Reviewed first version"}
                    """)).andExpect(status().isConflict());
        long resource = jdbc.queryForObject("SELECT id FROM resources", Long.class);
        mvc.perform(post("/api/resources/"+resource+"/approve").with(httpBasic("testadmin","test-password"))
                .contentType("application/json").content("""
                    {"expectedHash":"v1","rationale":"Reviewed first version"}
                    """)).andExpect(status().isConflict());
        assertEquals(0, count("resources WHERE approved_hash IS NOT NULL"));
        assertEquals("OPEN", jdbc.queryForObject("SELECT status FROM events",String.class));
    }

    @Test void onlyCompleteCoverageCanReportDisappearanceAndRecovery() throws Exception {
        scan(script("v1"));
        postOk("/api/sites/"+site+"/baseline/approve");
        when(scanner.scan(any())).thenReturn(new ScanResult(List.of(), 2, 1, 1, "Timeout"),
                new ScanResult(List.of(), 0, 0, 0, "Nothing checked"));
        assertEquals("PARTIAL", scans.run(site,null).get("status"));
        assertEquals("UNVERIFIED", scans.run(site,null).get("status"));
        assertEquals(1, count("events"));
        ScanObservation header = new ScanObservation("HEADER","https://8.8.8.8/","head","{}","{}");
        scan(header);
        scan(header);
        assertEquals(1, count("events WHERE kind='DELETED'"));
        assertEquals(1, count("resources WHERE missing=TRUE"));
        assertEquals("v1", jdbc.queryForObject("SELECT old_hash FROM events WHERE kind='DELETED'", String.class));
        postOk("/api/sites/"+site+"/baseline/approve");
        scan(header, script("v1"));
        assertEquals(0, count("resources WHERE missing=TRUE"));
        assertEquals(1, count("events WHERE kind='RESTORED' AND status='OPEN'"));
    }

    @Test void ignoredEventsRemainVisibleAndExpiredRulesStopSuppressingDelivery() throws Exception {
        rules.create(Map.of("siteId",site, "matchType","URL", "pattern",URL,"rationale","Fixture approval"),
                new TestingAuthenticationToken("testadmin",null));
        scan(script("v1"));
        assertEquals(0, count("notification_deliveries"));
        long event = eventId();
        for (String endpoint : List.of("/api/events", "/api/events/"+event)) {
            String prefix = endpoint.endsWith("events") ? "$[0]" : "$";
            mvc.perform(get(endpoint).with(httpBasic("testadmin","test-password")))
                    .andExpect(status().isOk()).andExpect(jsonPath(prefix+".ignored_rule_id").isNumber());
        }
        String csv = mvc.perform(get("/api/reports/inventory.csv").with(httpBasic("testadmin","test-password")))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        Long rule = jdbc.queryForObject("SELECT id FROM ignore_rules WHERE site_id=?", Long.class, site);
        assertTrue(csv.contains("ignored_rule_id"));
        assertTrue(csv.contains("\"OPEN\",\"\",\"" + rule + "\""));
        jdbc.update("UPDATE ignore_rules SET expires_at='2000-01-01'");
        mvc.perform(get("/api/ignore-rules").with(httpBasic("testadmin","test-password")))
                .andExpect(jsonPath("$[0].active").value(false));
        scan(script("v2"));
        assertEquals(1, count("notification_deliveries"));
        assertEquals(1, count("events"));
        assertEquals(0, count("events WHERE ignored_rule_id IS NOT NULL"));
    }

    @Test void failedWriteRollsBackInventoryEventsAndDelivery() {
        var tooLong = new ScanObservation("JS", "x".repeat(4097), "hash", "code", "{}");
        assertThrows(IllegalStateException.class, () -> scan(script("v1"), tooLong));
        assertEquals("FAILED", jdbc.queryForObject("SELECT status FROM scans",String.class));
        for (String table : List.of("events", "resources", "resource_versions", "notification_deliveries"))
            assertEquals(0, count(table), table);
    }
}
