package ru.pim.app;

import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.stream.IntStream;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.quartz.JobKey;
import org.quartz.Scheduler;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import ru.pim.app.service.IgnoreRuleService;
import ru.pim.app.service.RetentionService;
import ru.pim.app.service.SiteScheduleService;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:pimtest;MODE=PostgreSQL;DB_CLOSE_DELAY=-1",
        "pim.admin.username=testadmin", "pim.admin.password=test-password",
        "pim.analyst.username=testanalyst", "pim.analyst.password=analyst-password",
        "pim.encryption-key=" + PimApiIntegrationTest.KEY,
        "pim.scanner.max-pages=5", "spring.mail.host=", "spring.quartz.auto-startup=false"})
@AutoConfigureMockMvc
class PimApiIntegrationTest {
    static final String KEY = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired IgnoreRuleService ignoreRules;
    @Autowired Scheduler scheduler;
    @Autowired SiteScheduleService schedules;
    @Autowired RetentionService retention;

    @BeforeEach void clean() throws Exception {
        scheduler.clear();
        jdbc.update("DELETE FROM audit_log"); jdbc.update("DELETE FROM notification_deliveries"); jdbc.update("DELETE FROM events"); jdbc.update("DELETE FROM resources"); jdbc.update("DELETE FROM scans"); jdbc.update("DELETE FROM sites");
    }

    private long site() {
        jdbc.update("INSERT INTO sites(name,base_url,notification_email) VALUES('Demo','https://8.8.8.8','sec@example.com')");
        return jdbc.queryForObject("SELECT id FROM sites", Long.class);
    }

    private MockHttpServletRequestBuilder admin(MockHttpServletRequestBuilder request) {
        return request.with(httpBasic("testadmin","test-password")).contentType("application/json");
    }

    @Test void selectedApprovalsAreAtomicAndCloseOnlySelectedEvents() throws Exception {
        long site = site();
        for (String url : new String[]{"z.js","a.js","other.js"}) {
            jdbc.update("INSERT INTO resources(site_id,kind,url,current_hash) VALUES(?,'JS',?,'v1')",site,url);
        }
        jdbc.update("""
                INSERT INTO events(site_id,resource_id,kind,status,new_hash,title)
                SELECT site_id,id,'NEW','IN_PROGRESS',current_hash,'New script' FROM resources
                """);
        var ids = jdbc.queryForList("SELECT id FROM resources ORDER BY id", Long.class);
        mvc.perform(admin(get("/api/resources?kind=SCRIPT&sort=site&direction=asc")))
                .andExpect(jsonPath("$[0].url").value("a.js"));
        String request = """
                {"resources":[{"id":%d,"expectedHash":"v1"},{"id":%d,"expectedHash":"v0"}],"rationale":"Review CR-45"}
                """.formatted(ids.get(0),ids.get(1));
        mvc.perform(admin(post("/api/resources/approve")).content(request)).andExpect(status().isConflict());
        assertEquals(0,jdbc.queryForObject("SELECT COUNT(*) FROM resources WHERE approved_hash IS NOT NULL",Integer.class));
        assertEquals(0,jdbc.queryForObject("SELECT COUNT(*) FROM audit_log",Integer.class));
        mvc.perform(admin(post("/api/resources/approve")).content(request.replace("v0","v1")))
                .andExpect(status().isOk()).andExpect(jsonPath("$.approved").value(2));
        assertEquals(2,jdbc.queryForObject("SELECT COUNT(*) FROM events WHERE status='APPROVED' AND rationale='Review CR-45'",Integer.class));
        assertEquals(2,jdbc.queryForObject("SELECT COUNT(*) FROM audit_log WHERE action='APPROVE_RESOURCE'",Integer.class));
        assertEquals("IN_PROGRESS",jdbc.queryForObject("SELECT status FROM events WHERE resource_id=?",String.class,ids.get(2)));
    }

    @Test void defaultTokenHeaderCanBeSavedAndUpdatedWithoutReenteringTheProfile() throws Exception {
        mvc.perform(admin(post("/api/sites")).content("""
                {"name":"Demo","url":"https://8.8.8.8","notificationEmail":"sec@example.com",
                "authType":"TOKEN","auth":{"headerName":"Authorization","token":"Bearer fixture"}}
                """)).andExpect(status().isOk());
        long id = jdbc.queryForObject("SELECT id FROM sites", Long.class);
        mvc.perform(admin(put("/api/sites/"+id)).content("""
                {"name":"Renamed","maxDepth":0}
                """)).andExpect(status().isOk());
        mvc.perform(admin(get("/api/sites"))).andExpect(jsonPath("$[0].authConfigured").value(true))
                .andExpect(jsonPath("$[0].maxDepth").value(0)).andExpect(jsonPath("$[0].name").value("Renamed"));
        assertTrue(scheduler.checkExists(JobKey.jobKey("site-"+id, "site-scans")));
        mvc.perform(admin(delete("/api/sites/"+id))).andExpect(status().isOk());
        assertFalse(scheduler.checkExists(JobKey.jobKey("site-"+id, "site-scans")));
    }

    @Test void updatesEnforceTheSameRulesAsCreation() throws Exception {
        long id = site();
        for (String invalid : new String[]{"{\"notificationEmail\":\"\"}", "{\"authType\":\"UNKNOWN\"}",
                "{\"authType\":\"COOKIES\",\"auth\":{\"cookies\":\"no-pair\"}}", "{\"maxDepth\":13}"}) {
            mvc.perform(admin(put("/api/sites/"+id)).content(invalid)).andExpect(status().isBadRequest());
        }
        assertEquals("sec@example.com",jdbc.queryForObject("SELECT notification_email FROM sites", String.class));
        assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM audit_log", Integer.class));
    }

    @Test void expiredCronCannotLeaveAnUnscheduledSiteOrPreventRestoringOtherJobs() throws Exception {
        mvc.perform(admin(post("/api/sites")).content("""
                {"name":"Expired","url":"https://8.8.8.8","notificationEmail":"sec@example.com","scheduleCron":"0 0 2 1 1 ? 2001"}
                """)).andExpect(status().isBadRequest());
        assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM sites", Integer.class));
        long valid = site();
        jdbc.update("INSERT INTO sites(name,base_url,schedule_cron) VALUES('Expired','https://8.8.8.8','0 0 2 1 1 ? 2001')");
        schedules.restoreJobs();
        assertTrue(scheduler.checkExists(JobKey.jobKey("site-"+valid, "site-scans")));
    }

    @Test void badRequestsAndMissingRecordsReturnClientErrors() throws Exception {
        mvc.perform(admin(post("/api/sites")).content("{")).andExpect(status().isBadRequest());
        mvc.perform(admin(get("/api/resources/text"))).andExpect(status().isBadRequest());
        mvc.perform(admin(post("/api/sites/99999/test-email"))).andExpect(status().isNotFound());
        mvc.perform(admin(get("/api/unknown"))).andExpect(status().isNotFound());
    }

    @Test void smtpIsOptionalAndArchivedSitesAreNotTested() throws Exception {
        long id = site();
        mvc.perform(admin(post("/api/sites/"+id+"/test-email"))).andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("NOT_CONFIGURED"));
        mvc.perform(admin(delete("/api/sites/"+id))).andExpect(status().isOk());
        mvc.perform(admin(post("/api/sites/"+id+"/test-email"))).andExpect(status().isNotFound());
        mvc.perform(admin(get("/api/notifications"))).andExpect(jsonPath("$.length()").value(1));
        mvc.perform(admin(get("/api/dashboard"))).andExpect(jsonPath("$.sites").value(0))
                .andExpect(jsonPath("$.sitesList.length()").value(0));
    }

    @Test void webhookKeepsTheSecretWhenSavedAgainAndNeverAttemptsDelivery() throws Exception {
        mvc.perform(admin(put("/api/webhook")).content("""
                {"enabled":true,"endpoint":"https://express.corp/test","secret":"test-value"}
                """)).andExpect(status().isOk());
        String original = jdbc.queryForObject("SELECT secret_ciphertext FROM webhook_settings", String.class);
        mvc.perform(admin(put("/api/webhook")).content("""
                {"enabled":false,"endpoint":"https://express.corp/test","secret":""}
                """)).andExpect(status().isOk());
        mvc.perform(admin(get("/api/webhook"))).andExpect(jsonPath("$.configured").value(true))
                .andExpect(jsonPath("$.enabled").value(false)).andExpect(jsonPath("$.delivery").value("stub"));
        assertEquals(original, jdbc.queryForObject("SELECT secret_ciphertext FROM webhook_settings", String.class));
        assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM notification_deliveries", Integer.class));
    }

    @Test void exportIncludesTheEntireRegistryAndResourceTabsFilterBeforeLimiting() throws Exception {
        long id = site();
        jdbc.batchUpdate("INSERT INTO resources(site_id,kind,url,current_hash) VALUES(?,?,?,?)",
                IntStream.rangeClosed(0, 501).mapToObj(i -> new Object[]{id, i==0?"JS":"HEADER", "https://8.8.8.8/"+i,"abc"}).toList());
        jdbc.update("""
                INSERT INTO events(site_id,resource_id,kind,status,title,rationale)
                SELECT site_id,id,'NEW','APPROVED','Approved script','Review "CR-23"' FROM resources WHERE kind='JS'
                """);
        mvc.perform(admin(get("/api/resources?kind=SCRIPT"))).andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].kind").value("JS"));
        String csv = mvc.perform(admin(get("/api/reports/inventory.csv"))).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        assertEquals(503, csv.lines().count());
        assertTrue(csv.contains("\"Review \"\"CR-23\"\"\""));
        byte[] file = mvc.perform(admin(get("/api/reports/inventory.xlsx"))).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsByteArray();
        try (var workbook = new XSSFWorkbook(new ByteArrayInputStream(file))) {
            assertEquals(503, workbook.getSheetAt(0).getPhysicalNumberOfRows());
            assertEquals("Review \"CR-23\"", workbook.getSheetAt(0).getRow(502).getCell(9).getStringCellValue());
        }
    }

    @Test void retentionClearsOldEvidenceAndDeliveriesButKeepsTheCurrentInventory() {
        long id = site();
        jdbc.update("INSERT INTO resources(site_id,kind,url,current_hash,evidence,last_seen) VALUES(?,'JS','old','abc','text','2000-01-01')", id);
        jdbc.update("INSERT INTO notification_deliveries(site_id,channel,status,created_at) VALUES(?,'EMAIL','SENT','2000-01-01')", id);
        jdbc.update("INSERT INTO notification_deliveries(site_id,channel,status) VALUES(?,'EMAIL','SENT')", id);
        retention.purgeExpiredEvidence();
        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM resources WHERE evidence IS NULL AND current_hash='abc'", Integer.class));
        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM notification_deliveries", Integer.class));
    }

    @Test void healthIsPublicButDashboardRequiresAuthentication() throws Exception {
        mvc.perform(get("/api/health")).andExpect(status().isOk()).andExpect(content().string(containsString("UP")));
        mvc.perform(get("/api/dashboard")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/dashboard").with(httpBasic("testadmin","test-password"))).andExpect(status().isOk()).andExpect(content().string(containsString("resourceTypes")));
    }

    @Test void siteCredentialsAreEncryptedAndNeverReturnedBySiteList() throws Exception {
        mvc.perform(post("/api/sites").with(httpBasic("testadmin","test-password"))
                        .contentType("application/json").content("""
                                {"name":"Demo","url":"https://8.8.8.8","startUrls":["https://8.8.8.8/payment/"],"notificationEmail":"sec@example.com","maxDepth":2,"scheduleCron":"0 0 2 ? * MON","authType":"BASIC","auth":{"username":"svc-user","password":"secret-value"}}
                                """))
                .andExpect(status().isOk()).andExpect(content().string(containsString("id")));
        String ciphertext = jdbc.queryForObject("SELECT auth_ciphertext FROM sites", String.class);
        org.junit.jupiter.api.Assertions.assertFalse(ciphertext.contains("secret-value"));
        org.junit.jupiter.api.Assertions.assertTrue(jdbc.queryForObject("SELECT start_urls FROM sites", String.class).contains("/payment/"));
        org.junit.jupiter.api.Assertions.assertEquals("sec@example.com",jdbc.queryForObject("SELECT notification_email FROM sites",String.class));
        mvc.perform(get("/api/sites").with(httpBasic("testadmin","test-password")))
                .andExpect(status().isOk()).andExpect(content().string(containsString("BASIC")))
                .andExpect(content().string(org.hamcrest.Matchers.not(containsString("secret-value"))));
    }

    @Test void privateSiteCannotBeAdded() throws Exception {
        mvc.perform(post("/api/sites").with(httpBasic("testadmin","test-password"))
                        .contentType("application/json").content("{\"name\":\"Private\",\"url\":\"http://127.0.0.1\",\"authType\":\"NONE\"}"))
                .andExpect(status().isBadRequest()).andExpect(content().string(containsString("private")));
    }

    @Test void monitoredSiteRequiresNotificationEmail() throws Exception {
        mvc.perform(post("/api/sites").with(httpBasic("testadmin","test-password"))
                        .contentType("application/json").content("{\"name\":\"No email\",\"url\":\"https://8.8.8.8\"}"))
                .andExpect(status().isBadRequest()).andExpect(content().string(containsString("notification email")));
    }

    @Test void analystCannotManageSitesButCanReadDashboard() throws Exception {
        mvc.perform(post("/api/sites").with(httpBasic("testanalyst","analyst-password"))
                        .contentType("application/json").content("{\"name\":\"Demo\",\"url\":\"https://8.8.8.8\"}"))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/dashboard").with(httpBasic("testanalyst","analyst-password"))).andExpect(status().isOk());
        mvc.perform(get("/api/sites").with(httpBasic("testanalyst","analyst-password"))).andExpect(status().isOk());
    }

    @Test void decisionsRequireRationaleAndUpdateAuditTrail() throws Exception {
        jdbc.update("INSERT INTO sites(name,base_url) VALUES('Demo','https://8.8.8.8')");
        Long siteId = jdbc.queryForObject("SELECT id FROM sites WHERE name='Demo'", Long.class);
        jdbc.update("INSERT INTO resources(site_id,kind,url,current_hash) VALUES(?,?,?,?)", siteId,"JS","https://8.8.8.8/app.js","abc");
        Long resourceId = jdbc.queryForObject("SELECT id FROM resources WHERE site_id=?", Long.class, siteId);
        jdbc.update("INSERT INTO events(site_id,resource_id,kind,status,new_hash,title) VALUES(?,?,?,'OPEN',?,?)", siteId,resourceId,"NEW","abc","New script");
        Long eventId = jdbc.queryForObject("SELECT id FROM events WHERE resource_id=?", Long.class, resourceId);
        mvc.perform(post("/api/events/"+eventId+"/decision").with(httpBasic("testadmin","test-password"))
                        .contentType("application/json").content("{\"decision\":\"APPROVE\",\"rationale\":\"\"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/events/"+eventId+"/decision").with(httpBasic("testadmin","test-password"))
                        .contentType("application/json").content("{\"decision\":\"APPROVE\",\"rationale\":\"Change request CR-42\"}"))
                .andExpect(status().isOk());
        org.junit.jupiter.api.Assertions.assertEquals("APPROVED", jdbc.queryForObject("SELECT status FROM events WHERE id=?",String.class,eventId));
        org.junit.jupiter.api.Assertions.assertEquals("abc", jdbc.queryForObject("SELECT approved_hash FROM resources WHERE id=?",String.class,resourceId));
        org.junit.jupiter.api.Assertions.assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM audit_log WHERE action='APPROVE'",Integer.class));
    }

    @Test void emailTestRecordsDeliveryStatusWithoutExposingSecrets() throws Exception {
        jdbc.update("INSERT INTO sites(name,base_url,notification_email) VALUES('Demo','https://8.8.8.8','sec@example.com')");
        Long siteId=jdbc.queryForObject("SELECT id FROM sites WHERE name='Demo'",Long.class);
        mvc.perform(post("/api/sites/"+siteId+"/test-email").with(httpBasic("testadmin","test-password")))
                .andExpect(status().isOk()).andExpect(content().string(containsString("status")))
                .andExpect(content().string(containsString("sec@example.com")));
        org.junit.jupiter.api.Assertions.assertEquals(1,jdbc.queryForObject("SELECT COUNT(*) FROM notification_deliveries WHERE site_id=? AND channel='EMAIL'",Integer.class,siteId));
    }

    @Test void inventoryXlsxExportReturnsAnOpenXmlWorkbook() throws Exception {
        byte[] file=mvc.perform(get("/api/reports/inventory.xlsx").with(httpBasic("testanalyst","analyst-password")))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsByteArray();
        org.junit.jupiter.api.Assertions.assertTrue(file.length>100);
        org.junit.jupiter.api.Assertions.assertEquals('P',(char)file[0]);
        org.junit.jupiter.api.Assertions.assertEquals('K',(char)file[1]);
    }

    @Test void ignoreRuleMatchesAndCanBeDisabled() throws Exception {
        jdbc.update("INSERT INTO sites(name,base_url) VALUES('Demo','https://8.8.8.8')");
        Long siteId=jdbc.queryForObject("SELECT id FROM sites WHERE name='Demo'",Long.class);
        jdbc.update("INSERT INTO resources(site_id,kind,url,current_hash) VALUES(?,?,?,?)",siteId,"JS","https://8.8.8.8/app.js","a".repeat(64));
        mvc.perform(post("/api/ignore-rules").with(httpBasic("testadmin","test-password"))
                        .contentType("application/json").content("{\"siteId\":"+siteId+",\"matchType\":\"SHA256\",\"pattern\":\""+"a".repeat(64)+"\",\"rationale\":\"Approved via CR-88\"}"))
                .andExpect(status().isOk()).andExpect(content().string(containsString("\"affectedResources\":1")));
        Long ruleId=jdbc.queryForObject("SELECT id FROM ignore_rules WHERE site_id=?",Long.class,siteId);
        org.junit.jupiter.api.Assertions.assertNotNull(ignoreRules.match(siteId,"JS","https://8.8.8.8/app.js","a".repeat(64)));
        mvc.perform(delete("/api/ignore-rules/"+ruleId).with(httpBasic("testadmin","test-password"))).andExpect(status().isOk());
        org.junit.jupiter.api.Assertions.assertNull(ignoreRules.match(siteId,"JS","https://8.8.8.8/app.js","a".repeat(64)));
    }

    @Test void removingSiteArchivesItWithoutDeletingEvidence() throws Exception {
        jdbc.update("INSERT INTO sites(name,base_url) VALUES('Archived','https://8.8.8.8')");
        Long siteId=jdbc.queryForObject("SELECT id FROM sites WHERE name='Archived'",Long.class);
        jdbc.update("INSERT INTO resources(site_id,kind,url,current_hash) VALUES(?,?,?,?)",siteId,"JS","https://8.8.8.8/app.js","hash");
        mvc.perform(delete("/api/sites/"+siteId).with(httpBasic("testadmin","test-password"))).andExpect(status().isOk());
        org.junit.jupiter.api.Assertions.assertEquals(1,jdbc.queryForObject("SELECT COUNT(*) FROM resources WHERE site_id=?",Integer.class,siteId));
        org.junit.jupiter.api.Assertions.assertEquals(Boolean.TRUE,jdbc.queryForObject("SELECT archived FROM sites WHERE id=?",Boolean.class,siteId));
        mvc.perform(get("/api/sites").with(httpBasic("testadmin","test-password"))).andExpect(status().isOk()).andExpect(content().string(containsString("archive")));
    }
}
