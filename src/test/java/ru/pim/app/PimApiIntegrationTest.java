package ru.pim.app;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import java.util.Base64;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import ru.pim.app.service.IgnoreRuleService;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:pimtest;MODE=PostgreSQL;DB_CLOSE_DELAY=-1",
        "pim.admin.username=testadmin", "pim.admin.password=test-password",
        "pim.analyst.username=testanalyst", "pim.analyst.password=analyst-password",
        "pim.encryption-key=" + PimApiIntegrationTest.KEY,
        "pim.scanner.max-pages=5"})
@AutoConfigureMockMvc
class PimApiIntegrationTest {
    static final String KEY = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired IgnoreRuleService ignoreRules;

    @BeforeEach void clean() {
        jdbc.update("DELETE FROM audit_log"); jdbc.update("DELETE FROM notification_deliveries"); jdbc.update("DELETE FROM events"); jdbc.update("DELETE FROM resources"); jdbc.update("DELETE FROM scans"); jdbc.update("DELETE FROM sites");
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
