package ru.pim.app;

import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.sun.net.httpserver.HttpServer;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.quartz.JobKey;
import org.quartz.Scheduler;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import ru.pim.app.service.UrlPolicy;

@EnabledIfSystemProperty(named = "pim.browser.tests", matches = "true")
@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:flow;MODE=PostgreSQL;DB_CLOSE_DELAY=-1",
        "pim.admin.username=testadmin", "pim.admin.password=test-password",
        "pim.encryption-key=" + PimApiIntegrationTest.KEY,
        "spring.mail.host=127.0.0.1", "spring.mail.username=", "spring.mail.password=",
        "spring.mail.properties.mail.smtp.auth=false", "spring.mail.properties.mail.smtp.starttls.enable=false",
        "pim.mail.from=pim@example.com","pim.scanner.navigation-timeout-ms=5000"})
@AutoConfigureMockMvc
class PimEndToEndTest {
    @Autowired MockMvc mvc;
    @Autowired Scheduler scheduler;
    @Autowired JdbcTemplate jdbc;
    private static ServerSocket smtp;
    private static final AtomicInteger received = new AtomicInteger();

    @TestConfiguration
    static class FixturePolicy {
        @Bean @Primary UrlPolicy fixtureOnly() {
            return new UrlPolicy() {
                @Override public void requirePublicHost(String host) {
                    if (!"127.0.0.1".equals(host)) throw new IllegalArgumentException("Only local fixtures are allowed");
                }
            };
        }
    }

    @DynamicPropertySource
    static void startMailFixture(DynamicPropertyRegistry properties) throws IOException {
        smtp = new ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"));
        properties.add("spring.mail.port", smtp::getLocalPort);
        Thread.startVirtualThread(() -> {
            while (!smtp.isClosed()) {
                try (Socket client = smtp.accept()) {
                    client.setSoTimeout(5000);
                    var reader = new BufferedReader(new InputStreamReader(client.getInputStream(), StandardCharsets.US_ASCII));
                    var writer = new PrintWriter(client.getOutputStream(), true, StandardCharsets.US_ASCII);
                    writer.println("220 fixture ESMTP");
                    String line;
                    while ((line = reader.readLine()) != null) {
                        if (line.equals("QUIT")) { writer.println("221 bye"); break; }
                        if (line.equals("DATA")) {
                            writer.println("354 enter message");
                            while ((line = reader.readLine()) != null && !line.equals(".")) { }
                            if (line == null) break;
                            received.incrementAndGet();
                        }
                        writer.println("250 OK");
                    }
                } catch (IOException ex) {
                    if (!smtp.isClosed()) throw new IllegalStateException(ex);
                }
            }
        });
    }

    @AfterAll static void stopMailFixture() throws IOException {
        if (smtp != null) smtp.close();
    }

    @Test void scheduledAndManualScansCollectVersionsAndSendOnlyNewChanges() throws Exception {
        var script = new AtomicReference<>("window.version = 1;");
        HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        http.createContext("/", exchange -> {
            try (exchange) {
                String path = exchange.getRequestURI().getPath();
                if (path.equals("/sitemap.xml")) { exchange.sendResponseHeaders(404, -1); return; }
                if (!"Bearer fixture".equals(exchange.getRequestHeaders().getFirst("Authorization"))) {
                    exchange.sendResponseHeaders(401, -1);
                    return;
                }
                boolean isScript = path.equals("/script.js");
                byte[] body = (isScript ? script.get() : "<script src='/script.js'></script>").getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", isScript ? "application/javascript" : "text/html");
                exchange.getResponseHeaders().set("Content-Security-Policy", "script-src 'self' 'nonce-" + System.nanoTime() + "'");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
            }
        });
        http.start();
        try {
            mvc.perform(post("/api/sites").with(httpBasic("testadmin","test-password")).contentType("application/json")
                    .content("""
                            {"name":"Scheduled fixture","url":"http://127.0.0.1:%d/","scheduleCron":"0 0 0 1 1 ? 2090",
                            "authType":"TOKEN","auth":{"headerName":"Authorization","token":"Bearer fixture"},
                            "notificationEmail":"recipient@example.com"}
                            """.formatted(http.getAddress().getPort()))).andExpect(status().isOk());
            long id = jdbc.queryForObject("SELECT id FROM sites WHERE name='Scheduled fixture'", Long.class);
            scheduler.triggerJob(JobKey.jobKey("site-"+id, "site-scans"));
            await().atMost(Duration.ofSeconds(30)).until(() -> count("notification_deliveries WHERE site_id=? AND status='SENT'",id) == 3);
            assertEquals(1, count("scans WHERE site_id=? AND status='COMPLETE'",id));
            assertEquals(3, received.get());
            mvc.perform(post("/api/sites/"+id+"/baseline/approve").with(httpBasic("testadmin","test-password"))
                    .contentType("application/json").content("{\"rationale\":\"Initial approval\"}"))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.approvedEvents").value(3));
            script.set("window.version = 2;");
            for (int i=0; i<2; i++) {
                mvc.perform(post("/api/sites/"+id+"/scan").with(httpBasic("testadmin","test-password")))
                        .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("COMPLETE"));
            }
            assertEquals(4, received.get());
            assertEquals(1, count("events WHERE site_id=? AND kind='CHANGED' AND status='OPEN'",id));
            var resource = jdbc.queryForMap("SELECT * FROM resources WHERE site_id=? AND kind='JS'",id);
            assertNotEquals(resource.get("current_hash"),resource.get("approved_hash"));
            assertEquals(2, count("resource_versions WHERE resource_id=?", ((Number)resource.get("id")).longValue()));
            smtp.close();
            mvc.perform(post("/api/sites/"+id+"/test-email").with(httpBasic("testadmin","test-password")))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("FAILED"));
        } finally {
            http.stop(0);
        }
    }

    private int count(String filter, long id) {
        return jdbc.queryForObject("SELECT COUNT(*) FROM " + filter, Integer.class, id);
    }
}
