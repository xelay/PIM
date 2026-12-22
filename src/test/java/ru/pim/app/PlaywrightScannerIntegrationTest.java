package ru.pim.app;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import ru.pim.app.domain.SiteRecord;
import ru.pim.app.service.PlaywrightScanner;
import ru.pim.app.service.ReportService;
import ru.pim.app.service.UrlPolicy;
import org.springframework.jdbc.core.JdbcTemplate;

@EnabledIfSystemProperty(named = "pim.browser.tests", matches = "true")
class PlaywrightScannerIntegrationTest {
    @Test void crawlsLocalFixtureAndCollectsScriptsHeadersAndIframe() throws Exception {
        try (Fixture fixture = new Fixture()) {
            UrlPolicy localOnlyForThisTest = new UrlPolicy() {
                @Override public void requirePublicHost(String host) { }
            };
            String url = fixture.url("/");
            SiteRecord site = new SiteRecord(1, "fixture", url, List.of(url), 1, "0 0 2 ? * MON", "NONE", true, Map.of());
            PlaywrightScanner scanner = new PlaywrightScanner(localOnlyForThisTest, new ObjectMapper(), 30, 5000, 100000);

            var result = scanner.scan(site);

            assertEquals(0, result.errors(), result.message());
            assertEquals(3, result.pagesVerified());
            assertTrue(result.observations().stream().anyMatch(o -> o.kind().equals("JS") && o.url().contains("/app.js")));
            assertTrue(result.observations().stream().anyMatch(o -> o.kind().equals("JS") && o.evidence().contains("inlineFixture")));
            assertTrue(result.observations().stream().anyMatch(o -> o.kind().equals("IFRAME") && o.url().contains("/frame")));
            assertTrue(result.observations().stream().anyMatch(o -> o.kind().equals("HEADER") && o.evidence().contains("content-security-policy")));
            assertTrue(result.observations().stream().anyMatch(o -> o.kind().equals("JS") && o.url().contains("/sitemap-child.js")));
        }
    }

    @Test void createsReadablePdfReport() {
        JdbcTemplate jdbc=mock(JdbcTemplate.class);
        when(jdbc.queryForList(anyString())).thenReturn(List.of());
        when(jdbc.queryForObject(anyString(),eq(Integer.class))).thenReturn(0);
        byte[] pdf=new ReportService(jdbc).coveragePdf();
        assertTrue(pdf.length>500);
        assertEquals('%',(char)pdf[0]);assertEquals('P',(char)pdf[1]);assertEquals('D',(char)pdf[2]);assertEquals('F',(char)pdf[3]);
    }

    private static final class Fixture implements AutoCloseable {
        private final ServerSocket server;
        private final ExecutorService executor = Executors.newCachedThreadPool();
        private final AtomicBoolean running = new AtomicBoolean(true);
        Fixture() throws Exception {
            server = new ServerSocket(0, 20, InetAddress.getByName("127.0.0.1"));
            executor.submit(() -> { while (running.get()) try { Socket socket = server.accept(); executor.submit(() -> respond(socket)); } catch (Exception ignored) { } });
        }
        String url(String path) { return "http://127.0.0.1:" + server.getLocalPort() + path; }
        private void respond(Socket socket) {
            try (socket; BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8)); OutputStream output = socket.getOutputStream()) {
                String first = reader.readLine(); if (first == null) return;
                String path = first.split(" ", 3)[1].split("\\?", 2)[0]; String type = "text/html; charset=utf-8"; String body;
                if (path.equals("/sitemap.xml")) { type = "application/xml; charset=utf-8"; body = "<?xml version='1.0'?><urlset><url><loc>"+url("/sitemap-child")+"</loc></url></urlset>"; }
                else if (path.equals("/app.js")) { type = "application/javascript"; body = "window.externalFixture = true;"; }
                else if (path.equals("/sitemap-child.js")) { type = "application/javascript"; body = "window.sitemapFixture = true;"; }
                else if (path.equals("/frame")) body = "<!doctype html><title>Frame</title><script>window.frameFixture = true;</script>";
                else if (path.equals("/child")) body = "<!doctype html><title>Child</title><script>window.childFixture = true;</script>";
                else if (path.equals("/sitemap-child")) body = "<!doctype html><title>Sitemap child</title><script src='/sitemap-child.js'></script>";
                else body = "<!doctype html><html><head><title>Fixture</title><script src='/app.js'></script><script>window.inlineFixture = true;</script></head><body><iframe src='/frame'></iframe><a href='/child'>child</a></body></html>";
                byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                String headers = "HTTP/1.1 200 OK\r\nContent-Type: " + type + "\r\nContent-Length: " + bytes.length + "\r\nContent-Security-Policy: default-src 'self'; frame-src 'self'\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
                output.write(headers.getBytes(StandardCharsets.US_ASCII)); output.write(bytes); output.flush();
            } catch (Exception ignored) { }
        }
        @Override public void close() throws Exception { running.set(false); server.close(); executor.shutdownNow(); }
    }
}
