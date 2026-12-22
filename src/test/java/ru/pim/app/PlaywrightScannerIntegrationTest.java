package ru.pim.app;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
    private PlaywrightScanner scanner(int maxPages, int maxSize) {
        UrlPolicy local = new UrlPolicy() {
            @Override public void requirePublicHost(String host) {
                if (!host.equals("127.0.0.1")) throw new IllegalArgumentException("Only local fixtures are allowed");
            }
        };
        return new PlaywrightScanner(local, new ObjectMapper(), maxPages, 5000, maxSize);
    }

    private SiteRecord site(Fixture fixture, String path) {
        String url = fixture.url(path);
        return new SiteRecord(1,"fixture",url,List.of(url),1,"0 0 2 ? * MON","NONE",true,Map.of());
    }

    @Test void crawlsLocalFixtureAndCollectsScriptsHeadersAndIframe() throws Exception {
        try (Fixture fixture = new Fixture()) {
            SiteRecord site = site(fixture, "/");
            PlaywrightScanner scanner = scanner(30, 100000);

            var result = scanner.scan(site);

            assertEquals(0, result.errors(), result.message());
            assertEquals(3, result.pagesVerified());
            assertTrue(result.observations().stream().anyMatch(o -> o.kind().equals("JS") && o.url().contains("/app.js")));
            assertTrue(result.observations().stream().anyMatch(o -> o.kind().equals("JS") && o.evidence().contains("inlineFixture")));
            assertTrue(result.observations().stream().anyMatch(o -> o.kind().equals("IFRAME") && o.url().contains("/frame")));
            assertTrue(result.observations().stream().anyMatch(o -> o.kind().equals("JS") && o.evidence().contains("frameFixture")));
            assertTrue(result.observations().stream().anyMatch(o -> o.kind().equals("JS") && o.url().endsWith("/dynamic.js")));
            assertTrue(result.observations().stream().anyMatch(o -> o.kind().equals("WASM") && o.url().endsWith("/module.wasm")));
            assertTrue(result.observations().stream().anyMatch(o -> o.kind().equals("HEADER") && o.evidence().contains("content-security-policy")));
            assertTrue(result.observations().stream().anyMatch(o -> o.kind().equals("JS") && o.url().contains("/sitemap-child.js")));
            assertFalse(result.observations().stream().anyMatch(o -> o.url().contains("sitemap.xml")));
            var headers = result.observations().stream().filter(o -> o.kind().equals("HEADER") && o.url().equals(fixture.url("/"))).findFirst().orElseThrow();
            assertTrue(headers.evidence().contains("second=[REDACTED]"));
            assertFalse(headers.metadataJson().contains("cookieValue"));
        }
    }

    @Test void reachingThePageLimitReportsIncompleteCoverage() throws Exception {
        try (Fixture fixture = new Fixture()) {
            var result = scanner(1,100000).scan(site(fixture, "/"));
            assertEquals(1, result.pagesVerified());
            assertEquals(3, result.pagesTotal());
            assertTrue(result.errors() > 0);
        }
    }

    @Test void failedPagesDoNotPolluteEvidenceAndFailedScriptsDoNotReplaceGoodCode() throws Exception {
        try (Fixture fixture = new Fixture()) {
            String base = fixture.url("/login");
            var site = new SiteRecord(1, "fixture", base, List.of(base,fixture.url("/denied"),fixture.url("/broken")),
                    0, "0 0 2 ? * MON", "NONE", true, Map.of());
            var result = scanner(20,100000).scan(site);
            assertEquals(2, result.pagesVerified(), result.message());
            assertTrue(result.errors() >= 3, result.message());
            assertFalse(result.observations().stream().anyMatch(o -> o.url().contains("/login") || o.url().contains("/denied")));
            assertFalse(result.observations().stream().anyMatch(o -> o.kind().equals("JS") && o.url().contains("missing.js")));
        }
    }

    @Test void overSizeResourcesMarkTheScanPartial() throws Exception {
        try (Fixture fixture = new Fixture()) {
            var result = scanner(30, 5).scan(site(fixture, "/"));
            assertTrue(result.errors() > 0);
            assertFalse(result.observations().stream().anyMatch(o -> o.kind().equals("JS") || o.kind().equals("WASM")));
        }
    }

    @Test void accessCheckReturnsOneResultForEveryDirectUrl() throws Exception {
        try (Fixture fixture = new Fixture()) {
            String base = fixture.url("/child");
            var site = new SiteRecord(1,"fixture",base,List.of(base,fixture.url("/login"),fixture.url("/denied"),fixture.url("/offline")),
                    0,"0 0 2 ? * MON","NONE",true,Map.of());
            var result = scanner(10,100000).testAccess(site);
            assertEquals(false, result.get("accessible"));
            assertEquals(200, result.get("httpStatus"));
            assertEquals(4, ((List<?>)result.get("checks")).size());
        }
    }

    @Test void accessProfilesReachTheExpectedLocalPage() throws Exception {
        try (Fixture fixture = new Fixture()) {
            Map<String,Map<String,Object>> profiles = Map.of(
                    "BASIC", Map.of("username","test","password","fixture"),
                    "COOKIES", Map.of("cookies","fixture=yes; flag=on"),
                    "HEADERS", Map.of("headers",Map.of("X-Fixture","yes")));
            for (var profile : profiles.entrySet()) {
                String url = fixture.url("/profile/" + profile.getKey());
                var site = new SiteRecord(1,"fixture",url,List.of(url),0,"0 0 2 ? * MON",profile.getKey(),true,profile.getValue());
                var result = scanner(10,100000).testAccess(site);
                assertEquals(true,result.get("accessible"),profile.getKey() + " " + result.get("message"));
            }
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
                var requestHeaders = new java.util.TreeMap<String,String>(String.CASE_INSENSITIVE_ORDER);
                String line;
                while ((line = reader.readLine()) != null && !line.isEmpty()) {
                    int colon = line.indexOf(':');
                    if (colon > 0) requestHeaders.put(line.substring(0,colon),line.substring(colon+1).trim());
                }
                String path = first.split(" ", 3)[1].split("\\?", 2)[0]; String type = "text/html; charset=utf-8"; String body;
                String status = "200 OK";
                if (path.equals("/offline")) return;
                if (path.startsWith("/profile/")) {
                    boolean allowed = switch (path) {
                        case "/profile/BASIC" -> "Basic dGVzdDpmaXh0dXJl".equals(requestHeaders.get("Authorization"));
                        case "/profile/COOKIES" -> requestHeaders.getOrDefault("Cookie","").contains("fixture=yes");
                        case "/profile/HEADERS" -> "yes".equals(requestHeaders.get("X-Fixture"));
                        default -> false;
                    };
                    if (!allowed) status = "403 Forbidden";
                    body = "<title>Profile</title>";
                }
                else if (path.equals("/sitemap.xml")) { type = "application/xml; charset=utf-8"; body = "<?xml version='1.0'?><urlset><url><loc>"+url("/sitemap-child")+"</loc></url></urlset>"; }
                else if (path.equals("/login")) body = "<input type='password'><script src='/login.js'></script>";
                else if (path.equals("/login.js")) { type = "application/javascript"; body = "window.login = true;"; }
                else if (path.equals("/denied")) { status = "403 Forbidden"; body = "Denied"; }
                else if (path.equals("/broken")) body = "<script src='/missing.js'></script>";
                else if (path.equals("/missing.js")) { status = "404 Not Found"; body = "Missing script"; }
                else if (path.equals("/app.js")) { type = "application/javascript"; body = """
                        const script = document.createElement('script');
                        script.src='/dynamic.js';
                        document.head.appendChild(script);
                        fetch('/module.wasm').then(r=>r.arrayBuffer());
                        """; }
                else if (path.equals("/dynamic.js")) { type = "application/javascript"; body = "window.loaded = true;"; }
                else if (path.equals("/module.wasm")) { type = "application/wasm"; body = "\0asm\1\0\0\0"; }
                else if (path.equals("/sitemap-child.js")) { type = "application/javascript"; body = "window.sitemapFixture = true;"; }
                else if (path.equals("/frame")) body = "<!doctype html><title>Frame</title><script>window.frameFixture = true;</script>";
                else if (path.equals("/child")) body = "<!doctype html><title>Child</title><script>window.childFixture = true;</script>";
                else if (path.equals("/sitemap-child")) body = "<!doctype html><title>Sitemap child</title><script src='/sitemap-child.js'></script>";
                else body = "<!doctype html><html><head><title>Fixture</title><script src='/app.js'></script><script>window.inlineFixture = true;</script></head><body><iframe src='/frame'></iframe><a href='/child'>child</a></body></html>";
                byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                String headers = "HTTP/1.1 " + status + "\r\nContent-Type: " + type + "\r\nContent-Length: " + bytes.length
                        + "\r\nContent-Security-Policy: default-src 'self'; frame-src 'self'\r\nCache-Control: no-store"
                        + "\r\nSet-Cookie: first=cookieValue1; Path=/\r\nSet-Cookie: second=cookieValue2; HttpOnly\r\nConnection: close\r\n\r\n";
                output.write(headers.getBytes(StandardCharsets.US_ASCII)); output.write(bytes); output.flush();
            } catch (Exception ignored) { }
        }
        @Override public void close() throws Exception { running.set(false); server.close(); executor.shutdownNow(); }
    }
}
