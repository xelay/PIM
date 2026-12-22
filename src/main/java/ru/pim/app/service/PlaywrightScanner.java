package ru.pim.app.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.microsoft.playwright.Browser;
import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.Frame;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.Request;
import com.microsoft.playwright.Response;
import com.microsoft.playwright.options.LoadState;
import com.microsoft.playwright.Playwright;
import com.microsoft.playwright.options.Cookie;
import com.microsoft.playwright.options.WaitUntilState;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import ru.pim.app.domain.SiteRecord;

@Service
public class PlaywrightScanner {
    private final UrlPolicy policy;
    private final ObjectMapper json;
    private final int maxPages;
    private final int timeoutMs;
    private final int maxResourceBytes;

    public PlaywrightScanner(UrlPolicy policy, ObjectMapper json,
            @Value("${pim.scanner.max-pages:1000}") int maxPages,
            @Value("${pim.scanner.navigation-timeout-ms:30000}") int timeoutMs,
            @Value("${pim.scanner.max-resource-bytes:5242880}") int maxResourceBytes) {
        if (maxPages < 1 || timeoutMs < 1 || maxResourceBytes < 1)
            throw new IllegalArgumentException("Scanner limits must be positive");
        this.policy = policy;
        this.json = json;
        this.maxPages = Math.min(maxPages, 1000);
        this.timeoutMs = timeoutMs;
        this.maxResourceBytes = maxResourceBytes;
    }

    public ScanResult scan(SiteRecord site) {
        Map<String, ScanObservation> evidence = new LinkedHashMap<>();
        List<String> errors = new ArrayList<>();
        Set<String> discovered = new LinkedHashSet<>();
        Deque<QueuedUrl> queue = new ArrayDeque<>();
        try {
            policy.validateHttpUrl(site.baseUrl());
            for (String start : site.startUrls()) enqueue(site, start, 0, queue, discovered);
        } catch (Exception ex) { return new ScanResult(List.of(), 0, 0, 1, safeMessage(ex)); }

        int verified = 0;
        try (Playwright playwright = Playwright.create();
             Browser browser = playwright.chromium().launch(new BrowserTypeOptions().options());
             BrowserContext context = browser.newContext()) {
            configureCookies(context, site);
            configureRoutes(context, site);
            queueSitemapPages(context, site, queue, discovered, errors);
            int attempted = 0;
            while (!queue.isEmpty() && attempted < maxPages) {
                QueuedUrl next = queue.removeFirst();
                attempted++;
                try (Page page = context.newPage()) {
                    if (inspectPage(page, site, next, queue, discovered, evidence, errors)) verified++;
                } catch (Exception ex) {
                    errors.add(policy.redactSensitiveUrl(next.url()) + " " + safeMessage(ex));
                }
            }
            if (!queue.isEmpty()) errors.add("Page limit reached, skipped " + queue.size() + " pages");
        } catch (Exception ex) {
            errors.add("Browser scan failed: " + safeMessage(ex));
        }
        List<ScanObservation> observations = evidence.values().stream().sorted(Comparator.comparing(ScanObservation::kind).thenComparing(ScanObservation::url)).toList();
        String message = errors.isEmpty() ? "Scan completed" : String.join("; ", errors.stream().limit(8).toList());
        return new ScanResult(observations, discovered.size(), verified, errors.size(), message);
    }

    private void enqueue(SiteRecord site, String url, int depth, Deque<QueuedUrl> queue, Set<String> discovered) {
        URI target = policy.canonicalHttpUrl(url);
        if (!policy.isSameOrigin(site.baseUrl(), target.toString())) return;
        String normalized = target.getRawPath().isEmpty() ? target.resolve("/" + (target.getRawQuery() == null
                ? "" : "?" + target.getRawQuery())).toString() : target.toString();
        if (discovered.add(normalized)) queue.addLast(new QueuedUrl(normalized, depth));
    }

    private boolean inspectPage(Page page, SiteRecord site, QueuedUrl next, Deque<QueuedUrl> queue,
                                Set<String> discovered, Map<String,ScanObservation> evidence, List<String> errors) {
        // Keep responses page-local until the document has passed the access check.
        List<Response> responses = new ArrayList<>();
        Set<Request> pending = new LinkedHashSet<>();
        List<String> failed = new ArrayList<>();
        page.onResponse(responses::add);
        page.onRequest(request -> { if (monitored(request)) pending.add(request); });
        page.onRequestFinished(pending::remove);
        page.onRequestFailed(request -> {
            if (pending.remove(request)) failed.add(policy.redactSensitiveUrl(request.url()) + " failed to load");
        });
        page.setDefaultNavigationTimeout(timeoutMs);
        Response response = page.navigate(next.url(), new Page.NavigateOptions().setWaitUntil(WaitUntilState.LOAD));
        if (response == null || !response.ok() || !policy.isSameOrigin(site.baseUrl(), page.url()) || isLoginPage(page)) {
            String reason = response == null ? "no response" : !response.ok() ? "HTTP " + response.status()
                    : !policy.isSameOrigin(site.baseUrl(), page.url()) ? "redirected outside site" : "login form";
            errors.add(policy.redactSensitiveUrl(next.url()) + " unverified: " + reason);
            return false;
        }
        // Allow scripts inserted during load to finish, without waiting forever for background traffic.
        try {
            page.waitForLoadState(LoadState.NETWORKIDLE, new Page.WaitForLoadStateOptions().setTimeout(Math.min(timeoutMs, 1500)));
        } catch (com.microsoft.playwright.TimeoutError ignored) { }
        errors.addAll(failed);
        for (Request request : pending) errors.add(policy.redactSensitiveUrl(request.url()) + " did not finish loading");
        for (Response item : List.copyOf(responses)) {
            if (!pending.contains(item.request())) captureResponse(item, evidence, errors);
        }
        collectInlineScripts(page.mainFrame(), next.url(), evidence, errors);
        collectFrames(page, evidence, errors);
        if (next.depth() < site.maxDepth()) {
            Object links = page.evaluate("Array.from(document.querySelectorAll('a[href]')).map(a => a.href)");
            if (links instanceof List<?> list) for (Object link : list) {
                try { enqueue(site, link.toString(), next.depth() + 1, queue, discovered); }
                catch (IllegalArgumentException ignored) { /* Not a crawlable link. */ }
            }
        }
        return true;
    }

    private boolean monitored(Request request) {
        return request.resourceType().equals("document") || request.resourceType().equals("script")
                || request.url().toLowerCase(Locale.ROOT).matches(".*\\.wasm(?:[?#].*)?$");
    }

    private record QueuedUrl(String url, int depth) { }
    private static class BrowserTypeOptions {
        com.microsoft.playwright.BrowserType.LaunchOptions options() {
            return new com.microsoft.playwright.BrowserType.LaunchOptions().setHeadless(true).setChromiumSandbox(true);
        }
    }

    public Map<String, Object> testAccess(SiteRecord site) {
        policy.validateHttpUrl(site.baseUrl());
        try (Playwright playwright = Playwright.create()) {
            Browser browser = playwright.chromium().launch(new BrowserTypeOptions().options());
            try (BrowserContext context = browser.newContext()) {
                configureCookies(context, site); configureRoutes(context, site);
                List<Map<String,Object>> checks = new ArrayList<>(); boolean allAccessible = true;
                for (String target : site.startUrls()) try (Page page = context.newPage()) {
                    page.setDefaultNavigationTimeout(Math.min(timeoutMs, 15000));
                    var response = page.navigate(target, new Page.NavigateOptions().setWaitUntil(WaitUntilState.DOMCONTENTLOADED));
                    int status = response == null ? 0 : response.status();
                    boolean login = response != null && response.ok() && isLoginPage(page);
                    boolean accessible = response != null && response.ok() && !login && policy.isSameOrigin(site.baseUrl(), page.url());
                    allAccessible &= accessible;
                    checks.add(Map.of("url", policy.redactSensitiveUrl(target), "accessible", accessible,
                            "httpStatus", status, "title", page.title(), "loginPage", login));
                } catch (Exception ex) {
                    allAccessible = false;
                    checks.add(Map.of("url", policy.redactSensitiveUrl(target), "accessible", false,
                            "httpStatus", 0, "title", "", "loginPage", false, "message", safeMessage(ex)));
                }
                return Map.of("accessible", allAccessible && !checks.isEmpty(), "httpStatus", checks.isEmpty() ? 0 : checks.get(0).get("httpStatus"),
                        "checks", checks, "message", checks.stream().filter(c -> Boolean.TRUE.equals(c.get("accessible"))).count() + "/" + checks.size() + " direct URLs accessible");
            } finally { browser.close(); }
        } catch (Exception ex) { return Map.of("accessible", false, "httpStatus", 0, "title", "", "message", safeMessage(ex)); }
    }

    private void configureRoutes(BrowserContext context, SiteRecord site) {
        context.route("**/*", route -> {
            try {
                String target = route.request().url();
                URI requestUri = URI.create(target);
                if (requestUri.getScheme() == null || (!requestUri.getScheme().equalsIgnoreCase("http") && !requestUri.getScheme().equalsIgnoreCase("https"))) { route.abort(); return; }
                if (!List.of("GET", "HEAD", "OPTIONS").contains(route.request().method()) || !policy.isSafeReadUrl(target)) {
                    route.abort();
                    return;
                }
                policy.requirePublicHost(requestUri.getHost());
                throttleHost(requestUri.getHost());
                Map<String, String> headers = new HashMap<>(route.request().headers());
                if (policy.isSameOrigin(site.baseUrl(), target)) addAuthHeader(headers, site);
                route.resume(new com.microsoft.playwright.Route.ResumeOptions().setHeaders(headers));
            } catch (Exception denied) { route.abort(); }
        });
    }

    private void queueSitemapPages(BrowserContext context, SiteRecord site, Deque<QueuedUrl> queue,
                                   Set<String> discovered, List<String> errors) {
        String root = URI.create(site.baseUrl()).resolve("/sitemap.xml").toString();
        try (Page page = context.newPage()) {
            page.setDefaultNavigationTimeout(Math.min(timeoutMs, 10000));
            Response response = page.navigate(root, new Page.NavigateOptions().setWaitUntil(WaitUntilState.DOMCONTENTLOADED));
            if (response == null || response.status() >= 500) {
                errors.add("Sitemap unavailable");
                return;
            }
            if (!response.ok() || !policy.isSameOrigin(site.baseUrl(), page.url())) return;
            Object locs = page.evaluate("() => Array.from(document.getElementsByTagName('*')).filter(e => e.localName === 'loc').map(e => e.textContent.trim())");
            if (locs instanceof List<?> list) for (Object item : list) {
                try {
                    URI target = policy.canonicalHttpUrl(item.toString());
                    if (!target.getPath().toLowerCase(Locale.ROOT).endsWith(".xml"))
                        enqueue(site, target.toString(), 0, queue, discovered);
                } catch (IllegalArgumentException ignored) { /* Not a crawlable page. */ }
            }
        } catch (Exception ex) { errors.add("Sitemap unavailable: " + safeMessage(ex)); }
    }

    private void addAuthHeader(Map<String, String> headers, SiteRecord site) {
        Map<String, Object> auth = site.auth();
        if (site.authType().equals("BASIC")) {
            String pair = auth.getOrDefault("username", "") + ":" + auth.getOrDefault("password", "");
            headers.put("authorization", "Basic " + Base64.getEncoder().encodeToString(pair.getBytes(StandardCharsets.UTF_8)));
        } else if (site.authType().equals("TOKEN")) {
            headers.put(auth.getOrDefault("headerName", "Authorization").toString(), auth.get("token").toString());
        } else if (site.authType().equals("HEADERS") && auth.get("headers") instanceof Map<?, ?> map) {
            map.forEach((key, value) -> headers.put(key.toString(), value.toString()));
        }
    }

    private void configureCookies(BrowserContext context, SiteRecord site) {
        if (!site.authType().equals("COOKIES")) return;
        String raw = String.valueOf(site.auth().getOrDefault("cookies", ""));
        List<Cookie> cookies = new ArrayList<>();
        for (String part : raw.split(";")) {
            String[] pair = part.trim().split("=", 2);
            if (pair.length == 2 && !pair[0].isBlank()) cookies.add(new Cookie(pair[0].trim(), pair[1].trim()).setDomain(URI.create(site.baseUrl()).getHost()).setPath("/").setSecure(site.baseUrl().startsWith("https:")));
        }
        if (!cookies.isEmpty()) context.addCookies(cookies);
    }

    private void captureResponse(Response response, Map<String, ScanObservation> out, List<String> errors) {
        String url = policy.redactSensitiveUrl(response.url());
        if (!response.ok()) {
            if (response.status() >= 400 && monitored(response.request()))
                errors.add(url + " returned HTTP " + response.status());
            return;
        }
        try {
            Map<String, String> headers = new java.util.TreeMap<>(String.CASE_INSENSITIVE_ORDER);
            response.allHeaders().forEach((key, value) -> {
                String normalized = key.toLowerCase(Locale.ROOT);
                if (normalized.equals("set-cookie")) {
                    value = String.join("\n", response.headerValues("set-cookie").stream().map(this::redactSetCookie).toList());
                }
                if (List.of("authorization", "proxy-authorization", "www-authenticate", "proxy-authenticate").contains(normalized)) value = "[REDACTED]";
                if (normalized.equals("content-security-policy") || normalized.equals("content-security-policy-report-only")) value=value.replaceAll("(?i)nonce-[^'\\s;]+","nonce-[REDACTED]");
                if (normalized.equals("location")) value = redactLocation(response.url(), value);
                headers.put(normalized, value);
            });
            if (!headers.isEmpty()) {
                String content = json.writeValueAsString(headers);
                Map<String, String> stable = new java.util.TreeMap<>(headers);
                List.of("date", "content-length", "etag", "last-modified", "expires", "age", "content-encoding", "x-request-id", "x-correlation-id", "traceparent", "server-timing").forEach(stable::remove);
                String stableContent = json.writeValueAsString(stable);
                put(out, new ScanObservation("HEADER", policy.redactSensitiveUrl(response.url()), sha256(stableContent.getBytes(StandardCharsets.UTF_8)), content, json.writeValueAsString(responseMetadata(response, headers))));
            }
            String type = response.request().resourceType();
            String contentType = headers.getOrDefault("content-type", "").toLowerCase(Locale.ROOT);
            boolean script = type.equalsIgnoreCase("script") || contentType.contains("javascript") || contentType.contains("ecmascript");
            boolean wasm = contentType.contains("application/wasm") || response.url().toLowerCase(Locale.ROOT).matches(".*\\.wasm(?:[?#].*)?$");
            if (!script && !wasm) return;
            if (Long.parseLong(headers.getOrDefault("content-length", "0")) > maxResourceBytes) {
                errors.add(url + " exceeds the resource size limit");
                return;
            }
            byte[] body = response.body();
            if (body.length > maxResourceBytes) {
                errors.add(url + " exceeds the resource size limit");
                return;
            }
            Map<String,Object> metadata = responseMetadata(response, headers);
            metadata.put("encoding", wasm ? "base64" : "utf-8");
            metadata.put("_size", body.length);
            String evidence = wasm ? Base64.getEncoder().encodeToString(body) : new String(body, StandardCharsets.UTF_8);
            put(out, new ScanObservation(wasm ? "WASM" : "JS", url, sha256(body), evidence, json.writeValueAsString(metadata)));
        } catch (Exception ex) {
            errors.add(url + " could not collect evidence: " + safeMessage(ex));
        }
    }

    private void collectInlineScripts(Frame page, String pageUrl, Map<String, ScanObservation> out, List<String> errors) {
        try {
            @SuppressWarnings("unchecked") List<Map<String, Object>> scripts = (List<Map<String, Object>>) page.locator("script:not([src])").evaluateAll("els => els.map(e => ({type:e.type || '', body:e.textContent || ''}))");
            int index = 0;
            for (Map<String, Object> script : scripts) {
                String type = String.valueOf(script.get("type")).toLowerCase(Locale.ROOT);
                if (!type.isBlank() && !type.contains("javascript") && !type.equals("module") && !type.contains("ecmascript")) continue;
                String body = String.valueOf(script.get("body")); if (body.isBlank()) continue;
                String source = policy.redactSensitiveUrl(pageUrl);
                String url = source + "#inline-script-" + index++;
                byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                if (bytes.length > maxResourceBytes) {
                    errors.add(url + " exceeds the resource size limit");
                    continue;
                }
                Map<String,Object> metadata = Map.of("inline", true, "_sourcePage", source, "_size", bytes.length);
                put(out, new ScanObservation("JS", url, sha256(bytes), body, json.writeValueAsString(metadata)));
            }
        } catch (Exception ex) {
            errors.add(policy.redactSensitiveUrl(pageUrl) + " could not collect inline scripts: " + safeMessage(ex));
        }
    }

    private void collectFrames(Page page, Map<String, ScanObservation> out, List<String> errors) {
        for (Frame frame : page.frames()) {
            if (frame.parentFrame() == null) continue;
            String url = frame.url();
            if (url == null || url.isBlank() || url.equals("about:blank")) continue;
            String safeUrl = policy.redactSensitiveUrl(url);
            String source = policy.redactSensitiveUrl(frame.parentFrame().url());
            try {
                String metadata = json.writeValueAsString(Map.of("_sourcePage", source));
                put(out, new ScanObservation("IFRAME", safeUrl, sha256(safeUrl.getBytes(StandardCharsets.UTF_8)), safeUrl, metadata));
                collectInlineScripts(frame, safeUrl, out, errors);
            } catch (Exception ex) {
                errors.add(safeUrl + " could not collect iframe: " + safeMessage(ex));
            }
        }
    }

    private void put(Map<String, ScanObservation> out, ScanObservation observation) { out.put(observation.kind() + "|" + observation.url(), observation); }
    private String sha256(byte[] input) {
        try { byte[] hash = MessageDigest.getInstance("SHA-256").digest(input); StringBuilder sb = new StringBuilder(); for (byte b : hash) sb.append(String.format("%02x", b)); return sb.toString(); }
        catch (Exception ex) { throw new IllegalStateException(ex); }
    }
    private String safeMessage(Exception ex) { String message = ex.getMessage(); if (message == null) return ex.getClass().getSimpleName(); String safe = message.replaceAll("[\\r\\n]+", " "); safe=java.util.regex.Pattern.compile("https?://[^\\s\\\"'<>]+",java.util.regex.Pattern.CASE_INSENSITIVE).matcher(safe).replaceAll(m->java.util.regex.Matcher.quoteReplacement(policy.redactSensitiveUrl(m.group())));return safe.substring(0, Math.min(safe.length(), 180)); }
    private String redactSetCookie(String value){int semicolon=value.indexOf(';');String cookie=semicolon<0?value:value.substring(0,semicolon);int equals=cookie.indexOf('=');String masked=equals<0?"[REDACTED]":cookie.substring(0,equals+1)+"[REDACTED]";return semicolon<0?masked:masked+value.substring(semicolon);}
    private void throttleHost(String host){try{long wait;synchronized(hostNextRequest){long now=System.nanoTime();long previous=hostNextRequest.getOrDefault(host,0L);wait=previous-now;if(wait<0)wait=0;hostNextRequest.put(host,now+wait+java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(75));}if(wait>0)java.util.concurrent.TimeUnit.NANOSECONDS.sleep(wait);}catch(InterruptedException ex){Thread.currentThread().interrupt();throw new IllegalStateException("Request throttling interrupted",ex);}}
    private final Map<String,Long> hostNextRequest=new java.util.HashMap<>();
    private boolean isLoginPage(Page page) {
        try { return Boolean.TRUE.equals(page.evaluate("() => Boolean(document.querySelector('input[type=password]'))")); }
        catch (Exception ex) { return false; }
    }
    private String redactLocation(String responseUrl, String location) {
        try { return policy.redactSensitiveUrl(URI.create(responseUrl).resolve(location).toString()); }
        catch (RuntimeException ex) { return location; }
    }
    private Map<String,Object> responseMetadata(Response response, Map<String,String> headers) {
        Map<String,Object> metadata = new LinkedHashMap<>(headers);
        try { metadata.put("_sourcePage", policy.redactSensitiveUrl(response.request().frame().url())); }
        catch (Exception ignored) { }
        metadata.put("_status", response.status());
        return metadata;
    }
}
