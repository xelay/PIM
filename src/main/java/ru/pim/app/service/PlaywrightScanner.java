package ru.pim.app.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.microsoft.playwright.Browser;
import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.Page;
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
import java.util.concurrent.ConcurrentHashMap;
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
        this.policy = policy; this.json = json; this.maxPages = maxPages; this.timeoutMs = timeoutMs; this.maxResourceBytes = maxResourceBytes;
    }

    public ScanResult scan(SiteRecord site) {
        Map<String, ScanObservation> evidence = new ConcurrentHashMap<>();
        List<String> errors = new ArrayList<>();
        Set<String> visited = new LinkedHashSet<>();
        URI base;
        try { base = policy.validateHttpUrl(site.baseUrl()); }
        catch (Exception ex) { return new ScanResult(List.of(), 0, 0, 1, safeMessage(ex)); }
        Deque<QueuedUrl> queue = new ArrayDeque<>();
        for (String start : site.startUrls()) queue.add(new QueuedUrl(start, 0));
        int verified = 0;
        try (Playwright playwright = Playwright.create()) {
            Browser browser = playwright.chromium().launch(new BrowserTypeOptions().options());
            try (BrowserContext context = browser.newContext()) {
                configureCookies(context, site);
                configureRoutes(context, site);
                context.onResponse(response -> captureResponse(response, evidence));
                queueSitemapPages(context,site,queue);
                while (!queue.isEmpty() && visited.size() < maxPages) {
                    QueuedUrl next = queue.removeFirst();
                    URI pageUri;
                    try {
                        pageUri = policy.canonicalHttpUrl(next.url());
                        if (!policy.isSameOrigin(site.baseUrl(), pageUri.toString()) || !pageUri.getScheme().startsWith("http")) continue;
                        policy.requirePublicHost(pageUri.getHost());
                    } catch (Exception ex) { continue; }
                    String normalized = pageUri.toString();
                    if (!visited.add(normalized)) continue;
                    try (Page page = context.newPage()) {
                        page.setDefaultNavigationTimeout(timeoutMs);
                        var response = page.navigate(normalized, new Page.NavigateOptions().setWaitUntil(WaitUntilState.DOMCONTENTLOADED));
                        if (response == null) { errors.add(normalized + " did not return a document response"); continue; }
                        if (response.status() == 401 || response.status() == 403) { errors.add(normalized + " access denied (HTTP " + response.status() + ")"); continue; }
                        if (response.status() >= 400) { errors.add(normalized + " returned HTTP " + response.status()); continue; }
                        if (isLoginPage(page)) { errors.add(normalized + " appears to show a login form; page is unverified"); continue; }
                        verified++;
                        collectInlineScripts(page, normalized, evidence);
                        collectFrames(page, evidence);
                        if (next.depth() < site.maxDepth()) {
                            Object links = page.evaluate("Array.from(document.querySelectorAll('a[href]')).map(a => a.href)");
                            if (links instanceof List<?> list) for (Object link : list) {
                                String candidate;
                                try { candidate = policy.canonicalHttpUrl(link.toString()).toString(); } catch (IllegalArgumentException ex) { continue; }
                                if (policy.isSameOrigin(site.baseUrl(), candidate) && !visited.contains(candidate)) queue.addLast(new QueuedUrl(candidate, next.depth() + 1));
                            }
                        }
                    } catch (Exception ex) {
                        errors.add(normalized + " " + safeMessage(ex));
                    }
                }
            } finally { browser.close(); }
        } catch (Exception ex) {
            errors.add("Browser scan failed: " + safeMessage(ex));
        }
        List<ScanObservation> observations = evidence.values().stream().sorted(Comparator.comparing(ScanObservation::kind).thenComparing(ScanObservation::url)).toList();
        String message = errors.isEmpty() ? "Scan completed" : String.join("; ", errors.stream().limit(8).toList());
        return new ScanResult(observations, visited.size(), verified, errors.size(), message);
    }

    private record QueuedUrl(String url, int depth) { }
    private static class BrowserTypeOptions {
        com.microsoft.playwright.BrowserType.LaunchOptions options() {
            return new com.microsoft.playwright.BrowserType.LaunchOptions().setHeadless(true).setChromiumSandbox(true);
        }
    }

    public Map<String, Object> testAccess(SiteRecord site) {
        URI uri = policy.validateHttpUrl(site.baseUrl());
        try (Playwright playwright = Playwright.create()) {
            Browser browser = playwright.chromium().launch(new BrowserTypeOptions().options());
            try (BrowserContext context = browser.newContext()) {
                configureCookies(context, site); configureRoutes(context, site);
                List<Map<String,Object>> checks = new ArrayList<>(); boolean allAccessible = true;
                for (String target : site.startUrls()) try (Page page = context.newPage()) {
                    page.setDefaultNavigationTimeout(Math.min(timeoutMs, 15000));
                    var response = page.navigate(target, new Page.NavigateOptions().setWaitUntil(WaitUntilState.DOMCONTENTLOADED));
                    int status = response == null ? 0 : response.status(); boolean accessible = response != null && status >= 200 && status < 400;
                    if (accessible && isLoginPage(page)) accessible = false;
                    allAccessible &= accessible;
                    checks.add(Map.of("url", policy.redactSensitiveUrl(target), "accessible", accessible, "httpStatus", status, "title", page.title() == null ? "" : page.title(), "loginPage", !accessible && status >= 200 && status < 400));
                }
                return Map.of("accessible", allAccessible, "httpStatus", checks.isEmpty() ? 0 : checks.get(0).get("httpStatus"),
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
                if(!policy.isSafeReadUrl(target)){route.abort();return;}
                policy.requirePublicHost(requestUri.getHost());
                throttleHost(requestUri.getHost());
                Map<String, String> headers = new HashMap<>(route.request().headers());
                if (policy.isSameOrigin(site.baseUrl(), target)) addAuthHeader(headers, site);
                route.resume(new com.microsoft.playwright.Route.ResumeOptions().setHeaders(headers));
            } catch (Exception denied) { route.abort(); }
        });
    }

    private void queueSitemapPages(BrowserContext context,SiteRecord site,Deque<QueuedUrl> queue){
        try{
            URI origin=URI.create(site.baseUrl());String root=origin.getScheme()+"://"+origin.getRawAuthority()+"/sitemap.xml";
            if(!policy.isSafeReadUrl(root))return;
            try(Page page=context.newPage()){
                page.setDefaultNavigationTimeout(Math.min(timeoutMs,10000));var response=page.navigate(root,new Page.NavigateOptions().setWaitUntil(WaitUntilState.DOMCONTENTLOADED));
                if(response==null||response.status()<200||response.status()>=300)return;
                Object locs=page.evaluate("() => Array.from(document.getElementsByTagName('*')).filter(e => e.localName === 'loc').map(e => e.textContent.trim())");
                if(locs instanceof List<?> list)for(Object item:list){try{URI target=policy.canonicalHttpUrl(item.toString());if(policy.isSameOrigin(site.baseUrl(),target.toString())&&!target.getPath().toLowerCase(Locale.ROOT).endsWith(".xml"))queue.addLast(new QueuedUrl(target.toString(),0));}catch(RuntimeException ignored){}}
            }
        }catch(Exception ignored){ }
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

    private void captureResponse(com.microsoft.playwright.Response response, Map<String, ScanObservation> out) {
        try {
            Map<String, String> headers = new java.util.TreeMap<>(String.CASE_INSENSITIVE_ORDER);
            response.allHeaders().forEach((key, value) -> {
                String normalized = key.toLowerCase(Locale.ROOT);
                if (normalized.equals("set-cookie")) value = redactSetCookie(value);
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
                put(out, new ScanObservation("HEADER", policy.redactSensitiveUrl(response.url()), sha256(stableContent.getBytes(StandardCharsets.UTF_8)), content, responseMetadata(response, headers)));
            }
            String type = response.request().resourceType();
            String contentType = headers.getOrDefault("content-type", "").toLowerCase(Locale.ROOT);
            boolean script = type.equalsIgnoreCase("script") || contentType.contains("javascript") || contentType.contains("ecmascript");
            boolean wasm = contentType.contains("application/wasm") || response.url().toLowerCase(Locale.ROOT).matches(".*\\.wasm(?:[?#].*)?$");
            if (script || wasm) {
                byte[] body = response.body();
                if (body.length <= maxResourceBytes) {
                    String kind = wasm ? "WASM" : "JS";
                    Map<String,Object> metadata = new LinkedHashMap<>();
                    metadata.put("encoding", wasm ? "base64" : "utf-8");
                    try { metadata.putAll(json.readValue(responseMetadata(response, headers), new com.fasterxml.jackson.core.type.TypeReference<Map<String,Object>>() {})); } catch (Exception ignored) { }
                    String evidence = wasm ? Base64.getEncoder().encodeToString(body) : new String(body, StandardCharsets.UTF_8);
                    put(out, new ScanObservation(kind, policy.redactSensitiveUrl(response.url()), sha256(body), evidence, json.writeValueAsString(metadata)));
                }
            }
        } catch (Exception ignored) { }
    }

    private void collectInlineScripts(Page page, String pageUrl, Map<String, ScanObservation> out) {
        try {
            @SuppressWarnings("unchecked") List<Map<String, Object>> scripts = (List<Map<String, Object>>) page.locator("script:not([src])").evaluateAll("els => els.map(e => ({type:e.type || '', body:e.textContent || ''}))");
            int index = 0;
            for (Map<String, Object> script : scripts) {
                String type = String.valueOf(script.get("type")).toLowerCase(Locale.ROOT);
                if (!type.isBlank() && !type.contains("javascript") && !type.equals("module") && !type.contains("ecmascript")) continue;
                String body = String.valueOf(script.get("body")); if (body.isBlank()) continue;
                String url = pageUrl + (pageUrl.contains("#") ? "&" : "#") + "inline-script-" + index++;
                Map<String,Object> metadata = new LinkedHashMap<>(); metadata.put("inline", true); metadata.put("_sourcePage", policy.redactSensitiveUrl(pageUrl));
                put(out, new ScanObservation("JS", url, sha256(body.getBytes(StandardCharsets.UTF_8)), body, json.writeValueAsString(metadata)));
            }
        } catch (Exception ignored) { }
    }

    private void collectFrames(Page page, Map<String, ScanObservation> out) {
        for (Page framePage : List.of(page)) {
            for (com.microsoft.playwright.Frame frame : framePage.frames()) {
                if (frame.parentFrame() == null) continue;
                String url = frame.url();
                if (url == null || url.isBlank() || url.equals("about:blank")) continue;
                String safeUrl = policy.redactSensitiveUrl(url);
                Map<String,Object> metadata = new LinkedHashMap<>(); metadata.put("_sourcePage", policy.redactSensitiveUrl(frame.parentFrame().url()));
                String metadataJson; try { metadataJson = json.writeValueAsString(metadata); } catch (Exception ex) { metadataJson = "{}"; }
                put(out, new ScanObservation("IFRAME", safeUrl, sha256(safeUrl.getBytes(StandardCharsets.UTF_8)), safeUrl, metadataJson));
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
    private String responseMetadata(com.microsoft.playwright.Response response, Map<String,String> headers) {
        Map<String,Object> metadata = new LinkedHashMap<>(headers);
        try { metadata.put("_sourcePage", policy.redactSensitiveUrl(response.request().frame().url())); }
        catch (Exception ignored) { }
        try { return json.writeValueAsString(metadata); } catch (Exception ex) { return "{}"; }
    }
}
