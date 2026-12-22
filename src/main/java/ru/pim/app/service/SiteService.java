package ru.pim.app.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Locale;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;
import ru.pim.app.domain.SiteRecord;

@Service
public class SiteService {
    private final JdbcTemplate jdbc;
    private final ObjectMapper json;
    private final CryptoService crypto;
    private final UrlPolicy urlPolicy;

    public SiteService(JdbcTemplate jdbc, ObjectMapper json, CryptoService crypto, UrlPolicy urlPolicy) {
        this.jdbc = jdbc; this.json = json; this.crypto = crypto; this.urlPolicy = urlPolicy;
    }

    public List<Map<String, Object>> list() {
        return jdbc.query("SELECT s.*, (SELECT MAX(started_at) FROM scans sc WHERE sc.site_id=s.id) last_scan, " +
                "(SELECT id FROM scans sc WHERE sc.site_id=s.id ORDER BY started_at DESC,id DESC LIMIT 1) last_scan_id, " +
                "(SELECT status FROM scans sc WHERE sc.site_id=s.id ORDER BY started_at DESC,id DESC LIMIT 1) last_status, " +
                "(SELECT pages_total FROM scans sc WHERE sc.site_id=s.id ORDER BY started_at DESC,id DESC LIMIT 1) last_pages_total, " +
                "(SELECT pages_verified FROM scans sc WHERE sc.site_id=s.id ORDER BY started_at DESC,id DESC LIMIT 1) last_pages_verified, " +
                "(SELECT COUNT(*) FROM events e WHERE e.site_id=s.id AND e.status IN ('OPEN','IN_PROGRESS')) open_events FROM sites s ORDER BY s.name",
                (rs, n) -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("id", rs.getLong("id")); row.put("name", rs.getString("name")); row.put("url", rs.getString("base_url"));
                    row.put("maxDepth", rs.getInt("max_depth")); row.put("scheduleCron", rs.getString("schedule_cron"));
                    row.put("authType", rs.getString("auth_type")); row.put("authConfigured", rs.getString("auth_ciphertext") != null);
                    row.put("notificationEmail", rs.getString("notification_email"));
                    row.put("enabled", rs.getBoolean("enabled")); row.put("lastScan", rs.getTimestamp("last_scan")); row.put("lastScanStatus", rs.getString("last_status"));
                    row.put("archived",rs.getBoolean("archived"));
                    row.put("lastScanId",rs.getObject("last_scan_id"));
                    row.put("lastPagesTotal", (Integer)rs.getObject("last_pages_total")); row.put("lastPagesVerified", (Integer)rs.getObject("last_pages_verified"));
                    row.put("openEvents", rs.getInt("open_events")); return row;
                });
    }

    public SiteRecord get(long id) {
        return jdbc.query("SELECT * FROM sites WHERE id=? AND archived=FALSE", rs -> {
            if (!rs.next()) return null;
            Map<String, Object> auth = Map.of();
            if (rs.getString("auth_ciphertext") != null) {
                try { auth = json.readValue(crypto.decrypt(rs.getString("auth_ciphertext")), new TypeReference<>() {}); }
                catch (Exception ex) { throw new IllegalStateException("Stored access profile could not be read", ex); }
            }
            List<String> starts = List.of(rs.getString("base_url"));
            try { List<String> parsed = json.readValue(rs.getString("start_urls"), new TypeReference<>() {}); if (parsed != null && !parsed.isEmpty()) starts = parsed; }
            catch (Exception ex) { throw new IllegalStateException("Stored start URLs could not be read", ex); }
            return new SiteRecord(rs.getLong("id"), rs.getString("name"), rs.getString("base_url"), starts, rs.getInt("max_depth"),
                    rs.getString("schedule_cron"), rs.getString("auth_type"), rs.getBoolean("enabled"), auth);
        }, id);
    }

    private record Settings(String name, String url, String starts, int depth, String cron,
                            String type, String ciphertext, String email) {}

    private Settings validate(Map<String, Object> body) {
        String name = requiredText(body, "name", 160);
        URI base = urlPolicy.validateHttpUrl(requiredText(body, "url", 2048));
        List<String> starts = startUrls(body.get("startUrls"), base);
        int depth = number(body.getOrDefault("maxDepth", 3), "maxDepth");
        if (depth < 0 || depth > 12) throw new IllegalArgumentException("Maximum depth must be between 0 and 12");
        String cron = text(body.getOrDefault("scheduleCron", "0 0 2 ? * MON")).trim();
        SiteScheduleService.validateSchedule(cron);
        String email = email(body.get("notificationEmail"));
        if (email == null) throw new IllegalArgumentException("A notification email is required for each monitored site");
        String type = text(body.getOrDefault("authType", "NONE")).toUpperCase(Locale.ROOT);
        if (!List.of("NONE", "BASIC", "TOKEN", "COOKIES", "HEADERS").contains(type))
            throw new IllegalArgumentException("Unsupported access profile type");
        @SuppressWarnings("unchecked")
        Map<String, Object> auth = body.get("auth") instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
        validateAuth(type, auth);
        String authJson = type.equals("NONE") ? "" : write(auth);
        if (authJson.length() > 16000) throw new IllegalArgumentException("Access profile is too large");
        return new Settings(name, base.toString(), write(starts), depth, cron, type, crypto.encrypt(authJson), email);
    }

    public long create(Map<String, Object> body) {
        Settings site = validate(body);
        var key = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            var ps = connection.prepareStatement("""
                    INSERT INTO sites(name,base_url,start_urls,max_depth,schedule_cron,auth_type,auth_ciphertext,notification_email)
                    VALUES(?,?,?,?,?,?,?,?)
                    """, new String[]{"id"});
            ps.setString(1, site.name());
            ps.setString(2, site.url());
            ps.setString(3, site.starts());
            ps.setInt(4, site.depth());
            ps.setString(5, site.cron());
            ps.setString(6, site.type());
            ps.setString(7, site.ciphertext());
            ps.setString(8, site.email());
            return ps;
        }, key);
        return JdbcIds.generatedId(key);
    }

    public void update(long id, Map<String, Object> body) {
        SiteRecord existing = get(id);
        if (existing == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Site not found");
        Map<String, Object> merged = new LinkedHashMap<>();
        merged.put("name", existing.name());
        merged.put("url", existing.baseUrl());
        merged.put("startUrls", existing.startUrls().stream().filter(url -> !url.equals(existing.baseUrl())).toList());
        merged.put("maxDepth", existing.maxDepth());
        merged.put("scheduleCron", existing.scheduleCron());
        merged.put("authType", existing.authType());
        merged.put("notificationEmail", jdbc.queryForObject("SELECT notification_email FROM sites WHERE id=?", String.class, id));
        merged.putAll(body);
        if (!body.containsKey("auth") && existing.authType().equalsIgnoreCase(text(merged.get("authType")))
                && urlPolicy.isSameOrigin(existing.baseUrl(), text(merged.get("url")).trim())) {
            merged.put("auth", existing.auth());
        }
        Settings site = validate(merged);
        int updated = jdbc.update("""
                UPDATE sites SET name=?,base_url=?,start_urls=?,max_depth=?,schedule_cron=?,auth_type=?,
                    auth_ciphertext=?,notification_email=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND archived=FALSE
                """, site.name(), site.url(), site.starts(), site.depth(), site.cron(), site.type(), site.ciphertext(), site.email(), id);
        if (updated == 0) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Site not found");
    }

    public void delete(long id) {
        int updated = jdbc.update("UPDATE sites SET enabled=FALSE,archived=TRUE,updated_at=CURRENT_TIMESTAMP WHERE id=? AND archived=FALSE", id);
        if (updated == 0) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Site not found");
    }

    private void validateAuth(String type, Map<String, Object> auth) {
        if (type.equals("BASIC") && (text(auth.get("username")).isBlank() || text(auth.get("password")).isBlank())) throw new IllegalArgumentException("Basic access needs username and password");
        if (type.equals("TOKEN") && (text(auth.get("headerName")).isBlank() || text(auth.get("token")).isBlank())) throw new IllegalArgumentException("Token access needs a header name and token");
        if (type.equals("TOKEN")) {
            String header = text(auth.get("headerName"));
            if (!header.equalsIgnoreCase("Authorization")) validateHeaderName(header);
            validateHeaderValue(text(auth.get("token")));
        }
        if (type.equals("COOKIES")) {
            String cookies = text(auth.get("cookies"));
            validateHeaderValue(cookies);
            if (cookies.replace(";", "").isBlank()) throw new IllegalArgumentException("Cookie access needs at least one cookie");
            for (String part : cookies.split(";")) {
                if (part.isBlank()) continue;
                if (part.trim().indexOf('=') <= 0) throw new IllegalArgumentException("Use name=value pairs for cookies");
            }
        }
        if (type.equals("BASIC")) { validateHeaderValue(text(auth.get("username"))); validateHeaderValue(text(auth.get("password"))); }
        if (type.equals("HEADERS")) {
            if (!(auth.get("headers") instanceof Map<?, ?> map) || map.isEmpty()) throw new IllegalArgumentException("Custom header access needs at least one header");
            if (map.size() > 30) throw new IllegalArgumentException("At most 30 custom headers can be configured");
            map.forEach((key, value) -> { validateHeaderName(String.valueOf(key)); validateHeaderValue(String.valueOf(value)); });
        }
    }
    private void validateHeaderName(String name) {
        if (!name.matches("[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}")) throw new IllegalArgumentException("Header name is invalid");
        if (List.of("host", "cookie", "authorization", "content-length", "connection", "proxy-authorization", "proxy-connection").contains(name.toLowerCase()))
            throw new IllegalArgumentException("This header cannot be set in an access profile");
    }
    private void validateHeaderValue(String value) {
        if (value.length() > 8192 || value.contains("\r") || value.contains("\n")) throw new IllegalArgumentException("Header or credential value is invalid or too long");
    }
    private List<String> startUrls(Object value, URI base) {
        java.util.ArrayList<String> candidates = new java.util.ArrayList<>(); candidates.add(base.toString());
        if (value != null && !(value instanceof List<?>) && !(value instanceof String))
            throw new IllegalArgumentException("Direct URLs must be a list or text");
        if (value instanceof List<?> list) list.forEach(item -> { if (item != null && !item.toString().isBlank()) candidates.add(item.toString().trim()); });
        else if (value instanceof String text) for (String line : text.split("\\R")) if (!line.isBlank()) candidates.add(line.trim());
        java.util.LinkedHashSet<String> unique = new java.util.LinkedHashSet<>();
        for (String candidate : candidates) {
            if (candidate.length() > 2048) throw new IllegalArgumentException("Direct URL is too long");
            URI target = urlPolicy.validateHttpUrl(candidate);
            if (!urlPolicy.isSameOrigin(base.toString(), target.toString())) throw new IllegalArgumentException("Direct URLs must use the configured website origin");
            unique.add(target.toString());
        }
        if (unique.size() > 100) throw new IllegalArgumentException("Configure at most 100 direct start URLs per site");
        return List.copyOf(unique);
    }
    private String write(Object value) { try { return json.writeValueAsString(value); } catch (Exception ex) { throw new IllegalArgumentException("Invalid access profile"); } }
    private String requiredText(Map<String, Object> b, String key, int max) { String v = text(b.get(key)).trim(); if (v.isBlank() || v.length() > max) throw new IllegalArgumentException(key + " is required and must be at most " + max + " characters"); return v; }
    private String email(Object value) { String address = text(value).trim(); if (address.isBlank()) return null; if (address.length()>320 || !address.matches("(?i)[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")) throw new IllegalArgumentException("Enter a valid notification email address"); return address; }
    private String text(Object value) { return value == null ? "" : value.toString(); }
    private int number(Object value, String field) { try { return Integer.parseInt(value.toString()); } catch (Exception ex) { throw new IllegalArgumentException(field + " must be a number"); } }
}
