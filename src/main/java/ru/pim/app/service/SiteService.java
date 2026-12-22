package ru.pim.app.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.quartz.CronExpression;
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
                "(SELECT status FROM scans sc WHERE sc.site_id=s.id ORDER BY started_at DESC LIMIT 1) last_status, " +
                "(SELECT pages_total FROM scans sc WHERE sc.site_id=s.id ORDER BY started_at DESC LIMIT 1) last_pages_total, " +
                "(SELECT pages_verified FROM scans sc WHERE sc.site_id=s.id ORDER BY started_at DESC LIMIT 1) last_pages_verified, " +
                "(SELECT COUNT(*) FROM events e WHERE e.site_id=s.id AND e.status='OPEN') open_events FROM sites s ORDER BY s.name",
                (rs, n) -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("id", rs.getLong("id")); row.put("name", rs.getString("name")); row.put("url", rs.getString("base_url"));
                    row.put("maxDepth", rs.getInt("max_depth")); row.put("scheduleCron", rs.getString("schedule_cron"));
                    row.put("authType", rs.getString("auth_type")); row.put("authConfigured", rs.getString("auth_ciphertext") != null);
                    row.put("notificationEmail", rs.getString("notification_email"));
                    row.put("enabled", rs.getBoolean("enabled")); row.put("lastScan", rs.getTimestamp("last_scan")); row.put("lastScanStatus", rs.getString("last_status"));
                    row.put("archived",rs.getBoolean("archived"));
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

    public long create(Map<String, Object> body) {
        String name = requiredText(body, "name", 160);
        String url = requiredText(body, "url", 2048);
        URI uri = urlPolicy.validateHttpUrl(url);
        List<String> starts = startUrls(body.get("startUrls"), uri);
        int depth = number(body.getOrDefault("maxDepth", 3), "maxDepth");
        if (depth < 0 || depth > 12) throw new IllegalArgumentException("Maximum depth must be between 0 and 12");
        String cron = text(body.getOrDefault("scheduleCron", "0 0 2 ? * MON"));
        if (!CronExpression.isValidExpression(cron)) throw new IllegalArgumentException("Schedule must be a valid Quartz cron expression");
        String type = text(body.getOrDefault("authType", "NONE")).toUpperCase();
        String email = email(body.get("notificationEmail"));
        if(email==null)throw new IllegalArgumentException("A notification email is required for each monitored site");
        if (!List.of("NONE", "BASIC", "TOKEN", "COOKIES", "HEADERS").contains(type)) throw new IllegalArgumentException("Unsupported access profile type");
        @SuppressWarnings("unchecked") Map<String, Object> auth = body.get("auth") instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
        validateAuth(type, auth);
        String authJson = auth.isEmpty() ? "" : write(auth);
        if (authJson.length() > 16000) throw new IllegalArgumentException("Access profile is too large");
        String sealed = type.equals("NONE") || auth.isEmpty() ? null : crypto.encrypt(authJson);
        org.springframework.jdbc.support.KeyHolder key = new org.springframework.jdbc.support.GeneratedKeyHolder();
        jdbc.update(connection -> {
            java.sql.PreparedStatement ps = connection.prepareStatement("INSERT INTO sites(name, base_url, start_urls, max_depth, schedule_cron, auth_type, auth_ciphertext,notification_email) VALUES(?,?,?,?,?,?,?,?)", java.sql.Statement.RETURN_GENERATED_KEYS);
            ps.setString(1, name); ps.setString(2, uri.toString()); ps.setString(3, write(starts)); ps.setInt(4, depth); ps.setString(5, cron); ps.setString(6, type); ps.setString(7, sealed); ps.setString(8,email); return ps;
        }, key);
        return JdbcIds.generatedId(key);
    }

    public void update(long id, Map<String, Object> body) {
        SiteRecord existing = get(id); if (existing == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Site not found");
        Map<String, Object> merged = new LinkedHashMap<>();
        merged.put("name", body.getOrDefault("name", existing.name())); merged.put("url", body.getOrDefault("url", existing.baseUrl()));
        merged.put("startUrls", body.getOrDefault("startUrls", existing.startUrls()));
        merged.put("maxDepth", body.getOrDefault("maxDepth", existing.maxDepth())); merged.put("scheduleCron", body.getOrDefault("scheduleCron", existing.scheduleCron()));
        merged.put("authType", body.getOrDefault("authType", existing.authType())); merged.put("auth", body.getOrDefault("auth", existing.auth()));
        merged.put("notificationEmail", body.getOrDefault("notificationEmail", jdbc.queryForObject("SELECT notification_email FROM sites WHERE id=?", String.class,id)));
        String name = requiredText(merged, "name", 160); URI uri = urlPolicy.validateHttpUrl(requiredText(merged, "url", 2048));
        List<String> starts = startUrls(merged.get("startUrls"), uri);
        int depth = number(merged.get("maxDepth"), "maxDepth"); if (depth < 0 || depth > 12) throw new IllegalArgumentException("Maximum depth must be between 0 and 12");
        String cron = text(merged.get("scheduleCron")); if (!CronExpression.isValidExpression(cron)) throw new IllegalArgumentException("Schedule must be a valid Quartz cron expression");
        String type = text(merged.get("authType")).toUpperCase();
        String email = email(merged.get("notificationEmail"));
        @SuppressWarnings("unchecked") Map<String, Object> auth = merged.get("auth") instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
        validateAuth(type, auth);
        String authJson = auth.isEmpty() ? "" : write(auth);
        if (authJson.length() > 16000) throw new IllegalArgumentException("Access profile is too large");
        jdbc.update("UPDATE sites SET name=?,base_url=?,start_urls=?,max_depth=?,schedule_cron=?,auth_type=?,auth_ciphertext=?,notification_email=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",
                name, uri.toString(), write(starts), depth, cron, type, type.equals("NONE") || auth.isEmpty() ? null : crypto.encrypt(authJson), email, id);
    }

    public void delete(long id) {
        if (jdbc.update("UPDATE sites SET enabled=FALSE,archived=TRUE,updated_at=CURRENT_TIMESTAMP WHERE id=? AND archived=FALSE", id) == 0) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Site not found");
    }

    private void validateAuth(String type, Map<String, Object> auth) {
        if (type.equals("BASIC") && (text(auth.get("username")).isBlank() || text(auth.get("password")).isBlank())) throw new IllegalArgumentException("Basic access needs username and password");
        if (type.equals("TOKEN") && (text(auth.get("headerName")).isBlank() || text(auth.get("token")).isBlank())) throw new IllegalArgumentException("Token access needs a header name and token");
        if (type.equals("TOKEN")) {
            validateHeaderName(text(auth.get("headerName")));
            validateHeaderValue(text(auth.get("token")));
        }
        if (type.equals("COOKIES") && text(auth.get("cookies")).isBlank()) throw new IllegalArgumentException("Cookie access needs at least one cookie");
        if (type.equals("COOKIES")) validateHeaderValue(text(auth.get("cookies")));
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
        if (value instanceof List<?> list) list.forEach(item -> { if (item != null && !item.toString().isBlank()) candidates.add(item.toString().trim()); });
        else if (value instanceof String text) for (String line : text.split("\\R")) if (!line.isBlank()) candidates.add(line.trim());
        java.util.LinkedHashSet<String> unique = new java.util.LinkedHashSet<>();
        for (String candidate : candidates) {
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
