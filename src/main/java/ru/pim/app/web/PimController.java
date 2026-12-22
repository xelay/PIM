package ru.pim.app.web;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import ru.pim.app.service.AuditService;
import ru.pim.app.service.EventService;
import ru.pim.app.service.IgnoreRuleService;
import ru.pim.app.service.NotificationService;
import ru.pim.app.service.ReportService;
import ru.pim.app.service.PlaywrightScanner;
import ru.pim.app.service.ScanService;
import ru.pim.app.service.SiteScheduleService;
import ru.pim.app.service.SiteService;

@RestController
@RequestMapping("/api")
public class PimController {
    private final JdbcTemplate jdbc;
    private final SiteService sites;
    private final ScanService scans;
    private final SiteScheduleService schedules;
    private final EventService events;
    private final AuditService audit;
    private final PlaywrightScanner scanner;
    private final NotificationService notifications;
    private final ReportService reports;
    private final IgnoreRuleService ignoreRules;

    public PimController(JdbcTemplate jdbc, SiteService sites, ScanService scans, SiteScheduleService schedules, EventService events, AuditService audit, PlaywrightScanner scanner, NotificationService notifications, ReportService reports,IgnoreRuleService ignoreRules) {
        this.jdbc = jdbc; this.sites = sites; this.scans = scans; this.schedules = schedules; this.events = events; this.audit = audit; this.scanner = scanner; this.notifications=notifications;this.reports=reports;this.ignoreRules=ignoreRules;
    }

    @GetMapping("/health") public Map<String, String> health() { return Map.of("status", "UP", "service", "pim"); }
    @GetMapping("/me") public Map<String, Object> me(Authentication auth) {
        return Map.of("username", auth.getName(), "roles", auth.getAuthorities().stream().map(a -> a.getAuthority()).sorted().toList());
    }

    @GetMapping("/dashboard") public Map<String, Object> dashboard() {
        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("sites", scalar("SELECT COUNT(*) FROM sites WHERE enabled=TRUE"));
        stats.put("resources", scalar("SELECT COUNT(*) FROM resources"));
        stats.put("openEvents", scalar("SELECT COUNT(*) FROM events WHERE status IN ('OPEN','IN_PROGRESS')"));
        stats.put("incidents", scalar("SELECT COUNT(*) FROM events WHERE status='INCIDENT'"));
        stats.put("unverifiedScans", scalar("SELECT COUNT(*) FROM scans WHERE status='UNVERIFIED'"));
        stats.put("lastScan", value(jdbc.queryForList("SELECT MAX(started_at) last_scan FROM scans").get(0), "last_scan"));
        Map<String, Object> types = new LinkedHashMap<>();
        for (String kind : List.of("JS", "WASM", "IFRAME", "HEADER")) types.put(kind.toLowerCase(), scalar("SELECT COUNT(*) FROM resources WHERE kind='" + kind + "'"));
        stats.put("resourceTypes", types);
        stats.put("recentEvents", events.list("OPEN", null, null).stream().limit(6).toList());
        stats.put("sitesList", sites.list().stream().filter(site -> Boolean.TRUE.equals(site.get("enabled"))).toList());
        return stats;
    }

    @GetMapping("/sites") public List<Map<String, Object>> siteList() { return sites.list(); }
    @PostMapping("/sites") @PreAuthorize("hasRole('ADMIN')")
    @Transactional
    public Map<String, Object> createSite(@RequestBody Map<String, Object> body, Authentication auth) {
        long id = sites.create(body);
        audit.record(auth, "CREATE", "site", id, "Created site " + body.get("name"));
        schedules.schedule(id, sites.get(id).scheduleCron());
        return Map.of("id", id);
    }
    @PutMapping("/sites/{id}") @PreAuthorize("hasRole('ADMIN')")
    @Transactional
    public Map<String, String> updateSite(@PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth) {
        sites.update(id, body); var site = sites.get(id); schedules.schedule(id, site.scheduleCron());
        audit.record(auth, "UPDATE", "site", id, "Updated site configuration"); return Map.of("status", "updated");
    }
    @DeleteMapping("/sites/{id}") @PreAuthorize("hasRole('ADMIN')")
    @Transactional
    public Map<String, String> deleteSite(@PathVariable long id, Authentication auth) {
        sites.delete(id);
        audit.record(auth, "ARCHIVE", "site", id, "Archived site, history retained");
        schedules.remove(id);
        return Map.of("status", "archived");
    }
    @PostMapping("/sites/{id}/scan")
    public Map<String, Object> runScan(@PathVariable long id, Authentication auth) { return scans.run(id, auth); }
    @PostMapping("/sites/{id}/test-access")
    public Map<String, Object> testAccess(@PathVariable long id) {
        var site = sites.get(id); if (site == null) throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.NOT_FOUND, "Site not found");
        return scanner.testAccess(site);
    }
    @PostMapping("/sites/{id}/test-email") @PreAuthorize("hasRole('ADMIN')")
    public Map<String,Object> testEmail(@PathVariable long id,Authentication auth) {
        var result=notifications.test(id); audit.record(auth,"TEST_EMAIL","site",id,"Email delivery status: "+result.get("status")); return result;
    }
    @GetMapping("/sites/{id}/scans") public List<Map<String, Object>> scanHistory(@PathVariable long id) { return scans.scans(id); }
    @PostMapping("/sites/{id}/baseline/approve")
    public Map<String, Object> approveBaseline(@PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth) {
        String expectedScanId = java.util.Objects.toString(body.get("expectedScanId"), null);
        int count = events.approveBaseline(id, rationale(body), expectedScanId, auth);
        return Map.of("approvedEvents", count);
    }
    @GetMapping("/resources") public List<Map<String, Object>> resources(@RequestParam(required = false) String kind,
            @RequestParam(required = false) Long siteId, @RequestParam(required = false) String q,
            @RequestParam(defaultValue = "last_seen") String sort, @RequestParam(defaultValue = "desc") String direction) {
        StringBuilder sql = new StringBuilder("SELECT r.id,r.site_id,s.name site_name,r.kind,r.url,r.current_hash,r.approved_hash,r.missing,r.first_seen,r.last_seen FROM resources r JOIN sites s ON s.id=r.site_id WHERE 1=1");
        List<Object> args = new ArrayList<>();
        if ("SCRIPT".equalsIgnoreCase(kind)) sql.append(" AND r.kind IN ('JS','WASM','IFRAME')");
        else if (kind != null && !kind.isBlank()) { sql.append(" AND r.kind=?"); args.add(kind.toUpperCase()); }
        if (siteId != null) { sql.append(" AND r.site_id=?"); args.add(siteId); }
        if (q != null && !q.isBlank()) { sql.append(" AND LOWER(r.url) LIKE ?"); args.add("%" + q.toLowerCase() + "%"); }
        String order = switch (direction) {
            case "asc" -> " ASC";
            case "desc" -> " DESC";
            default -> throw new IllegalArgumentException("Invalid sort direction");
        };
        String column = switch (sort) {
            case "kind" -> "r.kind";
            case "site" -> "LOWER(s.name)" + order + ", LOWER(r.url)";
            case "current_hash" -> "r.current_hash";
            case "baseline" -> "CASE WHEN r.missing THEN 2 WHEN r.current_hash=r.approved_hash THEN 4 WHEN r.approved_hash IS NULL THEN 3 ELSE 1 END";
            case "last_seen" -> "r.last_seen";
            default -> throw new IllegalArgumentException("Invalid sort field");
        };
        sql.append(" ORDER BY ").append(column).append(order).append(", r.id DESC LIMIT 500");
        return lowercase(jdbc.queryForList(sql.toString(), args.toArray()));
    }

    public record BatchApproval(String rationale, List<EventService.Selection> resources) {}

    @PostMapping("/resources/approve")
    public Map<String,Integer> approveSelected(@RequestBody BatchApproval body, Authentication auth) {
        events.approveSelected(body.resources(), body.rationale(), auth);
        return Map.of("approved", body.resources().size());
    }
    @GetMapping("/resources/{id}") public Map<String, Object> resource(@PathVariable long id) {
        var rows = jdbc.queryForList("SELECT r.*,s.name site_name FROM resources r JOIN sites s ON s.id=r.site_id WHERE r.id=?", id);
        if (rows.isEmpty()) throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.NOT_FOUND, "Resource not found");
        return lowercase(rows).get(0);
    }
    @GetMapping("/resources/{id}/versions") public List<Map<String,Object>> resourceVersions(@PathVariable long id) {
        return lowercase(jdbc.queryForList("SELECT id,content_hash,first_seen,last_seen,scan_id,metadata_json FROM resource_versions WHERE resource_id=? ORDER BY first_seen DESC", id));
    }
    @GetMapping("/resource-versions/{id}") public Map<String,Object> resourceVersion(@PathVariable long id) {
        var rows = jdbc.queryForList("SELECT id,content_hash,evidence,metadata_json,first_seen,last_seen FROM resource_versions WHERE id=?", id);
        if (rows.isEmpty()) throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.NOT_FOUND, "Resource version not found");
        return lowercase(rows).get(0);
    }
    @PostMapping("/resources/{id}/approve") public Map<String, String> approveResource(@PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth) {
        events.approveResource(id, rationale(body), expectedHash(body), auth);
        return Map.of("status", "approved");
    }

    private String expectedHash(Map<String,Object> body) {
        return body.containsKey("expectedHash") ? java.util.Objects.toString(body.get("expectedHash"), "") : null;
    }

    private String rationale(Map<String,Object> body) {
        if (body.get("rationale") instanceof String text) return text;
        throw new IllegalArgumentException("A rationale is required");
    }

    @GetMapping("/events/{id}") public Map<String,Object> event(@PathVariable long id) { return events.get(id); }
    @GetMapping("/events") public List<Map<String, Object>> eventList(@RequestParam(required = false) String status,
            @RequestParam(required = false) String kind, @RequestParam(required = false) Long siteId) { return events.list(status, kind, siteId); }
    @PostMapping("/events/{id}/decision") public Map<String, String> decide(@PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth) {
        events.decide(id, String.valueOf(body.get("decision")), rationale(body), expectedHash(body), auth); return Map.of("status", "saved");
    }
    @PostMapping("/events/{id}/start") public Map<String,String> startReview(@PathVariable long id,@RequestBody Map<String,Object> body,Authentication auth){events.start(id,rationale(body),auth);return Map.of("status","IN_PROGRESS");}
    @GetMapping("/audit") public List<Map<String, Object>> auditLog() { return lowercase(jdbc.queryForList("SELECT id,actor,action,object_type,object_id,details,created_at FROM audit_log ORDER BY created_at DESC LIMIT 500")); }
    @GetMapping("/notifications") public List<Map<String,Object>> notifications() { return notifications.list(); }
    @GetMapping("/ignore-rules") public List<Map<String,Object>> ignoreRules(){return ignoreRules.list();}
    @PostMapping("/ignore-rules") @PreAuthorize("hasRole('ADMIN')") public Map<String,Object> createIgnoreRule(@RequestBody Map<String,Object> body,Authentication auth){return ignoreRules.create(body,auth);}
    @DeleteMapping("/ignore-rules/{id}") @PreAuthorize("hasRole('ADMIN')") public Map<String,String> disableIgnoreRule(@PathVariable long id,Authentication auth){ignoreRules.disable(id,auth);return Map.of("status","disabled");}
    @GetMapping("/reports/inventory.csv") public ResponseEntity<byte[]> exportInventory() {
        return ResponseEntity.ok().header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=pim-inventory.csv")
                .contentType(new MediaType("text", "csv", StandardCharsets.UTF_8)).body(reports.inventoryCsv());
    }
    @GetMapping("/reports/inventory.xlsx") public ResponseEntity<byte[]> exportInventoryXlsx() {
        return ResponseEntity.ok().header(HttpHeaders.CONTENT_DISPOSITION,"attachment; filename=pim-inventory.xlsx")
                .contentType(MediaType.parseMediaType("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")).body(reports.inventoryXlsx());
    }
    @GetMapping("/reports/coverage.pdf") public ResponseEntity<byte[]> exportCoveragePdf() {
        return ResponseEntity.ok().header(HttpHeaders.CONTENT_DISPOSITION,"attachment; filename=pim-coverage.pdf")
                .contentType(MediaType.APPLICATION_PDF).body(reports.coveragePdf());
    }
    private Object scalar(String sql) { return jdbc.queryForObject(sql, Object.class); }
    private List<Map<String, Object>> lowercase(List<Map<String, Object>> rows) { return rows.stream().map(row -> { Map<String, Object> mapped = new LinkedHashMap<>(); row.forEach((k,v) -> mapped.put(k.toLowerCase(), v)); return mapped; }).toList(); }
    private Object value(Map<String, Object> row, String name) { return row.containsKey(name) ? row.get(name) : row.get(name.toUpperCase()); }
}
