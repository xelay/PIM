package ru.pim.app.service;

import java.sql.PreparedStatement;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;
import ru.pim.app.domain.SiteRecord;

@Service
public class ScanService {
    private final JdbcTemplate jdbc;
    private final SiteService sites;
    private final PlaywrightScanner scanner;
    private final AuditService audit;
    private final NotificationService notifications;
    private final IgnoreRuleService ignoreRules;
    private final java.util.concurrent.ConcurrentMap<Long, Object> siteLocks = new java.util.concurrent.ConcurrentHashMap<>();

    public ScanService(JdbcTemplate jdbc, SiteService sites, PlaywrightScanner scanner, AuditService audit, NotificationService notifications,IgnoreRuleService ignoreRules) {
        this.jdbc = jdbc; this.sites = sites; this.scanner = scanner; this.audit = audit; this.notifications=notifications;this.ignoreRules=ignoreRules;
    }

    public Map<String, Object> run(long siteId, Authentication auth) {
        Object lock = siteLocks.computeIfAbsent(siteId, ignored -> new Object());
        synchronized (lock) { return runLocked(siteId, auth); }
    }

    private Map<String, Object> runLocked(long siteId, Authentication auth) {
        SiteRecord site = sites.get(siteId);
        if (site == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Site not found");
        long scanId = insertScan(siteId);
        ScanResult result;
        try { result = scanner.scan(site); }
        catch (Exception ex) { result = new ScanResult(List.of(), 0, 0, 1, safe(ex)); }
        try { for (ScanObservation observation : result.observations()) applyObservation(siteId, scanId, observation); }
        catch (Exception ex) {
            jdbc.update("UPDATE scans SET status='FAILED',finished_at=?,errors=?,message=? WHERE id=?", Timestamp.from(Instant.now()), result.errors() + 1, "Could not save scan evidence: " + safe(ex), scanId);
            audit.record(auth, "SCAN_FAILED", "site", siteId, "Could not save scan evidence");
            throw new IllegalStateException("Could not save scan evidence", ex);
        }
        String status = result.errors() == 0 ? "COMPLETE" : (result.pagesVerified() == 0 ? "UNVERIFIED" : "PARTIAL");
        jdbc.update("UPDATE scans SET status=?,finished_at=?,pages_total=?,pages_verified=?,errors=?,message=? WHERE id=?",
                status, Timestamp.from(Instant.now()), result.pagesTotal(), result.pagesVerified(), result.errors(), result.message(), scanId);
        audit.record(auth, "SCAN", "site", siteId, status + "; pages=" + result.pagesVerified() + "/" + result.pagesTotal() + "; errors=" + result.errors());
        return Map.of("id", scanId, "siteId", siteId, "status", status, "pagesTotal", result.pagesTotal(),
                "pagesVerified", result.pagesVerified(), "errors", result.errors(), "message", result.message(), "observations", result.observations().size());
    }

    private String safe(Exception ex) { String message = ex.getMessage(); if (message == null) return ex.getClass().getSimpleName(); message = message.replaceAll("[\\r\\n]+", " "); return message.substring(0, Math.min(message.length(), 180)); }

    private long insertScan(long siteId) {
        KeyHolder key = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            PreparedStatement ps = connection.prepareStatement("INSERT INTO scans(site_id,status,started_at) VALUES(?,'RUNNING',?)", Statement.RETURN_GENERATED_KEYS);
            ps.setLong(1, siteId); ps.setTimestamp(2, Timestamp.from(Instant.now())); return ps;
        }, key);
        return JdbcIds.generatedId(key);
    }

    private void applyObservation(long siteId, long scanId, ScanObservation item) {
        List<Map<String, Object>> rows = jdbc.queryForList("SELECT id,current_hash,approved_hash FROM resources WHERE site_id=? AND kind=? AND url=?", siteId, item.kind(), item.url());
        if (rows.isEmpty()) {
            KeyHolder key = new GeneratedKeyHolder();
            jdbc.update(connection -> {
                PreparedStatement ps = connection.prepareStatement("INSERT INTO resources(site_id,kind,url,current_hash,evidence,metadata_json) VALUES(?,?,?,?,?,?)", Statement.RETURN_GENERATED_KEYS);
                ps.setLong(1, siteId); ps.setString(2, item.kind()); ps.setString(3, item.url()); ps.setString(4, item.hash()); ps.setString(5, item.evidence()); ps.setString(6, item.metadataJson()); return ps;
            }, key);
            long resourceId = JdbcIds.generatedId(key);
            recordVersion(resourceId, scanId, item);
            createEvent(siteId, resourceId, "NEW", null, item.hash(), "Новый ресурс требует проверки");
            return;
        }
        Map<String, Object> old = rows.get(0); long id = ((Number) value(old, "id")).longValue();
        String current = String.valueOf(value(old, "current_hash"));
        jdbc.update("UPDATE resources SET evidence=?,metadata_json=?,last_seen=CURRENT_TIMESTAMP WHERE id=?", item.evidence(), item.metadataJson(), id);
        recordVersion(id, scanId, item);
        if (current.equals(item.hash())) return;
        jdbc.update("UPDATE resources SET current_hash=? WHERE id=?", item.hash(), id);
        List<Map<String, Object>> open = jdbc.queryForList("SELECT id FROM events WHERE resource_id=? AND status IN ('OPEN','IN_PROGRESS') ORDER BY created_at DESC", id);
        if (!open.isEmpty()) {
            long eventId = ((Number) value(open.get(0), "id")).longValue();
            Long ruleId=ignoreRules.match(siteId,item.kind(),item.url(),item.hash());
            jdbc.update("UPDATE events SET kind='CHANGED',new_hash=?,title=?,ignored_rule_id=? WHERE id=?", item.hash(), "Ресурс изменился до решения ИБ",ruleId,eventId);
            if(ruleId==null)notifications.event(siteId,eventId,"Ресурс изменился до решения ИБ","CHANGED",item.url());
        } else {
            createEvent(siteId, id, "CHANGED", current, item.hash(), "Изменился контрольный ресурс");
        }
    }

    private void createEvent(long siteId, long resourceId, String kind, String oldHash, String newHash, String title) {
        Map<String,Object> resource=jdbc.queryForList("SELECT kind,url,current_hash FROM resources WHERE id=?",resourceId).get(0);
        String resourceKind=String.valueOf(value(resource,"kind")),url=String.valueOf(value(resource,"url")),hash=String.valueOf(value(resource,"current_hash"));
        Long ruleId=ignoreRules.match(siteId,resourceKind,url,hash);
        KeyHolder key = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            PreparedStatement ps = connection.prepareStatement("INSERT INTO events(site_id,resource_id,kind,status,old_hash,new_hash,title,ignored_rule_id) VALUES(?,?,?,'OPEN',?,?,?,?)", Statement.RETURN_GENERATED_KEYS);
            ps.setLong(1,siteId);ps.setLong(2,resourceId);ps.setString(3,kind);ps.setString(4,oldHash);ps.setString(5,newHash);ps.setString(6,title);if(ruleId==null)ps.setNull(7,java.sql.Types.BIGINT);else ps.setLong(7,ruleId);return ps;
        },key);
        long eventId=JdbcIds.generatedId(key);
        if(ruleId==null)notifications.event(siteId,eventId,title,kind,url);
    }

    private Object value(Map<String, Object> row, String key) { return row.containsKey(key) ? row.get(key) : row.get(key.toUpperCase()); }

    private void recordVersion(long resourceId, long scanId, ScanObservation item) {
        List<Map<String,Object>> existing = jdbc.queryForList("SELECT id FROM resource_versions WHERE resource_id=? AND content_hash=?", resourceId, item.hash());
        if (existing.isEmpty()) jdbc.update("INSERT INTO resource_versions(resource_id,scan_id,content_hash,evidence,metadata_json) VALUES(?,?,?,?,?)",
                resourceId, scanId, item.hash(), item.evidence(), item.metadataJson());
        else jdbc.update("UPDATE resource_versions SET scan_id=?,evidence=?,metadata_json=?,last_seen=CURRENT_TIMESTAMP WHERE id=?",
                scanId, item.evidence(), item.metadataJson(), ((Number)value(existing.get(0),"id")).longValue());
    }

    public List<Map<String, Object>> scans(long siteId) {
        return jdbc.queryForList("SELECT id,status,started_at,finished_at,pages_total,pages_verified,errors,message FROM scans WHERE site_id=? ORDER BY started_at DESC LIMIT 50", siteId);
    }
}
