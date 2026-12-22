package ru.pim.app.service;

import java.sql.PreparedStatement;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;
import ru.pim.app.domain.SiteRecord;

@Service
public class ScanService {
    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(ScanService.class);
    private final JdbcTemplate jdbc;
    private final TransactionTemplate transaction;
    private final SiteService sites;
    private final PlaywrightScanner scanner;
    private final AuditService audit;
    private final NotificationService notifications;
    private final IgnoreRuleService ignoreRules;
    private final java.util.concurrent.ConcurrentMap<Long, Object> siteLocks = new java.util.concurrent.ConcurrentHashMap<>();

    public ScanService(JdbcTemplate jdbc, SiteService sites, PlaywrightScanner scanner, AuditService audit,
                       NotificationService notifications, IgnoreRuleService ignoreRules, TransactionTemplate transaction) {
        this.jdbc = jdbc;
        this.sites = sites;
        this.scanner = scanner;
        this.audit = audit;
        this.notifications = notifications;
        this.ignoreRules = ignoreRules;
        this.transaction = transaction;
    }

    private record ResourceKey(String kind, String url) {}
    private record Resource(long id, String hash, boolean missing) {}
    private record Notice(long eventId, String title, String kind, String url) {}

    public Map<String, Object> run(long siteId, Authentication auth) {
        Object lock = new Object();
        if (siteLocks.putIfAbsent(siteId, lock) != null)
            throw new ResponseStatusException(HttpStatus.CONFLICT, "A scan is already running for this site");
        try {
            return runLocked(siteId, auth);
        } finally {
            siteLocks.remove(siteId, lock);
        }
    }

    private Map<String, Object> runLocked(long siteId, Authentication auth) {
        SiteRecord site = sites.get(siteId);
        if (site == null || !site.enabled()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Site not found");
        long scanId = insertScan(siteId);
        ScanResult result = collect(site);
        String status = result.pagesVerified() == 0 ? "UNVERIFIED"
                : result.errors() > 0 || result.pagesVerified() < result.pagesTotal() ? "PARTIAL" : "COMPLETE";
        List<Notice> notices = new ArrayList<>();
        try {
            transaction.executeWithoutResult(tx -> {
                if (!status.equals("UNVERIFIED")) saveEvidence(siteId, scanId, result, status, notices);
                jdbc.update("UPDATE scans SET status=?,finished_at=?,pages_total=?,pages_verified=?,errors=?,message=? WHERE id=?",
                        status, Timestamp.from(Instant.now()), result.pagesTotal(), result.pagesVerified(), result.errors(), result.message(), scanId);
                audit.record(auth, "SCAN", "site", siteId, status + "; pages=" + result.pagesVerified() + "/" + result.pagesTotal() + "; errors=" + result.errors());
            });
        } catch (RuntimeException ex) {
            jdbc.update("UPDATE scans SET status='FAILED',finished_at=?,errors=?,message=? WHERE id=?",
                    Timestamp.from(Instant.now()), result.errors() + 1, "Could not save scan evidence", scanId);
            audit.record(auth, "SCAN_FAILED", "site", siteId, "Could not save scan evidence");
            throw new IllegalStateException("Could not save scan evidence", ex);
        }
        // External delivery must never precede a successful database commit.
        for (Notice notice : notices) {
            try {
                notifications.event(siteId, notice.eventId(), notice.title(), notice.kind(), notice.url());
            } catch (RuntimeException ex) {
                log.error("Failed to record notification for event {}", notice.eventId(), ex);
            }
        }
        return Map.of("id", scanId, "siteId", siteId, "status", status, "pagesTotal", result.pagesTotal(),
                "pagesVerified", result.pagesVerified(), "errors", result.errors(), "message", result.message(),
                "observations", result.observations().size());
    }

    private ScanResult collect(SiteRecord site) {
        try { return scanner.scan(site); }
        catch (Exception ex) { return new ScanResult(List.of(), 0, 0, 1, safe(ex)); }
    }

    private String safe(Exception ex) { String message = ex.getMessage(); if (message == null) return ex.getClass().getSimpleName(); message = message.replaceAll("[\\r\\n]+", " "); return message.substring(0, Math.min(message.length(), 180)); }

    private long insertScan(long siteId) {
        KeyHolder key = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            PreparedStatement ps = connection.prepareStatement("INSERT INTO scans(site_id,status,started_at) VALUES(?,'RUNNING',?)", new String[]{"id"});
            ps.setLong(1, siteId); ps.setTimestamp(2, Timestamp.from(Instant.now())); return ps;
        }, key);
        return JdbcIds.generatedId(key);
    }

    private void saveEvidence(long siteId, long scanId, ScanResult result, String status, List<Notice> notices) {
        // Acquire locks in the same order as approvals. Network work has already finished.
        if (jdbc.queryForList("SELECT id FROM sites WHERE id=? AND archived=FALSE FOR UPDATE", siteId).isEmpty())
            throw new IllegalStateException("Site archived during scan");
        Map<ResourceKey, Resource> previous = new HashMap<>();
        jdbc.query("SELECT id,kind,url,current_hash,missing FROM resources WHERE site_id=? FOR UPDATE", rs -> {
            previous.put(new ResourceKey(rs.getString("kind"), rs.getString("url")),
                    new Resource(rs.getLong("id"), rs.getString("current_hash"), rs.getBoolean("missing")));
        }, siteId);
        for (ScanObservation item : result.observations()) {
            ResourceKey key = new ResourceKey(item.kind(), item.url());
            Resource old = previous.remove(key);
            if (old == null) {
                long id = insertResource(siteId, item);
                recordVersion(id, scanId, item);
                change(siteId, id, key, "NEW", null, item.hash(), "Новый ресурс требует проверки", notices);
            } else {
                jdbc.update("UPDATE resources SET current_hash=?,evidence=?,metadata_json=?,missing=FALSE,last_seen=CURRENT_TIMESTAMP WHERE id=?",
                        item.hash(), item.evidence(), item.metadataJson(), old.id());
                recordVersion(old.id(), scanId, item);
                if (old.missing()) {
                    change(siteId, old.id(), key, "RESTORED", old.hash(), item.hash(), "Ресурс снова обнаружен", notices);
                } else if (!old.hash().equals(item.hash())) {
                    change(siteId, old.id(), key, "CHANGED", old.hash(), item.hash(), "Изменился контрольный ресурс", notices);
                }
            }
        }
        // Headers also exist for incidental requests. Only infer absence for monitored scripts and frames.
        if (!status.equals("COMPLETE") || result.observations().isEmpty()) return;
        previous.forEach((key, old) -> {
            if (old.missing() || !List.of("JS", "WASM", "IFRAME").contains(key.kind())) return;
            jdbc.update("UPDATE resources SET missing=TRUE WHERE id=?", old.id());
            change(siteId, old.id(), key, "DELETED", old.hash(), null, "Ресурс больше не обнаружен", notices);
        });
    }

    private long insertResource(long siteId, ScanObservation item) {
        var key = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            var ps = connection.prepareStatement("""
                    INSERT INTO resources(site_id,kind,url,current_hash,evidence,metadata_json) VALUES(?,?,?,?,?,?)
                    """, new String[]{"id"});
            ps.setLong(1, siteId);
            ps.setString(2, item.kind());
            ps.setString(3, item.url());
            ps.setString(4, item.hash());
            ps.setString(5, item.evidence());
            ps.setString(6, item.metadataJson());
            return ps;
        }, key);
        return JdbcIds.generatedId(key);
    }

    private void change(long siteId, long resourceId, ResourceKey resource, String kind, String oldHash,
                        String newHash, String title, List<Notice> notices) {
        Long ruleId = ignoreRules.match(siteId, resource.kind(), resource.url(), newHash == null ? oldHash : newHash);
        var open = jdbc.queryForList("""
                SELECT id FROM events WHERE resource_id=? AND status IN ('OPEN','IN_PROGRESS')
                ORDER BY created_at DESC,id DESC LIMIT 1 FOR UPDATE
                """, Long.class, resourceId);
        long eventId;
        if (open.isEmpty()) {
            var key = new GeneratedKeyHolder();
            jdbc.update(connection -> {
                var ps = connection.prepareStatement("""
                        INSERT INTO events(site_id,resource_id,kind,status,old_hash,new_hash,title,ignored_rule_id)
                        VALUES(?,?,?,'OPEN',?,?,?,?)
                        """, new String[]{"id"});
                ps.setLong(1, siteId);
                ps.setLong(2, resourceId);
                ps.setString(3, kind);
                ps.setString(4, oldHash);
                ps.setString(5, newHash);
                ps.setString(6, title);
                ps.setObject(7, ruleId, java.sql.Types.BIGINT);
                return ps;
            }, key);
            eventId = JdbcIds.generatedId(key);
        } else {
            eventId = open.getFirst();
            jdbc.update("UPDATE events SET kind=?,old_hash=?,new_hash=?,title=?,ignored_rule_id=? WHERE id=?",
                    kind, oldHash, newHash, title, ruleId, eventId);
        }
        if (ruleId == null) notices.add(new Notice(eventId, title, kind, resource.url()));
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
