package ru.pim.app.service;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Locale;
import java.util.Objects;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;

@Service
public class EventService {
    private final JdbcTemplate jdbc;
    private final AuditService audit;
    public EventService(JdbcTemplate jdbc, AuditService audit) { this.jdbc = jdbc; this.audit = audit; }

    private static final String EVENT_QUERY = """
            SELECT e.id,e.site_id,e.resource_id,e.kind,e.status,e.old_hash,e.new_hash,e.title,e.rationale,
                e.decided_by,e.created_at,e.decided_at,e.ignored_rule_id,s.name site_name,r.url resource_url
            FROM events e JOIN sites s ON s.id=e.site_id LEFT JOIN resources r ON r.id=e.resource_id
            """;

    public Map<String,Object> get(long eventId) {
        var rows = jdbc.queryForList(EVENT_QUERY + " WHERE e.id=?", eventId);
        if (rows.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Event not found");
        return lower(rows.getFirst());
    }

    private Map<String,Object> lower(Map<String,Object> row) {
        Map<String,Object> mapped = new LinkedHashMap<>();
        row.forEach((key,value) -> mapped.put(key.toLowerCase(Locale.ROOT),value));
        return mapped;
    }

    public List<Map<String, Object>> list(String status, String kind, Long siteId) {
        StringBuilder sql = new StringBuilder(EVENT_QUERY + " WHERE 1=1");
        java.util.ArrayList<Object> args = new java.util.ArrayList<>();
        if ("OPEN".equalsIgnoreCase(status)) sql.append(" AND e.status IN ('OPEN','IN_PROGRESS')");
        else if (status != null && !status.isBlank()) { sql.append(" AND e.status=?"); args.add(status.toUpperCase()); }
        if (kind != null && !kind.isBlank()) { sql.append(" AND e.kind=?"); args.add(kind.toUpperCase()); }
        if (siteId != null) { sql.append(" AND e.site_id=?"); args.add(siteId); }
        sql.append(" ORDER BY e.created_at DESC,e.id DESC LIMIT 300");
        return jdbc.queryForList(sql.toString(), args.toArray()).stream().map(this::lower).toList();
    }

    private String requiredRationale(String rationale) {
        if (rationale == null || rationale.strip().length() < 5)
            throw new IllegalArgumentException("Add a rationale of at least five characters");
        return rationale.strip();
    }

    private void checkVersion(String expected, String current) {
        if (expected != null && !expected.equals(Objects.toString(current, "")))
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Версия изменилась. Обновите данные и проверьте ресурс заново.");
    }

    @Transactional
    public void decide(long eventId, String decision, String rationale, String expectedHash, Authentication auth) {
        String normalized = decision.toUpperCase(Locale.ROOT);
        String state = switch (normalized) {
            case "APPROVE" -> "APPROVED";
            case "INCIDENT" -> "INCIDENT";
            case "FALSE_POSITIVE" -> "FALSE_POSITIVE";
            default -> throw new IllegalArgumentException("Decision must be APPROVE, INCIDENT or FALSE_POSITIVE");
        };
        String reason = requiredRationale(rationale);
        jdbc.queryForList("SELECT id FROM sites WHERE id=(SELECT site_id FROM events WHERE id=?) FOR UPDATE", eventId);
        var rows = jdbc.queryForList("SELECT resource_id,status,new_hash FROM events WHERE id=? FOR UPDATE", eventId);
        if (rows.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Event not found");
        var event = rows.getFirst();
        if (!List.of("OPEN","IN_PROGRESS").contains(event.get("status")))
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Event was already decided");
        String hash = (String) event.get("new_hash");
        checkVersion(expectedHash, hash);
        if (normalized.equals("APPROVE") && event.get("resource_id") != null) {
            int updated = jdbc.update("""
                    UPDATE resources SET approved_hash=? WHERE id=? AND
                    ((missing=FALSE AND current_hash=?) OR (missing=TRUE AND ?))
                    """, hash, event.get("resource_id"), hash, hash == null);
            if (updated != 1) throw new ResponseStatusException(HttpStatus.CONFLICT, "Resource has changed");
        }
        jdbc.update("UPDATE events SET status=?,rationale=?,decided_by=?,decided_at=? WHERE id=?",
                state, reason, auth.getName(), Timestamp.from(Instant.now()), eventId);
        audit.record(auth, normalized, "event", eventId, reason);
    }

    @Transactional
    public void start(long eventId,String rationale,Authentication auth) {
        if(rationale==null||rationale.trim().length()<5)throw new IllegalArgumentException("Add a comment of at least five characters");
        int updated=jdbc.update("UPDATE events SET status='IN_PROGRESS',rationale=?,decided_by=? WHERE id=? AND status='OPEN'",rationale.trim(),auth.getName(),eventId);
        if(updated==0){Integer exists=jdbc.queryForObject("SELECT COUNT(*) FROM events WHERE id=?",Integer.class,eventId);if(exists==null||exists==0)throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Event not found");throw new ResponseStatusException(HttpStatus.CONFLICT,"Event was already taken or decided");}
        audit.record(auth,"START_REVIEW","event",eventId,rationale.trim());
    }

    public record Selection(long id, String expectedHash) {}

    @Transactional
    public void approveSelected(List<Selection> resources, String rationale, Authentication auth) {
        String reason = requiredRationale(rationale);
        if (resources == null || resources.isEmpty() || resources.size() > 500)
            throw new IllegalArgumentException("Выберите от 1 до 500 ресурсов.");
        Map<Long,String> hashes = new LinkedHashMap<>();
        for (Selection item : resources) {
            if (item == null || item.id() <= 0 || item.expectedHash() == null || item.expectedHash().isBlank()
                    || hashes.putIfAbsent(item.id(), item.expectedHash()) != null)
                throw new IllegalArgumentException("Проверьте список выбранных ресурсов и их версии.");
        }
        String placeholders = String.join(",", java.util.Collections.nCopies(hashes.size(), "?"));
        Object[] ids = hashes.keySet().toArray();
        // Lock sites in a consistent order before locking resources, as in single approvals and scans.
        jdbc.queryForList("SELECT id FROM sites WHERE id IN (SELECT site_id FROM resources WHERE id IN ("
                + placeholders + ")) ORDER BY id FOR UPDATE", ids);
        var rows = jdbc.queryForList("SELECT id,current_hash FROM resources WHERE kind IN ('JS','WASM','IFRAME') "
                + "AND missing=FALSE AND (approved_hash IS NULL OR approved_hash<>current_hash) AND id IN ("
                + placeholders + ") ORDER BY id FOR UPDATE", ids);
        if (rows.size() != hashes.size())
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Список изменился. Обновите страницу и проверьте выбор.");
        for (var row : rows) {
            long id = ((Number)row.get("id")).longValue();
            String hash = (String)row.get("current_hash");
            checkVersion(hashes.get(id), hash);
            saveApproval(id, hash, reason, auth);
        }
    }

    @Transactional
    public void approveResource(long id, String rationale, String expectedHash, Authentication auth) {
        String reason = requiredRationale(rationale);
        jdbc.queryForList("SELECT id FROM sites WHERE id=(SELECT site_id FROM resources WHERE id=?) FOR UPDATE", id);
        var rows = jdbc.queryForList("SELECT current_hash,missing FROM resources WHERE id=? FOR UPDATE", id);
        if (rows.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Resource not found");
        String hash = Boolean.TRUE.equals(rows.getFirst().get("missing")) ? null : (String) rows.getFirst().get("current_hash");
        checkVersion(expectedHash, hash);
        saveApproval(id, hash, reason, auth);
    }

    private void saveApproval(long id, String hash, String reason, Authentication auth) {
        jdbc.update("UPDATE resources SET approved_hash=? WHERE id=?", hash, id);
        jdbc.update("""
                UPDATE events SET status='APPROVED',rationale=?,decided_by=?,decided_at=CURRENT_TIMESTAMP
                WHERE resource_id=? AND status IN ('OPEN','IN_PROGRESS')
                """, reason, auth.getName(), id);
        audit.record(auth, "APPROVE_RESOURCE", "resource", id, reason);
    }

    @Transactional
    public int approveBaseline(long siteId, String rationale, String expectedScanId, Authentication auth) {
        String reason = requiredRationale(rationale);
        var site = jdbc.queryForList("SELECT id FROM sites WHERE id=? AND archived=FALSE FOR UPDATE", siteId);
        if (site.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Site not found");
        var latest = jdbc.queryForList("SELECT id,status FROM scans WHERE site_id=? ORDER BY started_at DESC,id DESC LIMIT 1", siteId);
        if (!latest.isEmpty() && ("RUNNING".equals(latest.getFirst().get("status"))
                || expectedScanId != null && !expectedScanId.equals(latest.getFirst().get("id").toString())))
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Обход обновился. Проверьте результаты перед утверждением эталона.");
        int count = jdbc.update("""
                UPDATE resources SET approved_hash=CASE WHEN missing THEN NULL ELSE current_hash END WHERE site_id=?
                """, siteId);
        if (count == 0) throw new ResponseStatusException(HttpStatus.CONFLICT, "Для утверждения эталона сначала выполните обход.");
        int changed = jdbc.update("""
                UPDATE events SET status='APPROVED',rationale=?,decided_by=?,decided_at=CURRENT_TIMESTAMP
                WHERE site_id=? AND status IN ('OPEN','IN_PROGRESS')
                """, reason, auth.getName(), siteId);
        audit.record(auth, "APPROVE_BASELINE", "site", siteId, "Resources: " + count + ", events: " + changed + "; " + reason);
        return changed;
    }
}
