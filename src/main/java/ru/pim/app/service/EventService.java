package ru.pim.app.service;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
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

    public List<Map<String, Object>> list(String status, String kind, Long siteId) {
        StringBuilder sql = new StringBuilder("SELECT e.id,e.site_id,e.resource_id,e.kind,e.status,e.old_hash,e.new_hash,e.title,e.rationale,e.decided_by,e.created_at,e.decided_at,s.name site_name,r.url resource_url FROM events e JOIN sites s ON s.id=e.site_id LEFT JOIN resources r ON r.id=e.resource_id WHERE 1=1");
        java.util.ArrayList<Object> args = new java.util.ArrayList<>();
        if ("OPEN".equalsIgnoreCase(status)) sql.append(" AND e.status IN ('OPEN','IN_PROGRESS')");
        else if (status != null && !status.isBlank()) { sql.append(" AND e.status=?"); args.add(status.toUpperCase()); }
        if (kind != null && !kind.isBlank()) { sql.append(" AND e.kind=?"); args.add(kind.toUpperCase()); }
        if (siteId != null) { sql.append(" AND e.site_id=?"); args.add(siteId); }
        sql.append(" ORDER BY e.created_at DESC LIMIT 300");
        return jdbc.queryForList(sql.toString(), args.toArray()).stream().map(row -> { Map<String,Object> mapped = new java.util.LinkedHashMap<>(); row.forEach((k,v) -> mapped.put(k.toLowerCase(),v)); return mapped; }).toList();
    }

    @Transactional
    public void decide(long eventId, String decision, String rationale, Authentication auth) {
        String normalized = decision == null ? "" : decision.toUpperCase();
        if (!List.of("APPROVE", "INCIDENT", "FALSE_POSITIVE").contains(normalized)) throw new IllegalArgumentException("Decision must be APPROVE, INCIDENT or FALSE_POSITIVE");
        if (rationale == null || rationale.trim().length() < 5) throw new IllegalArgumentException("Add a rationale of at least five characters");
        List<Map<String, Object>> rows = jdbc.queryForList("SELECT id,site_id,resource_id,status FROM events WHERE id=?", eventId);
        if (rows.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Event not found");
        Map<String, Object> event = rows.get(0);
        String oldStatus=String.valueOf(event.get("STATUS"));
        if (!List.of("OPEN","IN_PROGRESS").contains(oldStatus)) throw new ResponseStatusException(HttpStatus.CONFLICT, "Event was already decided");
        if (normalized.equals("APPROVE") && event.get("RESOURCE_ID") != null)
            jdbc.update("UPDATE resources SET approved_hash=current_hash WHERE id=?", ((Number) event.get("RESOURCE_ID")).longValue());
        String state = normalized.equals("APPROVE") ? "APPROVED" : normalized.equals("INCIDENT") ? "INCIDENT" : "FALSE_POSITIVE";
        jdbc.update("UPDATE events SET status=?,rationale=?,decided_by=?,decided_at=? WHERE id=?", state, rationale.trim(), auth.getName(), Timestamp.from(Instant.now()), eventId);
        audit.record(auth, normalized, "event", eventId, rationale.trim());
    }

    @Transactional
    public void start(long eventId,String rationale,Authentication auth) {
        if(rationale==null||rationale.trim().length()<5)throw new IllegalArgumentException("Add a comment of at least five characters");
        int updated=jdbc.update("UPDATE events SET status='IN_PROGRESS',rationale=?,decided_by=? WHERE id=? AND status='OPEN'",rationale.trim(),auth.getName(),eventId);
        if(updated==0){Integer exists=jdbc.queryForObject("SELECT COUNT(*) FROM events WHERE id=?",Integer.class,eventId);if(exists==null||exists==0)throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Event not found");throw new ResponseStatusException(HttpStatus.CONFLICT,"Event was already taken or decided");}
        audit.record(auth,"START_REVIEW","event",eventId,rationale.trim());
    }

    @Transactional
    public int approveBaseline(long siteId, String rationale, Authentication auth) {
        if (rationale == null || rationale.trim().length() < 5) throw new IllegalArgumentException("Add a rationale of at least five characters");
        List<Map<String, Object>> site = jdbc.queryForList("SELECT id FROM sites WHERE id=?", siteId);
        if (site.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Site not found");
        jdbc.update("UPDATE resources SET approved_hash=current_hash WHERE site_id=?", siteId);
        int changed = jdbc.update("UPDATE events SET status='APPROVED',rationale=?,decided_by=?,decided_at=? WHERE site_id=? AND status='OPEN'", rationale.trim(), auth.getName(), Timestamp.from(Instant.now()), siteId);
        audit.record(auth, "APPROVE_BASELINE", "site", siteId, "Resources and open events: " + changed + "; " + rationale.trim());
        return changed;
    }
}
