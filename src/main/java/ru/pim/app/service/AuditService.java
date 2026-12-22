package ru.pim.app.service;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;

@Service
public class AuditService {
    private final JdbcTemplate jdbc;
    public AuditService(JdbcTemplate jdbc) { this.jdbc = jdbc; }
    public void record(Authentication auth, String action, String type, Object id, String details) {
        String actor = auth == null ? "system" : auth.getName();
        jdbc.update("INSERT INTO audit_log(actor, action, object_type, object_id, details) VALUES(?,?,?,?,?)",
                actor, action, type, id == null ? null : id.toString(), details);
    }
}
