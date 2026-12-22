package ru.pim.app.service;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

@Service
public class RetentionService {
    private final JdbcTemplate jdbc;
    public RetentionService(JdbcTemplate jdbc) { this.jdbc = jdbc; }
    @Scheduled(cron = "0 15 2 * * *")
    @org.springframework.transaction.annotation.Transactional
    public void purgeExpiredEvidence() {
        java.sql.Timestamp cutoff = java.sql.Timestamp.from(java.time.ZonedDateTime.now(java.time.ZoneOffset.UTC).minusMonths(12).toInstant());
        jdbc.update("DELETE FROM notification_deliveries WHERE created_at < ?", cutoff);
        jdbc.update("DELETE FROM events WHERE created_at < ?", cutoff);
        jdbc.update("DELETE FROM resource_versions WHERE last_seen < ?", cutoff);
        jdbc.update("UPDATE resources SET evidence=NULL,metadata_json=NULL WHERE last_seen < ?", cutoff);
        jdbc.update("DELETE FROM scans WHERE started_at < ?", cutoff);
        jdbc.update("DELETE FROM audit_log WHERE created_at < ?", cutoff);
    }
}
