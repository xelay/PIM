package ru.pim.app.service;

import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;

@Service
public class NotificationService {
    private final JdbcTemplate jdbc;
    private final JavaMailSender mailSender;
    private final String from;
    public NotificationService(JdbcTemplate jdbc, ObjectProvider<JavaMailSender> sender,
            @Value("${pim.mail.from:pim@localhost}") String from, @Value("${spring.mail.host:}") String host) {
        this.jdbc = jdbc;
        this.mailSender = host.isBlank() ? null : sender.getIfAvailable();
        this.from = from;
    }

    public void event(long siteId, long eventId, String title, String kind, String url) {
        String recipient = jdbc.queryForObject("SELECT notification_email FROM sites WHERE id=?", String.class, siteId);
        deliver(siteId, eventId, recipient, "PIM: " + title,
                "Сайт: " + siteName(siteId) + "\nТип изменения: " + kind + "\nРесурс: " + url + "\nВремя: " + java.time.Instant.now()
                        + "\n\nОткройте PIM, чтобы посмотреть свидетельства и принять решение. Содержимое кода и секреты в уведомление не включены.");
    }

    public Map<String,Object> test(long siteId) {
        String recipient = jdbc.query("SELECT notification_email FROM sites WHERE id=? AND archived=FALSE", rs -> {
            if (!rs.next()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Site not found");
            return rs.getString(1);
        }, siteId);
        if (recipient == null || recipient.isBlank()) throw new IllegalArgumentException("Set a notification email for this site first");
        return deliver(siteId, null, recipient, "PIM: проверка email", "Тестовое сообщение PIM. SMTP-канал доступен.");
    }

    private Map<String,Object> deliver(long siteId, Long eventId, String recipient, String subject, String body) {
        String status, message;
        if (recipient == null || recipient.isBlank()) { status = "NO_RECIPIENT"; message = "Site notification email is not configured"; }
        else if (mailSender == null) { status = "NOT_CONFIGURED"; message = "SMTP settings are not configured"; }
        else {
            try {
                SimpleMailMessage mail = new SimpleMailMessage(); mail.setFrom(from); mail.setTo(recipient); mail.setSubject(subject); mail.setText(body);
                mailSender.send(mail); status = "SENT"; message = "Email accepted by SMTP server";
            } catch (Exception ex) { status = "FAILED"; message = ex.getClass().getSimpleName(); }
        }
        jdbc.update("INSERT INTO notification_deliveries(site_id,event_id,channel,recipient,status,message) VALUES(?,?,'EMAIL',?,?,?)",
                siteId, eventId, recipient, status, message);
        return Map.of("status", status, "recipient", recipient == null ? "" : recipient, "message", message);
    }

    private String siteName(long siteId) { return jdbc.queryForObject("SELECT name FROM sites WHERE id=?", String.class, siteId); }
    public List<Map<String,Object>> list() {
        return jdbc.queryForList("SELECT n.id,n.site_id,n.event_id,n.channel,n.recipient,n.status,n.message,n.created_at,s.name site_name FROM notification_deliveries n LEFT JOIN sites s ON s.id=n.site_id ORDER BY n.created_at DESC LIMIT 300")
                .stream().map(row -> { Map<String,Object> mapped = new java.util.LinkedHashMap<>(); row.forEach((k,v)->mapped.put(k.toLowerCase(),v)); return mapped; }).toList();
    }
}
