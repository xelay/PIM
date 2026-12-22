package ru.pim.app.web;

import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import ru.pim.app.service.AuditService;
import ru.pim.app.service.CryptoService;

@RestController
@RequestMapping("/api/webhook")
public class WebhookController {
    private final JdbcTemplate jdbc; private final CryptoService crypto; private final AuditService audit;
    public WebhookController(JdbcTemplate jdbc, CryptoService crypto, AuditService audit) { this.jdbc = jdbc; this.crypto = crypto; this.audit = audit; }
    @GetMapping @org.springframework.security.access.prepost.PreAuthorize("hasRole('ADMIN')") public Map<String, Object> get() {
        Map<String, Object> row = jdbc.queryForMap("SELECT enabled,endpoint,secret_ciphertext,updated_at FROM webhook_settings WHERE id=1");
        Object endpoint = value(row,"endpoint");
        return Map.of("enabled", value(row,"enabled"), "endpoint", endpoint == null ? "" : endpoint, "configured", value(row,"secret_ciphertext") != null, "provider", "express.corp", "delivery", "stub");
    }
    @PutMapping @PreAuthorize("hasRole('ADMIN')")
    public Map<String, String> update(@RequestBody Map<String, Object> body, Authentication auth) {
        boolean enabled = Boolean.parseBoolean(String.valueOf(body.getOrDefault("enabled", false)));
        String endpoint = String.valueOf(body.getOrDefault("endpoint", ""));
        if (enabled && (endpoint.isBlank() || !endpoint.startsWith("https://"))) throw new IllegalArgumentException("An HTTPS endpoint is required to enable the Express stub");
        if (endpoint.length() > 2048 || endpoint.contains("\r") || endpoint.contains("\n") || endpoint.contains("@")) throw new IllegalArgumentException("Webhook endpoint is invalid");
        String secret = String.valueOf(body.getOrDefault("secret", ""));
        String ciphertext = secret.isBlank() ? jdbc.queryForObject("SELECT secret_ciphertext FROM webhook_settings WHERE id=1", String.class) : crypto.encrypt(secret);
        jdbc.update("UPDATE webhook_settings SET enabled=?,endpoint=?,secret_ciphertext=?,updated_at=CURRENT_TIMESTAMP WHERE id=1", enabled, endpoint.isBlank() ? null : endpoint, ciphertext);
        audit.record(auth, "UPDATE", "webhook", "express.corp", "Webhook stub settings updated; no message was sent");
        return Map.of("status", "saved", "delivery", "stub");
    }
    private Object value(Map<String,Object> row,String key) { return row.containsKey(key)?row.get(key):row.get(key.toUpperCase()); }
}
