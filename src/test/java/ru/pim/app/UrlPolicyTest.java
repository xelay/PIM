package ru.pim.app;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import org.junit.jupiter.api.Test;
import ru.pim.app.service.UrlPolicy;

class UrlPolicyTest {
    private final UrlPolicy policy = new UrlPolicy();
    @Test void rejectsLoopbackTargets() { assertThrows(IllegalArgumentException.class, () -> policy.validateHttpUrl("http://127.0.0.1/admin")); }
    @Test void rejectsPrivateTargets() { assertThrows(IllegalArgumentException.class, () -> policy.validateHttpUrl("http://192.168.10.5")); }
    @Test void rejectsCredentialsInQueryAndIpv6LocalTargets() {
        assertThrows(IllegalArgumentException.class, () -> policy.validateHttpUrl("https://8.8.8.8/continue?access_token=secret"));
        assertThrows(IllegalArgumentException.class, () -> policy.validateHttpUrl("http://[::1]/"));
    }
    @Test void neverScansCommonLogoutOrDeleteLinks() {
        assertThrows(IllegalArgumentException.class, () -> policy.canonicalHttpUrl("https://8.8.8.8/logout"));
        assertThrows(IllegalArgumentException.class, () -> policy.canonicalHttpUrl("https://8.8.8.8/account?action=delete"));
        assertDoesNotThrow(() -> policy.canonicalHttpUrl("https://8.8.8.8/account/overview"));
    }
    @Test void rejectsNonHttpAndEmbeddedCredentials() {
        assertThrows(IllegalArgumentException.class, () -> policy.validateHttpUrl("file:///etc/passwd"));
        assertThrows(IllegalArgumentException.class, () -> policy.validateHttpUrl("https://user:pass@example.com"));
    }
    @Test void authIsBoundToSameOrigin() {
        assertDoesNotThrow(() -> assertFalse(policy.isSameOrigin("https://example.com", "https://example.com:8443/api")));
        assertFalse(policy.isSameOrigin("https://example.com", "http://example.com"));
    }
    @Test void storedResourceUrlsDropFragmentsAndMaskSecretParameters() {
        assertEquals("https://example.com/app.js?token=%5BREDACTED%5D&v=2", policy.redactSensitiveUrl("https://example.com/app.js?token=abc&v=2#fragment"));
    }
}
