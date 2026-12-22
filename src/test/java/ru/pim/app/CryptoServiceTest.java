package ru.pim.app;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import ru.pim.app.service.CryptoService;

class CryptoServiceTest {
    private final String key = Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes());
    @Test void encryptsAndDecryptsAccessProfiles() {
        CryptoService crypto = new CryptoService(key); String sealed = crypto.encrypt("Bearer highly-sensitive");
        assertNotEquals("Bearer highly-sensitive", sealed); assertEquals("Bearer highly-sensitive", crypto.decrypt(sealed));
    }
    @Test void rejectsInvalidKeys() { assertThrows(IllegalStateException.class, () -> new CryptoService("short")); }
    @Test void detectsTampering() {
        CryptoService crypto = new CryptoService(key); String sealed = crypto.encrypt("secret");
        char last = sealed.charAt(sealed.length()-1); String tampered = sealed.substring(0,sealed.length()-1)+(last=='A'?'B':'A');
        assertThrows(IllegalStateException.class, () -> crypto.decrypt(tampered));
    }
}
