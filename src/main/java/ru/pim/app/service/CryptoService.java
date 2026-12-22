package ru.pim.app.service;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class CryptoService {
    private final SecretKeySpec key;

    public CryptoService(@Value("${pim.encryption-key:}") String encodedKey) {
        if (encodedKey == null || encodedKey.isBlank())
            throw new IllegalStateException("PIM_ENCRYPTION_KEY must be configured (base64 encoded 32-byte key)");
        byte[] bytes;
        try { bytes = Base64.getDecoder().decode(encodedKey); }
        catch (IllegalArgumentException ex) { throw new IllegalStateException("PIM_ENCRYPTION_KEY must be valid base64", ex); }
        if (bytes.length != 32) throw new IllegalStateException("PIM_ENCRYPTION_KEY must decode to exactly 32 bytes");
        this.key = new SecretKeySpec(bytes, "AES");
    }

    public String encrypt(String plaintext) {
        if (plaintext == null || plaintext.isEmpty()) return null;
        try {
            byte[] nonce = new byte[12]; new SecureRandom().nextBytes(nonce);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
            byte[] encrypted = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            byte[] packed = new byte[nonce.length + encrypted.length];
            System.arraycopy(nonce, 0, packed, 0, nonce.length);
            System.arraycopy(encrypted, 0, packed, nonce.length, encrypted.length);
            return Base64.getEncoder().encodeToString(packed);
        } catch (Exception ex) { throw new IllegalStateException("Unable to encrypt configuration", ex); }
    }

    public String decrypt(String ciphertext) {
        if (ciphertext == null || ciphertext.isBlank()) return "{}";
        try {
            byte[] packed = Base64.getDecoder().decode(ciphertext);
            if (packed.length < 29) throw new IllegalArgumentException("Invalid encrypted data");
            byte[] nonce = java.util.Arrays.copyOfRange(packed, 0, 12);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, nonce));
            return new String(cipher.doFinal(packed, 12, packed.length - 12), StandardCharsets.UTF_8);
        } catch (Exception ex) { throw new IllegalStateException("Unable to decrypt configuration; check PIM_ENCRYPTION_KEY", ex); }
    }
}
