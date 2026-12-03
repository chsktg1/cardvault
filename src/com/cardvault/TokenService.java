package com.cardvault;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

public final class TokenService {
    public static final class TokenRecord {
        private final String token, pan, merchantId, fingerprint, maskedPan;
        private final Instant createdAt, expiresAt;
        volatile boolean revoked;
        TokenRecord(String token, String pan, String merchantId, String fingerprint, String maskedPan,
                    Instant createdAt, Instant expiresAt) {
            this.token = token; this.pan = pan; this.merchantId = merchantId;
            this.fingerprint = fingerprint; this.maskedPan = maskedPan;
            this.createdAt = createdAt; this.expiresAt = expiresAt;
        }
        public String token() { return token; }
        public String pan() { return pan; }
        public String merchantId() { return merchantId; }
        public String fingerprint() { return fingerprint; }
        public String maskedPan() { return maskedPan; }
        public Instant createdAt() { return createdAt; }
        public Instant expiresAt() { return expiresAt; }
        public boolean revoked() { return revoked; }
        public boolean expired() { return Instant.now().isAfter(expiresAt); }
        public boolean active() { return !revoked && !expired(); }
    }
    public record AuditEntry(long id, Instant at, String token, String maskedPan,
                             String merchantId, String purpose, String outcome) {}

    public static class VaultException extends RuntimeException {
        public final int status;
        public VaultException(int status, String msg) { super(msg); this.status = status; }
    }

    private static final char[] ALPH = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789".toCharArray();
    private final ConcurrentHashMap<String, TokenRecord> byToken = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, String> byFingerprint = new ConcurrentHashMap<>();
    private final CopyOnWriteArrayList<AuditEntry> audit = new CopyOnWriteArrayList<>();
    private final AtomicLong auditSeq = new AtomicLong();
    private final SecureRandom random = new SecureRandom();
    private final byte[] hmacKey;
    private final Object tokenizeLock = new Object();
    public static final long DEFAULT_TTL_SECONDS = 24 * 3600;

    public TokenService(String hmacKey) {
        this.hmacKey = (hmacKey == null || hmacKey.isBlank() ? "demo-key-change-me" : hmacKey)
                .getBytes(StandardCharsets.UTF_8);
    }

    public String fingerprint(String pan, String merchantId) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(hmacKey, "HmacSHA256"));
            byte[] out = mac.doFinal((merchantId + ":" + pan).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(out);
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    private String newTokenId() {
        StringBuilder sb = new StringBuilder("tok_");
        for (int i = 0; i < 24; i++) sb.append(ALPH[random.nextInt(ALPH.length)]);
        return sb.toString();
    }

    public TokenRecord tokenize(String pan, String merchantId, Long ttlSeconds) {
        if (merchantId == null || merchantId.isBlank()) throw new VaultException(400, "merchantId is required");
        if (!Luhn.isValid(pan)) throw new VaultException(400, "invalid PAN (Luhn check failed)");
        String cleanPan = pan.replace(" ", "").replace("-", "");
        String fp = fingerprint(cleanPan, merchantId);
        synchronized (tokenizeLock) {
            String existingId = byFingerprint.get(fp);
            if (existingId != null) {
                TokenRecord existing = byToken.get(existingId);
                if (existing != null && existing.active()) return existing;
                byFingerprint.remove(fp, existingId);
            }
            String id;
            do { id = newTokenId(); } while (byToken.containsKey(id));
            long ttl = ttlSeconds != null ? ttlSeconds : DEFAULT_TTL_SECONDS;
            TokenRecord rec = new TokenRecord(id, cleanPan, merchantId, fp, Luhn.mask(cleanPan),
                    Instant.now(), Instant.now().plusSeconds(ttl));
            byToken.put(id, rec);
            byFingerprint.put(fp, id);
            return rec;
        }
    }

    public TokenRecord detokenize(String token, String purpose) {
        if (purpose == null || purpose.isBlank()) {
            audit(token, null, null, purpose, "DENIED_NO_PURPOSE");
            throw new VaultException(400, "purpose is required");
        }
        TokenRecord rec = token == null ? null : byToken.get(token);
        if (rec == null) {
            audit(token, null, null, purpose, "DENIED_NOT_FOUND");
            throw new VaultException(404, "token not found");
        }
        if (rec.revoked()) {
            audit(token, rec.maskedPan(), rec.merchantId(), purpose, "DENIED_REVOKED");
            throw new VaultException(403, "token revoked");
        }
        if (rec.expired()) {
            audit(token, rec.maskedPan(), rec.merchantId(), purpose, "DENIED_EXPIRED");
            throw new VaultException(410, "token expired");
        }
        audit(token, rec.maskedPan(), rec.merchantId(), purpose, "SUCCESS");
        return rec;
    }

    private void audit(String token, String masked, String merchant, String purpose, String outcome) {
        // Append-only: entries are only ever added, never mutated or removed.
        // Masked PAN only — the full PAN is never written here.
        audit.add(new AuditEntry(auditSeq.incrementAndGet(), Instant.now(),
                token == null ? "" : token, masked == null ? "" : masked,
                merchant == null ? "" : merchant, purpose == null ? "" : purpose, outcome));
    }

    public boolean revoke(String token) {
        TokenRecord rec = token == null ? null : byToken.get(token);
        if (rec == null) return false;
        rec.revoked = true;
        byFingerprint.remove(rec.fingerprint(), rec.token());
        return true;
    }

    public List<AuditEntry> auditLog() { return List.copyOf(audit); }
    public int tokenCount() { return byToken.size(); }
}
