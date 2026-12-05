package com.trustvault.audit;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Computes each row's entry_hash = HMAC-SHA256(key, prev_hash + every field of the row).
 *
 * <p>A plain SHA-256 chain can be recomputed by anyone who edits the table directly. Keying
 * it with a secret that lives only in the app's environment means a database-only attacker
 * cannot produce a chain that verifies.
 *
 * <p>Fields are written as {@code length:value|} so that two different rows can never
 * serialise to the same string (e.g. details "a|b" vs two fields "a" and "b").
 */
@Component
public class AuditHasher {

    static final String DEV_DEFAULT_KEY = "dev-only-insecure-audit-key-change-me";
    private static final Logger log = LoggerFactory.getLogger(AuditHasher.class);

    private final SecretKeySpec key;

    public AuditHasher(@Value("${trustvault.audit.hmac-key}") String key) {
        if (key == null || key.isBlank()) {
            throw new IllegalStateException("trustvault.audit.hmac-key (AUDIT_HMAC_KEY) must be set");
        }
        if (DEV_DEFAULT_KEY.equals(key)) {
            log.warn("Audit log is using the built-in development HMAC key. Set AUDIT_HMAC_KEY in production.");
        }
        this.key = new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
    }

    public String hash(long seq, Instant createdAt, AuditAction action, AuditOutcome outcome, Long actorUserId,
            String actorEmail, Long documentId, Long documentOwnerId, Long targetUserId, String details,
            String clientIp, String prevHash) {
        StringBuilder sb = new StringBuilder(256);
        field(sb, "v1");
        field(sb, Long.toString(seq));
        field(sb, Long.toString(toMicros(createdAt)));
        field(sb, action.name());
        field(sb, outcome.name());
        field(sb, actorUserId);
        field(sb, actorEmail);
        field(sb, documentId);
        field(sb, documentOwnerId);
        field(sb, targetUserId);
        field(sb, details);
        field(sb, clientIp);
        field(sb, prevHash);
        return HexFormat.of().formatHex(mac().doFinal(sb.toString().getBytes(StandardCharsets.UTF_8)));
    }

    public String hash(AuditEntry e) {
        return hash(e.getSeq(), e.getCreatedAt(), e.getAction(), e.getOutcome(), e.getActorUserId(),
                e.getActorEmail(), e.getDocumentId(), e.getDocumentOwnerId(), e.getTargetUserId(), e.getDetails(),
                e.getClientIp(), e.getPrevHash());
    }

    /** The database keeps microseconds, so the hash must not depend on anything finer. */
    static Instant truncate(Instant instant) {
        return instant.truncatedTo(ChronoUnit.MICROS);
    }

    private static long toMicros(Instant instant) {
        return ChronoUnit.MICROS.between(Instant.EPOCH, truncate(instant));
    }

    private static void field(StringBuilder sb, Object value) {
        if (value == null) {
            sb.append("-1:|");
            return;
        }
        String s = value.toString();
        sb.append(s.length()).append(':').append(s).append('|');
    }

    private Mac mac() {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            return mac;
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }
}
