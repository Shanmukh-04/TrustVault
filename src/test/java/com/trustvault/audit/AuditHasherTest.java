package com.trustvault.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;

import org.junit.jupiter.api.Test;

class AuditHasherTest {

    private static final Instant T = Instant.parse("2026-12-05T10:00:00.123456789Z");
    private final AuditHasher hasher = new AuditHasher("test-key");

    private String hash(AuditHasher h, String details, String email) {
        return h.hash(1, T, AuditAction.VIEW, AuditOutcome.SUCCESS, 7L, email, 3L, 2L, null, details, "10.0.0.1",
                AuditService.GENESIS_HASH);
    }

    @Test
    void sameInputGivesSameHash() {
        assertThat(hash(hasher, "x", "a@b.c")).isEqualTo(hash(hasher, "x", "a@b.c")).hasSize(64);
    }

    @Test
    void anyChangedFieldChangesTheHash() {
        assertThat(hash(hasher, "x", "a@b.c")).isNotEqualTo(hash(hasher, "y", "a@b.c"));
        assertThat(hash(hasher, "x", "a@b.c")).isNotEqualTo(hash(hasher, "x", "evil@b.c"));
    }

    @Test
    void fieldBoundariesCannotBeShiftedToForgeACollision() {
        // Moving text from one field into the next must not produce the same input string.
        assertThat(hash(hasher, "|1:z", "a")).isNotEqualTo(hash(hasher, "", "a|1:z"));
        assertThat(hash(hasher, null, "a")).isNotEqualTo(hash(hasher, "", "a"));
    }

    @Test
    void withoutTheKeyTheHashCannotBeReproduced() {
        assertThat(hash(hasher, "x", "a@b.c")).isNotEqualTo(hash(new AuditHasher("other-key"), "x", "a@b.c"));
    }

    @Test
    void sub_microsecondPrecisionIsIgnoredBecauseTheDatabaseDropsIt() {
        Instant micros = Instant.parse("2026-12-05T10:00:00.123456Z");
        String a = hasher.hash(1, T, AuditAction.VIEW, AuditOutcome.SUCCESS, null, null, null, null, null, null,
                null, AuditService.GENESIS_HASH);
        String b = hasher.hash(1, micros, AuditAction.VIEW, AuditOutcome.SUCCESS, null, null, null, null, null,
                null, null, AuditService.GENESIS_HASH);
        assertThat(a).isEqualTo(b);
    }

    @Test
    void blankKeyIsRejectedAtStartup() {
        assertThatThrownBy(() -> new AuditHasher(" ")).isInstanceOf(IllegalStateException.class);
    }
}
