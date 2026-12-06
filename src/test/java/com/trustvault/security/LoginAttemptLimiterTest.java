package com.trustvault.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import org.junit.jupiter.api.Test;

/** A13: password guessing is slowed per email, and the lock lifts on its own. */
class LoginAttemptLimiterTest {

    private Instant now = Instant.parse("2026-12-06T10:00:00Z");
    private final LoginAttemptLimiter limiter = new LoginAttemptLimiter(new Clock() {
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    });

    @Test
    void fifthFailureLocksTheEmailInAnyCase() {
        for (int i = 0; i < LoginAttemptLimiter.MAX_FAILURES - 1; i++) {
            limiter.recordFailure("bob@x.com");
        }
        assertThat(limiter.isBlocked("bob@x.com")).isFalse();
        limiter.recordFailure("Bob@X.com ");
        assertThat(limiter.isBlocked("BOB@x.com")).isTrue();
        assertThat(limiter.isBlocked("alice@x.com")).isFalse();
    }

    @Test
    void lockLiftsAfterTheWindow() {
        for (int i = 0; i < LoginAttemptLimiter.MAX_FAILURES; i++) {
            limiter.recordFailure("bob@x.com");
        }
        now = now.plus(LoginAttemptLimiter.WINDOW).plusSeconds(1);
        assertThat(limiter.isBlocked("bob@x.com")).isFalse();
    }

    @Test
    void successClearsTheCount() {
        for (int i = 0; i < LoginAttemptLimiter.MAX_FAILURES - 1; i++) {
            limiter.recordFailure("bob@x.com");
        }
        limiter.recordSuccess("bob@x.com");
        limiter.recordFailure("bob@x.com");
        assertThat(limiter.isBlocked("bob@x.com")).isFalse();
    }
}
