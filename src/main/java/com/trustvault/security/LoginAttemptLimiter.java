package com.trustvault.security;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.stereotype.Component;

import com.trustvault.account.EmailNormalizer;

/**
 * Slows down password guessing. After {@link #MAX_FAILURES} wrong passwords for one email
 * within {@link #WINDOW}, further logins for that email are refused (without checking the
 * password) until the oldest failure is older than the window. A successful login clears
 * the count.
 *
 * Counted per email, not per IP: behind the host's proxies the client IP comes from
 * X-Forwarded-For, which a client can forge. Kept in memory, so a restart clears it; fine
 * for a single instance.
 */
@Component
public class LoginAttemptLimiter {

    static final int MAX_FAILURES = 5;
    static final Duration WINDOW = Duration.ofMinutes(15);
    /** Bound on tracked emails, so a flood of made-up emails cannot exhaust memory. */
    private static final int MAX_TRACKED = 10_000;

    private final Map<String, Deque<Instant>> failures = new ConcurrentHashMap<>();
    private final Clock clock;

    public LoginAttemptLimiter() {
        this(Clock.systemUTC());
    }

    LoginAttemptLimiter(Clock clock) {
        this.clock = clock;
    }

    public boolean isBlocked(String email) {
        Deque<Instant> recent = failures.get(EmailNormalizer.normalize(email));
        if (recent == null) {
            return false;
        }
        synchronized (recent) {
            dropExpired(recent);
            return recent.size() >= MAX_FAILURES;
        }
    }

    public void recordFailure(String email) {
        if (failures.size() >= MAX_TRACKED) {
            purgeExpired();
        }
        Deque<Instant> recent = failures.computeIfAbsent(EmailNormalizer.normalize(email), k -> new ArrayDeque<>());
        synchronized (recent) {
            dropExpired(recent);
            recent.addLast(clock.instant());
        }
    }

    public void recordSuccess(String email) {
        failures.remove(EmailNormalizer.normalize(email));
    }

    /** For tests. */
    public void clear() {
        failures.clear();
    }

    private void purgeExpired() {
        failures.entrySet().removeIf(e -> {
            synchronized (e.getValue()) {
                dropExpired(e.getValue());
                return e.getValue().isEmpty();
            }
        });
    }

    private void dropExpired(Deque<Instant> recent) {
        Instant cutoff = clock.instant().minus(WINDOW);
        while (!recent.isEmpty() && recent.peekFirst().isBefore(cutoff)) {
            recent.pollFirst();
        }
    }
}
