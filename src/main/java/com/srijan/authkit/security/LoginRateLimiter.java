package com.srijan.authkit.security;

import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class LoginRateLimiter {
    private static final int MAX_ATTEMPTS = 5;
    private static final Duration WINDOW = Duration.ofMinutes(15);
    private final JdbcClient db;
    private final Clock clock;

    public LoginRateLimiter(JdbcClient db, Clock clock) {
        this.db = db;
        this.clock = clock;
    }

    /** Returns zero when admitted, otherwise the number of seconds to wait. */
    @Transactional
    public long retryAfter(String ip) {
        // Serialize the check and insert for one peer IP, including across app instances.
        db.sql("SELECT pg_advisory_xact_lock(hashtextextended(host(CAST(? AS inet)), 0))")
                .param(ip).query((rs, n) -> true).single();
        var now = clock.instant().atOffset(ZoneOffset.UTC);
        var attempts = db.sql("""
                SELECT attempted_at FROM login_attempts
                WHERE ip = CAST(? AS inet) AND attempted_at > ? ORDER BY attempted_at
                """).params(ip, now.minus(WINDOW))
                .query((rs, row) -> rs.getObject(1, OffsetDateTime.class)).list();
        if (attempts.size() >= MAX_ATTEMPTS) {
            var wait = Duration.between(now, attempts.get(0).plus(WINDOW));
            return Math.max(1, wait.plusNanos(999_999_999).toSeconds());
        }
        db.sql("INSERT INTO login_attempts (ip, attempted_at) VALUES (CAST(? AS inet), ?)")
                .params(ip, now).update();
        return 0;
    }

    @Scheduled(fixedDelayString = "PT15M")
    public void purgeExpired() {
        db.sql("DELETE FROM login_attempts WHERE attempted_at <= ?")
                .param(clock.instant().minus(WINDOW).atOffset(ZoneOffset.UTC)).update();
    }
}
