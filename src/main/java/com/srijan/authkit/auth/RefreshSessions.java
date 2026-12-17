package com.srijan.authkit.auth;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RefreshSessions {
    private static final Duration SESSION_LIFETIME = Duration.ofDays(7);
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private final SecureRandom random = new SecureRandom();
    private final JdbcClient db;
    private final Clock clock;

    public RefreshSessions(JdbcClient db, Clock clock) {
        this.db = db;
        this.clock = clock;
    }

    public record Session(UUID userId, String secret, Duration remaining) {
        @Override public String toString() { return "Session[userId=" + userId + "]"; }
    }

    private record Stored(UUID family, UUID user, Instant expiry, boolean used, boolean revoked) {}

    public Session start(UUID userId) {
        Instant now = clock.instant();
        return issue(userId, UUID.randomUUID(), now, now.plus(SESSION_LIFETIME));
    }

    @Transactional
    public Optional<Session> rotate(String secret) {
        String hash = hashIfValid(secret);
        if (hash == null) return Optional.empty();

        var stored = lockAndRead(hash);
        Instant now = clock.instant();
        if (stored.isEmpty() || !now.isBefore(stored.get().expiry())) return Optional.empty();

        Stored token = stored.get();
        if (token.revoked()) return Optional.empty();
        if (token.used()) {
            revokeActive(token.family(), now);
            // A thrown runtime exception here would roll back the revocation.
            return Optional.empty();
        }
        db.sql("UPDATE refresh_tokens SET used_at = ? WHERE token_hash = ?")
                .params(utc(now), hash).update();
        return Optional.of(issue(token.user(), token.family(), now, token.expiry()));
    }

    @Transactional
    public void logout(String secret) {
        String hash = hashIfValid(secret);
        if (hash != null) {
            lockAndRead(hash).ifPresent(t -> revokeActive(t.family(), clock.instant()));
        }
    }

    private Optional<Stored> lockAndRead(String hash) {
        // Lock a stable row across generations. Under READ COMMITTED the second
        // query sees any rotation or logout that completed while we waited.
        var owner = db.sql("""
                SELECT u.id FROM users u JOIN refresh_tokens t ON t.user_id = u.id
                WHERE t.token_hash = ? FOR UPDATE OF u
                """).param(hash).query(UUID.class).optional();
        if (owner.isEmpty()) return Optional.empty();
        return db.sql("""
                SELECT family_id, user_id, expires_at, used_at, revoked_at
                FROM refresh_tokens WHERE token_hash = ?
                """).param(hash).query((rs, row) -> new Stored(
                        rs.getObject("family_id", UUID.class), rs.getObject("user_id", UUID.class),
                        rs.getTimestamp("expires_at").toInstant(), rs.getTimestamp("used_at") != null,
                        rs.getTimestamp("revoked_at") != null)).optional();
    }

    private void revokeActive(UUID family, Instant now) {
        db.sql("""
                UPDATE refresh_tokens SET revoked_at = ?
                WHERE family_id = ? AND used_at IS NULL AND revoked_at IS NULL
                """).params(utc(now), family).update();
    }

    private Session issue(UUID user, UUID family, Instant now, Instant expiry) {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        db.sql("""
                INSERT INTO refresh_tokens (token_hash, family_id, user_id, issued_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                """).params(digest(bytes), family, user, utc(now), utc(expiry)).update();
        return new Session(user, ENCODER.encodeToString(bytes), Duration.between(now, expiry));
    }

    private static String hashIfValid(String value) {
        if (value == null || value.length() != 43) return null;
        try {
            byte[] bytes = Base64.getUrlDecoder().decode(value);
            return ENCODER.encodeToString(bytes).equals(value) ? digest(bytes) : null;
        } catch (IllegalArgumentException invalidBase64) {
            return null;
        }
    }

    private static String digest(byte[] value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static OffsetDateTime utc(Instant time) {
        return time.atOffset(ZoneOffset.UTC);
    }

    @Scheduled(fixedDelayString = "PT1H")
    public void purgeExpired() {
        db.sql("DELETE FROM refresh_tokens WHERE expires_at <= ?").param(utc(clock.instant())).update();
    }
}
