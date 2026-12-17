package com.srijan.authkit.security;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.stereotype.Service;

@Service
public class AccessTokens {
    static final String ISSUER = "authkit";
    static final String AUDIENCE = "authkit-api";
    private final JwtEncoder encoder;
    private final Clock clock;
    private final Duration ttl;

    public AccessTokens(JwtEncoder encoder, Clock clock, @Value("${authkit.access-ttl}") Duration ttl) {
        if (ttl.toSeconds() < 1 || ttl.compareTo(Duration.ofMinutes(15)) > 0 || ttl.getNano() != 0) {
            throw new IllegalArgumentException("ACCESS_TTL must be 1 to 900 whole seconds");
        }
        this.encoder = encoder;
        this.clock = clock;
        this.ttl = ttl;
    }

    public record Response(String accessToken, String tokenType, long expiresIn) {
        @Override public String toString() { return "Response[redacted]"; }
    }

    public Response issue(UUID userId) {
        Instant now = clock.instant();
        var claims = JwtClaimsSet.builder()
                .issuer(ISSUER).audience(List.of(AUDIENCE))
                .subject(userId.toString()).id(UUID.randomUUID().toString())
                .issuedAt(now).expiresAt(now.plus(ttl))
                .claim("token_use", "access").build();
        var header = JwsHeader.with(MacAlgorithm.HS256).type("JWT").build();
        String token = encoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
        return new Response(token, "Bearer", ttl.toSeconds());
    }
}
