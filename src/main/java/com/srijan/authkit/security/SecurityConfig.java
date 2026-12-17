package com.srijan.authkit.security;

import com.nimbusds.jose.jwk.source.ImmutableSecret;
import jakarta.servlet.DispatcherType;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.UUID;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;

@Configuration
public class SecurityConfig {
    @Bean
    SecurityFilterChain httpSecurity(HttpSecurity http, LoginRateLimiter limiter) throws Exception {
        var bearer = new BearerTokenAuthenticationConverter();
        var paths = PathPatternRequestMatcher.withDefaults();
        var publicRoutes = new OrRequestMatcher(
                paths.matcher(HttpMethod.POST, "/api/auth/signup"),
                paths.matcher(HttpMethod.POST, "/api/auth/login"),
                paths.matcher(HttpMethod.POST, "/api/auth/refresh"),
                paths.matcher(HttpMethod.POST, "/api/auth/logout"));
        return http
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(c -> c.disable())
                .logout(l -> l.disable())
                // All POSTs require a non-simple header and cross-origin browser requests
                // are blocked in PostGuard. This API does not enable credentialed CORS.
                .csrf(csrf -> csrf.disable())
                .addFilterBefore(new PostGuard(limiter), CsrfFilter.class)
                .authorizeHttpRequests(a -> a
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers(publicRoutes).permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/me").authenticated()
                        .anyRequest().denyAll())
                .oauth2ResourceServer(o -> o
                        // A stale bearer must not prevent a cookie-based refresh.
                        .authenticationConverter(request -> publicRoutes.matches(request)
                                ? null : bearer.convert(request))
                        .jwt(Customizer.withDefaults()))
                .build();
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }

    @Bean
    SecretKey signingKey(@Value("${authkit.jwt-secret}") String value) {
        byte[] bytes = Base64.getDecoder().decode(value);
        if (bytes.length != 32) {
            throw new IllegalStateException("JWT_SECRET must be 32 random bytes encoded as Base64");
        }
        return new SecretKeySpec(bytes, "HmacSHA256");
    }

    @Bean
    JwtEncoder encoder(SecretKey key) {
        return new NimbusJwtEncoder(new ImmutableSecret<>(key));
    }

    @Bean
    JwtDecoder decoder(SecretKey key, Clock clock) {
        var decoder = NimbusJwtDecoder.withSecretKey(key).macAlgorithm(MacAlgorithm.HS256).build();
        var timestamps = new JwtTimestampValidator(Duration.ZERO);
        timestamps.setClock(clock);
        decoder.setJwtValidator(jwt -> {
            var times = timestamps.validate(jwt);
            if (times.hasErrors()) return times;
            if (!validAccessClaims(jwt, clock)) {
                return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token"));
            }
            return OAuth2TokenValidatorResult.success();
        });
        return decoder;
    }

    private static boolean validAccessClaims(Jwt jwt, Clock clock) {
        var now = clock.instant();
        return AccessTokens.ISSUER.equals(jwt.getClaimAsString("iss"))
                && jwt.getAudience() != null && jwt.getAudience().contains(AccessTokens.AUDIENCE)
                && "access".equals(jwt.getClaimAsString("token_use"))
                && validSubject(jwt.getSubject()) && jwt.getId() != null
                && jwt.getIssuedAt() != null && !jwt.getIssuedAt().isAfter(now)
                && jwt.getExpiresAt() != null && now.isBefore(jwt.getExpiresAt())
                && !jwt.getExpiresAt().isAfter(jwt.getIssuedAt().plus(Duration.ofMinutes(15)));
    }

    private static boolean validSubject(String subject) {
        try {
            return subject != null && UUID.fromString(subject).toString().equals(subject);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
