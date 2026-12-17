package com.srijan.authkit;

import static org.assertj.core.api.Assertions.assertThat;

import com.srijan.authkit.security.LoginRateLimiter;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.security.SecureRandom;
import java.time.*;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.ObjectMapper;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AuthLifecycleTest {
    private static final TestDatabase DATABASE = new TestDatabase();
    private static final String BODY = """
            {"email":"Example@Example.com","password":"correct horse battery staple"}
            """;
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final ObjectMapper JSON = new ObjectMapper();

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry props) {
        DATABASE.configure(props);
        String key = Base64.getEncoder().encodeToString(new SecureRandom().generateSeed(32));
        props.add("authkit.jwt-secret", () -> key);
        props.add("authkit.secure-cookie", () -> true);
        props.add("authkit.access-ttl", () -> "PT15M");
    }

    @AfterAll
    static void dropSchema() throws Exception {
        DATABASE.close();
    }

    @TestConfiguration
    static class Config {
        @Bean @Primary TestClock testClock() { return new TestClock(); }
    }

    static class TestClock extends Clock {
        private volatile Instant now = Instant.now();
        public ZoneId getZone() { return ZoneOffset.UTC; }
        public Clock withZone(ZoneId zone) { return Clock.fixed(now, zone); }
        public Instant instant() { return now; }
        void advance(Duration duration) { now = now.plus(duration); }
    }

    @Value("${local.server.port}") int port;
    @Autowired TestClock clock;
    @Autowired JdbcClient db;
    @Autowired JwtEncoder signer;
    @Autowired LoginRateLimiter limits;

    @BeforeEach
    void reset() {
        clock.now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        assertThat(db.sql("SELECT current_schema()").query(String.class).single())
                .isEqualTo(DATABASE.schema());
        db.sql("TRUNCATE refresh_tokens, users, login_attempts").update();
    }

    @Test
    void signupNormalizesEmailProtectsThePasswordAndRejectsDuplicates() throws Exception {
        signup();
        assertThat(post("signup", BODY.toLowerCase(), null).statusCode()).isEqualTo(409);
        String hash = db.sql("SELECT password_hash FROM users").query(String.class).single();
        assertThat(hash).startsWith("$2a$12$").hasSize(60);
        var invalid = post("signup", BODY.replace("correct horse battery staple", "€".repeat(25)), null);
        assertThat(invalid.statusCode()).isEqualTo(400);
        assertThat(invalid.body()).doesNotContain("€", "password");
        assertThat(post("signup", "{}", null).statusCode()).isEqualTo(400);
    }

    @Test
    void passwordBoundariesCountUnicodeAndUtf8Bytes() throws Exception {
        var shortPassword = BODY.replace("correct horse battery staple", "😀".repeat(6));
        assertThat(post("signup", shortPassword, null).statusCode()).isEqualTo(400);
        var exactly72Bytes = BODY.replace("correct horse battery staple", "€".repeat(24));
        assertThat(post("signup", exactly72Bytes, null).statusCode()).isEqualTo(201);
        assertThat(post("login", exactly72Bytes, null).statusCode()).isEqualTo(200);
    }

    @Test
    void loginMeExpiryRefreshAndLogout() throws Exception {
        signup();
        var login = login();
        var first = access(login);
        assertThat(login.body()).doesNotContain("refresh", "password", cookie(login));
        assertThat(login.headers().firstValue("Cache-Control").orElseThrow()).contains("no-store");
        assertThat(setCookie(login)).contains("HttpOnly", "Secure", "SameSite=Strict",
                "Path=/api/auth", "Max-Age=604800");
        assertThat(JSON.readTree(login.body()).get("expiresIn").asInt()).isEqualTo(900);
        assertThat(db.sql("SELECT token_hash FROM refresh_tokens").query(String.class).single())
                .hasSize(64).doesNotContain(cookie(login).split("=")[1]);
        var me = me(first);
        assertThat(me.statusCode()).isEqualTo(200);
        assertThat(me.body()).contains("example@example.com", "id").doesNotContain("password", "hash");
        clock.advance(Duration.ofSeconds(899));
        assertThat(me(first).statusCode()).isEqualTo(200);
        clock.advance(Duration.ofSeconds(1));
        assertThat(me(first).statusCode()).isEqualTo(401);
        var rotated = send(postRequest("refresh", "", cookie(login))
                .header("Authorization", "Bearer " + first).build());
        assertThat(rotated.statusCode()).isEqualTo(200);
        assertThat(access(rotated)).isNotEqualTo(first);
        assertThat(cookie(rotated)).isNotEqualTo(cookie(login));
        assertThat(me(access(rotated)).statusCode()).isEqualTo(200);
        var logout = post("logout", "", cookie(rotated));
        assertThat(logout.statusCode()).isEqualTo(204);
        assertThat(setCookie(logout)).contains("Max-Age=0", "Path=/api/auth");
        assertThat(refresh(rotated).statusCode()).isEqualTo(401);
        assertThat(post("logout", "", null).statusCode()).isEqualTo(204);
        assertThat(me(access(rotated)).statusCode()).isEqualTo(200);
    }

    @Test
    void replayCommitsRevocationOnlyForTheCompromisedLogin() throws Exception {
        signup();
        var original = login();
        var otherDevice = login();
        var child = refresh(original);
        var latest = refresh(child);
        assertThat(latest.statusCode()).isEqualTo(200);
        assertThat(refresh(original).statusCode()).isEqualTo(401);
        assertThat(refresh(latest).statusCode()).isEqualTo(401);
        assertThat(refresh(otherDevice).statusCode()).isEqualTo(200);
    }

    @Test
    void concurrentUseHasOneWinnerThenRevokesThatFamily() throws Exception {
        signup();
        var request = postRequest("refresh", "", cookie(login())).build();
        var first = HTTP.sendAsync(request, BodyHandlers.ofString());
        var second = HTTP.sendAsync(request, BodyHandlers.ofString());
        var results = List.of(first.join(), second.join());
        assertThat(results).extracting(HttpResponse::statusCode).containsExactlyInAnyOrder(200, 401);
        var winner = results.stream().filter(r -> r.statusCode() == 200).findFirst().orElseThrow();
        assertThat(refresh(winner).statusCode()).isEqualTo(401);
    }

    @Test
    void rotationDoesNotExtendTheSevenDaySession() throws Exception {
        signup();
        var original = login();
        clock.advance(Duration.ofDays(6));
        var last = refresh(original);
        assertThat(setCookie(last)).contains("Max-Age=86400");
        clock.advance(Duration.ofDays(1));
        assertThat(refresh(last).statusCode()).isEqualTo(401);
    }

    @Test
    void credentialsDoNotRevealWhetherTheEmailExists() throws Exception {
        signup();
        var wrong = post("login", BODY.replace("correct", "incorrect"), null);
        var unknown = post("login", BODY.replace("Example@", "missing@"), null);
        assertThat(wrong.statusCode()).isEqualTo(401);
        assertThat(unknown.statusCode()).isEqualTo(401);
        assertThat(unknown.body()).isEqualTo(wrong.body());
        assertThat(unknown.headers().firstValue("Set-Cookie")).isEmpty();
    }

    @Test
    void sixthAttemptIsBlockedAndForwardedHeadersDoNotResetTheWindow() throws Exception {
        signup();
        login();
        clock.advance(Duration.ofSeconds(30));
        for (int i = 0; i < 4; i++) {
            assertThat(post("login", BODY.replace("correct", "incorrect"), null).statusCode()).isEqualTo(401);
        }
        var sixth = send(postRequest("login", BODY, null).header("X-Forwarded-For", "192.0.2.1").build());
        assertThat(sixth.statusCode()).isEqualTo(429);
        assertThat(sixth.headers().firstValue("Retry-After")).contains("870");
        clock.advance(Duration.ofSeconds(870));
        login();
        assertThat(post("login", BODY, null).statusCode()).isEqualTo(429);
    }

    @Test
    void eachIpHasAnIndependentWindow() {
        for (int attempt = 1; attempt <= 5; attempt++) {
            assertThat(limits.retryAfter("192.0.2.10")).isZero();
        }
        assertThat(limits.retryAfter("192.0.2.10")).isEqualTo(900);
        assertThat(limits.retryAfter("192.0.2.11")).isZero();
        assertThat(limits.retryAfter("2001:db8::1")).isZero();
    }

    @Test
    void parallelAttemptsCannotExceedTheIpLimit() {
        var requests = new ArrayList<CompletableFuture<HttpResponse<String>>>();
        for (int i = 0; i < 10; i++) {
            requests.add(HTTP.sendAsync(postRequest("login", "{}", null).build(), BodyHandlers.ofString()));
        }
        assertThat(requests.stream().map(CompletableFuture::join).map(HttpResponse::statusCode).toList())
                .containsExactlyInAnyOrder(400, 400, 400, 400, 400, 429, 429, 429, 429, 429);
    }

    @Test
    void cookiesAndQueryStringsCannotAuthorizeMeAndMissingOrInvalidCookiesAreRejected() throws Exception {
        signup();
        var login = login();
        assertThat(send(request("/api/me").header("Cookie", cookie(login)).GET().build()).statusCode())
                .isEqualTo(401);
        assertThat(send(request("/api/me?access_token=" + access(login)).GET().build()).statusCode())
                .isEqualTo(401);
        assertThat(me("invalid.jwt.value").statusCode()).isEqualTo(401);
        String token = access(login);
        int index = token.lastIndexOf('.') + 1;
        String altered = token.substring(0, index) + (token.charAt(index) == 'A' ? 'B' : 'A')
                + token.substring(index + 1);
        assertThat(me(altered).statusCode()).isEqualTo(401);
        assertThat(post("refresh", "", null).statusCode()).isEqualTo(401);
        assertThat(post("refresh", "", "authkit_refresh=broken").statusCode()).isEqualTo(401);
        assertThat(post("refresh", "", cookie(login) + "; " + cookie(login)).statusCode()).isEqualTo(401);
    }

    @Test
    void correctlySignedTokensStillNeedTheExpectedClaims() throws Exception {
        for (String claim : List.of("aud", "iss", "token_use", "sub", "exp", "iat", "jti")) {
            var claims = JwtClaimsSet.builder().issuer("authkit").audience(List.of("authkit-api"))
                    .subject(UUID.randomUUID().toString()).id(UUID.randomUUID().toString())
                    .issuedAt(clock.instant()).expiresAt(clock.instant().plusSeconds(900))
                    .claim("token_use", "access").claims(all -> all.remove(claim)).build();
            var header = JwsHeader.with(MacAlgorithm.HS256).type("JWT").build();
            String token = signer.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
            assertThat(me(token).statusCode()).as("missing %s", claim).isEqualTo(401);
        }
    }

    @Test
    void wrongIssuerAudienceAndTokenTypeAreRejectedEvenWithAValidSignature() throws Exception {
        for (String claim : List.of("iss", "aud", "token_use", "sub")) {
            var claims = JwtClaimsSet.builder().issuer("authkit").audience(List.of("authkit-api"))
                    .subject(UUID.randomUUID().toString()).id(UUID.randomUUID().toString())
                    .issuedAt(clock.instant()).expiresAt(clock.instant().plusSeconds(900))
                    .claim("token_use", "access")
                    .claim(claim, claim.equals("aud") ? List.of("wrong-api") : "wrong").build();
            var header = JwsHeader.with(MacAlgorithm.HS256).type("JWT").build();
            String token = signer.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
            assertThat(me(token).statusCode()).as("invalid %s", claim).isEqualTo(401);
        }
    }

    @Test
    void browserWritesRequireSameOriginAndCustomHeader() throws Exception {
        var missing = request("/api/auth/refresh").POST(HttpRequest.BodyPublishers.noBody()).build();
        assertThat(send(missing).statusCode()).isEqualTo(403);
        var crossSite = postRequest("login", BODY, null).header("Sec-Fetch-Site", "cross-site").build();
        assertThat(send(crossSite).statusCode()).isEqualTo(403);
        var preflight = request("/api/auth/refresh").header("Origin", "https://example.invalid")
                .header("Access-Control-Request-Method", "POST")
                .header("Access-Control-Request-Headers", "X-AuthKit")
                .method("OPTIONS", HttpRequest.BodyPublishers.noBody()).build();
        assertThat(send(preflight).headers().firstValue("Access-Control-Allow-Origin")).isEmpty();
    }

    private void signup() throws Exception {
        assertThat(post("signup", BODY, null).statusCode()).isEqualTo(201);
    }

    private HttpResponse<String> login() throws Exception {
        var response = post("login", BODY, null);
        assertThat(response.statusCode()).isEqualTo(200);
        return response;
    }

    private String setCookie(HttpResponse<String> r) {
        return r.headers().firstValue("Set-Cookie").orElseThrow();
    }

    private String cookie(HttpResponse<String> r) {
        return setCookie(r).split(";", 2)[0];
    }

    private String access(HttpResponse<String> r) {
        return JSON.readTree(r.body()).get("accessToken").asString();
    }

    private HttpResponse<String> refresh(HttpResponse<String> r) throws Exception {
        return post("refresh", "", cookie(r));
    }

    private HttpResponse<String> me(String jwt) throws Exception {
        return send(request("/api/me").header("Authorization", "Bearer " + jwt).GET().build());
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .timeout(Duration.ofSeconds(20));
    }

    private HttpRequest.Builder postRequest(String path, String body, String cookie) {
        var builder = request("/api/auth/" + path).header("Content-Type", "application/json")
                .header("X-AuthKit", "1").POST(HttpRequest.BodyPublishers.ofString(body));
        if (cookie != null) builder.header("Cookie", cookie);
        return builder;
    }

    private HttpResponse<String> post(String path, String body, String cookie) throws Exception {
        return send(postRequest(path, body, cookie).build());
    }

    private HttpResponse<String> send(HttpRequest request) throws Exception {
        return HTTP.send(request, BodyHandlers.ofString());
    }
}
