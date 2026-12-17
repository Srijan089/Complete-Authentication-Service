package com.srijan.authkit.auth;

import com.srijan.authkit.security.AccessTokens;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.time.Duration;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class AuthController {
    private static final String COOKIE = "authkit_refresh";
    private final AuthService auth;
    private final RefreshSessions sessions;
    private final AccessTokens access;
    private final boolean secure;

    public AuthController(AuthService auth, RefreshSessions sessions, AccessTokens access,
                          @Value("${authkit.secure-cookie}") boolean secure) {
        this.auth = auth;
        this.sessions = sessions;
        this.access = access;
        this.secure = secure;
    }

    @PostMapping("/signup")
    ResponseEntity<?> signup(@Valid @RequestBody Credentials input) {
        if (!auth.signup(input)) {
            return ResponseEntity.status(409).body(Map.of("error", "email_registered"));
        }
        return ResponseEntity.status(201).build();
    }

    @PostMapping("/login")
    ResponseEntity<?> login(@Valid @RequestBody Credentials input) {
        var session = auth.login(input);
        if (session.isEmpty()) {
            return ResponseEntity.status(401).body(Map.of("error", "invalid_credentials"));
        }
        return authenticated(session.get());
    }

    @PostMapping("/refresh")
    ResponseEntity<?> refresh(HttpServletRequest request) {
        var session = sessions.rotate(refreshSecret(request));
        if (session.isEmpty()) {
            return ResponseEntity.status(401)
                    .header(HttpHeaders.SET_COOKIE, cookie("", Duration.ZERO))
                    .body(Map.of("error", "invalid_refresh"));
        }
        return authenticated(session.get());
    }

    @PostMapping("/logout")
    ResponseEntity<Void> logout(HttpServletRequest request) {
        sessions.logout(refreshSecret(request));
        return ResponseEntity.noContent()
                .header(HttpHeaders.SET_COOKIE, cookie("", Duration.ZERO)).build();
    }

    private ResponseEntity<AccessTokens.Response> authenticated(RefreshSessions.Session session) {
        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, cookie(session.secret(), session.remaining()))
                .body(access.issue(session.userId()));
    }

    private String cookie(String value, Duration age) {
        return ResponseCookie.from(COOKIE, value).path("/api/auth")
                .secure(secure).httpOnly(true).sameSite("Strict").maxAge(age).build().toString();
    }

    private static String refreshSecret(HttpServletRequest request) {
        if (request.getCookies() == null) return null;
        String value = null;
        for (Cookie c : request.getCookies()) {
            if (COOKIE.equals(c.getName())) {
                if (value != null) return null;
                value = c.getValue();
            }
        }
        return value;
    }

    @ExceptionHandler({MethodArgumentNotValidException.class, HttpMessageNotReadableException.class})
    ResponseEntity<?> invalidInput() {
        return ResponseEntity.badRequest().body(Map.of("error", "invalid_request"));
    }
}
