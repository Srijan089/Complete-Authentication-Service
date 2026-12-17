package com.srijan.authkit.user;

import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class MeController {
    private final UserRepository users;

    public MeController(UserRepository users) {
        this.users = users;
    }

    @GetMapping("/api/me")
    ResponseEntity<UserRepository.Profile> me(@AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.of(users.findProfile(UUID.fromString(jwt.getSubject())));
    }
}
