package com.srijan.authkit.auth;

import com.srijan.authkit.user.UserRepository;
import java.util.Optional;
import java.util.UUID;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class AuthService {
    private final UserRepository users;
    private final PasswordEncoder passwords;
    private final RefreshSessions sessions;
    private final String dummyHash;

    public AuthService(UserRepository users, PasswordEncoder passwords, RefreshSessions sessions) {
        this.users = users;
        this.passwords = passwords;
        this.sessions = sessions;
        this.dummyHash = passwords.encode(UUID.randomUUID().toString());
    }

    public boolean signup(Credentials input) {
        return users.insert(UUID.randomUUID(), input.email(), passwords.encode(input.password()));
    }

    public Optional<RefreshSessions.Session> login(Credentials input) {
        var user = users.findLogin(input.email());
        // Do one cost-12 comparison even for unknown accounts. Never authenticate the dummy.
        var hash = user.map(UserRepository.Login::passwordHash).orElse(dummyHash);
        if (!passwords.matches(input.password(), hash)) {
            return Optional.empty();
        }
        return user.map(login -> sessions.start(login.id()));
    }
}
