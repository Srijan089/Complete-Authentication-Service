package com.srijan.authkit.user;

import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserRepository {
    private final JdbcClient db;

    public UserRepository(JdbcClient db) {
        this.db = db;
    }

    public record Profile(UUID id, String email) {}

    public record Login(UUID id, String passwordHash) {
        @Override public String toString() { return "Login[id=" + id + "]"; }
    }

    public boolean insert(UUID id, String email, String passwordHash) {
        return db.sql("""
                INSERT INTO users (id, email, password_hash) VALUES (?, ?, ?)
                ON CONFLICT (email) DO NOTHING
                """).params(id, email, passwordHash).update() == 1;
    }

    public Optional<Login> findLogin(String email) {
        return db.sql("SELECT id, password_hash FROM users WHERE email = ?")
                .param(email).query(Login.class).optional();
    }

    public Optional<Profile> findProfile(UUID id) {
        return db.sql("SELECT id, email FROM users WHERE id = ?")
                .param(id).query(Profile.class).optional();
    }
}
