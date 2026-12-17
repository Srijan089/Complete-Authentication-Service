package com.srijan.authkit;

import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.UUID;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.testcontainers.postgresql.PostgreSQLContainer;

/** Isolate each run, even when a developer supplies a PostgreSQL test server. */
final class TestDatabase {
    private final String schema = "authkit_test_" + UUID.randomUUID().toString().replace("-", "");
    private final String url;
    private final String user;
    private final String password;
    private final PostgreSQLContainer container;

    TestDatabase() {
        if (System.getenv("AUTHKIT_TEST_URL") == null) {
            container = new PostgreSQLContainer("postgres:16-alpine");
            container.start();
            url = container.getJdbcUrl();
            user = container.getUsername();
            password = container.getPassword();
        } else {
            container = null;
            url = System.getenv("AUTHKIT_TEST_URL");
            user = System.getenv("AUTHKIT_TEST_USER");
            password = System.getenv("AUTHKIT_TEST_PASSWORD");
        }
    }

    void configure(DynamicPropertyRegistry props) {
        props.add("spring.datasource.url", () -> url);
        props.add("spring.datasource.username", () -> user);
        props.add("spring.datasource.password", () -> password);
        props.add("spring.datasource.hikari.connection-init-sql", () -> "SET search_path TO " + schema);
        props.add("spring.flyway.schemas", () -> schema);
    }

    String schema() {
        return schema;
    }

    void close() throws SQLException {
        if (container != null) {
            container.stop();
        } else {
            try (var db = DriverManager.getConnection(url, user, password);
                 var sql = db.createStatement()) {
                sql.execute("DROP SCHEMA IF EXISTS " + schema + " CASCADE");
            }
        }
    }
}
