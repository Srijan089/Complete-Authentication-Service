# AuthKit — JWT Auth Service with Refresh Token Rotation (2026)

A Spring Boot API for signup, login, token renewal, logout and a protected user profile. Each login creates a separate session. If an old refresh cookie appears twice, AuthKit revokes that session while keeping the user's other devices signed in.

**Java 17 · Spring Boot 4 · Spring Security · PostgreSQL · Spring JDBC · Flyway · Maven**

[Understand the flow](docs/FLOW.md) · [Review the security decisions](docs/SECURITY.md) · [Open the Postman collection](postman/AuthKit.postman_collection.json) · [Read the tests](src/test/java/com/srijan/authkit/AuthLifecycleTest.java)

## Run locally

Install Docker Desktop with Linux containers enabled. From the project root, run the command for your terminal.

| Terminal | Start the API and PostgreSQL |
| --- | --- |
| Windows PowerShell | `.\scripts\start.ps1` |
| macOS or Linux | `./scripts/start.sh` |

The script creates a private `.env` with two random values on first use and reuses it on later starts. Keep it out of Git. The database volume retains the password used at initialization. The API listens at `http://127.0.0.1:8080`. A request to `GET /api/me` without credentials should return **401**.

Stop with `docker compose down`. The PostgreSQL volume stays in place.

### Run from IntelliJ or Maven

Use JDK 17 or newer and a PostgreSQL database you own. Open `pom.xml` as a Maven project. Set these variables in your run configuration or terminal. The Java process reads environment variables directly. Docker Compose reads `.env` itself.

| Variable | Value |
| --- | --- |
| `DB_URL` | `jdbc:postgresql://localhost:5432/authkit` by default. For Neon use the JDBC URL from your connection details with TLS enabled. |
| `DB_USER`, `DB_PASSWORD` | PostgreSQL credentials. Flyway needs permission to create the tables and indexes. |
| `JWT_SECRET` | Required. Generate 32 random bytes and Base64-encode them, for example with `openssl rand -base64 32`. Use a separate key per environment. |
| `COOKIE_SECURE` | Defaults to `true`. Set to `false` only for local HTTP. The local Compose file does this for you. |
| `ACCESS_TTL` | Defaults to `PT15M`. Accepts 1 to 900 whole seconds in ISO-8601 duration syntax. |

Run `AuthKitApplication` or use `.\mvnw.cmd spring-boot:run` on Windows and `./mvnw spring-boot:run` on macOS or Linux. Flyway applies the [schema](src/main/resources/db/migration/V1__authkit.sql) at startup.

## Try the API

Send `X-AuthKit: 1` on **every POST**. Use `Content-Type: application/json` on signup and login. Share the same cookie jar between requests. Include the bearer token only on protected routes.

| Method and path | Input | Successful response | Common errors |
| --- | --- | --- | --- |
| `POST /api/auth/signup` | Email and password | `201` | `400` invalid input, `409` duplicate email |
| `POST /api/auth/login` | Email and password | `200` with access JWT in JSON and refresh cookie | `401` invalid credentials, `429` limit reached |
| `GET /api/me` | `Authorization: Bearer <accessToken>` | `200` with ID and email | `401` missing, expired or invalid JWT |
| `POST /api/auth/refresh` | Refresh cookie, empty body | `200` with new JWT and replacement cookie | `401` missing, expired, revoked or reused cookie |
| `POST /api/auth/logout` | Refresh cookie, empty body | `204` and cookie deletion | `403` missing custom header |

A sample signup or login body is shown below. Use a unique password with at least 12 Unicode characters and at most 72 UTF-8 bytes. Spaces are preserved. Email addresses are trimmed and lowercased.

```json
{
  "email": "student@example.com",
  "password": "example-only-passphrase"
}
```

Login and refresh return this shape. The refresh credential travels only in the `Set-Cookie` response header.

```json
{
  "accessToken": "<signed JWT>",
  "tokenType": "Bearer",
  "expiresIn": 900
}
```

### What happens after login

```mermaid
sequenceDiagram
    participant C as Client
    participant A as AuthKit
    participant D as PostgreSQL
    C->>A: Login with email and password
    A->>D: Load bcrypt hash
    A->>A: Check password
    A->>D: Store digest of R1 in a new session
    A-->>C: Access A1 and HttpOnly cookie R1
    C->>A: GET /api/me with A1
    A-->>C: 200 with profile
    C->>A: Try A1 after 15 minutes
    A-->>C: 401
    C->>A: POST /api/auth/refresh with R1
    A->>D: Lock, consume R1 and store digest of R2
    A-->>C: Access A2 and replacement cookie R2
    alt A previously consumed cookie returns
        C->>A: Refresh with R1 again
        A->>D: Revoke the active token in this session
        A-->>C: 401 and clear cookie
    else User signs out
        C->>A: Logout with R2
        A->>D: Revoke R2
        A-->>C: 204 and clear cookie
    end
```

**The refresh session ends seven days after login.** Rotation preserves that deadline. Logout revokes renewal immediately. An issued access JWT can still authorize requests until its own expiry. Clear it from client memory when signing out.

## Test the full lifecycle

### Postman

1. Start with a fresh login window on a local test database. The collection intentionally uses all five attempts and checks that attempt six returns `429`.
2. To observe an expired JWT in seconds, set `$env:ACCESS_TTL = "PT5S"` in PowerShell or `export ACCESS_TTL=PT5S` in Bash before starting. If the containers already exist, run `docker compose up -d --build` after changing the variable.
3. Import [AuthKit.postman_collection.json](postman/AuthKit.postman_collection.json). Use **Run collection** once, in order, with zero delay. Use the desktop agent for localhost.
4. Review the 15 requests and 26 assertions. With a TTL of 10 seconds or less, request 4 waits for expiry and expects `401`. With the normal 15-minute lifetime, it checks that the JWT is still valid. The integration suite tests the exact default boundary without sleeping.
5. Restore the default with `Remove-Item Env:ACCESS_TTL` in PowerShell or `unset ACCESS_TTL` in Bash, then restart the API. A restart preserves the IP window in PostgreSQL. Use the `Retry-After` value before the next run.

The collection creates a disposable user and stores credentials in run-local variables. It controls the Cookie header explicitly so it can replay a consumed cookie and check the server's response. Browser JavaScript cannot read an HttpOnly cookie. Keep test output private.

### Automated tests

With Docker running, use `.\mvnw.cmd clean verify` on Windows or `./mvnw clean verify` on macOS or Linux. Testcontainers starts PostgreSQL 16. To use an existing **test** server instead, set `AUTHKIT_TEST_URL` (JDBC), `AUTHKIT_TEST_USER` and `AUTHKIT_TEST_PASSWORD`. The test account needs schema creation rights. A random schema is created and dropped per run.

The tests start an HTTP server, run Flyway, use real bcrypt and check rollback-sensitive revocation, concurrent requests, IP isolation, JWT validation, cookie flags, password limits and exact expiry boundaries.

## Reuse in another Spring Boot API

- Start with the `auth`, `security` and `user` packages. Keep the `Clock` bean, scheduling, required starters, environment settings and an appropriately numbered Flyway migration.
- Register new routes explicitly in [SecurityConfig](src/main/java/com/srijan/authkit/security/SecurityConfig.java). Everything outside the listed routes is denied by default.
- Use the JWT subject as the user ID and check resource ownership in your service layer. Authentication alone cannot establish who owns a given order or task.
- For a separate service that only needs to verify JWTs, plan asymmetric signing and public-key distribution. Anyone holding this demo's shared HS256 key can issue tokens.

Read the [security notes](docs/SECURITY.md) before deploying beyond localhost.
