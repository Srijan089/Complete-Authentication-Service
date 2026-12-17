# Security review

This is a design and implementation review with regression tests. The severity describes the impact if the control were missing. The tests exercise this project on a local PostgreSQL server. They do not constitute an independent audit.

## Risks and controls

| Potential impact | Failure mode | Implemented safeguard and verification |
| --- | --- | --- |
| High | A protected route accepts unverified credentials | Spring Security verifies HS256 signatures and requires the expected issuer, audience, token purpose, timestamps, JWT ID and UUID subject. Tests cover modified signatures, invalid claims and missing headers. |
| High | Two refreshes both issue usable replacement tokens | The transaction locks the stable owner row and rereads the token under PostgreSQL READ COMMITTED. A partial unique index allows one active token per family. A concurrent HTTP test sees one success and one rejection, then checks that the winner cannot renew. |
| High | The replay response undoes revocation | Returning an empty result commits the revocation before the controller sends 401. Throwing a runtime exception inside this transaction could roll back the update. Tests replay an ancestor and try the latest descendant. |
| High | A database read exposes live refresh credentials | PostgreSQL keeps only SHA-256 digests of 256-bit random secrets. A password has much lower entropy, so passwords use salted bcrypt at cost 12. The tests inspect stored values. |
| High | A forged browser POST rotates or deletes a cookie | Every POST requires `X-AuthKit: 1`. Browser fetch metadata from other origins is refused. Credentialed cross-origin access is disabled. Tests check a missing header, a cross-site request and a preflight. |
| Medium | Repeated guesses or parallel logins evade throttling | The database serializes attempts by peer IP before authentication. A sliding window counts five admitted requests in 15 minutes, including successes and malformed login bodies. Blocked attempts return 429 with Retry-After and do not extend the window. Tests cover concurrency, independent IPs, forwarded headers and exact reset time. |
| Medium | A missing account is much faster to reject | The service performs a dummy bcrypt comparison and uses the same 401 payload for unknown email and wrong password. This reduces the obvious timing difference. The tests compare response behavior, without claiming constant-time processing. |
| Medium | Repeated renewal creates an unlimited session | Every rotation inherits the original seven-day expiry. A test advances the clock by six days, checks the remaining cookie lifetime, then advances to expiry. |
| Medium | Distinct passwords collapse into the same bcrypt input | The validator rejects passwords over 72 UTF-8 bytes, NUL characters and malformed Unicode. Tests include a valid 72-byte password and an invalid 75-byte password. |

## Deployment decisions

- **Access after logout.** A copied access JWT may work for up to 15 more minutes. If immediate logout is required, add a session version or revocation check on protected requests and test it.
- **Replay policy.** A lost refresh response or concurrent tabs can require login again. Coordinate refreshes in the client. Rotation detects reuse once a consumed token reappears. No one can infer theft from a single valid redemption.
- **Network topology.** AuthKit reads the socket peer IP and ignores forwarded headers. Behind a proxy, clients may share one limit. Configure rate limiting at a trusted edge, or use a carefully constrained trusted-proxy setup. Apply additional protections against distributed guessing and signup abuse.
- **Secrets and transport.** Serve the browser and API over HTTPS on the same origin. Keep Secure enabled outside local development. Keep signing keys in a secret manager. Plan key rotation, synchronize server clocks and redact request bodies, Authorization, Cookie and Set-Cookie in logs.
- **Registration privacy.** A duplicate email receives 409. That exposes account existence. Use a generic response and email ownership verification for a public registration service where this matters.
- **Capacity.** Each successful refresh adds a row until the original deadline. Hourly cleanup removes expired records. Login history is pruned every 15 minutes. Benchmark bcrypt under realistic load, limit request sizes at the edge, monitor failures and review retention of IP data.
- **Database permissions.** The local container uses one database account. Use separate migration and runtime roles in production. Keep the default READ COMMITTED isolation for the locking pattern and test the deployed connection pool.
- **Scope.** Email verification, recovery, MFA, device management and role-based authorization require separate product decisions. The current protected route demonstrates ownership through the verified subject.

## Further reading

- [RFC 9700, section 4.14.2 on refresh token protection](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2)
- [Spring Security JWT resource servers](https://docs.spring.io/spring-security/reference/servlet/oauth2/resource-server/jwt.html)
- [OWASP password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [OWASP CSRF prevention guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
