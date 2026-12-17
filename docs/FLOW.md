# From a hotel key card to a Spring Boot request

Imagine that you check into a hotel for a week. The front desk verifies your identity once. You receive a room key card and a voucher that only the front desk accepts. For this example, a room card works for 15 minutes. The voucher can get you a replacement until checkout.

## 1. Why split the credentials?

If a single key card lasts all week, anyone who copies it can keep opening the door until checkout. The two-credential design limits how long a copied room card works. Your access JWT is the short-lived card, and the refresh token is the voucher.

| Question | Access token | Refresh token |
| --- | --- | --- |
| What does it look like? | A signed JWT containing the user ID and expiry | 32 random bytes encoded as a URL-safe string |
| Who sees it? | Protected APIs in the bearer header | Auth endpoints through the cookie |
| Where should a browser keep it? | In application memory | In the browser-managed HttpOnly cookie |
| How long is it valid? | 15 minutes by default | One successful use, with a seven-day deadline from login |
| What is kept on the server? | Signing key, with no per-JWT rows | A SHA-256 digest and the session history |

A JWT signature protects integrity. Someone holding the JWT can read its claims. AuthKit keeps passwords, email addresses and refresh credentials out of the JWT.

## 2. Follow one login

1. **Monday at 09:00.** The student logs in. The service checks the password against its bcrypt hash, creates one session and issues access token A1 plus cookie R1.
2. **09:08.** The browser sends A1 to `GET /api/me`. Spring Security verifies it. The controller uses the UUID in the subject to load the profile. A client cannot select a different account by sending a user ID.
3. **09:15.** A1 expires. The API returns `401`. The browser makes one `POST /api/auth/refresh` with `X-AuthKit: 1` and its R1 cookie.
4. **09:15.** The server marks R1 as used and creates R2 in one transaction. The browser accepts the replacement cookie, keeps A2 in memory and retries the original request once.
5. **Monday of the following week at 09:00.** The original session deadline arrives. Even the latest cookie can no longer renew it. The user signs in again.

If a page reload clears the in-memory access token, the app can try one refresh to restore the session. If refresh returns `401`, clear local authentication state and show the login page. Avoid refresh loops.

## 3. Why use an HttpOnly cookie?

The browser sends the cookie automatically on eligible requests. HttpOnly blocks ordinary JavaScript from reading the value. Secure limits delivery to HTTPS, and SameSite=Strict restricts cross-site delivery. The cookie is host-only and scoped to `/api/auth`.

Keep bearer tokens out of URLs and persistent browser storage. A malicious script already running on your site could still make requests as the user. The custom POST header and same-origin checks address browser request forgery. Preventing script injection also requires a secure frontend.

## 4. What if someone steals R1?

Suppose a thief redeems R1 first. The server issues R2 to the thief. When the genuine browser later presents R1, the server sees that R1 was used. It cannot tell which person holds R2, so it revokes the current refresh token in that login. A separate phone session stays active.

Rotation detects reuse when the old credential appears again. Theft alone produces no such signal. Already issued access JWTs last until expiry. Two tabs refreshing simultaneously can look like theft, so coordinate them and allow only one refresh request at a time.

## 5. Read the code in request order

The [sequence diagram in the README](../README.md#what-happens-after-login) follows the whole trip. Open these files in your IDE and place breakpoints in this order.

| Breakpoint | What to observe |
| --- | --- |
| `PostGuard.doFilterInternal` | Required header, request origin metadata and login limit before password verification |
| `AuthService.login` | One cost-12 bcrypt comparison for either an existing or missing account |
| `RefreshSessions.start` | New session ID and absolute deadline |
| `AccessTokens.issue` | Subject, issuer, audience, token purpose and expiry |
| `SecurityConfig.validAccessClaims` | Claim checks after cryptographic verification |
| `MeController.me` | Spring provides a verified principal |
| `RefreshSessions.rotate` | Lock, read, consume and replace, or revoke on reuse |

## Check your understanding

1. An attacker copies A1 at 09:13. A1 expires at 09:15. How long can it be used, and can the attacker exchange A1 for A2?
2. The browser uses R1 and gets R2. A second request presents R1. What happens to R2 and to a different phone session?
3. The user logs out at 09:10 with five minutes left on A1. What will happen if someone submits A1 at 09:11?

<details>
<summary>Compare your answers</summary>

1. A1 has about two minutes left. Only a valid refresh cookie can obtain A2.
2. Reuse returns 401 and revokes R2. The phone's independent login remains valid.
3. A1 can still work until 09:15. Immediate access-token invalidation would require extra server-side state, such as checking the session on every request.

</details>

## Portfolio summary

After running the project and walking through the checks yourself, you can use this résumé bullet.

> Built a Java 17 and Spring Boot authentication API with JWT access tokens, rotating HttpOnly refresh cookies, bcrypt and PostgreSQL-backed IP rate limiting. Verified token expiry, replay detection and concurrent requests with 14 integration tests and 26 Postman assertions.
