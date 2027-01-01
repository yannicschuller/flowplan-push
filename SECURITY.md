# Security

## Reporting a vulnerability

Please report vulnerabilities **privately**. Use GitHub's
[private vulnerability reporting](https://github.com/yannicschuller/flowplan-push/security/advisories/new)
(Security → Report a vulnerability), or email the maintainer at the address on the GitHub
profile. Do not open a public issue. Please include steps to reproduce. You will get an
answer within a few days. Fixes are released as a new image, and an advisory is published
once a fix is deployed to the official relay (`push.flowplan.org`).

Out of scope: denial of service by volume against the public relay, which the rate limits and
the hosting provider handle, reports from automated scanners without a demonstrated impact,
and missing headers on endpoints that serve no HTML.

## Threat model

### Assets

| Asset | Where | Protection |
| --- | --- | --- |
| APNs auth key (`.p8`), FCM service-account key | relay environment only | never logged, never sent anywhere but Apple/Google; least-privilege FCM role |
| Device tokens (APNs/FCM) | relay DB | AES-256-GCM with `RELAY_STORAGE_KEY` (HKDF-derived subkeys, key id per record, AAD binds a ciphertext to its record); equality lookups via keyed HMAC |
| Relay tokens | app, instance | 256 random bits; relay stores SHA-256 only |
| Notification content | instance → device | end-to-end encrypted (X25519, HKDF-SHA256, AES-256-GCM); relay, Apple and Google see ciphertext only |
| Instance signing keys (Ed25519) | instance DB | private key never leaves the instance; public keys at `/.well-known/flowplan-push` |
| Device decryption keys (X25519) | Keychain / Android Keystore | never leave the device |
| Admin dashboard sessions | relay DB | only SHA-256 of the 256-bit session id; 30 min idle, 8 h absolute; invalidated when the admin configuration changes |
| `DIAGNOSTICS_TOKEN` | relay environment, the operator's tool | read-only access to `GET /diagnostics`: failure reasons and the addresses of the instances they belong to; never device tokens, push endpoints, IP addresses or payloads. Its own token, because `/metrics` is aggregates only |
| OIDC client secret | relay environment only | sent only to the configured identity provider's token endpoint (https) |
| Admin audit log | relay DB | append-only (SQLite triggers refuse `UPDATE` and `DELETE`); also written to the log output |
| SMTP password, alert webhook URL (may contain a token) | relay environment only | never stored in the database, shown in the dashboard or logged (errors are logged as codes only); sent only to the configured SMTP server / webhook |

### Attackers and what stops them

**A malicious or compromised instance** wants to push to devices it does not own. Every relay
token is bound to the canonical origin of the instance it was registered for. A send must be
signed with a key published at that origin over HTTPS. Tokens of other instances give
`forbidden`, the same answer as unknown tokens, so no oracle exists. An instance can only
reach devices whose app registered for it, and it can block itself (`PUSH_RELAY=off`) or be
blocked (`admin block`).

**A network attacker or anyone who obtains a relay token** (for example from an instance
database leak) cannot send without the instance's private key. A token alone only allows
`DELETE` of that registration, which the app repairs by re-registering.

**An attacker replaying a captured send request**: requests older or newer than 5 minutes are
rejected. Within the window the relay remembers every accepted `(instance, requestId)` and
every accepted signature, and rejects repeats with `409`. TLS between instance and relay normally prevents capture in the first place.

**An attacker who reads the relay database** (backup leak, disk access) gets ciphertext device
tokens, without `RELAY_STORAGE_KEY`, which lives only in the environment, and relay token
hashes, which cannot be used to send. Instance origins and timestamps are visible. Content is
never stored.

**The relay operator, Apple, Google**: they see which instance sends how many notifications to
which device token, and when. That metadata is unavoidable for push delivery. They cannot read
content, which is end-to-end encrypted. Live Activity `contentState` is the exception: iOS
renders it, so it cannot be encrypted (PROTOCOL §2/§3), and instances should keep it minimal.
Widget push updates (PROTOCOL §6.11) carry no content at all, only `content-changed`; the
widgets fetch their data from the instance themselves. They are capped per relay token
(`WIDGET_PUSHES_PER_HOUR`, default 20), so an instance cannot drain a device's battery or
Apple's widget push budget through the relay.

**An attacker using the relay as an SSRF proxy**: the only outbound requests to
attacker-chosen hosts are `GET {origin}/.well-known/flowplan-push`. They are made only for
origins that have at least one registration, and only after the request passed the
timestamp check. They are throttled to one per origin per minute, and failures are cached.
They use HTTPS only. The host name is resolved once, every resolved address must be globally
routable (private, loopback, link-local incl. 169.254.169.254, CGNAT, multicast,
documentation, benchmarking and reserved ranges are refused, as are IPv4-mapped,
IPv4-compatible, NAT64-embedded, 6to4 and Teredo IPv6 forms), and the TCP connection is
pinned to the checked address, so DNS rebinding between check and connect does not work.
Cross-origin redirects are refused. The timeout is 5 s and responses are limited to 16 KB.
Response bodies are parsed only as the well-known JSON and never reflected to the caller.

The second kind (PROTOCOL §6.12) are POSTs to **UnifiedPush endpoints**, which a phone chooses
at registration. They are made only when a signed send of the registration's own instance asks
for it, so they count against that instance's message budget (600 per minute). They use the
same address policy and pinning, HTTPS only, **no redirects at all**, an 8 s timeout and a
4 KB answer limit; the answer is mapped to a status and never passed on. The body is always
the relay's own JSON (`fp` ciphertext, type, category, collapse id, badge) – nothing of the
request is forwarded verbatim. Operators who do not want any such requests set
`UNIFIEDPUSH=false`.

**An attacker flooding the relay**: request bodies are limited (512 KB for send, 8 KB for
register), as are message counts (100), header size, and request and header timeouts.
Per-IP limits apply (120 registrations/hour, 120 send/delete requests/minute; IPv6 counted per
/64), as does a per-IP lock-out after 30 authentication failures in 10 minutes. The
per-instance limit (600 messages/minute, burst 100) is counted only after the signature has
been verified, so nobody can use up another instance's quota. All in-memory tables are
bounded.

**An attacker abusing the registration endpoint** (registering junk for random origins): the
registration rate limit, the bundle ID allow list, origin validation (HTTPS, public address
literals only, no paths or credentials) and the blocklist. Junk registrations expire after 180
days without use.

**A browser-based attacker**: the relay sends no CORS headers, so cross-origin browser calls
fail. Apps and instances are not browsers. Responses carry `nosniff`, a `default-src 'none'`
CSP, `frame-ancestors 'none'`, `no-store` and HSTS.

### Admin dashboard (optional)

The dashboard at `/admin` is the only part of the relay that serves HTML and the only part with
operator powers over the network (block instances and IP ranges, delete registrations, pause all
sending). It is **disabled unless `ADMIN_OIDC_ISSUER` is set**; then every `/admin` path answers
404, exactly like any unknown path. The relay API (`/v1/*`, `/healthz`, `/metrics`,
`/diagnostics`) does not depend on it in any way. When enabled:

**Who can get in.** Only accounts that complete an OpenID Connect login at the configured
identity provider *and* match `ADMIN_SUBJECTS`, `ADMIN_EMAILS` (with `email_verified` true when
present) or `ADMIN_GROUPS`. The relay refuses to start with an issuer but no rule, so it can
never admit "everyone at the provider". The login is Authorization Code + PKCE (S256) + `state`
+ `nonce`; state is server-side, single-use, 10 minutes, bound to the browser by a
`SameSite=Lax` cookie (prevents login CSRF and injected authorization responses). ID tokens are
verified with `jose`: signature against the provider's JWKS (asymmetric algorithms only; `none`
and HS256 are refused), `iss` (plus the RFC 9207 `iss` parameter against mix-up attacks), `aud`,
`azp`, `exp`/`nbf`/`iat` with 60 s skew and a 10-minute maximum age, and `nonce`. Discovery must
return the configured issuer, and all provider endpoints must be https. Outbound requests to the
provider follow no redirects, time out after 5 s and are limited to 256 KB. Sign-in requests
(login start and callback) are limited to 10 per IP per 10 minutes.

**Session theft and CSRF.** The session cookie `__Host-fp_admin` is `Secure`, `HttpOnly`,
`SameSite=Strict`, host-only, `Path=/`; the id is 256 random bits, stored only as a hash; a new
id is issued at every login. Every state-changing request is a POST that must carry the exact
`Origin` of `RELAY_PUBLIC_URL`, a per-session CSRF token and (when the browser sends it)
`Sec-Fetch-Site: same-origin`. Actions need a second confirmation whose token is an HMAC over
the exact parameters, valid for 5 minutes, so a forged or altered request cannot skip the review.
Admin pages use `Referrer-Policy: same-origin` instead of `no-referrer` because browsers send
`Origin: null` on form posts under `no-referrer`; no referrer is ever sent to another origin.

**Injection.** All output is HTML-escaped (instance origins, block reasons and IdP-provided
names are attacker-influenced). The CSP is `default-src 'none'; script-src 'self'; style-src
'self'; img-src 'self'; connect-src 'self'; form-action 'self' [IdP logout origin];
frame-ancestors 'none'; base-uri 'none'`: no inline script or style, no third-party resources.
The live-refresh script only uses `textContent` and DOM APIs.

**Alerts.** E-mail and webhook alerts go only to destinations set in the environment by the
operator (`SMTP_HOST`, `ALERT_EMAIL_TO`, `ALERT_WEBHOOK_URL`); the dashboard can change
thresholds and switch channels off, but cannot set or reveal a destination or credential, so a
hijacked admin session cannot redirect alerts. SMTP uses STARTTLS or TLS (TLS 1.2+) unless the
operator explicitly chooses `SMTP_SECURE=none`, which is refused together with a password.
Webhook requests follow no redirects and time out after 10 s. Alerts and the e-mail report
carry counts, problem names and instance origins only; the report goes only to `ALERT_EMAIL_TO`.

**Data exposure.** The dashboard shows aggregate counters, instance origins, registration counts,
hashed 10-character device ids and IPs truncated to /24 or /48 in recent events, and the
registrations of the last hour per /24 or /48 network (in memory only, never a full address).
Recent failures carry the provider's reason and the instance, no device data. It never shows
device tokens, relay tokens, payloads, signatures, keys or secrets (tested). The audit log keeps
the full client IP of *administrators*, which the operator needs for accountability; its CSV and
JSON export needs a session, is itself audited, and neutralises cells a spreadsheet would run
as a formula. The "block range" from the network list is bounded to exactly one /24 or /48 and
always expires. Actions start on a focused form (a GET that changes nothing) and still need the
review and the HMAC-bound confirmation; the page an action returns to is limited to the
dashboard's own pages. **Check credentials** sends no notification: APNs gets a background push
for a device token that cannot exist (64 zeros), FCM a `validate_only` request to an unused
topic; the result is audited.

**Residual risk.** Whoever controls an admin account at the identity provider controls the relay's
operator functions, and a compromised identity provider can mint tokens for any account. The
damage is limited to availability (blocking, deleting registrations, pausing): the dashboard
cannot read notification content, reveal credentials or send pushes (it can also lower or
switch off alerts; every such change is in the audit log). Recommendations:

- set `ADMIN_ALLOWED_IPS` to your VPN or fixed address, so `/admin` is invisible (404) to
  everyone else;
- require MFA or passkeys for admin accounts at the identity provider, and bind the OIDC
  application to an admin group there too;
- prefer `ADMIN_SUBJECTS` or groups over e-mail addresses (an e-mail address can be re-assigned);
- keep `TRUST_PROXY` exactly at the number of proxy hops, or the IP allow list can be bypassed
  with a forged `X-Forwarded-For`;
- review the audit log; alert on `flowplan_push_sending_paused`.

The CLI inside the container offers the same actions without any network surface and keeps
working when the identity provider is unavailable.

### Not covered

- A compromised **instance** can read its own users' notifications. It produces them.
- A compromised **relay host** can drop, delay or count pushes, and read the APNs/FCM
  credentials, which allows sending placeholder pushes to known device tokens. It still cannot
  read content or forge content that the app accepts: payloads are authenticated by AES-GCM
  under a key only the instance and the device can derive. Revoke the APNs key and the FCM
  service-account key if the host is compromised.
- **Sender authentication of payloads**: the E2E scheme is ECIES-style. It proves that the
  sender knew the device's public key, not that the sender was a specific instance. The device
  public key is only given to the instance, and the relay binds tokens to instances, so a third
  party would need both the relay token and the instance's signing key. The ciphertext is bound
  to the instance origin (HKDF info and AES-GCM aad `"flowplan-push-v1\n" + instance`), so a
  payload made for one instance does not decrypt as another instance's notification. A
  malicious relay could re-deliver an old ciphertext of the same instance. The app limits that
  by ignoring messages whose `sentAt` is older than 7 days and ids it has already shown.
- Traffic analysis by timing and size. Payloads are not padded, so instances that care should
  pad plaintexts to a few fixed sizes.

### Implementation notes

- Ed25519 verification, X25519, HKDF, AES-GCM, ES256 and RS256 for the relay protocol and the
  APNs/FCM clients use only `node:crypto`. The runtime dependencies are `zod`, `jose` for the
  admin dashboard's ID-token and JWKS handling (zero dependencies, widely used, by the author of
  `openid-client`), and `nodemailer` for e-mail alerts (zero dependencies; file and URL access
  in messages disabled). All are pinned exactly and audited in CI
  (`npm audit --audit-level=low`). Dependabot watches npm, GitHub Actions and the base image.
- Secrets are compared in constant time (`crypto.timingSafeEqual` over SHA-256 digests).
- Base64url input is decoded strictly (canonical encodings only).
- Logs are structured JSON with field-name redaction. Tokens, payloads and signatures are never
  passed to the logger, and IPs are truncated.
- The container runs as an unprivileged user, works with a read-only root file system, writes
  only to `/data` (mode 0700, database 0600) and ships without npm.
- The image build is pinned by digest, and GitHub Actions are pinned by commit SHA. Images are
  published with provenance and an SBOM.
