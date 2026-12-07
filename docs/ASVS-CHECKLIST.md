# tgproxy 3.0: OWASP ASVS checklist

Reference: OWASP Application Security Verification Standard 5.0, level 2 (applications that handle sensitive data and operations). Items are grouped by ASVS 5.0 chapter. The descriptions summarize the requirements; compare them with the official text before a formal audit.

Legend: ✅ met · 🟡 partial or deployment-dependent · ⬜ not applicable · ❌ not met (on the roadmap)

Verification: `go test ./...` (20 tests, including integration tests for sign-in, MFA, CSRF, lockout, SSRF, redaction and encryption), a full headless-browser walkthrough with no CSP violations, and decoding of the TOTP QR code.

## V1. Encoding and sanitization

| Control | Status | Where / notes |
|---|---|---|
| HTML output encoded for its context | ✅ | `ui/app.js` `esc()` on all dynamic data; numbers forced through `Number()` in attributes |
| No commands, queries or paths built from input | ✅ | No database or shell. Queue file paths derive from numeric IDs |
| Safe construction of URLs to Telegram | ✅ | Token, method and file path validated with regexes before the URL is built (`util.go`) |
| JSON produced by an encoder, never by hand | ✅ | `encoding/json` everywhere |

## V2. Validation and business logic

| Control | Status | Where / notes |
|---|---|---|
| Server-side validation of every input (type, length, format) | ✅ | `decodeBody` with `DisallowUnknownFields` and size limits; limits on filters, text (4096), labels (80); `parse_mode` allowlist |
| Anti-automation limits on sensitive functions | ✅ | Per-IP rate limits on sign-in, MFA and password change; per-account lockout |
| Enforced step order (password → MFA → access) | ✅ | Session stages `mfa`/`enroll`/`full` checked on every endpoint (`auth_api.go`) |
| Filtering of commands sent to the machine | ✅ | Authorized chats, fail-closed by default (`CHAT_FILTER_DEFAULT=closed`) |

## V3. Web frontend security

| Control | Status | Where / notes |
|---|---|---|
| Restrictive Content-Security-Policy without `unsafe-inline`/`unsafe-eval` | ✅ | `cspUI` in `middleware.go`; UI with external JS/CSS and no inline styles |
| Anti-clickjacking | ✅ | `X-Frame-Options: DENY` + `frame-ancestors 'none'` |
| `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP | ✅ | `base()` in `middleware.go` |
| HSTS | ✅ | Sent over HTTPS (native TLS or `X-Forwarded-Proto` from a trusted proxy). Preload is a domain-level decision |
| `__Host-` cookie with `Secure`, `HttpOnly`, `SameSite=Strict` | ✅ | `sessions.go` |
| CSRF protection | ✅ | Per-session token in `X-CSRF-Token` plus `Origin`/`Sec-Fetch-Site` check |
| No sensitive data in `localStorage` | ✅ | Only the selected bot, last username and the effects preference |

## V4. API and web services

| Control | Status | Where / notes |
|---|---|---|
| HTTP methods restricted per route | ✅ | `net/http` `METHOD /path` patterns; 405 on the data plane |
| `Content-Type` checked on JSON APIs | ✅ | 415 unless `application/json` |
| API responses not cacheable | ✅ | `Cache-Control: no-store` |
| Bot API compatibility without becoming a relay | ✅ | Only registered bots are forwarded, file downloads included (`proxy.go`) |

## V5. File handling

| Control | Status | Where / notes |
|---|---|---|
| Upload size limit | ✅ | `MAX_BODY_MB` plus an in-flight memory cap, `MAX_INFLIGHT_BODY_MB` |
| Uploads are never stored or executed | ✅ | Forwarded to Telegram; only name and size reach the call log |
| Path traversal on file downloads | ✅ | `validFilePath` |
| Safe archive extraction (restore) | ✅ | Name allowlist, regular files only, size limits, SHA-256 manifest check (`cli.go`) |

## V6. Authentication

| Control | Status | Where / notes |
|---|---|---|
| Passwords of at least 12 characters, up to 128, no composition rules | ✅ | `checkPasswordPolicy` |
| Common and predictable passwords blocked | ❌ | Not applied by choice: the choice within the length limits is left to each user. MFA is mandatory for everyone |
| Approved, salted hashing algorithm | ✅ | argon2id m=64 MiB, t=3, p=2, 16-byte salt, automatic parameter upgrades |
| Mandatory MFA | ✅ | RFC 6238 TOTP for every user, setup forced at first sign-in |
| One-time codes cannot be reused; limited window | ✅ | ±1 step, last used step stored per user |
| Single-use, high-entropy recovery codes | ✅ | 10 codes of about 50 bits each, HMAC under an internal key |
| Brute-force and credential-stuffing protection | ✅ | Progressive per-account lockout (unknown accounts too) plus per-IP rate limit |
| No user enumeration | ✅ | Single message, dummy hash for unknown users, symmetric lockout |
| Re-authentication for sensitive operations | ✅ | Password for password changes; password plus TOTP for new recovery codes |
| Notification of unusual sign-ins | 🟡 | In-console warning about failed attempts and the previous sign-in. No out-of-band notification (email/Telegram) yet: on the roadmap |
| Secure initial credentials | ✅ | `user add --generate` (about 140 bits) with a mandatory change; 72-hour window to set up MFA |
| Phishing-resistant authenticators (WebAuthn/passkeys) | ❌ | Not required at L2; a candidate for the next version |

## V7. Session management

| Control | Status | Where / notes |
|---|---|---|
| Random identifier of at least 128 bits | ✅ | 256 bits; the server keeps only its SHA-256 |
| New identifier at every authentication-level change | ✅ | `promote()` |
| Idle and absolute timeouts | ✅ | 30 min / 12 h, configurable; idle time ignores automatic refreshes |
| Sign-out invalidates the session on the server | ✅ | Tested by replaying the old cookie |
| Other sessions closed after a password change | ✅ | `apiChangePassword` |
| Users can list and revoke their sessions | ✅ | Account page |
| Administrators can revoke sessions | ✅ | `user disable`, `user passwd`, `user reset-mfa` invalidate sessions (`SessionsValidFrom`, ties count as revoked) |

## V8. Authorization

| Control | Status | Where / notes |
|---|---|---|
| Every console API requires a full session | ✅ | `a.authed(...)` on every route; tested with missing and half-finished sessions |
| Least privilege between users | 🟡 | A single role (administrator). A read-only role is on the roadmap |
| Data-plane authorization | ✅ | Bot allowlist (registered from the console), chat allowlist |

## V9 / V10. Self-contained tokens, OAuth and OIDC

| Control | Status | Notes |
|---|---|---|
| JWT / OAuth / OIDC | ⬜ | Not used: opaque server-side sessions |

## V11. Cryptography

| Control | Status | Where / notes |
|---|---|---|
| Approved, modern algorithms | ✅ | AES-256-GCM, HKDF-SHA256, HMAC-SHA256, argon2id, `crypto/rand` CSPRNG |
| Master key kept outside the data, from a secret | ✅ | `MASTER_KEY_FILE` (Docker secret); mandatory in production |
| Context separation (AAD) | ✅ | Each encrypted value is bound to its field |
| Key rotation | ✅ | `tgproxy rotate-key` with a safety backup; the keyring keeps recovery codes valid |
| No home-made cryptography | ✅ | Go standard library plus `golang.org/x/crypto/argon2` |

## V12. Secure communication

| Control | Status | Where / notes |
|---|---|---|
| TLS on every client connection | 🟡 | Mandatory in production (native TLS or reverse proxy). The `ALLOW_INSECURE_HTTP` exception is explicit and logged |
| TLS 1.2 minimum, modern suites | ✅ | `MinVersion: TLS12`; TLS 1.3 and HTTP/3 with Caddy |
| TLS to Telegram and webhooks, with certificate verification | ✅ | Clients with TLS 1.2 minimum and no `InsecureSkipVerify` (exception: the local health check over loopback) |
| Proxy headers accepted only from trusted proxies | ✅ | `TRUSTED_PROXIES`, `X-Forwarded-For` read right to left |

## V13. Configuration

| Control | Status | Where / notes |
|---|---|---|
| No secrets in code or in the repository | ✅ | `.gitignore`/`.dockerignore`; `.env.example` holds no secrets. **The secret exposed with 2.0 must be revoked** |
| Secure defaults and startup checks | ✅ | `TGPROXY_ENV=production` by default; configuration errors listed and startup refused |
| Up-to-date components and vulnerability scanning | 🟡 | CI with `govulncheck`; monthly Dependabot updates for Go modules, base images and actions. No SBOM generation yet |
| Minimal non-root image, read-only filesystem | ✅ | distroless `nonroot`, `read_only`, `cap_drop: ALL`, `no-new-privileges` |
| Admin plane separated from the data plane | ✅ | `ADMIN_LISTEN_ADDR`; IP restriction example in the `Caddyfile` |
| Health check without sensitive data | ✅ | `/healthz` returns only `{"ok":true}` |

## V14. Data protection

| Control | Status | Where / notes |
|---|---|---|
| Secrets encrypted at rest | ✅ | Tokens, webhook secrets, TOTP secrets |
| Personal data (messages, names, chat IDs) minimized and kept for a defined period | 🟡 | `LOG_RETENTION_DAYS`, `LOG_STORE_BODIES=false`. The call log and queue are not encrypted by the app: use an encrypted disk |
| Sensitive data never in console URLs | ✅ | Only on the data plane, where the Bot API requires the token in the URL; hence masked access logs and the warning in the `Caddyfile` |
| File permissions | ✅ | 0600 files, 0700 directories, `UMask=0077` in the systemd unit |

## V15. Secure coding and architecture

| Control | Status | Where / notes |
|---|---|---|
| Documented threat model | ✅ | `docs/SECURITY-AUDIT.md`, Security model section of the documentation |
| Minimal, verified dependencies | ✅ | One dependency; `go mod verify` in the build |
| Protection against resource-exhaustion DoS | ✅ | Rate limits, body memory cap, argon2 semaphore, long-poll limits, `ReadHeaderTimeout`/`IdleTimeout`, read deadlines |
| Safe concurrency on shared files | ✅ | `flock` between service and CLI, atomic writes with fsync |
| SSRF prevention | ✅ | `netguard.go`: check at connect time, no redirects, no environment proxy |

## V16. Security logging and error handling

| Control | Status | Where / notes |
|---|---|---|
| Structured logs with security events | ✅ | `slog` JSON, `category=security`, `request_id` |
| No secrets or tokens in logs | ✅ | Central redaction (`logging.go`), including `net/http`'s own log; dedicated tests |
| Errors without stack traces or internals sent to clients | ✅ | Recovery middleware with a request reference |
| Logs protected from tampering and shipped to a central system | 🟡 | Written to stdout for collection (Docker/journald → SIEM). No cryptographic log integrity |
| Synchronized clocks | 🟡 | A server requirement (NTP); also critical for TOTP |

## V17. WebRTC

| Control | Status | Notes |
|---|---|---|
| — | ⬜ | Not used |

## Security roadmap (not blocking for production)

1. WebAuthn/passkeys as an alternative second factor.
2. A read-only role for people who only monitor.
3. Out-of-band notification (Telegram or email) for lockouts, recovery-code use and new sign-ins.
4. Optional breached-password check (k-anonymity, can be turned off).
5. Signed SBOM and image signing (cosign) in CI.
6. Security-log export with a hash chain for integrity.
