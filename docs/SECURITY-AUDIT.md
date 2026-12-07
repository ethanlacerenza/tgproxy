# tgproxy: security audit and remediation plan

Audited version: **2.0.0** (archive `tgproxy-go.zip`, 3 December 2026).
Fixed version: **3.0.0**.

Context found in the code:

| Item | State in 2.0.0 |
|---|---|
| Backend | Go 1.22, standard library only, single binary |
| Frontend | One `index.html` embedded in the binary, with inline CSS and JS |
| Telegram credentials | Bot tokens stored **in plain text** in `data/bots.json`, sent by machine software in the URL path |
| Console access | A single shared `ADMIN_KEY` (also accepted through an `X-Admin-Key` header) |
| User database | None. State lives in JSON files under `data/` |
| Deployment | Binary or container (Alpine 3.20), plain HTTP on port 8080 |

## 1. Findings

Severity: **C** critical, **H** high, **M** medium, **L** low.

### Secrets and sensitive data

| # | Sev. | Issue | Where |
|---|---|---|---|
| S1 | C | The distributed archive contained a **live bot token** in plain text, the real `ADMIN_KEY`, and logs with real people's names, usernames, chat IDs and messages. | `data/bots.json`, `.env`, `data/log/`, `data/queue/` |
| S2 | H | Bot tokens are stored on disk in plain text. Anyone who can read `data/` (a backup, volume or snapshot) controls the bots. | `bot.go` `BotState.Token` |
| S3 | H | A `setWebhook` error logs the full URL, **token included** (`%v` of a `*url.Error`). | `bot.go:348` |
| S4 | M | The call log stores webhook `secret_token` values in plain text and shows them in the UI. | `proxy.go:86`, `bot.go` `localSetWebhook` |
| S5 | M | The secret for Telegram's webhook calls is `sha256("tgproxy:"+token)`: anyone who knows the token can forge incoming updates. | `bot.go:70` |
| S6 | M | Webhook URLs with credentials (`https://user:pass@…`) end up in logs and in the call log. | `bot.go` `hookFail`, `Source` |

### Authentication and sessions

| # | Sev. | Issue | Where |
|---|---|---|---|
| A1 | C | The session cookie is `HMAC(ADMIN_KEY, constant)`: identical for everyone, valid for 30 days and **not revocable** (sign-out only deletes the browser cookie). A stolen cookie works until the key changes. | `main.go:205`, `api.go:49` |
| A2 | C | The `X-Admin-Key` header is accepted on every API **with no delay and no limit**: an oracle for brute-forcing the key. | `api.go:20` |
| A3 | H | Sign-in with a single shared secret, with no users, MFA, lockout or per-IP limits. The 400 ms delay does not stop parallel requests. | `api.go:34` |
| A4 | H | No accountability: nothing records who did what in the console. | — |
| A5 | M | The cookie's `Secure` flag depends on `X-Forwarded-Proto`, which the client can forge. | `api.go:48` |
| A6 | M | No CSRF token and no `Origin` check. Only `SameSite=Strict` protects. | `api.go` |

### Proxy surface

| # | Sev. | Issue | Where |
|---|---|---|---|
| P1 | H | A **malformed** token is not rejected: the body (up to 60 MB) is read and the request is **forwarded to Telegram**. The proxy acts as an open relay. | `proxy.go:46`, `bot.go:887` |
| P2 | H | `/file/bot<token>/…` forwards any token when `ALLOWED_BOT_IDS` is empty: an open relay for file downloads. | `proxy.go:192` |
| P3 | H | **SSRF**: through `setWebhook`, the software can make the proxy POST to any address (cloud metadata `169.254.169.254`, `localhost`, the internal network) and run the method returned. | `bot.go:599`, `bot.go:685` |
| P4 | H | No rate limiting on the proxy, sign-in or API. Every request may buffer 60 MB in RAM: denial of service by memory exhaustion. | everywhere |
| P5 | M | Token and method are not validated: characters such as `?` or `#` in the decoded token change the URL sent to Telegram. | `proxy.go:97` |
| P6 | M | With `TRUST_PROXY_HEADERS=true`, `X-Forwarded-For` is read from the first (forgeable) value. Wrong IPs in logs and limits. | `util.go:118` |
| P7 | M | The chat filter fails open: with no authorized chats, **any** Telegram user can send commands to the machine. | `bot.go:155` |
| P8 | M | `AUTO_REGISTER=true` turns the proxy into a relay for anyone's bots. | `bot.go:894` |
| P9 | L | The "pending" list can be filled with made-up tokens (capped at 20, but with no per-IP limit). | `bot.go:901` |

### HTTP configuration, errors and logging

| # | Sev. | Issue | Where |
|---|---|---|---|
| H1 | C | No TLS: the admin key, cookies and **bot tokens** travel in clear text. The README says `http://<ip>:8080`. | `main.go`, README |
| H2 | H | No security headers: no CSP, HSTS, `nosniff` or `Referrer-Policy`. The UI uses inline scripts, so a strict CSP is impossible without rewriting it. | `main.go:257` |
| H3 | M | Only `ReadHeaderTimeout` is set: no read deadline or `IdleTimeout`, so slow uploads hold connections open. | `main.go:220` |
| H4 | M | Internal network errors (`dial tcp…`) are returned to unauthenticated clients. | `proxy.go:109` |
| H5 | M | Unstructured logs (`log.Printf`), with no request ID, level or security events. | everywhere |
| H6 | L | Public `/healthz` reveals the version and the number of bots. | `main.go:263` |
| H7 | L | Telegram's response is read with no size limit. | `proxy.go:119` |

### Build and deployment

| # | Sev. | Issue |
|---|---|---|
| D1 | H | Unsupported base images (Go 1.24, Alpine 3.20). |
| D2 | M | `docker-compose` publishes 8080 on all interfaces, with no TLS, no resource limits, a writable filesystem and default capabilities. |
| D3 | M | No `.gitignore` or `.dockerignore`: `.env` and `data/` easily end up in repositories and archives (which is what happened, see S1). |
| D4 | L | No documented backup/restore, no container health check. |

### Already good (kept)

- Consistent HTML escaping in the UI (`esc()` on all dynamic data).
- Constant-time comparison of the key and webhook secret.
- State files written atomically with mode `0600`, directories `0700`.
- Non-root user in the container.
- Graceful shutdown that closes long polls and streams.

## 2. Remediation plan

| Phase | Action | Fixes |
|---|---|---|
| 0 | **Revoke the exposed token** in @BotFather, discard the old `ADMIN_KEY`, delete the distributed archive. | S1 |
| 1 | AES-256-GCM encryption at rest for tokens, webhook secrets and TOTP secrets, with a master key from an environment variable or file (Docker secret). Automatic migration of plain-text files. `rotate-key` command. | S2, S5 |
| 1 | Structured `slog` JSON logs with automatic redaction of tokens and secrets, request IDs and security events. Call log with `secret_token` masked and an option to store no message bodies. | S3, S4, S6, H5 |
| 2 | Users with **argon2id** passwords (64 MiB, t=3, p=2), password policy, **mandatory TOTP** with QR code and 10 single-use recovery codes, revocable server-side sessions (`__Host-` cookie, `HttpOnly`, `Secure`, `SameSite=Strict`), idle and absolute timeouts, CSRF token plus `Origin` check, progressive account lockout and per-IP limits. `ADMIN_KEY` and `X-Admin-Key` removed. | A1–A6 |
| 3 | Strict validation of token, method and file path. Only registered bots are forwarded, file downloads included. Limits per IP, per bot and for invalid tokens. Cap on memory used by request bodies in flight. | P1, P2, P4, P5, P9 |
| 3 | SSRF-safe dialer for software webhooks: loopback, link-local, metadata and multicast always blocked; private networks only with `WEBHOOK_ALLOW_PRIVATE=true`; no redirects. | P3 |
| 3 | `TRUSTED_PROXIES` (CIDRs) replaces `TRUST_PROXY_HEADERS`; `X-Forwarded-For` is read right to left. | P6, A5 |
| 3 | Chat filter fails closed by default (`CHAT_FILTER_DEFAULT=closed`). `AUTO_REGISTER` forbidden in production. | P7, P8 |
| 4 | Security headers everywhere, CSP without `unsafe-inline` (UI rewritten with external JS and CSS), HSTS over TLS. Full server timeouts, panic recovery without stack traces sent to clients, generic error messages. Minimal `/healthz`. | H1–H7 |
| 4 | Admin plane separable from the data plane (`ADMIN_LISTEN_ADDR`), native TLS or a Caddy reverse proxy with automatic certificates. In production, startup fails without TLS or a trusted reverse proxy. | H1 |
| 5 | Distroless non-root Dockerfile, compose file with Caddy, read-only filesystem, `cap_drop: ALL`, health check, resource limits. Backup/restore with path-traversal protection. CI with vet, tests, govulncheck and image scanning. | D1–D4 |

## 3. Trade-offs

| Choice | Why | Cost / how to revert |
|---|---|---|
| Dependency on `golang.org/x/crypto` (argon2) | argon2id is not in the standard library, and cryptography should not be reimplemented. | The binary is no longer dependency-free. `go mod tidy` must run once to create `go.sum`. |
| Encryption at rest with a master key | A stolen backup or volume no longer grants access to the bots. | **If the master key is lost**, tokens and TOTP secrets are lost too: tokens must be re-entered and MFA reset. Keep the key outside your backups. |
| `ADMIN_KEY` and `X-Admin-Key` removed | A shared secret with no limits cannot be exposed publicly. | Scripts that used the header must change. A per-user API token can be added later. |
| MFA mandatory for everyone | Explicit requirement. Passwords alone are not enough on the internet. | Users who lose both phone and codes need an administrator to reset MFA from the CLI. |
| Chat filter closed by default | A machine must not accept commands from strangers. | A bot **with no authorized chats** stops delivering updates after the upgrade. `CHAT_FILTER_DEFAULT=open` restores the old behaviour. |
| Webhooks to private networks blocked | SSRF prevention. | If machine software receives webhooks on a LAN IP, set `WEBHOOK_ALLOW_PRIVATE=true`. |
| Real token format required | Prevents URL injection. | Very short fake tokens (used by the old tests) are rejected. |
| Startup refused in production without TLS | Prevents accidental exposure of credentials in clear text. | On a closed network, `ALLOW_INSECURE_HTTP=true` must be set explicitly. |

## 4. Verification (3.0.0)

| Check | Result |
|---|---|
| `go vet`, `gofmt`, `go test -race` (20 tests: RFC 6238 vectors, argon2id, password policy, AES-GCM with AAD, redaction, SSRF, IPs behind a proxy, rate limiting, recovery codes, validators, QR, plus 8 integration tests against a fake Telegram) | pass |
| Sign-in flow in headless Chrome: wrong credentials, MFA setup with QR, recovery codes, console, account, sign-out, wrong MFA code, mobile view | pass, no JavaScript errors and no CSP violations |
| QR code captured from the screen and decoded (OpenCV) | correct `otpauth://` URI, 160-bit secret |
| Tokens and `secret_token` in service logs, call log and state files | absent (0 matches); paths logged as `/bot<id>:[REDACTED]/…` |
| Webhook to `169.254.169.254` | rejected (`400 bad webhook`), `webhook_rejected` event |
| Production startup without a master key or HTTPS, or with `AUTO_REGISTER=true` | refused, with the list of problems |
| Separate `ADMIN_LISTEN_ADDR` | console and API only on the admin address, data plane only on the other |
| `rotate-key` | safety backup taken, data reread with the new key, old key rejected, recovery codes still valid |
| Backup and restore | restore succeeds with the same key; refused without `--force` or with a different key |
| Migration from a 2.x `bots.json` | tokens encrypted at first start |
| Cross-compilation | linux amd64/arm64/armv7, windows amd64, darwin arm64, freebsd amd64 |
| Colour contrast (WCAG 2.2 AA) | lowest text contrast 5.9:1 |

Not verifiable in the build environment, to do in staging: certificate issuance by Caddy, external SSL test, OWASP ZAP scan, a run against the real `api.telegram.org`.
