# tg//proxy

[Italiano](README.it.md)

A security-hardened proxy for the Telegram Bot API, with a web console.

Machine software calls tgproxy instead of `api.telegram.org`. The proxy forwards every call, receives operators' messages, delivers them to the machine only from authorized chats, and records everything in a searchable call log. The console shows the exchange live.

## Features

- **Drop-in compatible.** Software changes only the base URL; tokens, parameters and responses stay the same (JSON, form, query string, multipart uploads, file downloads, `getUpdates` and webhooks).
- **Chat allowlist.** Only authorized chats can send commands to a machine. Everything else is blocked and logged. The filter is closed by default.
- **Console sign-in.** Usernames with argon2id passwords, mandatory TOTP (QR generated on the server), single-use recovery codes, progressive lockout, revocable server-side sessions.
- **Secrets at rest.** Bot tokens, webhook secrets and TOTP secrets are encrypted with AES-256-GCM under a master key that lives outside the data directory.
- **Hardened edge.** Per-IP and per-bot rate limits, bans for token guessing, SSRF protection for webhooks, strict CSP without `unsafe-inline`, HSTS, CSRF tokens.
- **Operations.** Structured JSON logs with automatic secret redaction and security events, backup/restore, master-key rotation, health check, distroless container.

## Quick start (Docker + Caddy)

Requirements: Docker Compose v2, a DNS name pointing at the server, ports 80 and 443 open.

```sh
cp .env.example .env && chmod 600 .env         # set TGPROXY_DOMAIN and ACME_EMAIL
docker compose build
mkdir -p secrets && docker run --rm tgproxy:3.0.0 keygen > secrets/master_key
sudo chown 65532:65532 secrets/master_key && sudo chmod 400 secrets/master_key
docker compose up -d
docker compose exec tgproxy tgproxy user add <name> --generate
```

Open `https://<TGPROXY_DOMAIN>/ui/`, sign in with the temporary password, set up your authenticator app and choose a new password. Then point the machine software at `https://<TGPROXY_DOMAIN>` and authorize the operators' chats.

Keep a copy of `secrets/master_key` somewhere safe and separate from your backups: without it, stored tokens and MFA secrets cannot be decrypted.

## Documentation

The full user and technical documentation, in English and Italian, is served by the app at **`/docs/`** and lives in [`docs/site/`](docs/site/).

- [`docs/SECURITY-AUDIT.md`](docs/SECURITY-AUDIT.md): audit of version 2.0 and the remediation plan
- [`docs/ASVS-CHECKLIST.md`](docs/ASVS-CHECKLIST.md): OWASP ASVS 5.0 (level 2) checklist
- [`deploy/tgproxy.service`](deploy/tgproxy.service): hardened systemd unit for installs without containers

## Command line

```text
tgproxy [serve]                      run the service
tgproxy user add|passwd|reset-mfa|unlock|disable|enable|del|list
tgproxy keygen                       generate a master key
tgproxy rotate-key --new-key-file F  re-encrypt data with a new key
tgproxy backup --out F.tar.gz        consistent backup, works while running
tgproxy restore --in F.tar.gz        restore (service stopped)
tgproxy healthcheck                  container health check
```

## Development

```sh
go vet ./... && go test -race ./...
TGPROXY_ENV=development LISTEN_ADDR=127.0.0.1:8080 go run . serve
```

Requires Go 1.24 or later. After changing dependencies run `go mod tidy` and commit `go.sum`. The only external dependency is `golang.org/x/crypto` (argon2id).

## License

Copyright (C) 2026 eth3rn5l.

Licensed under the GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`); see [`LICENSE`](LICENSE). If you run a modified version as a network service, the AGPL requires you to offer its source code to the users of that service.
