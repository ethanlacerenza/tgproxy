# tg//proxy

[English](README.md)

Un proxy per la Telegram Bot API, con console web e protezioni di sicurezza.

Il software delle macchine chiama tgproxy al posto di `api.telegram.org`. Il proxy inoltra ogni chiamata, riceve i messaggi degli operatori, li consegna alla macchina solo dalle chat autorizzate e registra tutto in un registro consultabile. La console mostra lo scambio in tempo reale.

## Funzionalità

- **Compatibile senza modifiche.** Nel software cambia solo l'indirizzo: token, parametri e risposte restano gli stessi (JSON, form, query string, upload multipart, download dei file, `getUpdates` e webhook).
- **Chat autorizzate.** Solo le chat autorizzate possono mandare comandi a una macchina. Tutto il resto viene bloccato e registrato. Il filtro è chiuso di default.
- **Accesso alla console.** Utenti con password argon2id, TOTP obbligatorio (QR generato sul server), codici di recupero monouso, blocco progressivo dei tentativi, sessioni lato server revocabili.
- **Segreti cifrati.** Token dei bot, secret dei webhook e segreti TOTP sono cifrati con AES-256-GCM, con una chiave master tenuta fuori dalla cartella dei dati.
- **Superficie protetta.** Limiti di richieste per IP e per bot, ban per chi prova token a caso, protezione SSRF sui webhook, CSP senza `unsafe-inline`, HSTS, token CSRF.
- **Esercizio.** Log JSON strutturati con oscuramento automatico dei segreti ed eventi di sicurezza, backup e ripristino, rotazione della chiave master, healthcheck, container distroless.

## Avvio rapido (Docker + Caddy)

Requisiti: Docker Compose v2, un nome DNS che punta al server, porte 80 e 443 aperte.

```sh
cp .env.example .env && chmod 600 .env         # imposta TGPROXY_DOMAIN e ACME_EMAIL
docker compose build
mkdir -p secrets && docker run --rm tgproxy:3.0.0 keygen > secrets/master_key
sudo chown 65532:65532 secrets/master_key && sudo chmod 400 secrets/master_key
docker compose up -d
docker compose exec tgproxy tgproxy user add <nome> --generate
```

Apri `https://<TGPROXY_DOMAIN>/ui/`, accedi con la password temporanea, configura l'app di autenticazione e scegli una nuova password. Poi imposta `https://<TGPROXY_DOMAIN>` nel software delle macchine e autorizza le chat degli operatori.

Conserva una copia di `secrets/master_key` in un posto sicuro e separato dai backup: senza la chiave i token e i segreti MFA salvati non si possono decifrare.

## Documentazione

La documentazione completa, per utenti e tecnici, in inglese e in italiano, è servita dall'applicazione su **`/docs/`** e si trova in [`docs/site/`](docs/site/).

- [`docs/SECURITY-AUDIT.md`](docs/SECURITY-AUDIT.md): audit della versione 2.0 e piano di remediation (in inglese)
- [`docs/ASVS-CHECKLIST.md`](docs/ASVS-CHECKLIST.md): checklist OWASP ASVS 5.0, livello 2 (in inglese)
- [`deploy/tgproxy.service`](deploy/tgproxy.service): unità systemd con isolamento, per installazioni senza container

## Riga di comando

```text
tgproxy [serve]                      avvia il servizio
tgproxy user add|passwd|reset-mfa|unlock|disable|enable|del|list
tgproxy keygen                       genera una chiave master
tgproxy rotate-key --new-key-file F  cifra di nuovo i dati con una nuova chiave
tgproxy backup --out F.tar.gz        backup coerente, anche a servizio acceso
tgproxy restore --in F.tar.gz        ripristino (servizio fermo)
tgproxy healthcheck                  healthcheck del container
```

## Sviluppo

```sh
go vet ./... && go test -race ./...
TGPROXY_ENV=development LISTEN_ADDR=127.0.0.1:8080 go run . serve
```

Richiede Go 1.24 o successivo. Dopo aver cambiato le dipendenze esegui `go mod tidy` e fai commit di `go.sum`. L'unica dipendenza esterna è `golang.org/x/crypto` (argon2id).

## Licenza

Copyright (C) 2026 eth3rn5l.

Distribuito con licenza GNU Affero General Public License v3.0 o successiva (`AGPL-3.0-or-later`), vedi [`LICENSE`](LICENSE). Chi offre una versione modificata come servizio in rete deve mettere il codice sorgente a disposizione degli utenti di quel servizio.
