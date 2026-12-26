# mailserver — inbound SMTP receiving server

Standalone Go service (sibling of `../goapi` validation and
`../spamapi`) that **receives** email for an env-configured domain
(default `reru.sh`) and stores it for later use by the spam-test
results flow:

- raw message as `.eml` in Oracle Object Storage (hand-signed REST,
  same scheme as the Node backend — no SDK), attachments as their
  own objects;
- divided fields in Postgres: sender IP (+PTR), `Received` chain,
  subject, from name/email, To/Cc, Message-ID, date, text/HTML
  bodies, attachment metadata (filename, type, size, sha256, key);
- the sending **provider** identified from header signatures
  (verified DKIM `d=`, Return-Path/envelope domain, Received hosts,
  Message-ID domain, X-Mailer, sender-IP PTR) against a table of 118
  providers — Alibaba, Amazon SES, Azure, Scaleway, Brevo, Mailgun,
  Google Workspace, Microsoft 365, Tencent, SendGrid, Resend,
  Postmark and ~105 more. The winning rule is stored per message.
- authentication results: DKIM signatures are **cryptographically
  verified** (only verified domains count for classification), SPF is
  evaluated for the envelope domain, DMARC alignment is checked
  against the From domain, and the sender PTR must forward-confirm.
  Results land in `dkim_verified_domains`, `spf_result`,
  `dmarc_result`, `ptr_forward_confirmed`.
- stored HTML bodies are sanitized (scripts/handlers/unsafe URLs
  stripped) — the raw `.eml` in object storage stays untouched.
- session hardening: absolute session lifetime + per-IP connection
  caps, MIME depth/part limits, panic recovery per session, and
  CRLF-only DATA termination (bare-LF dots are content, closing
  SMTP-smuggling splits).

It is receive-only and never an open relay: `RCPT TO` outside
`RECEIVE_DOMAIN` is rejected with `554`. Optional inbound STARTTLS
via `TLS_CERT_PATH`/`TLS_KEY_PATH` (advertised only when set).

## Run

```sh
cp .env.example .env   # set RECEIVE_DOMAIN, DATABASE_URL, OCI_*, ...
go build -o mailserver .
./mailserver           # SMTP on SMTP_ADDR, admin API on HTTP_PORT
```

Local dev without Oracle: leave `OCI_*` unset — objects spool to
`SPOOL_DIR` on disk and DB rows record `raw_storage: "file"`.

## Endpoints

| Endpoint | Auth | Purpose |
|---|---|---|
| SMTP `:25` (env `SMTP_ADDR`) | — (public MX, domain-restricted) | Receive mail |
| `GET /health` | none | Liveness |
| `GET /messages?recipient=&provider=&since=&limit=` | `X-SMTP-Check-Token` | Stored message metadata (newest first) |
| `GET /messages/{id}` | `X-SMTP-Check-Token` | One message + attachment metadata |

The read token is `hex(sha256(VALIDATION_BATCH_KEY))` — the same
shared-key convention as spamapi. Unset key → read API 503s;
receiving keeps working.

## Configuration

All values come from the environment (see `.env.example` for the
full annotated list). Essentials:

| Var | Meaning |
|---|---|
| `RECEIVE_DOMAIN` | Domain accepted for RCPT TO (default `reru.sh`) |
| `MAIL_HOSTNAME` | SMTP greeting name (default `mx.<domain>`) |
| `SMTP_ADDR` | Listen address — `:25` prod, `:2525` dev |
| `HTTP_BIND` / `HTTP_PORT` | Admin/read API bind (default `127.0.0.1:5836` — loopback; the read API is plain HTTP + token + per-IP rate limit, so expose it only via a private network or TLS proxy) |
| `SMTP_MAX_SESSION` / `MAX_CONCURRENT_PER_IP` | Absolute session lifetime (s) / per-IP connection cap |
| `RETENTION_DAYS` | Delete stored mail older than N days (0 = keep forever) |
| `TLS_CERT_PATH` / `TLS_KEY_PATH` | Inbound STARTTLS certificate pair (both or neither) |
| `DATABASE_URL` | Postgres for metadata (`POSTGRES_URI` also accepted) |
| `OCI_REGION` / `OCI_NAMESPACE` / `OCI_BUCKET_NAME` / `OCI_USER_OCID` / `OCI_TENANCY_OCID` / `OCI_FINGERPRINT` / `OCI_PRIVATE_KEY_PATH` (or `OCI_PRIVATE_KEY_PEM`) | Object storage, all-or-nothing |
| `MAX_MESSAGE_BYTES`, `MAX_RECIPIENTS`, `MAX_CONCURRENT`, `SMTP_TIMEOUT` | Abuse/size limits |
| `SPOOL_DIR` | Local object spool when OCI is unconfigured |

Object layout in the bucket:
`inbound/<yyyy>/<mm>/<dd>/<uuid>.eml` and
`inbound/<yyyy>/<mm>/<dd>/<uuid>-<filename>` for attachments.
Schema (`inbound_message`, `inbound_attachment`) is created
`IF NOT EXISTS` on boot.

## Production hosting

1. **DNS** — create an `A` record for the mail hostname
   (e.g. `mx.reru.sh`) pointing at this host, a PTR/rDNS for that IP,
   and `MX` for the receive domain:
   `reru.sh. IN MX 10 mx.reru.sh.` (SPF/DKIM are for sending; a
   receive-only MX doesn't need them).
2. **Port 25** — binding <1024 needs privilege. With systemd:
   `AmbientCapabilities=CAP_NET_BIND_SERVICE` + `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`
   on the unit, running as a regular user. Firewall must allow
   inbound TCP/25 (and the admin port only from your backend).
3. **OCI bucket** — create a private bucket, generate an API key
   (tenancy/user OCID + fingerprint + PEM), set the `OCI_*` env vars.
4. **Env** — `.env` on the host (never commit; parent `.gitignore`
   already covers `.env`, the binary, and `spool/`).

## Later phase (not in this service yet)

Spam-test results will correlate stored rows by recipient
(`spam-<rand>@<domain>` addresses the dashboard already generates)
and read them via the token-guarded API from Node/spamapi.
