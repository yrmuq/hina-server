<div align="center">

<img src="assets/logo.webp" alt="Hina" width="128">

# Hina Server

</div>

---

> [!NOTE]
> Active development on `dev`. Back up PostgreSQL and `/data` before upgrading.

---

Hina Server is a self-hosted Rust and Axum backend for the offline-first personal and shared Hina task planner. It provides delta synchronization, built-in 2FA authentication, a separate administration interface, local or S3 attachment storage, REST API with OpenAPI, outgoing signed Webhooks, and Streamable HTTP / stdio MCP integration.

---

## Features

- **Offline-first synchronization** — delta sync with per-project clocks, field-level conflict merging, idempotency receipts, and long-poll wake-ups.
- **Built-in security & 2FA** — Argon2id passwords, mandatory TOTP with replay protection, one-time recovery codes, rotating refresh tokens with reuse revocation, invitation-only registration without SMTP, and cryptographic `serverId` proofs across domain changes.
- **Planner domain** — nested projects/subprojects, shared projects with per-member colors and notification toggles, subtasks, immutable comments, tags, priorities, colors, reminders, soft-delete trash with automatic cleanup, and full scheduled / after-completion recurrence with missed counters.
- **Attachments** — normalized image uploads with automatic thumbnails, per-user storage quotas, and local volume or S3-compatible storage backend.
- **Integrations (n8n & MCP)** — granular project-scoped tokens with per-permission control, OpenAPI 3.1 spec, SSRF-safe HMAC-SHA256 Webhooks, and 16 MCP tools over Streamable HTTP or `hina-mcp` stdio.
- **Isolated Web Administration** — separate port (`17841`) with dedicated admin credentials, 2FA, RU/EN localization, server health, user quotas, session revocation, settings, and security audit log.

---

<details>
<summary><h2>Configuration</h2></summary>

| Variable | Purpose |
|---|---|
| `HINA_KEY` | Persistent 32-byte hex master key for encrypting TOTP seeds, push endpoints, and webhook secrets |
| `DATABASE_URL` | PostgreSQL connection string (`hina_app` non-privileged role in proxy mode) |
| `HINA_DATA_DIR` | Directory for local attachments and thumbnails (default `/data`) |
| `HINA_STORAGE_BACKEND` | `local` (default) or `s3` |
| `HINA_PUBLIC` / `HINA_PANEL` | API and admin listen addresses inside Docker (defaults `0.0.0.0:17840` and `0.0.0.0:17841`) |
| `HINA_PUBLISHED_BIND` | Host address used for the API proxy check (default `127.0.0.1`). The bundled Compose file sets this from `PUBLIC_BIND`. |
| `HINA_PUBLIC_HOST` / `HINA_PROXY_KEY` | Reverse-proxy host validation and shared proxy header secret |
| `HINA_NTFY_ORIGIN` | Trusted HTTPS ntfy origin for UnifiedPush wake-ups |
| `FCM_CONFIG_FILE` | Path to combined read-only `firebase.json` (`project_id`, `client_email`, `private_key`, `api_key`, `sender_id`, `app_id`, optional `dev_app_id`) for FCM wake-ups |

The image supplies these storage and listener defaults. Set individual values under `environment` to override them. The bundled Compose file publishes both ports on localhost. If you change the API host address in a custom Compose file, update `HINA_PUBLISHED_BIND` to match and follow the [proxy setup](docs/proxy-ru.md). Keep the admin port private.

</details>

---

## Installation & Usage

### Architecture & Format Support

| Architecture | Status |
|---|---|
| `linux/amd64` | ✅ |
| `linux/arm64` | ✅ |

### Release Scheme

Manual releases publish tagged multi-architecture container images to GHCR and GitHub [Latest](https://github.com/yrmuq/hina-server/releases/latest) ([all releases](https://github.com/yrmuq/hina-server/releases)). Scheduled weekly patches run automatically for eligible dependency and security updates.

### Docker / Self-Hosting

Use [compose.yaml](compose.yaml) with a placeholder `.env` file (`APP_TAG` unset by default to follow stable releases; set `APP_TAG=vX.Y.Z` to pin a version). Update with `docker compose pull && docker compose up -d` — this follows stable releases including major versions by default.

| Container Path | Purpose |
|---|---|
| `/data` | Persistent attachments and generated thumbnails |
| `/var/lib/postgresql/data` | PostgreSQL database storage |

Initialize the administrator account once via `docker compose run --rm --no-deps server bootstrap` with `HINA_ADMIN`, `HINA_ADMIN_PASSWORD`, and `HINA_ADMIN_TOTP`, then sign in on port `17841` to generate user invitations. See [docs/proxy-ru.md](docs/proxy-ru.md) and [docs/errors.md](docs/errors.md) for reverse-proxy setup and error codes.

---

## License & Attribution

[GNU General Public License v3.0](LICENSE)
