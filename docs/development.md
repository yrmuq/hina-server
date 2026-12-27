# Running this development build

Keep the service on a trusted network until deployment checks pass. See [Nginx Proxy Manager setup and upgrade instructions in Russian](proxy-ru.md). Use test accounts and disposable data. The [architecture](architecture.md) describes the target, including features still missing.

## Setup

For a fresh installation with the repository Compose file, set a private `DB_PASSWORD` in `.env` and choose the intended `APP_TAG`. The development image uses `APP_TAG=dev`. Run `docker compose pull` followed by `docker compose up -d`. Alternatively run `bash setup.sh` in a fresh checkout. It writes a new private environment file and starts the development image.

Use Docker Compose with [post_start support](https://docs.docker.com/compose/how-tos/lifecycle/). The hook calls `hina-server init-db` inside the server container after PostgreSQL is healthy. Supply `HINA_DB_USER` and `HINA_DB_PASSWORD` only to this hook. The database owner credentials are available to the hook on each Compose start, but the command skips owner authentication once the application password exists. The server process waits for the file and uses the limited `hina_app` role. Only Hina mounts `/run/hina/internal`. The hook writes the password and the normal process can only read it. Outside Docker, `HINA_INTERNAL_DIR` can point to an existing private directory. Keep the master key separate from the database. The default is `hina.key` under `HINA_DATA_DIR`, with optional `HINA_KEY_FILE` or explicit `HINA_KEY` taking precedence.

1. Open the private administration page on port 17841 over a trusted connection. Direct localhost access skips the setup code. Docker forwarding normally needs it. In a private terminal, use `docker compose exec server cat /data/setup-code.txt` if you cannot open the data volume directly.
2. Enter a login, choose a password and scan the QR code. Confirm the current six digits within ten minutes. Restarting setup invalidates the previous QR code. Enrollment closes after one administrator.
3. Issue a single-use invitation and create a separate account in the planner. Enter the HTTPS origin without the API path. Invitations expire after 24 hours by default.

For upgrades preserve the original database owner password, `APP_PASSWORD` and `HINA_KEY` if set. The command never resets an existing application role. Restore the original internal volume if its password is missing. Keep encrypted backups of the database, both volumes and the environment. Restore the original key on a key mismatch. The administrator reset command cannot replace a missing master key.

For native builds run `cargo build --locked` and start `target/debug/hina-server` with `DATABASE_URL` and a private writable `HINA_DATA_DIR`. The API and panel listen on localhost ports 17840 and 17841. The one-shot `bootstrap` and `reset-admin` commands still accept `HINA_ADMIN`, `HINA_ADMIN_PASSWORD` and `HINA_ADMIN_TOTP` (20 bytes encoded as Base32) from the environment.

Use TLS at Nginx Proxy Manager. Keep the database and panel private. With loopback publication, `HINA_PUBLIC_HOST` alone checks Host and HTTPS and rate limits the connection peer. Set a separate `HINA_PROXY_KEY` on both sides for trusted per-client addresses or direct publication on a private host interface. See [proxy configuration](proxy-ru.md).

## Current HTTP surface

First enrollment is available only on the admin listener while no administrator exists. Native access tokens and separate admin sessions expire in 15 minutes. A native login also receives a one-time rotating refresh secret with an absolute 30-day family lifetime. A replay invalidates the device, including its latest access token. A lost refresh response may require another sign-in. Admin sessions cannot refresh. API and MCP grants expire in 30 days and require an owner login within the last five minutes to issue. The panel lists devices, integration grants and recent security events. Disconnecting a device removes its refresh chain. Blocking an account revokes all credentials. Security events expire after 90 days.

| Request | Credential | Semantics |
|---|---|---|
| POST /api/v1/login | password and TOTP | login, password, code. For first registration also send invite and a fresh Base32 secret |
| POST /api/v1/refresh | single-use refresh | JSON refresh field. Persist both replacements before using them |
| POST /api/v1/logout | native | Revoke the current device |
| POST /api/v1/watch | native | Pass the last sync cursor. Wait up to 12 seconds for a change, then sync on wake. Pull periodically to recover missed signals |
| POST /api/v1/projects | native | id (new UUID), name, icon and optional parent. To share an ordinary root instead send project, share (login) and optionally remove |
| POST /api/v1/sync | native | Send changes as an array of mutation UUID, body and optional base document. Empty array pulls an authorized snapshot |
| POST /api/v1/grants | native | kind (api or mcp), project (owned root UUID), write (default false). Store the returned token once. Sending revoke true revokes all own integration grants |
| GET /api/v1/tasks | api | Scoped project, task and recent event snapshot |
| POST /api/v1/tasks | writable api | Body below. Reuse an Idempotency-Key UUID only for the same payload. Project defaults to the grant root |
| PATCH /api/v1/tasks/{id} | writable api | Current rev and changed fields. A stale revision yields HTTP 409 |
| POST /api/v1/uploads/{project} | native or writable api | Raw JPEG, PNG or WebP up to 8 MiB. Returns uploadId. Limit 512 MiB per uploader |
| GET /api/v1/images/{id} | native or api | Authorized raw content. ACL follows the upload project, including after a task move |
| POST /mcp | mcp | JSON-RPC initialize, tools/list, tools/call, ping. Supports list_tasks, create_task and update_task within grant scope |

In n8n configure an HTTP Request node with an encrypted Bearer credential and a unique stable Idempotency-Key per task. Upload images first. Replace example IDs with the authorized project and upload IDs. Supply one ISO date and optionally a wall time. Use a string for tags.

```json
{
  "title": "Check shelf dimensions",
  "description": "Kitchen",
  "day": "2027-01-18",
  "time": "15:30",
  "offset": "75",
  "daily": false,
  "priority": 2,
  "tags": "home",
  "fileUrl": "nfs://nas/export/kitchen",
  "url": "https://example.org/catalog",
  "images": [{"url":"https://example.org/plan.jpg"}]
}
```

Use a dedicated mcp token. The local `hina-mcp` binary reads HINA_URL and HINA_MCP_TOKEN from the host environment and forwards newline-delimited JSON-RPC over verified HTTPS. The HTTP adapter accepts preconfigured bearer credentials from nonbrowser hosts. OAuth discovery, a webhook delivery service and general-purpose agent access are not implemented. Never give either integration an admin credential.

## Verification and limitations

Run `cargo test --locked --bins` and `cargo build --locked --bins`. The Rust integration suites `HINA_DISPOSABLE=yes DATABASE_URL=... cargo test --locked --test contracts -- --ignored` and `HINA_DISPOSABLE=yes PGHOST=... cargo test --locked --test proxy -- --ignored` require an **empty disposable** PostgreSQL database. Never run them on a real instance.

Sync currently transfers complete snapshots. A stale edit or forbidden command rejects the entire batch. Local drafts remain on disk. A stale batch needs manual reconciliation. Set repeat to daily, weekly, monthly or yearly and supply day. Native clients also keep the legacy daily flag true for any active series. Date advancement uses UTC server date. Subtasks are an array of up to 100 objects with a UUID id, title and boolean done. An occurrence resets child checkboxes. Uploaded images are decoded under size and concurrency limits, re-encoded as JPEG or PNG and stored in PostgreSQL. Maximum dimensions are 8192 per side and 16 megapixels total. Attachments are restricted to the upload project. Reattach them before changing the project. Abandoned uploads are not removed automatically. No edit history, permanent trash worker, remote push delivery, high availability or load validation is provided yet.

## Obtaining an integration token

Create and revoke scoped API and MCP tokens directly in the Hina Desktop or Hina Mobile Settings screen (or via `POST /api/v1/grants` and `DELETE /api/v1/grants/{id}`). Tokens can be limited by project list, granular permissions, and expiry.
