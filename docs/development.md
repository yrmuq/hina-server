# Running this development build

Keep the service on a trusted network until deployment checks pass. See [Nginx Proxy Manager setup and upgrade instructions in Russian](proxy-ru.md). Use test accounts and disposable data. The [architecture](architecture.md) describes the target, including features still missing.

## Setup

On a clean Linux host with Docker Compose, OpenSSL and GNU coreutils, run `./setup.sh` from a private terminal for first-time setup. Keep the authenticator enrollment secret private. If setup is interrupted, preserve .env and resume manually. Never generate a replacement key for an existing database.

Build from this checkout. There is no published stable container. Docker Compose needs a persistent encryption key and PostgreSQL password. Generate independent random 32-byte hexadecimal strings locally and store them as HINA_KEY, DB_PASSWORD and APP_PASSWORD in a private environment file with permissions 0600. Keep an encrypted backup separate from PostgreSQL. Loss of HINA_KEY prevents decryption of TOTP secrets. Keep APP_TAG set to a local development tag when building from source.

1. Run `docker compose build server` and `docker compose up -d db`.
2. Provision the administrator using the bootstrap command below from a private terminal. Set a distinct administrator login using lowercase ASCII letters, digits, dot, underscore or hyphen. Choose a password of 12 to 256 bytes. Generate a random 20-byte Base32 TOTP secret in a password manager and register it with a 6-digit, 30-second SHA-1 authenticator. Provide all three values in the environment of the one-shot process only. Do not copy secret values into the command line.
3. Start with `docker compose up -d --pull never`. Inspect the health endpoint at /health. Back up the entire database before updating this development build.
4. Open the administration origin, log in, issue a single-use invitation and share it privately with the intended user. Invitations expire in 24 hours. An administrator cannot sign into a native client. Create a separate user.
5. The native connection screen expects the HTTPS origin without /api. For a new account enter the invitation, enroll the displayed key in an authenticator and submit the current TOTP code with the password and login. During later logins leave the invitation blank. Wait for the next TOTP step before reusing a device login.

```sh
docker compose run --rm --no-deps -e HINA_ADMIN -e HINA_ADMIN_PASSWORD -e HINA_ADMIN_TOTP server bootstrap
```

Local builds without Docker use `cargo build --locked` and `target/debug/hina-server bootstrap` with DATABASE_URL, HINA_KEY and the one-shot variables above. Run the same binary without arguments to serve. Use a private PostgreSQL database with a dedicated role. Configure HINA_PUBLIC and HINA_PANEL as socket addresses. Default loopback ports are 17840 and 17841.

The server speaks HTTP internally. Terminate TLS at the existing Nginx Proxy Manager. Use a dedicated public origin and keep the panel on localhost. Do not expose the database or admin listener to the Internet. Compose binds both listeners to loopback unless explicitly changed. A proxy in a different network namespace needs an explicitly approved private route. Set request limits and restrict login traffic at the proxy. Login throttling persists in PostgreSQL by account and address. The general request budget is per instance. Enable HINA_PUBLIC_HOST and a separate HINA_PROXY_KEY together. The proxy must overwrite the scheme, host, client IP and secret headers.

## Current HTTP surface

Only health, enrollment/login and the admin sign-in UI are unauthenticated. Native access tokens and separate admin sessions expire in 15 minutes. A native login also receives a one-time rotating refresh secret with an absolute 30-day family lifetime. A replay invalidates the device, including its latest access token. A lost refresh response may require another sign-in. Admin sessions cannot refresh. API and MCP grants expire in 30 days and require an owner login within the last five minutes to issue. The panel lists devices, integration grants and recent security events. Disconnecting a device removes its refresh chain. Blocking an account revokes all credentials. Security events expire after 90 days.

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

Run `cargo test --locked` and `cargo build --locked`. The integration suite `HINA_DISPOSABLE=yes python3 tests/smoke.py` requires DATABASE_URL pointing to an **empty disposable** PostgreSQL database. It creates accounts, issues credentials and writes data. Never run this suite on a real instance.

Sync currently transfers complete snapshots. A stale edit or forbidden command rejects the entire batch. Local drafts remain on disk. A stale batch needs manual reconciliation. Set repeat to daily, weekly, monthly or yearly and supply day. Native clients also keep the legacy daily flag true for any active series. Date advancement uses UTC server date. Subtasks are an array of up to 100 objects with a UUID id, title and boolean done. An occurrence resets child checkboxes. Uploaded images are decoded under size and concurrency limits, re-encoded as JPEG or PNG and stored in PostgreSQL. Maximum dimensions are 8192 per side and 16 megapixels total. Attachments are restricted to the upload project. Reattach them before changing the project. Abandoned uploads are not removed automatically. No edit history, permanent trash worker, remote push delivery, high availability or load validation is provided yet.

## Obtaining an integration token

Run `python3 grant.py` in a private Linux terminal. Sign in as a regular project owner with a fresh TOTP code. Choose api for n8n or mcp for an MCP client. Select the root and leave access read-only unless necessary. All its descendants are in scope. The helper stores the token in an exclusive private file under ~/.config/hina and terminates the temporary login session. Use the revoke-all action to invalidate all integration tokens. Removing the local file alone does not revoke a grant.
