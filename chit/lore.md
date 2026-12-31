## Required Behavior

- Keep administrator credentials and routing separate from planner sessions so public clients cannot administer the server.
- Preserve persistent `server_id` and per-device identity proofs across hostname changes so a domain move does not invalidate local rows, TOTP, or media references.
- Use one authorization and mutation path (`tasks::run`) for native clients, REST API, and MCP so no tool can bypass project scopes or granular permissions.
- Reject non-HTTPS, credential-bearing, or private/loopback/metadata IP URLs on outgoing webhooks and MCP attachment URLs unless explicitly overridden for local tests.
- Require proof from the private data directory for remote enrollment unless the operator explicitly sets `HINA_SETUP_CODE=false`. Serialize browser and CLI creation of the first administrator and close setup permanently once an administrator exists.
- Retain the original key for existing profiles. Never generate a replacement when the database has encrypted accounts or a recorded key check.

## External Compatibility Constraints

- Keep owner credentials restricted to PostgreSQL and the short-lived init-db hook. The main Hina process must never receive them. Preserve the existing application role and password across restarts.
- Set container listener defaults in the image so Docker port forwarding works while native runs stay on loopback. Keep the published API address tied to the proxy check.
- In host-only mode ignore forwarded client IPs and rate limit the connection peer. Trust client addresses only behind the explicitly configured proxy (`HINA_PUBLIC_HOST` + `HINA_PROXY_KEY`). Reject privileged database roles in proxy mode. Admin (`17841`) accepts LAN and domain `Host` values directly while keeping strict `Origin`/`Sec-Fetch-Site`/COOP/CORP checks, constant-time `X-Hina-Proxy` verification when present (with HSTS only on verified HTTPS), and escalating IP and TOTP-after-password lockouts in `login_limits.locked_until`.
- Revoke a device family when a rotated refresh credential is reused. Keep event metadata separate from task content and credentials.
- Allow non-expiring sessions (`expires IS NULL`) exclusively for integration tokens (`api`/`mcp`) when explicitly requested; native and admin sessions always expire.
- Store subtasks as full-fledged rows in `tasks` linked via `parent` with cycle checks; subtasks may live in their own project (requiring read access to the parent and write access to the subtask's project), while same-project descendants cascade on move/trash/restore. Legacy inline `subtasks` arrays auto-migrate on startup and on incoming writes.
- Apply `webhook_allowed_origins` (exact scheme/host/port match set by admin) strictly to outgoing webhooks; never relax SSRF checks for user images or MCP attachment URLs.
- A wake notification is a hint. Recheck project membership when fetching data and periodically refresh even if no hint was received.
- Load Firebase FCM exclusively from a single read-only combined `FCM_CONFIG_FILE` JSON (`project_id`, `client_email`, `private_key`, optional `token_uri`, `api_key`, `sender_id`/`messaging_sender_id`, `app_id`, optional `dev_app_id`), keeping the private key strictly on the server while exposing only public client fields to devices (`project`, `appId`, `devAppId`, `sender`, `apiKey`) and `firebaseEmail` to the admin console. Log `HINA-PUSH03` and continue without FCM if `FCM_CONFIG_FILE` is invalid.
- Undo a generated repeat only when the exact generated family is still intact. Restore cascades only within the original deletion group. Shared storage survives until its last reference is removed.
- When moving and completing a series together, clone only its active source-project branch after relocating images. Leave existing destination-project branches independent.
- Restoring a detached subproject changes the root of its entire branch, including descendants still in trash. Only restore entries from the matching deletion group.
- Check private import ownership and membership in the same transaction as the write. Sharing must update the root row to invalidate concurrent private snapshots.
- Allocate event numbers at the end of each write transaction in commit order across projects. A client advances one cursor across all visible projects.
- Preserve the original inline subtask list on conversion failure. A successful conversion must advertise both the parent and all new child rows to existing sync clients.
