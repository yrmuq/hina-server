# Access, administration and integrations · draft 1

[Architecture](architecture.md) · [Sync](sync.md)

## Identity and trust

The threat model includes a public endpoint, a lost offline device, a malicious project member, a stolen automation token and untrusted text passed to an agent. The server sees plaintext task data. Disk encryption does not provide end-to-end encryption.

- Provision the first administrator once through an interactive local setup command. Never ship defaults. Store separate admin credentials, TOTP enrollment and recovery codes. Protect enrollment and resets with reauthentication. Keep a documented console recovery path with a security event and session invalidation.
- Issue random, expiring, single-use invitations stored as digests. Claim atomically. Register a login and password inside the native app, confirm a TOTP code and display one-time recovery codes once. No email, public signup or browser login for native clients.
- Use maintained libraries for Argon2id with per-user salts, TOTP and secure randomness. Tune memory and concurrency on target hardware. Encrypt TOTP seeds with a key stored outside the database. Hash recovery codes individually. Limit attempts by identity and network, bound work before expensive hashes and avoid account discovery. Consume a TOTP time step atomically to block reuse.
- Issue short-lived audience-bound access credentials and rotate device refresh tokens on use. Store refresh digests, detect reuse and revoke the affected family. Serialize refresh per device. Reauthenticate after an ambiguous lost refresh response. Require fresh MFA for changing factors, recovery or issuing privileged grants. Revoke sessions and close event subscriptions on logout or suspension. Local app unlock cannot renew a remote session.
- For hostname migration store a stable instance ID and a server public identity key on first verified HTTPS enrollment. At a new operator-entered URL verify TLS, then proof of possession bound to a fresh challenge and the intended origin before sending credentials. Sign only for explicitly configured canonical origins. Never follow credentialed redirects. A changed key requires deliberate re-enrollment and independent verification. Rotate keys with continuity proof. Preserve IDs and relative media keys. Reconfigure webhook, MCP discovery and external automation URLs after migration.
- Keep secrets out of logs, URLs, telemetry and backups without encryption. Limit proxy trust to configured peers. Set independent request, upload and rate limits. Maintain redacted security events with bounded retention.

## Admin web application

Serve only on the admin listener. Use a distinct origin and host-only Secure, HttpOnly, SameSite cookies, CSRF protection, origin validation, restrictive CSP, session rotation and idle and absolute expiry. A different port alone does not isolate cookies. Reject planner and integration credentials. Require fresh MFA for destructive operations.

Expose service health, account management, invitation expiry, session and grant revocation, storage quotas, delivery settings and security events. Do not expose user passwords, TOTP secrets, stored bearer tokens or task contents. Provide English and Russian INI catalogs, automatic browser language and manual selection. Apply light, dark and system themes. Paginate user and event lists.

## Public API and n8n

Publish a versioned OpenAPI description with method, scope, limits, typed errors and complete examples as part of implementation. Use /api/v1 for these planned resources. Public object IDs are opaque and never confer access.

| Resources | Operations |
|---|---|
| instance, enrollment, sessions, devices | Identity check, invitation redemption, MFA, refresh, list and revoke own sessions |
| projects, bindings, members | Tree, order, share, permissions, inbox/date defaults |
| tasks, subtasks, series, reminders | Full create, search, paged reads, patch, move, reorder, complete, reopen, trash and restore |
| tags, comments, attachments, uploads | Manage associations, stage binary files, read authorized thumbnails and originals |
| sync/snapshot, sync/pull, sync/push, events | Snapshot, change pages, command batches and wake-ups |
| grants, subscriptions, preferences | Scoped integration credentials, signed outgoing hooks, event switches and user settings |

Use separate random revocable tokens for n8n. Display once and store a digest. Restrict verbs, project roots, expiry and quotas. Check current membership on every use. A grant cannot delegate itself or reach admin routes. Key retries by principal, operation and Idempotency-Key. Return the original result for the same payload and reject altered reuse. Issue opaque request IDs and stable error codes. Do not put credentials in workflow JSON examples.

Example n8n flow: resolve the destination project, stage each binary upload, then POST /api/v1/tasks with one idempotency key and the following body. A client may omit projectId for automatic routing. Accept all editable fields available in the app. Validate descendants and attachment access before committing the tree.

```json
{
  "projectId": "13be1769-ec38-4900-9937-f098273bcb4e",
  "title": "Check the kitchen measurements",
  "description": "Compare **both** walls",
  "dueDate": "2027-01-18",
  "dueTime": "15:30",
  "zone": "Europe/Berlin",
  "reminders": [{"days": 0, "hours": 1, "minutes": 15}],
  "priority": 2,
  "color": "#6485AF",
  "tags": ["home"],
  "url": "https://example.org/catalog",
  "fileUrl": "nfs://nas/export/kitchen",
  "images": [
    {"url": "https://example.org/plan.jpg"},
    {"uploadId": "7dd35e92-955c-4017-9be7-f66ba482bd6b"}
  ],
  "subtasks": [{"title": "Measure the north wall"}]
}
```

Sign outbound webhooks over timestamp, delivery ID and raw body with a per-subscription secret. Provide verification and rotation instructions. Expect duplicates and bound retries. Filter by current access immediately before delivery. Destination policy defaults to public HTTPS with verified DNS and address at connect time, no redirects and no access to metadata services. A home LAN n8n destination requires an administrator-approved exact endpoint and restricted egress. Never apply this exception to user image URLs.

## MCP

Expose Streamable HTTP on a dedicated resource and a separate local stdio executable. Both translate typed tools into authorized domain commands. No arbitrary URL fetch, shell, SQL, file path read, grant creation or admin tools. Treat task text, tool results and comments as untrusted data. Default to read-only and constrain destructive grants separately. Require explicit confirmation for bulk or irreversible actions outside the agent's control. Cap page, payload and batch sizes.

For remote clients implement [MCP authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization) with resource metadata, scoped audience validation and PKCE for interactive public clients. Keep any browser consent limited to integration onboarding. Validate Origin when present. Never forward a client bearer token to another resource. For stdio use a restricted grant from protected local storage or a host-supplied secret, never process arguments. Open no listener. Stdout carries protocol messages only. Audit by grant and operation without recording credentials or raw prompts. Check protocol negotiation and both transports against actual hosts before release.

## Review references

Follow the OWASP guidance for [MFA](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html), [passwords](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), [sessions](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) and [outbound requests](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html). Check [MCP security guidance](https://modelcontextprotocol.io/specification/latest/basic/security_best_practices) at implementation and upgrades.
