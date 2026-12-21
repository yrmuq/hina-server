# Hina server and shared architecture · draft 1

This is a design contract. No endpoints, release artifacts or performance results exist yet. The [Linux client](https://github.com/yrmuq/hina-desktop) and [Android client](https://github.com/yrmuq/hina-mobile) implement the same [planner rules](planner.md), [replication contract](sync.md) and [acceptance examples](examples.json). [Access and integrations](access.md) defines the security boundary. [Delivery gates](delivery.md) define how to verify the design.

## Deployment

```text
Linux GPUI ───┐
Android ──────┤
n8n ──────────┼─ HTTPS / Nginx Proxy Manager ─ public :17840 ─┐
MCP clients ──┘                                              │
Local MCP host ─ stdio adapter ─ HTTPS to public listener ─────┤
Admin browser ─ restricted HTTPS origin ───── admin :17841 ───┤
                                                             │
                              one Rust/Axum service ──────────┤
                                        │                    │
                                PostgreSQL           private blob volume
```

Deploy two containers initially. The operator supplies Nginx Proxy Manager. Both listener ports are configurable. Bind the admin listener only to an internal interface or proxy network and use a separate HTTPS origin. Do not route it through a public fallback. Keep PostgreSQL and blob storage private. No extra identity server, queue broker or sync service is required. No web planner.

The composition root mounts separate routers and authentication middleware. Both use a shared database pool with separate least-privilege roles where practical. The admin role manages identities, quotas and security events without a task browsing endpoint. The public router cannot issue admin credentials. Workers for scheduled delivery, media processing and trash expiry initially run in the same service with bounded concurrency.

## Ownership across three repositories

| Owner | Responsibility |
|---|---|
| hina-server | Domain rules, Rust server, PostgreSQL migrations, OpenAPI, API compatibility, administration UI, notification outbox, import contract, Rust MCP adapters, portable fixtures |
| hina-desktop | GPUI shell and a separately buildable headless Rust client crate. The crate owns SQLite, local commands, recurrence, import and replication. It must build without GPUI or a Linux display |
| hina-mobile | Kotlin Compose UI, Android platform services and version-pinned bindings to the headless crate |

Use a small UniFFI prototype to measure Android startup, batch reads, cancellation and binary size before committing to the bridge. Deliver coarse snapshots or deltas to Kotlin, never make a foreign call per cell during scrolling. Produce bindings and native binaries from the same pinned revision. If the bridge fails the measured gates, retain the wire contract and fixtures and implement the affected client adapter in Kotlin. No fourth repository is required.

The proposed synchronization implementation is application-owned. Its main cost is crash recovery and authorization across offline devices. Gate it on the failure tests before building more integrations. The server remains the authority for permissions, cross-user ordering and shared changes. Clients do not need a connection for ordinary editing.

## Storage model

Generate opaque UUIDs on the originating device. Carry server revisions separately from human timestamps. Use foreign keys and transactions. Scope every lookup through an authorized root project, including tag search, blobs, counts, comments and changes. Cross-root moves must verify both roots and transfer descendants atomically.

| Logical records | Constraints and useful indexes |
|---|---|
| accounts, devices, sessions, invitations, admin identities | Distinct admin credentials and sessions. Unique normalized login per realm. Store expiry and revocation. No SMTP dependency |
| projects, root_members, bindings | Parent and root keys, name, emoji, color, rank, trash time. Unique member per root. One inbox and one date binding per user. Reject cycles under concurrent moves |
| tasks | Project, optional parent in same project, title, Markdown body, URL, resource reference, due day, optional time and zone, priority, color, rank, revision, completed by/at, trashed at. Index live rows by project/day and parent/rank |
| tags, task_tags, comments | Root-scoped tags, unique task/tag pair, author and creation instant. Escape user text in rendered views |
| series, occurrences, reminders | Rule, anchor, zone, stop condition, occurrence key, completion and reminder offsets. Unique series and occurrence key. At most one open occurrence per live series |
| attachments, blobs, upload_sessions | Ordered external image references or private object IDs, owner scope, media type, bytes, digest, upload state and quota reservations |
| preferences, notification_settings, push_devices | Version settings per user. Keep event preferences per user and project, transports per device |
| mutation_receipts, change_log, stream_heads, delivery_outbox | Unique actor/device/mutation, ordered stream sequence, durable work leases, deduplicated event per recipient and channel |
| integration_grants, webhook_subscriptions, security_events | Scope, issuer, expiry, revocation, redacted action metadata. No task revision history screen |

## Files and growth

Use a storage interface for staged write, atomic publication, ranged read and deletion. Start with a mounted private directory. Use opaque keys independent of public hostnames. A later S3-compatible backend must preserve attachment IDs. Reserve quota before upload, stream bytes with limits, verify content, decode with pixel bounds, generate thumbnails and attach only after successful validation. Clean abandoned stages. Authorize every download. A shared path is an inert string and never a server file handle.

Store device changes and pending notifications in the same transaction as the domain write. A worker claims leased batches and retries with backoff. Commit delivery records with stable event IDs. Duplicate push deliveries must be harmless. Push contains a wake-up reference by default. Fetch details after checking current membership.

For multiple replicas move blobs to shared storage, coordinate workers through database leases and use database notifications as wake-ups only. Bound connection pools across replicas. Use keyset pagination. Index membership and stream cursors. Test noisy tenants and large shared projects before claiming capacity. Back up PostgreSQL, referenced objects and protected recovery keys consistently. Verify restoration on an isolated instance, including attachment reads and expired-session handling.
