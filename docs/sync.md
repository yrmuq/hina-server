# Replication contract · draft 1

[Planner rules](planner.md) · [Authorization](access.md)

## Local commit and recovery

1. An edit runs a SQLite transaction persisting both its visible result and an immutable outbox command. A process kill after commit must preserve both. Keep a server shadow and pending overlays separate. Never replace a dirty row with a pull result.
2. Send dependency-ordered batches. Each command carries a client-generated mutation ID, entity ID, expected base revision and explicit field mask. Omission means unchanged. Null means clear. A retry sends the identical request. A correction gets a new ID.
3. Derive account and device from credentials. Recheck access, then claim the unique receipt, lock affected records in stable order, validate, mutate, advance the stream and enqueue events in one PostgreSQL transaction. A successful response includes canonical IDs and revisions. The same key with changed payload is rejected. Replay after revoked access cannot return old data.
4. Save acknowledgement, rebase pending work and remove the matching command in one local transaction. Use backoff with jitter for transient failures. Pause only the affected dependency chain for permanent errors. Never retry a rejected mutation forever.
5. Pull authorized changes in pages and advance the cursor in the same SQLite transaction that applies the page. A WebSocket or push only signals that data may be available. Pull on startup, resume, reconnect and periodically even if no notification arrives.

## Ordering and access

Use one ordered stream per root project and an account stream for bindings, membership and settings. Lock stream heads until commit. A sequence allocated ahead of commit without serialization can lose a late transaction. For cross-root moves acquire both heads in sorted order. Emit a removal in the old stream and a complete insertion in the new stream. Reconcile by entity revision so stale removals cannot erase a newer move.

Initial sync reads a consistent snapshot with its matching high-water marks. Stage pages by snapshot ID, then install atomically and replay later changes. Use expiring opaque cursors bound to identity, scope and membership version. On expiry return a resnapshot requirement. Keep local drafts and unacknowledged IDs through resnapshot. Reject replays older than the supported receipt horizon pending explicit reconciliation. Never convert an update to an insert.

Process the account stream before project streams. Reauthorize every page, download, mutation and subscription. On revocation stop pulls and uploads, remove cached shared data and keys on reconnection, and report unsent work without leaking revoked content. An offline device cannot be remotely purged until it reconnects. Never promise instantaneous erasure. Restoring access requires a fresh snapshot.

## Conflict rules

| Concurrent actions | Deterministic result |
|---|---|
| Change title and priority separately | Merge both using per-field last-changed revisions |
| Change the same scalar | Reject stale second edit with current authorized value and field name. Preserve local draft for explicit choice |
| Change due day, time, zone, routing or recurrence | Treat related fields as one operation and revalidate the destination and current schedule |
| Add separate comments, attachments or tags | Merge by independent IDs. Removal addresses the specific association |
| Edit versus trash | Trash wins. A stale update cannot restore. Restore is a separate command |
| Complete one occurrence twice | One receipt per command, one domain transition and one notification per eligible recipient |
| Reparent concurrently | Lock root hierarchy, detect cycles and enforce membership before commit |

Keep only the change data needed for synchronization and bounded receipts. No user-facing edit history. After compaction use snapshots and version checks. Never rely on device clock order for conflict resolution.

## Example request

```json
{
  "commands": [{
    "mutationId": "f1997752-a382-4fd0-bb78-e49c779dd2ca",
    "op": "task.patch",
    "id": "89c59462-e8a9-4c46-9e76-19f372079a6b",
    "baseRevision": 15,
    "fields": {"priority": 2}
  }]
}
```

A batch returns one result per command. Distinguish applied, duplicate, conflict, dependency blocked, forbidden and invalid. A rejected unauthorized result contains no entity payload. A local-only profile uses the same local transaction and projections with transport disabled. To attach it to a server, stage a reviewed import with stable IDs, verify counts and attachment hashes and keep the original until confirmation. Never bind an existing profile silently to a different server.

## Optional native sync fields

Send `page: 0` to opt in to pages of 80 total tasks and removals. Increment the offset by 80 while `moreTasks` is true and keep the original version map. If the first response includes `supportsAcknowledgedIds: true`, send `changes: []` on continuation pages with `acknowledgedIds` set to the original batch’s task IDs (up to 256). The server checks access on every page. For older servers repeat the unchanged batch with the same mutation IDs. Discard partial snapshots if project versions change. Use `ackOnly: true` only for intermediate writes, then reconcile with a snapshot. Send `includeTrash: true` for the separate owner-only `trashedProjects` list. Purge replies include `removedIds` and `removedProjects`.

After initial sync send `afterEvent` with the last processed event ID. Advance to the largest returned ID while `moreEvents` is true. Invite events have a recipient and no task. Explicit clears use a null parent, empty zone and empty reminders array.


Check `supportsPrivateOnly: true` before sending private imports. Mark each such command with `privateOnly: true` alongside `mutation` and `body`. The server verifies ownership and that the destination root has no members when applying the change.

On completion send `body.completedAt` as RFC 3339 with the actual offset, including offline completions. A task’s IANA `zone` determines its local clock when supplied. Missing, invalid or future completion times fall back to server time. For a successor, `recurrence.completedCount` counts actual completions and `recurrence.consumedCount` also includes skipped scheduled slots. Older rows default to the completed count.
