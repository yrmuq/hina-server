# Implementation and verification gates

These are proposed tests, not passing results. The [examples](examples.json) use symbolic IDs, a frozen local day and explicit expected outputs. Keep their meaning stable across all three repositories. Add portable vectors for each regression before changing behavior.

| Order | Deliverable | Evidence required to advance |
|---|---|---|
| 1 | Minimal headless Rust store and two native list prototypes | Insert, filter and reopen locally in both clients. Measure release builds on Linux and real Android hardware. Verify background database work, process death and native ABI compatibility |
| 2 | Rust service, migrations, isolated admin listener, invitations and 2FA | Exercise bootstrap, session rotation, lost device, TOTP replay rejection, credential isolation and domain migration. Verify restore with a real media object |
| 3 | One project on two offline clients | Replay an acknowledged write after losing its response, kill between snapshot pages, reverse page delivery, recover an expired cursor and compare final state. A forbidden project must never appear in counts, blobs or sync |
| 4 | Trees, routing, recurrence, sharing and trash | Run shared vectors, clock transitions and concurrency tests. Revoke during upload and move across roots. Verify one successor and one credit after duplicate completions |
| 5 | Media, ICS, reminders and notifications | Interrupt and resume uploads. Import twice without duplicates. Verify permissions, offline alarms, background restrictions, provider failure and event deduplication |
| 6 | OpenAPI, n8n and both MCP transports | Test full task creation with images and idempotent retry, revoked grants, missing scopes, webhook replay, forbidden destinations, hostile task content and confirmation gates |
| 7 | Packaging and scale | Verify Linux AppImage and Flatpak, Android APK and Docker images. Restore backups. Test fresh install, upgrade, failed migration rollback and one older supported client |

## Performance experiments

Use fixed corpora of 1,000 and 10,000 tasks with nested projects, Unicode titles and mixed schedules. Record device, build, thermal state, dataset and p50/p95/p99. Separate cold open, first visible rows, offline commit, frame misses, FFI copying, peak memory and idle battery cost. Initial goals are a local edit visible within 100 ms at p95 and smooth scrolling within the display frame budget. Compare the bridge to native batch reads before committing to it.

For the server increase simulated accounts from 100 to 1,000 and beyond, varying concurrently active devices independently. Include one large shared project and multiple isolated users. Measure cold snapshots, incremental pull, commit latency, queue age, memory, database locks and recovery after worker loss. Fail a run on any lost accepted command, duplicate successor or cross-account disclosure regardless of throughput.

Version transport and stored schemas independently. Add fields before requiring them. Negotiate features before sending writes an older client cannot preserve. Test old and new clients together and keep pending local edits through migration. Plan explicit export and recovery before retiring a protocol version.
