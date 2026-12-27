# Error Codes

| Code | Meaning / Cause |
|---|---|
| `HINA-AUTH01` | Invalid, expired, or missing credentials, TOTP code, recovery code, or refresh token |
| `HINA-AUTH02` | Authenticated actor lacks permission or project scope for the requested operation |
| `HINA-DB01` | Unexpected PostgreSQL query or transaction error |
| `HINA-DB02` | Unique constraint violation (duplicate login, project, or identifier) |
| `HINA-DB03` | Invalid internal database password file |
| `HINA-DB04` | Existing application role without matching credentials. Restore the original internal volume and database together |
| `HINA-DB05` | The application login has elevated permissions or role memberships. Restore a dedicated unprivileged login |
| `HINA-DB06` | First startup failed. Check the Compose post_start hook, mount ownership, owner credentials and application database URL |
| `HINA-DB07` | Legacy subtask conversion found invalid data or a duplicate ID. The original tree is retained for repair and will be retried on restart |
| `HINA-KEY01` | The master key file is missing, malformed or inaccessible. Restore the original key for an existing database |
| `HINA-KEY02` | The supplied master key does not match the database |
| `HINA-SET01` | Cannot prepare the private first-run setup code in the data directory |
| `HINA-NET01` | Blocked outbound URL (non-HTTPS, credentials in URL, or private/loopback/metadata IP via SSRF protection) |
| `HINA-PUSH01` | Push wake delivery worker failed to claim or dispatch jobs from PostgreSQL |
| `HINA-PUSH03` | Firebase is not configured or `FCM_CONFIG_FILE` is invalid (server continues without FCM) |
| `HINA-RATE01` | Rate limit or concurrency capacity exceeded (`HTTP 429`) |
| `HINA-REQ01` | Malformed request payload, invalid field format, or schema validation failure |
| `HINA-REQ02` | Requested resource was not found |
| `HINA-REQ03` | Request exceeded server execution timeout |
| `HINA-STOR01` | Upload, project count, task count, or storage quota limit exceeded |
| `HINA-STOR02` | Attachment blob storage read/write failure on local disk or S3 backend |
| `HINA-SYNC01` | Optimistic concurrency conflict, reused mutation key with different body, or already-advanced recurrence series |
| `HINA-WH01` | Outgoing webhook delivery worker failed to claim or deliver queued events |
