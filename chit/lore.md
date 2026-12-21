## Required Behavior

- Keep administrator credentials and routing separate from planner sessions so public clients cannot administer the server.
- Preserve server and object identity across hostname changes so a move does not invalidate local rows or media references.
- Use one authorization and mutation path for native clients and automation so a tool cannot bypass project permissions.

## Internet-facing deployments

- Trust client addresses only behind the explicitly configured proxy. Keep admin on loopback and reject privileged database roles in proxy mode.
- Revoke a device family when a rotated refresh credential is reused. Keep event metadata separate from task content and credentials.
- A wake notification is a hint. Recheck project membership when fetching data and periodically refresh even if no hint was received.
