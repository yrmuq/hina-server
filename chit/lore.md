## Required Behavior

- Keep administrator credentials and routing separate from planner sessions so public clients cannot administer the server.
- Preserve server and object identity across hostname changes so a move does not invalidate local rows or media references.
- Use one authorization and mutation path for native clients and automation so a tool cannot bypass project permissions.
