# Planner behavior · draft 1

[Architecture](architecture.md) · [Examples](examples.json)

## Lists and routing

Provision distinct private projects named inbox and date. Hide bound containers in normal navigation, expose stable IDs through the API and settings. A binding can target an existing writable project. Warn before selecting a shared destination, since new tasks will be visible to its members. Rebinding affects future routing only. Prevent deletion of a bound project until a replacement is selected. If access disappears, provision a private replacement and require review of pending writes to the former destination.

| Action | Destination |
|---|---|
| Capture without date or explicit project | inbox |
| Create from Today or Tomorrow without choosing a project | date with the selected day |
| Create from Next | Ask for a day, initially tomorrow. Route to date unless overridden |
| Set a day on an inbox task without an explicit different destination | Move to date in the same transaction |
| Clear the day of a date task | Move to inbox |
| Set or clear a day in an ordinary project | Keep its project |
| Explicitly select a different project | That project wins, including from a date view |

A dated inbox capture follows the same routing as an inbox edit. Preserve explicit project IDs on replay. A stale automatic destination must never silently disclose a private draft to a newly shared project. Bindings are distinct. Route whole subtrees when moving a parent. A subtask inherits its parent project. Dating a subtask alone does not split a tree.

Today includes open tasks from all accessible projects due today, with a separate overdue group first. Tomorrow means exactly tomorrow. Next starts **tomorrow inclusive**, grouped by day. Tomorrow and Next intentionally overlap. Inbox shows the bound project. Completed shows completed tasks, including past occurrences. Recurring shows live series with their current occurrence. Never show trashed parents or descendants in active lists.

A task has one optional due day and optionally a wall time. Without a time it becomes overdue at the next local midnight. A timed task becomes overdue once its due instant passes. Keep date-only values as calendar dates. Timed entries use an IANA zone and resolve to instants. Use the viewer's zone for timed list grouping. Date-only reminders default to 09:00 locally. Each reminder subtracts a nonnegative days/hours/minutes offset, calendar days first. Recompute alarms after a date, zone, clock or default reminder change. For daylight saving gaps use the first valid time and for overlaps use the earlier instant once.

## Task details and sharing

- Projects and tasks support nested trees. Reject cycles. Sort by stable rank with ID as tie-breaker. Dragging changes rank within a sibling group.
- Support Markdown, comments, tags, independent color, P1 red, P2 orange, P3 blue and P4 normal by default. Allow an independent web URL, resource path and multiple ordered images per task.
- Store plain paths and SMB, NFS or other configured references without rewriting. Map prefixes locally using the longest component match. Require explicit user action before opening via an allowed OS handler. Never shell-expand a path, auto-mount a share or store embedded share credentials.
- Allow gallery, camera where available, clipboard, drag-and-drop and external images. Persist staged files for offline uploads before showing a saved state. Keep originals and thumbnails separate. Block untrusted automatic remote loads by default.
- Inherit membership through the whole project tree. No per-task privacy. Owners manage shares, editors can modify content and viewers can read. A move across a sharing boundary needs explicit review of the affected subtree.
- A single completion closes a task for everyone. In a shared project keep completed ordinary rows visible by default with a member-colored strike, actor name or initials and completion time. Hide completed personal rows by default. Completed recurring rows go straight to Completed in either kind of project.
- Notify other members of creation, edits, completion, deletion and comments. Send invitations to their intended recipients. Allow independent event switches per project. Badge-only or redacted lock screen notifications must remain useful offline.
- Trash retains content for 30 days by default, configurable on the server. Restore a subtree atomically if its parent is still available and writable. Otherwise request a destination. Final purge never allows an old replay to recreate a deleted ID.
- Synchronize bindings, project order and colors, sorting and task display preferences per account. Keep path mappings, notification transport, theme, language, startup and window geometry local.

## Repetition

Support every N days, weeks or months, weekday sets, monthly day, last day, ordinal weekday, a stop date or count, and intervals after completion. For calendar schedules keep a stable anchor and zone. Skip invalid monthly dates without drifting the anchor. End dates are inclusive. Count scheduled slots, including missed ones. After-completion schedules have one outstanding instance and begin their next interval at completion.

Keep one open occurrence. Count **overdue slots** through the current instant. Show ×1, ×2 and so on in Overdue without creating rows for each missed slot. A date-only daily task first due on December 14 has ×7 on December 21. Completing it on December 21 closes the backlog and today's slot, records one completed occurrence and schedules December 22. For a timed recurrence preserve any later slot still in the future. Do not generate a successor beyond the end condition.

Use a stable key derived from series ID, schedule generation and first outstanding slot. Lock the series when accepting completion. The first accepted completion owns the credit and event. A second device completing the same key gets the canonical result without advancing again. Preserve the effective offline completion time after validation. If a device guessed a different successor, reconcile pending edits by key or present a recoverable conflict. Undo only if the successor is still untouched, otherwise request an explicit resolution.

## Interchange

Import iCalendar VTODO from ICS files. Preview counts, unsupported components and warnings. Resolve UID and RECURRENCE-ID within the selected source to avoid duplicate imports. Preserve parent relations, due values and time zones, completion, supported RRULEs, exceptions, alarms and URL where representable. Report losing conversions such as DTSTART and DUE collapsing to one day. Never silently flatten unsupported rules. Limit bytes, nesting and recurrence expansion, ignore executable alarms and never fetch attachments during parsing. Confirm a preview before writing, with transactional rollback on failure. Validate against representative Planify, Tasks.org and Baïkal exports when available.
