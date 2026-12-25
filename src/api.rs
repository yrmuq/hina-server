use super::*;
use axum::extract::{Path, Query};

pub const ALL_PERMISSIONS: &[&str] = &[
    "tasks:read",
    "tasks:create",
    "tasks:update",
    "tasks:delete",
    "projects:read",
    "projects:write",
    "comments:write",
    "attachments:write",
    "webhooks:manage",
];

pub fn id(v: &V) -> Result<Uuid> {
    Uuid::parse_str(v.as_str().ok_or_else(invalid)?).map_err(|_| invalid())
}

pub async fn list_grants(State(app): State<App>, h: HeaderMap) -> Reply {
    let a = auth(&app, &h, "native").await?;
    let rows: Vec<V> = query_scalar(
        "SELECT jsonb_build_object( \
           'id',family,'name',label,'kind',kind,'scope',scope,'scopes',COALESCE(scopes,'{}'::uuid[]), \
           'allProjects',all_projects,'permissions',COALESCE(permissions,'{}'::text[]), \
           'write',writable,'issued',issued,'expires',expires,'lastUsedAt',last_used_at \
         ) FROM sessions WHERE actor=$1 AND kind IN ('api','mcp') AND (expires IS NULL OR expires>now()) ORDER BY issued DESC",
    )
    .bind(a.uid)
    .fetch_all(&app.pool)
    .await?;
    Ok(Json(json!({"grants": rows})))
}

pub async fn revoke_grant(State(app): State<App>, Path(family): Path<Uuid>, h: HeaderMap) -> Reply {
    let a = auth(&app, &h, "native").await?;
    let mut tx = app.pool.begin().await?;
    let removed =
        query("DELETE FROM sessions WHERE actor=$1 AND family=$2 AND kind IN ('api','mcp')")
            .bind(a.uid)
            .bind(family)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    if removed == 0 {
        return Err(not_found());
    }
    security::audit(&mut tx, a.uid, "grant_revoke", Some(family)).await?;
    tx.commit().await?;
    Ok(Json(json!({"ok": true})))
}

pub async fn grants(State(app): State<App>, h: HeaderMap, Json(v): Json<V>) -> Reply {
    let a = auth(&app, &h, "native").await?;
    if v["revoke"] == true {
        query("DELETE FROM sessions WHERE actor=$1 AND kind IN ('api','mcp')")
            .bind(a.uid)
            .execute(&app.pool)
            .await?;
        return Ok(Json(json!({"revoked": true})));
    }
    if !a.fresh {
        return Err(Error::new(
            StatusCode::FORBIDDEN,
            "HINA-AUTH02",
            "login_required",
        ));
    }
    let kind = v["kind"].as_str().ok_or_else(invalid)?;
    if !matches!(kind, "api" | "mcp") {
        return Err(invalid());
    }
    let name = v["name"].as_str().unwrap_or(kind).trim();
    if name.is_empty() || name.len() > 80 || name.chars().any(char::is_control) {
        return Err(invalid());
    }
    let never_expires = match v.get("neverExpires") {
        None => v.get("expiresInDays").is_some_and(V::is_null),
        Some(V::Bool(b)) => *b,
        Some(_) => return Err(invalid()),
    };
    let expires_days: Option<i64> = if never_expires {
        None
    } else if let Some(raw) = v.get("expiresInDays") {
        let d = raw.as_i64().ok_or_else(invalid)?;
        if !(1..=365).contains(&d) {
            return Err(invalid());
        }
        Some(d)
    } else {
        Some(90)
    };
    let all_projects = v["allProjects"].as_bool().unwrap_or(false);
    let mut scopes: Vec<Uuid> = Vec::new();
    if !all_projects {
        if let Some(arr) = v["projectIds"].as_array() {
            for item in arr {
                let pid = id(item)?;
                if !scopes.contains(&pid) {
                    scopes.push(pid);
                }
            }
        } else if v.get("project").is_some() {
            scopes.push(id(&v["project"])?);
        }
        if scopes.is_empty() {
            return Err(invalid());
        }
    }

    let permissions: Vec<String> = if let Some(arr) = v["permissions"].as_array() {
        let mut perms = Vec::new();
        for item in arr {
            let p = item.as_str().ok_or_else(invalid)?;
            if !ALL_PERMISSIONS.contains(&p) {
                return Err(invalid());
            }
            if !perms.iter().any(|x| x == p) {
                perms.push(p.to_owned());
            }
        }
        if perms.is_empty() {
            return Err(invalid());
        }
        perms
    } else if v["write"] == true {
        vec![
            "tasks:read".into(),
            "tasks:create".into(),
            "tasks:update".into(),
            "tasks:delete".into(),
            "projects:read".into(),
            "projects:write".into(),
            "comments:write".into(),
            "attachments:write".into(),
        ]
    } else {
        vec!["tasks:read".into(), "projects:read".into()]
    };
    let writable = permissions.iter().any(|p| {
        matches!(
            p.as_str(),
            "tasks:create"
                | "tasks:update"
                | "tasks:delete"
                | "projects:write"
                | "comments:write"
                | "attachments:write"
        )
    });

    let key = token();
    let family = Uuid::new_v4();
    let mut tx = app.pool.begin().await?;
    query("SELECT id FROM accounts WHERE id=$1 AND NOT disabled FOR UPDATE")
        .bind(a.uid)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(denied)?;

    let session_alive: bool =
        query_scalar("SELECT EXISTS(SELECT 1 FROM sessions WHERE family=$1 AND expires>now())")
            .bind(a.family)
            .fetch_one(&mut *tx)
            .await?;
    if !session_alive {
        return Err(denied());
    }
    if !all_projects {
        let owned_roots: i64 = query_scalar(
            "SELECT count(*) FROM projects WHERE id=ANY($1) AND root=id AND deleted_at IS NULL \
             AND (owner_id=$2 OR EXISTS(SELECT 1 FROM members m WHERE m.project=id AND m.actor=$2))",
        )
        .bind(&scopes)
        .bind(a.uid)
        .fetch_one(&mut *tx)
        .await?;
        if owned_roots != scopes.len() as i64 {
            return Err(denied());
        }
    }
    let primary_scope = scopes.first().map(Uuid::to_string);
    query(
        "INSERT INTO sessions(digest,actor,expires,kind,scope,writable,family,label,scopes,permissions,all_projects) \
         VALUES($1,$2,CASE WHEN $3::int IS NULL THEN NULL ELSE now() + make_interval(days => $3::int) END,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(digest(&key))
    .bind(a.uid)
    .bind(expires_days.map(|d| d as i32))
    .bind(kind)
    .bind(&primary_scope)
    .bind(writable)
    .bind(family)
    .bind(name)
    .bind(&scopes)
    .bind(&permissions)
    .bind(all_projects)
    .execute(&mut *tx)
    .await?;
    security::audit(&mut tx, a.uid, kind, Some(family)).await?;
    tx.commit().await?;
    Ok(Json(json!({
        "token": key,
        "id": family,
        "name": name,
        "kind": kind,
        "projectIds": scopes,
        "allProjects": all_projects,
        "permissions": permissions,
        "expiresInDays": expires_days,
        "neverExpires": expires_days.is_none()
    })))
}

#[derive(Deserialize, Default)]
pub struct TaskQuery {
    pub project: Option<Uuid>,
    pub tag: Option<String>,
    pub q: Option<String>,
    pub view: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

async fn api_or_native(app: &App, h: &HeaderMap) -> Result<Auth> {
    match auth(app, h, "api").await {
        Ok(a) => Ok(a),
        Err(Error {
            status: StatusCode::FORBIDDEN,
            ..
        }) => auth(app, h, "native").await,
        Err(e) => Err(e),
    }
}

fn filter_tasks_snapshot(snapshot: &V, q: &TaskQuery) -> Vec<V> {
    let today = chrono::Utc::now().date_naive().to_string();
    let tomorrow = (chrono::Utc::now().date_naive() + chrono::Days::new(1)).to_string();
    let inbox_id = snapshot["preferences"]["inboxProject"]
        .as_str()
        .unwrap_or("");
    let all = snapshot["tasks"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let query_lc = q.q.as_deref().map(str::to_lowercase);
    let tag_lc = q.tag.as_deref().map(str::to_lowercase);

    let mut filtered: Vec<V> = all
        .iter()
        .filter(|t| {
            let deleted = t["deleted"] == true;
            let done = t["done"] == true;
            let day = t["day"].as_str().unwrap_or("");
            if let Some(pid) = q.project {
                if t["project"] != pid.to_string() {
                    return false;
                }
            }
            if let Some(view) = q.view.as_deref() {
                match view {
                    "trash" => {
                        if !deleted {
                            return false;
                        }
                    }
                    "completed" => {
                        if deleted || !done {
                            return false;
                        }
                    }
                    "inbox" => {
                        if deleted || done || t["project"] != inbox_id {
                            return false;
                        }
                    }
                    "today" => {
                        if deleted || done || day.is_empty() || day > today.as_str() {
                            return false;
                        }
                    }
                    "tomorrow" => {
                        if deleted || done || day != tomorrow.as_str() {
                            return false;
                        }
                    }
                    "next" => {
                        if deleted || done || day < tomorrow.as_str() {
                            return false;
                        }
                    }
                    "recurring" => {
                        if deleted || done || t["daily"] != true {
                            return false;
                        }
                    }
                    _ => {
                        if deleted {
                            return false;
                        }
                    }
                }
            } else if deleted {
                return false;
            }
            if let Some(ref needle) = query_lc {
                let hay = format!(
                    "{} {} {}",
                    t["title"].as_str().unwrap_or(""),
                    t["description"].as_str().unwrap_or(""),
                    tasks::extract_tags(t).join(" ")
                )
                .to_lowercase();
                if !hay.contains(needle) {
                    return false;
                }
            }
            if let Some(ref want_tag) = tag_lc {
                let tags = tasks::extract_tags(t);
                if !tags.iter().any(|x| x.to_lowercase() == *want_tag) {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect();
    let start = q.offset.unwrap_or(0).min(filtered.len());
    let limit = q.limit.unwrap_or(200).clamp(1, 500);
    filtered
        .drain(start..(start + limit).min(filtered.len()))
        .collect()
}

pub async fn list(State(app): State<App>, Query(q): Query<TaskQuery>, h: HeaderMap) -> Reply {
    let a = api_or_native(&app, &h).await?;
    if !a.can("tasks:read") {
        return Err(denied());
    }
    let mut snap = tasks::run(&app, &a, &json!({"changes": []})).await?.0;
    if q.project.is_some()
        || q.tag.is_some()
        || q.q.is_some()
        || q.view.is_some()
        || q.limit.is_some()
        || q.offset.is_some()
    {
        snap["tasks"] = json!(filter_tasks_snapshot(&snap, &q));
    }
    Ok(Json(snap))
}

pub async fn get_task(State(app): State<App>, Path(task_id): Path<Uuid>, h: HeaderMap) -> Reply {
    let a = api_or_native(&app, &h).await?;
    if !a.can("tasks:read") {
        return Err(denied());
    }
    let snap = tasks::run(&app, &a, &json!({"changes": []})).await?.0;
    let found = snap["tasks"]
        .as_array()
        .and_then(|ts| ts.iter().find(|t| t["id"] == task_id.to_string()))
        .cloned()
        .ok_or_else(not_found)?;
    Ok(Json(found))
}

fn normalize_external_task_body(body: &mut V, a: &Auth, key: Uuid) -> Result<()> {
    if !body.is_object() {
        return Err(invalid());
    }
    let obj = body.as_object_mut().unwrap();
    if let Some(pid) = obj.remove("projectId") {
        obj.insert("project".into(), pid);
    }
    if let Some(par) = obj.remove("parentId") {
        obj.insert("parent".into(), par);
    }
    if obj.get("project").is_none_or(V::is_null) {
        if let Some(first) = a.scopes.first() {
            obj.insert("project".into(), json!(first));
        }
    }
    if let Some(d) = obj.remove("dueDate") {
        obj.insert("day".into(), d);
    }
    if let Some(t) = obj.remove("dueTime") {
        obj.insert("time".into(), t);
    }
    if let Some(p) = obj.get("repeat").cloned() {
        obj.insert(
            "daily".into(),
            json!(p.as_str().is_some_and(|s| !s.is_empty())),
        );
    }
    if obj.get("recurrence").is_some_and(V::is_object) {
        obj.insert("daily".into(), json!(true));
    }
    // Auto-fill missing subtask UUIDs and done flags for convenient n8n/MCP payloads.
    if let Some(subs) = obj.get_mut("subtasks").and_then(V::as_array_mut) {
        for sub in subs {
            if let Some(so) = sub.as_object_mut() {
                if !so.contains_key("id") {
                    so.insert("id".into(), json!(Uuid::new_v4()));
                }
                if !so.contains_key("done") {
                    so.insert("done".into(), json!(false));
                }
            }
        }
    }
    // Normalize external image entries like {"type":"external","url":"https://..."} -> {"url":"https://..."}.
    if let Some(imgs) = obj.get_mut("images").and_then(V::as_array_mut) {
        for img in imgs {
            if let Some(io) = img.as_object_mut() {
                if io.get("type").and_then(V::as_str) == Some("external") {
                    io.remove("type");
                }
            }
        }
    }
    obj.insert("id".into(), json!(key));
    Ok(())
}

async fn add(app: &App, a: &Auth, mut body: V, key: Uuid) -> Reply {
    if !a.can("tasks:create") {
        return Err(denied());
    }
    normalize_external_task_body(&mut body, a, key)?;
    if body["project"].is_null() {
        // Inherit parent's project automatically when creating a subtask without explicit project.
        if let Some(par_str) = body["parent"].as_str().filter(|s| !s.is_empty()) {
            if let Ok(par_id) = Uuid::parse_str(par_str) {
                let pproj: Option<Uuid> = query_scalar("SELECT project FROM tasks WHERE id=$1")
                    .bind(par_id)
                    .fetch_optional(&app.pool)
                    .await?;
                if let Some(pp) = pproj {
                    body["project"] = json!(pp);
                }
            }
        }
    }
    if body["project"].is_null() {
        // Fall back to user's bound inbox or date project when token has allProjects=true.
        let mut tx = app.pool.begin().await?;
        let prefs = tasks::fetch_preferences(&mut tx, a.uid).await?;
        tx.commit().await?;
        let target = if body["day"].as_str().is_some_and(|d| !d.is_empty()) {
            prefs["dateProject"].clone()
        } else {
            prefs["inboxProject"].clone()
        };
        body["project"] = target;
    }
    let r = tasks::run(
        app,
        a,
        &json!({"changes": [{"mutation": key, "body": body}]}),
    )
    .await?;
    Ok(Json(
        r.0["tasks"]
            .as_array()
            .and_then(|ts| ts.iter().find(|t| t["id"] == key.to_string()))
            .cloned()
            .ok_or_else(denied)?,
    ))
}

pub async fn create(State(app): State<App>, h: HeaderMap, Json(body): Json<V>) -> Reply {
    let a = api_or_native(&app, &h).await?;
    let key = h
        .get("idempotency-key")
        .map(|x| Uuid::parse_str(x.to_str().unwrap_or("")).map_err(|_| invalid()))
        .transpose()?
        .unwrap_or_else(Uuid::new_v4);
    add(&app, &a, body, key).await
}

async fn update_inner(app: &App, a: &Auth, task: Uuid, patch: &V, delete_only: bool) -> Reply {
    if delete_only {
        if !a.can("tasks:delete") {
            return Err(denied());
        }
    } else if !a.can("tasks:update") {
        return Err(denied());
    }
    let current = tasks::run(app, a, &json!({"changes": []})).await?.0;
    let base = current["tasks"]
        .as_array()
        .and_then(|ts| ts.iter().find(|t| t["id"] == task.to_string()))
        .ok_or_else(denied)?;
    if let Some(rev) = patch.get("rev").and_then(V::as_i64) {
        if base["rev"] != rev {
            return Err(conflict("conflict"));
        }
    }
    let mut edit = base.clone();
    for k in [
        "project",
        "parent",
        "title",
        "day",
        "time",
        "zone",
        "description",
        "priority",
        "color",
        "url",
        "fileUrl",
        "images",
        "done",
        "deleted",
        "tags",
        "daily",
        "offset",
        "reminders",
        "repeat",
        "recurrence",
        "sortOrder",
        "subtasks",
        "comments",
    ] {
        if let Some(value) = patch.get(k) {
            edit[k] = value.clone()
        }
    }
    if let Some(pid) = patch.get("projectId") {
        edit["project"] = pid.clone();
    }
    if let Some(par) = patch.get("parentId") {
        edit["parent"] = par.clone();
    }
    if let Some(d) = patch.get("dueDate") {
        edit["day"] = d.clone();
    }
    if let Some(t) = patch.get("dueTime") {
        edit["time"] = t.clone();
    }
    if let Some(p) = patch.get("repeat") {
        edit["daily"] = json!(p.as_str().is_some_and(|s| !s.is_empty()));
    }
    if patch.get("recurrence").is_some_and(V::is_object) {
        edit["daily"] = json!(true);
    }
    let changed = tasks::run(
        app,
        a,
        &json!({"changes": [{"mutation": Uuid::new_v4(), "base": base, "body": edit}]}),
    )
    .await?
    .0;
    Ok(Json(
        changed["tasks"]
            .as_array()
            .and_then(|ts| ts.iter().find(|t| t["id"] == task.to_string()))
            .cloned()
            .ok_or_else(denied)?,
    ))
}

pub async fn patch(
    State(app): State<App>,
    Path(task): Path<Uuid>,
    h: HeaderMap,
    Json(body): Json<V>,
) -> Reply {
    let a = api_or_native(&app, &h).await?;
    update_inner(&app, &a, task, &body, false).await
}

pub async fn delete_task(State(app): State<App>, Path(task): Path<Uuid>, h: HeaderMap) -> Reply {
    let a = api_or_native(&app, &h).await?;
    update_inner(&app, &a, task, &json!({"deleted": true}), true).await
}

pub async fn restore_task(State(app): State<App>, Path(task): Path<Uuid>, h: HeaderMap) -> Reply {
    let a = api_or_native(&app, &h).await?;
    update_inner(&app, &a, task, &json!({"deleted": false}), false).await
}

pub async fn complete_task(State(app): State<App>, Path(task): Path<Uuid>, h: HeaderMap) -> Reply {
    let a = api_or_native(&app, &h).await?;
    update_inner(&app, &a, task, &json!({"done": true}), false).await
}

pub async fn undo_task(State(app): State<App>, Path(task): Path<Uuid>, h: HeaderMap) -> Reply {
    let a = api_or_native(&app, &h).await?;
    tasks::undo_task(&app, &a, task).await
}

pub async fn add_comment(
    State(app): State<App>,
    Path(task): Path<Uuid>,
    h: HeaderMap,
    Json(v): Json<V>,
) -> Reply {
    let a = api_or_native(&app, &h).await?;
    if !a.can("comments:write") && !a.can("tasks:update") {
        return Err(denied());
    }
    let text = v["text"].as_str().ok_or_else(invalid)?.trim();
    if text.is_empty() || text.len() > 4096 {
        return Err(invalid());
    }
    let current = tasks::run(&app, &a, &json!({"changes": []})).await?.0;
    let base = current["tasks"]
        .as_array()
        .and_then(|ts| ts.iter().find(|t| t["id"] == task.to_string()))
        .ok_or_else(not_found)?;
    let mut comments = base["comments"].as_array().cloned().unwrap_or_default();
    comments.push(json!({"id": Uuid::new_v4(), "text": text}));
    let mut edit = base.clone();
    edit["comments"] = json!(comments);
    let changed = tasks::run(
        &app,
        &a,
        &json!({"changes": [{"mutation": Uuid::new_v4(), "base": base, "body": edit}]}),
    )
    .await?
    .0;
    Ok(Json(
        changed["tasks"]
            .as_array()
            .and_then(|ts| ts.iter().find(|t| t["id"] == task.to_string()))
            .cloned()
            .ok_or_else(denied)?,
    ))
}

pub async fn list_tags(State(app): State<App>, h: HeaderMap) -> Reply {
    let a = api_or_native(&app, &h).await?;
    if !a.can("tasks:read") {
        return Err(denied());
    }
    let snap = tasks::run(&app, &a, &json!({"changes": []})).await?.0;
    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for t in snap["tasks"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        if t["deleted"] == true {
            continue;
        }
        for tag in tasks::extract_tags(t) {
            *counts.entry(tag).or_default() += 1;
        }
    }
    let tags: Vec<V> = counts
        .into_iter()
        .map(|(name, count)| json!({"name": name, "count": count}))
        .collect();
    Ok(Json(json!({"tags": tags})))
}

pub async fn openapi() -> Json<V> {
    Json(json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Hina Planner API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Self-hosted offline-first personal and shared task planner API for native clients, n8n, and MCP."
        },
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer"}
            }
        },
        "security": [{"bearerAuth": []}],
        "paths": {
            "/api/v1/info": {"get": {"summary": "Server identity and version", "security": []}},
            "/api/v1/identity/verify": {"post": {"summary": "Verify server identity before sending tokens to a new domain", "security": []}},
            "/api/v1/login": {"post": {"summary": "Authenticate or register via invitation with TOTP/recovery code", "security": []}},
            "/api/v1/refresh": {"post": {"summary": "Rotate native refresh token", "security": []}},
            "/api/v1/logout": {"post": {"summary": "Revoke current native session family"}},
            "/api/v1/sessions": {"get": {"summary": "List active device sessions and recovery code count"}},
            "/api/v1/sessions/{id}": {"delete": {"summary": "Revoke a specific device session"}},
            "/api/v1/sync": {"post": {"summary": "Delta or full synchronization batch"}},
            "/api/v1/watch": {"post": {"summary": "Long-poll change notification"}},
            "/api/v1/projects": {"get": {"summary": "List accessible projects (?archived=true|false)"}, "post": {"summary": "Create project or manage sharing"}},
            "/api/v1/projects/{id}": {"patch": {"summary": "Update project metadata"}, "delete": {"summary": "Soft-delete project into trash"}},
            "/api/v1/projects/{id}/restore": {"post": {"summary": "Restore soft-deleted project and its tasks from trash"}},
            "/api/v1/projects/{id}/member": {"patch": {"summary": "Update per-project member color and notification toggles"}},
            "/api/v1/tasks": {"get": {"summary": "List or filter tasks (?project=&tag=&q=&view=&limit=&offset=)"}, "post": {"summary": "Create task (supports Idempotency-Key)"}},
            "/api/v1/tasks/{id}": {"get": {"summary": "Get task by ID"}, "patch": {"summary": "Update task"}, "delete": {"summary": "Move task to trash"}},
            "/api/v1/tasks/{id}/complete": {"post": {"summary": "Mark task completed and advance recurrence"}},
            "/api/v1/tasks/{id}/undo": {"post": {"summary": "Undo completion (reverts untouched recurring successor)"}},
            "/api/v1/tasks/{id}/restore": {"post": {"summary": "Restore task from trash"}},
            "/api/v1/trash/purge": {"post": {"summary": "Permanently purge caller's trashed tasks and projects"}},
            "/api/v1/trash/{id}": {"delete": {"summary": "Permanently delete a trashed task and its descendants"}},
            "/api/v1/tasks/{id}/comments": {"post": {"summary": "Append immutable comment to task"}},
            "/api/v1/tags": {"get": {"summary": "List all tags with active task counts"}},
            "/api/v1/preferences": {"get": {"summary": "Get synced user preferences"}, "patch": {"summary": "Update synced user preferences"}},
            "/api/v1/uploads/{project}": {"post": {"summary": "Upload image attachment (returns uploadId and generates thumbnail)"}},
            "/api/v1/images/{id}": {"get": {"summary": "Download authorized image attachment (?thumb=1 for thumbnail)"}},
            "/api/v1/grants": {"get": {"summary": "List integration tokens"}, "post": {"summary": "Create scoped API/MCP token (supports neverExpires: true) or revoke all"}},
            "/api/v1/grants/{id}": {"delete": {"summary": "Revoke specific integration token"}},
            "/api/v1/webhooks": {"get": {"summary": "List outgoing webhooks"}, "post": {"summary": "Register HMAC-SHA256 signed webhook"}},
            "/api/v1/webhooks/{id}": {"delete": {"summary": "Delete webhook"}},
            "/mcp": {"post": {"summary": "Streamable HTTP MCP JSON-RPC 2.0 endpoint"}}
        }
    }))
}

pub async fn mcp(
    State(app): State<App>,
    h: HeaderMap,
    Json(v): Json<V>,
) -> Result<axum::response::Response> {
    if h.contains_key("origin") {
        return Err(denied());
    }
    let a = auth(&app, &h, "mcp").await?;
    let rid = &v["id"];
    if rid.is_null() {
        return Ok(StatusCode::ACCEPTED.into_response());
    }
    let result = match v["method"].as_str().unwrap_or("") {
        "initialize" => json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "hina", "version": env!("CARGO_PKG_VERSION")}
        }),
        "ping" => json!({}),
        "tools/list" => {
            let mut tools = Vec::new();
            if a.can("tasks:read") {
                tools.push(json!({"name":"list_tasks","description":"List tasks in authorized projects with optional project, tag, or view filter","inputSchema":{"type":"object","properties":{"project":{"type":"string","format":"uuid"},"tag":{"type":"string"},"view":{"enum":["inbox","today","tomorrow","next","recurring","completed","trash"]},"limit":{"type":"integer","minimum":1,"maximum":200}},"additionalProperties":false}}));
                tools.push(json!({"name":"search_tasks","description":"Search authorized tasks by text query, tag, or project","inputSchema":{"type":"object","properties":{"q":{"type":"string"},"tag":{"type":"string"},"project":{"type":"string","format":"uuid"},"limit":{"type":"integer","minimum":1,"maximum":100}},"required":["q"],"additionalProperties":false}}));
                tools.push(json!({"name":"get_task","description":"Get full details of a single authorized task","inputSchema":{"type":"object","properties":{"id":{"type":"string","format":"uuid"}},"required":["id"],"additionalProperties":false}}));
                tools.push(json!({"name":"list_tags","description":"List all tags and counts across authorized tasks","inputSchema":{"type":"object","properties":{},"additionalProperties":false}}));
            }
            if a.can("projects:read") {
                tools.push(json!({"name":"list_projects","description":"List authorized projects and subprojects","inputSchema":{"type":"object","properties":{},"additionalProperties":false}}));
            }
            if a.can("projects:write") {
                tools.push(json!({"name":"create_project","description":"Create a project or subproject","inputSchema":{"type":"object","properties":{"name":{"type":"string"},"icon":{"type":"string"},"color":{"type":"string"},"parent":{"type":"string","format":"uuid"},"description":{"type":"string"}},"required":["name"],"additionalProperties":false}}));
                tools.push(json!({"name":"update_project","description":"Update project name, icon, color, or settings","inputSchema":{"type":"object","properties":{"id":{"type":"string","format":"uuid"},"name":{"type":"string"},"icon":{"type":"string"},"color":{"type":"string"},"description":{"type":"string"},"showCompleted":{"type":"boolean"}},"required":["id"],"additionalProperties":false}}));
            }
            let task_fields = json!({
                "parent":{"type":["string","null"],"format":"uuid"},"parentId":{"type":["string","null"],"format":"uuid"},
                "title":{"type":"string"},"day":{"type":"string"},"dueDate":{"type":"string"},
                "time":{"type":"string"},"zone":{"type":"string"},"priority":{"type":"integer","minimum":1,"maximum":4},
                "description":{"type":"string"},"tags":{"oneOf":[{"type":"string"},{"type":"array","items":{"type":"string"}}]},
                "url":{"type":"string"},"fileUrl":{"type":"string"},"color":{"type":"string"},
                "offset":{"type":"string"},"reminders":{"type":"array","items":{"type":"integer"}},
                "daily":{"type":"boolean"},"repeat":{"enum":["","daily","weekly","monthly","yearly"]},
                "recurrence":{"type":"object"},"sortOrder":{"type":"string"},
                "images":{"type":"array","maxItems":100,"items":{"type":"object","properties":{"url":{"type":"string"},"uploadId":{"type":"string"}}}},
                "comments":{"type":"array","maxItems":100,"items":{"type":"object","required":["id","text"],"properties":{"id":{"type":"string","format":"uuid"},"text":{"type":"string"}}}},
                "subtasks":{"type":"array","maxItems":100,"items":{"type":"object","required":["title"],"properties":{"id":{"type":"string","format":"uuid"},"parent":{"type":"string","format":"uuid"},"title":{"type":"string"},"done":{"type":"boolean"}}}},
                "done":{"type":"boolean"}
            });
            if a.can("tasks:create") {
                let mut f = task_fields.clone();
                f["project"] = json!({"type":"string","format":"uuid"});
                f["projectId"] = json!({"type":"string","format":"uuid"});
                tools.push(json!({"name":"create_task","description":"Create one task in an authorized project","inputSchema":{"type":"object","properties":f,"required":["title"],"additionalProperties":false}}));
            }
            if a.can("tasks:update") {
                let mut f = task_fields;
                f["id"] = json!({"type":"string","format":"uuid"});
                f["rev"] = json!({"type":"integer"});
                tools.push(json!({"name":"update_task","description":"Update one task in an authorized project","inputSchema":{"type":"object","properties":f,"required":["id","rev"],"additionalProperties":false}}));
                tools.push(json!({"name":"complete_task","description":"Mark a task completed (advances recurring tasks)","inputSchema":{"type":"object","properties":{"id":{"type":"string","format":"uuid"}},"required":["id"],"additionalProperties":false}}));
                tools.push(json!({"name":"restore_task","description":"Restore a soft-deleted task from trash","inputSchema":{"type":"object","properties":{"id":{"type":"string","format":"uuid"}},"required":["id"],"additionalProperties":false}}));
                tools.push(json!({"name":"move_task","description":"Move a task to another authorized project","inputSchema":{"type":"object","properties":{"id":{"type":"string","format":"uuid"},"project":{"type":"string","format":"uuid"}},"required":["id","project"],"additionalProperties":false}}));
                tools.push(json!({"name":"create_subtask","description":"Create a full-fledged child task under an existing task","inputSchema":{"type":"object","properties":{"taskId":{"type":"string","format":"uuid"},"parent":{"type":"string","format":"uuid"},"title":{"type":"string"},"day":{"type":"string"},"dueDate":{"type":"string"},"time":{"type":"string"},"priority":{"type":"integer","minimum":1,"maximum":4},"description":{"type":"string"},"tags":{"oneOf":[{"type":"string"},{"type":"array","items":{"type":"string"}}]},"url":{"type":"string"},"fileUrl":{"type":"string"},"color":{"type":"string"},"offset":{"type":"string"},"reminders":{"type":"array","items":{"type":"integer"}},"daily":{"type":"boolean"},"repeat":{"enum":["","daily","weekly","monthly","yearly"]},"recurrence":{"type":"object"},"sortOrder":{"type":"string"},"done":{"type":"boolean"}},"required":["taskId","title"],"additionalProperties":false}}));
                tools.push(json!({"name":"add_attachment","description":"Attach an HTTPS image URL to a task (never reads server files)","inputSchema":{"type":"object","properties":{"taskId":{"type":"string","format":"uuid"},"url":{"type":"string"}},"required":["taskId","url"],"additionalProperties":false}}));
            }
            if a.can("tasks:delete") {
                tools.push(json!({"name":"delete_task","description":"Move one task to trash (soft-delete only; mass delete prohibited)","inputSchema":{"type":"object","properties":{"id":{"type":"string","format":"uuid"}},"required":["id"],"additionalProperties":false}}));
            }
            if a.can("comments:write") || a.can("tasks:update") {
                tools.push(json!({"name":"add_comment","description":"Append an immutable comment to an authorized task","inputSchema":{"type":"object","properties":{"taskId":{"type":"string","format":"uuid"},"text":{"type":"string"}},"required":["taskId","text"],"additionalProperties":false}}));
            }
            json!({"tools": tools})
        }
        "tools/call" => {
            let tool_name = v["params"]["name"].as_str().unwrap_or("");
            let args = &v["params"]["arguments"];
            let out = match tool_name {
                "list_projects" if a.can("projects:read") => {
                    let mut tx = app.pool.begin().await?;
                    let projects = tasks::fetch_projects(&mut tx, &a).await?;
                    tx.commit().await?;
                    json!({"projects": projects})
                }
                "create_project" if a.can("projects:write") => {
                    tasks::create_or_share_project(&app, &a, args).await?.0
                }
                "update_project" if a.can("projects:write") => {
                    tasks::update_project_inner(&app, &a, id(&args["id"])?, args)
                        .await?
                        .0
                }
                "list_tasks" if a.can("tasks:read") => {
                    let q = TaskQuery {
                        project: args["project"]
                            .as_str()
                            .and_then(|s| Uuid::parse_str(s).ok()),
                        tag: args["tag"].as_str().map(str::to_owned),
                        q: None,
                        view: args["view"].as_str().map(str::to_owned),
                        limit: args["limit"].as_u64().map(|n| n as usize),
                        offset: None,
                    };
                    let mut snap = tasks::run(&app, &a, &json!({"changes": []})).await?.0;
                    if q.project.is_some()
                        || q.tag.is_some()
                        || q.view.is_some()
                        || q.limit.is_some()
                    {
                        snap["tasks"] = json!(filter_tasks_snapshot(&snap, &q));
                    }
                    snap
                }
                "search_tasks" if a.can("tasks:read") => {
                    let q = TaskQuery {
                        project: args["project"]
                            .as_str()
                            .and_then(|s| Uuid::parse_str(s).ok()),
                        tag: args["tag"].as_str().map(str::to_owned),
                        q: args["q"].as_str().map(str::to_owned),
                        view: None,
                        limit: args["limit"].as_u64().map(|n| n as usize),
                        offset: None,
                    };
                    let snap = tasks::run(&app, &a, &json!({"changes": []})).await?.0;
                    json!({"tasks": filter_tasks_snapshot(&snap, &q)})
                }
                "get_task" if a.can("tasks:read") => {
                    let tid = id(&args["id"])?;
                    let snap = tasks::run(&app, &a, &json!({"changes": []})).await?.0;
                    snap["tasks"]
                        .as_array()
                        .and_then(|ts| ts.iter().find(|t| t["id"] == tid.to_string()))
                        .cloned()
                        .ok_or_else(not_found)?
                }
                "list_tags" if a.can("tasks:read") => {
                    let snap = tasks::run(&app, &a, &json!({"changes": []})).await?.0;
                    let mut counts: std::collections::BTreeMap<String, usize> =
                        std::collections::BTreeMap::new();
                    for t in snap["tasks"]
                        .as_array()
                        .map(Vec::as_slice)
                        .unwrap_or_default()
                    {
                        if t["deleted"] == true {
                            continue;
                        }
                        for tag in tasks::extract_tags(t) {
                            *counts.entry(tag).or_default() += 1;
                        }
                    }
                    let tags: Vec<V> = counts
                        .into_iter()
                        .map(|(name, count)| json!({"name": name, "count": count}))
                        .collect();
                    json!({"tags": tags})
                }
                "create_task" if a.can("tasks:create") => {
                    add(&app, &a, args.clone(), Uuid::new_v4()).await?.0
                }
                "update_task" if a.can("tasks:update") => {
                    update_inner(&app, &a, id(&args["id"])?, args, false)
                        .await?
                        .0
                }
                "complete_task" if a.can("tasks:update") => {
                    update_inner(&app, &a, id(&args["id"])?, &json!({"done": true}), false)
                        .await?
                        .0
                }
                "delete_task" if a.can("tasks:delete") => {
                    update_inner(&app, &a, id(&args["id"])?, &json!({"deleted": true}), true)
                        .await?
                        .0
                }
                "restore_task" if a.can("tasks:update") => {
                    update_inner(
                        &app,
                        &a,
                        id(&args["id"])?,
                        &json!({"deleted": false}),
                        false,
                    )
                    .await?
                    .0
                }
                "move_task" if a.can("tasks:update") => {
                    let target = id(&args["project"])?;
                    update_inner(
                        &app,
                        &a,
                        id(&args["id"])?,
                        &json!({"project": target}),
                        false,
                    )
                    .await?
                    .0
                }
                "create_subtask" if a.can("tasks:create") => {
                    let root_tid = id(&args["taskId"])?;
                    let parent_tid = if args["parent"].is_string() {
                        id(&args["parent"])?
                    } else {
                        root_tid
                    };
                    let mut child_body = args.clone();
                    if let Some(obj) = child_body.as_object_mut() {
                        obj.remove("taskId");
                        obj.insert("parent".into(), json!(parent_tid));
                    }
                    let title = child_body["title"].as_str().ok_or_else(invalid)?.trim();
                    if title.is_empty() || title.len() > 2000 {
                        return Err(invalid());
                    }
                    let current = tasks::run(&app, &a, &json!({"changes": []})).await?.0;
                    let parent_row = current["tasks"]
                        .as_array()
                        .and_then(|ts| ts.iter().find(|t| t["id"] == parent_tid.to_string()))
                        .ok_or_else(not_found)?;
                    child_body["project"] = parent_row["project"].clone();
                    let key = Uuid::new_v4();
                    normalize_external_task_body(&mut child_body, &a, key)?;
                    let r = tasks::run(
                        &app,
                        &a,
                        &json!({"changes": [{"mutation": key, "body": child_body}]}),
                    )
                    .await?;
                    r.0["tasks"]
                        .as_array()
                        .and_then(|ts| ts.iter().find(|t| t["id"] == key.to_string()))
                        .cloned()
                        .ok_or_else(denied)?
                }
                "add_comment" if a.can("comments:write") || a.can("tasks:update") => {
                    let tid = id(&args["taskId"])?;
                    let text = args["text"].as_str().ok_or_else(invalid)?.trim();
                    if text.is_empty() || text.len() > 4096 {
                        return Err(invalid());
                    }
                    let current = tasks::run(&app, &a, &json!({"changes": []})).await?.0;
                    let base = current["tasks"]
                        .as_array()
                        .and_then(|ts| ts.iter().find(|t| t["id"] == tid.to_string()))
                        .ok_or_else(not_found)?;
                    let mut comments = base["comments"].as_array().cloned().unwrap_or_default();
                    comments.push(json!({"id": Uuid::new_v4(), "text": text}));
                    let mut edit = base.clone();
                    edit["comments"] = json!(comments);
                    let changed = tasks::run(
                        &app,
                        &a,
                        &json!({"changes": [{"mutation": Uuid::new_v4(), "base": base, "body": edit}]}),
                    )
                    .await?
                    .0;
                    changed["tasks"]
                        .as_array()
                        .and_then(|ts| ts.iter().find(|t| t["id"] == tid.to_string()))
                        .cloned()
                        .ok_or_else(denied)?
                }
                "add_attachment" if a.can("tasks:update") => {
                    let tid = id(&args["taskId"])?;
                    let raw_url = args["url"].as_str().ok_or_else(invalid)?.trim();
                    let parsed = url::Url::parse(raw_url).map_err(|_| ssrf_blocked())?;
                    if parsed.scheme() != "https"
                        || !parsed.username().is_empty()
                        || parsed.password().is_some()
                    {
                        return Err(ssrf_blocked());
                    }
                    if let Some(host) = parsed.host_str() {
                        let clean_host = host
                            .trim_start_matches('[')
                            .trim_end_matches(']')
                            .trim_end_matches('.');
                        if clean_host.eq_ignore_ascii_case("localhost")
                            || clean_host.ends_with(".local")
                            || clean_host.ends_with(".internal")
                        {
                            return Err(ssrf_blocked());
                        }
                        if let Ok(ip) = clean_host.parse::<std::net::IpAddr>() {
                            if webhooks::is_private_ip(ip) {
                                return Err(ssrf_blocked());
                            }
                        }
                    }
                    let current = tasks::run(&app, &a, &json!({"changes": []})).await?.0;
                    let base = current["tasks"]
                        .as_array()
                        .and_then(|ts| ts.iter().find(|t| t["id"] == tid.to_string()))
                        .ok_or_else(not_found)?;
                    let mut imgs = base["images"].as_array().cloned().unwrap_or_default();
                    imgs.push(json!({"url": raw_url}));
                    update_inner(&app, &a, tid, &json!({"images": imgs}), false)
                        .await?
                        .0
                }
                _ => return Err(denied()),
            };
            // Audit every MCP tool call without logging task content.
            let mut tx = app.pool.begin().await?;
            security::audit(&mut tx, a.uid, &format!("mcp:{tool_name}"), a.family).await?;
            tx.commit().await?;
            json!({"content": [{"type": "text", "text": out.to_string()}]})
        }
        _ => {
            return Ok(Json(json!({
                "jsonrpc": "2.0",
                "id": rid,
                "error": {"code": -32601, "message": "Unknown method"}
            }))
            .into_response());
        }
    };
    Ok(Json(json!({"jsonrpc": "2.0", "id": rid, "result": result})).into_response())
}
