use super::*;
use axum::extract::Path;

pub const ACCESS: &str = "SELECT p.id FROM projects p WHERE p.deleted_at IS NULL AND (p.owner_id=$1 OR EXISTS(SELECT 1 FROM members m WHERE m.actor=$1 AND m.project=p.root))";

pub fn valid_color(s: &str) -> bool {
    s.is_empty()
        || (s.len() == 7 && s.starts_with('#') && s[1..].bytes().all(|b| b.is_ascii_hexdigit()))
}

pub fn extract_tags(body: &V) -> Vec<String> {
    if let Some(arr) = body["tags"].as_array() {
        let mut out: Vec<String> = arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty() && s.len() <= 64)
            .collect();
        out.sort();
        out.dedup();
        out
    } else if let Some(s) = body["tags"].as_str() {
        let mut out: Vec<String> = s
            .split([',', ';'])
            .map(|t| t.trim().trim_start_matches('#').to_owned())
            .filter(|t| !t.is_empty() && t.len() <= 64)
            .collect();
        out.sort();
        out.dedup();
        out
    } else {
        Vec::new()
    }
}

pub async fn fetch_projects(tx: &mut security::Tx<'_>, a: &Auth) -> Result<Vec<V>> {
    let rows: Vec<V> = query_scalar(sqlx_core::sql_str::AssertSqlSafe(format!(
        "SELECT jsonb_build_object( \
           'id',p.id,'name',p.name,'icon',p.icon,'color',p.color,'description',p.description, \
           'parent',p.parent,'root',p.root,'owner',p.owner_id,'sortOrder',p.sort_order, \
           'showCompleted',p.show_completed,'archived',p.archived, \
           'shared',EXISTS(SELECT 1 FROM members m WHERE m.project=p.root), \
           'members',COALESCE((SELECT jsonb_agg(jsonb_build_object( \
             'id',acc.id,'login',acc.login,'role',m2.role,'color',CASE WHEN m2.color<>'' THEN m2.color ELSE acc.color END, \
             'notifyCreate',m2.notify_create,'notifyEdit',m2.notify_edit,'notifyDelete',m2.notify_delete, \
             'notifyComplete',m2.notify_complete,'notifyComment',m2.notify_comment,'notifyInvite',m2.notify_invite \
           ) ORDER BY acc.login) FROM members m2 JOIN accounts acc ON acc.id=m2.actor WHERE m2.project=p.root),'[]'::jsonb) \
         ) FROM projects p WHERE p.id IN ({ACCESS}) ORDER BY p.sort_order, p.name, p.id"
    )))
    .bind(a.uid)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .filter(|p| {
            p["root"]
                .as_str()
                .and_then(|s| Uuid::parse_str(s).ok())
                .is_some_and(|root| a.allows_root(root))
        })
        .collect())
}

pub async fn fetch_preferences(tx: &mut security::Tx<'_>, uid: Uuid) -> Result<V> {
    let row = query(
        "WITH writable AS (SELECT id FROM projects p WHERE deleted_at IS NULL AND (owner_id=$1 OR EXISTS(SELECT 1 FROM members m WHERE m.actor=$1 AND m.project=p.root AND m.role<>'viewer'))) SELECT CASE WHEN inbox_project IN (SELECT id FROM writable) THEN inbox_project ELSE (SELECT id FROM projects WHERE owner_id=$1 AND name='inbox' AND deleted_at IS NULL LIMIT 1) END inbox_project,
         CASE WHEN date_project IN (SELECT id FROM writable) THEN date_project ELSE (SELECT id FROM projects WHERE owner_id=$1 AND name='date' AND deleted_at IS NULL LIMIT 1) END date_project,
         default_reminder_time, sort_mode, extra, rev FROM user_preferences WHERE actor=$1",
    )
    .bind(uid)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(r) = row {
        let user_color: String = query_scalar("SELECT color FROM accounts WHERE id=$1")
            .bind(uid)
            .fetch_optional(&mut **tx)
            .await?
            .unwrap_or_default();
        Ok(json!({
            "inboxProject": r.get::<Option<Uuid>, _>("inbox_project"),
            "dateProject": r.get::<Option<Uuid>, _>("date_project"),
            "defaultReminderTime": r.get::<String, _>("default_reminder_time"),
            "sortMode": r.get::<String, _>("sort_mode"),
            "userColor": user_color,
            "extra": r.get::<V, _>("extra"),
            "rev": r.get::<i64, _>("rev"),
        }))
    } else {
        let inbox: Option<Uuid> = query_scalar(
            "SELECT id FROM projects WHERE owner_id=$1 AND name='inbox' AND deleted_at IS NULL LIMIT 1",
        )
        .bind(uid)
        .fetch_optional(&mut **tx)
        .await?;
        let date: Option<Uuid> = query_scalar(
            "SELECT id FROM projects WHERE owner_id=$1 AND name='date' AND deleted_at IS NULL LIMIT 1",
        )
        .bind(uid)
        .fetch_optional(&mut **tx)
        .await?;
        let user_color: String = query_scalar("SELECT color FROM accounts WHERE id=$1")
            .bind(uid)
            .fetch_optional(&mut **tx)
            .await?
            .unwrap_or_default();
        Ok(json!({
            "inboxProject": inbox,
            "dateProject": date,
            "defaultReminderTime": "09:00",
            "sortMode": "manual",
            "userColor": user_color,
            "extra": {},
            "rev": 0
        }))
    }
}

pub async fn get_preferences(State(app): State<App>, h: HeaderMap) -> Reply {
    let a = project_actor(&app, &h).await?;
    if !a.can("projects:read") && !a.can("tasks:read") {
        return Err(denied());
    }
    let mut tx = app.pool.begin().await?;
    let prefs = fetch_preferences(&mut tx, a.uid).await?;
    tx.commit().await?;
    Ok(Json(prefs))
}

pub async fn patch_preferences(State(app): State<App>, h: HeaderMap, Json(v): Json<V>) -> Reply {
    let a = project_actor(&app, &h).await?;
    if !a.can("projects:write") {
        return Err(denied());
    }
    let mut tx = app.pool.begin().await?;
    query("SELECT id FROM accounts WHERE id=$1 FOR UPDATE")
        .bind(a.uid)
        .execute(&mut *tx)
        .await?;
    let current = fetch_preferences(&mut tx, a.uid).await?;
    if v.get("rev").is_some_and(|r| *r != current["rev"]) {
        return Err(conflict("preferences_changed"));
    }

    let check_bound = |val: &V| -> Result<Option<Uuid>> {
        if val.is_null() {
            return Ok(None);
        }
        Ok(Some(api::id(val)?))
    };

    let inbox_project = if v.get("inboxProject").is_some() {
        check_bound(&v["inboxProject"])?
    } else {
        current["inboxProject"]
            .as_str()
            .and_then(|s| Uuid::parse_str(s).ok())
    };
    let date_project = if v.get("dateProject").is_some() {
        check_bound(&v["dateProject"])?
    } else {
        current["dateProject"]
            .as_str()
            .and_then(|s| Uuid::parse_str(s).ok())
    };
    if inbox_project.is_some() && inbox_project == date_project {
        return Err(invalid());
    }
    for pid in [inbox_project, date_project].into_iter().flatten() {
        let ok: bool = query_scalar(
            "SELECT EXISTS(SELECT 1 FROM projects p WHERE p.id=$1 AND p.deleted_at IS NULL \
             AND (p.owner_id=$2 OR EXISTS(SELECT 1 FROM members m WHERE m.actor=$2 AND m.project=p.root AND m.role<>'viewer')))",
        )
        .bind(pid)
        .bind(a.uid)
        .fetch_one(&mut *tx)
        .await?;
        if !ok {
            return Err(denied());
        }
    }
    let default_reminder_time = v["defaultReminderTime"]
        .as_str()
        .unwrap_or_else(|| current["defaultReminderTime"].as_str().unwrap_or("09:00"))
        .to_owned();
    chrono::NaiveTime::parse_from_str(&default_reminder_time, "%H:%M").map_err(|_| invalid())?;
    let sort_mode = v["sortMode"]
        .as_str()
        .unwrap_or_else(|| current["sortMode"].as_str().unwrap_or("manual"))
        .to_owned();
    if !matches!(sort_mode.as_str(), "manual" | "date" | "priority" | "title") {
        return Err(invalid());
    }
    let extra = if let Some(obj) = v.get("extra") {
        if !obj.is_object() || obj.to_string().len() > 16384 {
            return Err(invalid());
        }
        obj.clone()
    } else {
        current["extra"].clone()
    };
    if let Some(color) = v["userColor"].as_str() {
        if !valid_color(color) {
            return Err(invalid());
        }
        query("UPDATE accounts SET color=$2 WHERE id=$1")
            .bind(a.uid)
            .bind(color)
            .execute(&mut *tx)
            .await?;
    }

    query(
        "INSERT INTO user_preferences(actor,inbox_project,date_project,default_reminder_time,sort_mode,extra,rev,updated_at) \
         VALUES($1,$2,$3,$4,$5,$6,1,now()) \
         ON CONFLICT(actor) DO UPDATE SET \
           inbox_project=EXCLUDED.inbox_project, \
           date_project=EXCLUDED.date_project, \
           default_reminder_time=EXCLUDED.default_reminder_time, \
           sort_mode=EXCLUDED.sort_mode, \
           extra=EXCLUDED.extra, \
           rev=user_preferences.rev+1, \
           updated_at=now()",
    )
    .bind(a.uid)
    .bind(inbox_project)
    .bind(date_project)
    .bind(&default_reminder_time)
    .bind(&sort_mode)
    .bind(&extra)
    .execute(&mut *tx)
    .await?;
    let updated = fetch_preferences(&mut tx, a.uid).await?;
    tx.commit().await?;
    Ok(Json(updated))
}

async fn project_actor(app: &App, h: &HeaderMap) -> Result<Auth> {
    match auth(app, h, "native").await {
        Ok(a) => Ok(a),
        Err(Error {
            status: StatusCode::FORBIDDEN,
            ..
        }) => auth(app, h, "api").await,
        Err(e) => Err(e),
    }
}

#[derive(Deserialize, Default)]
pub struct ProjectQuery {
    pub archived: Option<bool>,
}

pub async fn list_projects_api(
    State(app): State<App>,
    axum::extract::Query(q): axum::extract::Query<ProjectQuery>,
    h: HeaderMap,
) -> Reply {
    let a = project_actor(&app, &h).await?;
    if !a.can("projects:read") {
        return Err(denied());
    }
    let mut tx = app.pool.begin().await?;
    let mut projects = fetch_projects(&mut tx, &a).await?;
    tx.commit().await?;
    if let Some(want_archived) = q.archived {
        projects.retain(|p| p["archived"].as_bool().unwrap_or(false) == want_archived);
    }
    Ok(Json(json!({"projects": projects})))
}

// Reserve foreign keys before serializing event IDs. No other work follows the insertion.
async fn lock_event_references(
    tx: &mut security::Tx<'_>,
    actors: &[Uuid],
    projects: &[Uuid],
) -> Result<()> {
    query(
        "SELECT a.id FROM accounts a CROSS JOIN projects p
           WHERE a.id=ANY($1) AND p.id=ANY($2) ORDER BY a.id,p.id FOR KEY SHARE OF a,p",
    )
    .bind(actors)
    .bind(projects)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn create_or_share_project(app: &App, a: &Auth, v: &V) -> Reply {
    let mut tx = app.pool.begin().await?;
    if let Some(login) = v["share"].as_str() {
        if !a.can("projects:write") {
            return Err(denied());
        }
        let root = api::id(&v["project"])?;
        if !a.allows_root(root) {
            return Err(denied());
        }
        let allowed: bool = query_scalar(
            "SELECT EXISTS(SELECT 1 FROM projects WHERE owner_id=$1 AND id=$2 AND root=id AND deleted_at IS NULL AND name NOT IN ('inbox','date'))",
        )
        .bind(a.uid)
        .bind(root)
        .fetch_one(&mut *tx)
        .await?;
        if !allowed {
            return Err(denied());
        }
        let user: Uuid =
            query_scalar("SELECT id FROM accounts WHERE login=$1 AND NOT admin AND NOT disabled")
                .bind(login.trim().to_ascii_lowercase())
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(invalid)?;
        if user == a.uid {
            return Err(invalid());
        }
        // Change the root version so a concurrent private import must retry its snapshot.
        query("UPDATE projects SET updated_at=clock_timestamp() WHERE id=$1")
            .bind(root)
            .execute(&mut *tx)
            .await?;
        if v["remove"] == true {
            query("DELETE FROM members WHERE project=$1 AND actor=$2")
                .bind(root)
                .bind(user)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            let _ = app.updates.send(root);
            return Ok(Json(json!({"ok": true})));
        } else {
            let color = v["color"].as_str().unwrap_or("");
            if !valid_color(color) {
                return Err(invalid());
            }
            query(
                "INSERT INTO members(project,actor,role,color) VALUES($1,$2,'editor',$3) \
                 ON CONFLICT(project,actor) DO UPDATE SET color=CASE WHEN EXCLUDED.color<>'' THEN EXCLUDED.color ELSE members.color END",
            )
            .bind(root)
            .bind(user)
            .bind(color)
            .execute(&mut *tx)
            .await?;
            webhooks::enqueue(
                &mut tx,
                root,
                root,
                "project.shared",
                json!({"project": root, "member": login}),
            )
            .await?;
        }
        push::enqueue(&mut tx, &[root], a.family, Some("invite")).await?;
        lock_event_references(&mut tx, &[a.uid, user], &[root]).await?;
        query("INSERT INTO events(project,actor,recipient,action) VALUES($1,$2,$3,'invite')")
            .bind(root)
            .bind(a.uid)
            .bind(user)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        let _ = app.updates.send(root);
        return Ok(Json(json!({"ok": true})));
    }
    if !a.can("projects:write") {
        return Err(denied());
    }
    let id = if v["id"].is_string() {
        api::id(&v["id"])?
    } else {
        Uuid::new_v4()
    };
    let name = v["name"].as_str().ok_or_else(invalid)?.trim();
    if matches!(name, "" | "date" | "inbox") || name.len() > 256 {
        return Err(invalid());
    }
    let parent = if v["parent"].is_string() && !v["parent"].as_str().unwrap_or("").is_empty() {
        Some(api::id(&v["parent"])?)
    } else {
        None
    };
    let root = if let Some(p) = parent {
        query_scalar(
            "SELECT root FROM projects WHERE id=$1 AND deleted_at IS NULL AND name NOT IN ('inbox','date') \
             AND (owner_id=$2 OR EXISTS(SELECT 1 FROM members m WHERE m.actor=$2 AND m.project=root AND m.role<>'viewer'))",
        )
        .bind(p)
        .bind(a.uid)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(denied)?
    } else {
        id
    };
    if !a.allows_root(root) && parent.is_some() {
        return Err(denied());
    }
    let max_projects: i64 =
        query_scalar("SELECT value FROM server_settings WHERE key='max_projects_per_user'")
            .fetch_optional(&mut *tx)
            .await?
            .and_then(|v: V| v.as_i64())
            .filter(|&n| n > 0)
            .unwrap_or(2000);
    let count: i64 =
        query_scalar("SELECT count(*) FROM projects WHERE owner_id=$1 AND deleted_at IS NULL")
            .bind(a.uid)
            .fetch_one(&mut *tx)
            .await?;
    if count >= max_projects {
        return Err(payload_too_large("projects"));
    }
    let icon = v["icon"].as_str().unwrap_or("📂");
    if icon.len() > 128 {
        return Err(invalid());
    }
    let color = v["color"].as_str().unwrap_or("");
    if !valid_color(color) {
        return Err(invalid());
    }
    let description = v["description"].as_str().unwrap_or("");
    if description.len() > 4096 {
        return Err(invalid());
    }
    let sort_order = v["sortOrder"].as_str().unwrap_or("n");
    if sort_order.is_empty() || sort_order.len() > 64 {
        return Err(invalid());
    }
    let show_completed = v["showCompleted"].as_bool().unwrap_or(false);
    let owner_id: Uuid = if let Some(p) = parent {
        query_scalar("SELECT owner_id FROM projects WHERE id=$1")
            .bind(p)
            .fetch_one(&mut *tx)
            .await?
    } else {
        a.uid
    };
    query(
        "INSERT INTO projects(id,owner_id,name,icon,parent,root,color,description,sort_order,show_completed) \
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(owner_id)
    .bind(name)
    .bind(icon)
    .bind(parent)
    .bind(root)
    .bind(color)
    .bind(description)
    .bind(sort_order)
    .bind(show_completed)
    .execute(&mut *tx)
    .await?;
    let same: bool = query_scalar(
        "SELECT EXISTS(SELECT 1 FROM projects WHERE id=$1 AND name=$2 AND root=$3 AND parent IS NOT DISTINCT FROM $4)",
    )
    .bind(id)
    .bind(name)
    .bind(root)
    .bind(parent)
    .fetch_one(&mut *tx)
    .await?;
    if !same {
        return Err(denied());
    }
    webhooks::enqueue(
        &mut tx,
        id,
        root,
        "project.created",
        json!({"id": id, "name": name, "icon": icon, "parent": parent, "root": root}),
    )
    .await?;
    tx.commit().await?;
    let _ = app.updates.send(root);
    Ok(Json(json!({
        "id": id,
        "name": name,
        "icon": icon,
        "color": color,
        "parent": parent,
        "root": root,
        "sortOrder": sort_order,
        "showCompleted": show_completed
    })))
}

pub async fn project(State(app): State<App>, h: HeaderMap, Json(v): Json<V>) -> Reply {
    let a = project_actor(&app, &h).await?;
    create_or_share_project(&app, &a, &v).await
}

pub async fn update_project_inner(app: &App, a: &Auth, id: Uuid, v: &V) -> Reply {
    if !a.can("projects:write") {
        return Err(denied());
    }
    let mut tx = app.pool.begin().await?;
    let row = query(
        "SELECT owner_id,name,icon,color,description,sort_order,show_completed,archived,root \
         FROM projects WHERE id=$1 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(not_found)?;
    let owner: Uuid = row.get("owner_id");
    let root: Uuid = row.get("root");
    let cur_name: String = row.get("name");
    let is_editor_member: bool = query_scalar(
        "SELECT EXISTS(SELECT 1 FROM members WHERE project=$1 AND actor=$2 AND role<>'viewer')",
    )
    .bind(root)
    .bind(a.uid)
    .fetch_one(&mut *tx)
    .await?;
    if (owner != a.uid && !is_editor_member) || !a.allows_root(root) {
        return Err(denied());
    }
    let name = if let Some(n) = v["name"].as_str() {
        let trimmed = n.trim();
        if matches!(cur_name.as_str(), "inbox" | "date") && trimmed != cur_name {
            return Err(invalid());
        }
        if !matches!(cur_name.as_str(), "inbox" | "date")
            && (matches!(trimmed, "" | "inbox" | "date") || trimmed.len() > 256)
        {
            return Err(invalid());
        }
        trimmed.to_owned()
    } else {
        cur_name
    };
    let icon = v["icon"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| row.get("icon"));
    if icon.len() > 128 {
        return Err(invalid());
    }
    let color = v["color"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| row.get("color"));
    if !valid_color(&color) {
        return Err(invalid());
    }
    let description = v["description"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| row.get("description"));
    if description.len() > 4096 {
        return Err(invalid());
    }
    let sort_order = v["sortOrder"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| row.get("sort_order"));
    if sort_order.is_empty() || sort_order.len() > 64 {
        return Err(invalid());
    }
    let show_completed = v["showCompleted"]
        .as_bool()
        .unwrap_or_else(|| row.get("show_completed"));
    let archived = v["archived"]
        .as_bool()
        .unwrap_or_else(|| row.get("archived"));

    query(
        "UPDATE projects SET name=$2,icon=$3,color=$4,description=$5,sort_order=$6,show_completed=$7,archived=$8,updated_at=now() WHERE id=$1",
    )
    .bind(id)
    .bind(&name)
    .bind(&icon)
    .bind(&color)
    .bind(&description)
    .bind(&sort_order)
    .bind(show_completed)
    .bind(archived)
    .execute(&mut *tx)
    .await?;
    webhooks::enqueue(
        &mut tx,
        id,
        root,
        "project.updated",
        json!({"id": id, "name": name, "icon": icon, "color": color}),
    )
    .await?;
    tx.commit().await?;
    let _ = app.updates.send(root);
    Ok(Json(json!({
        "id": id,
        "name": name,
        "icon": icon,
        "color": color,
        "description": description,
        "sortOrder": sort_order,
        "showCompleted": show_completed,
        "archived": archived
    })))
}

pub async fn patch_project(
    State(app): State<App>,
    Path(id): Path<Uuid>,
    h: HeaderMap,
    Json(v): Json<V>,
) -> Reply {
    let a = project_actor(&app, &h).await?;
    update_project_inner(&app, &a, id, &v).await
}

pub async fn delete_project(State(app): State<App>, Path(id): Path<Uuid>, h: HeaderMap) -> Reply {
    let a = project_actor(&app, &h).await?;
    if !a.can("projects:write") {
        return Err(denied());
    }
    let mut tx = app.pool.begin().await?;
    query("SELECT id FROM accounts WHERE id=$1 FOR UPDATE")
        .bind(a.uid)
        .execute(&mut *tx)
        .await?;
    let row = query(
        "SELECT owner_id,name,root FROM projects WHERE id=$1 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(not_found)?;
    let owner: Uuid = row.get("owner_id");
    let name: String = row.get("name");
    let root: Uuid = row.get("root");
    if owner != a.uid || matches!(name.as_str(), "inbox" | "date") || !a.allows_root(root) {
        return Err(denied());
    }
    // Soft-delete project and all descendant subprojects and their tasks into trash.
    let sub_ids: Vec<Uuid> = query_scalar(
        "WITH RECURSIVE tree AS ( \
           SELECT id FROM projects WHERE id=$1 \
           UNION ALL \
           SELECT p.id FROM projects p JOIN tree t ON p.parent=t.id \
         ) SELECT id FROM tree",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    if query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM user_preferences WHERE actor=$1 AND (inbox_project=ANY($2) OR date_project=ANY($2)))").bind(a.uid).bind(&sub_ids).fetch_one(&mut *tx).await? {
        return Err(conflict("bound_project"));
    }
    query("UPDATE projects SET deleted_at=now(), updated_at=now() WHERE id=ANY($1) AND deleted_at IS NULL")
        .bind(&sub_ids)
        .execute(&mut *tx)
        .await?;
    let trashed_rows = query(
        "UPDATE tasks SET deleted_at=COALESCE(deleted_at,now()), \
         body=jsonb_set(jsonb_set(body,'{deleted}','true'::jsonb,true),'{deletedAt}',to_jsonb(now()::text),true), rev=rev+1, updated=now() \
         WHERE project=ANY($1) AND deleted_at IS NULL RETURNING project, id",
    )
    .bind(&sub_ids)
    .fetch_all(&mut *tx)
    .await?;
    let mut writes = delta::Writes::default();
    for r in trashed_rows {
        writes.record(r.get("project"), r.get("id"));
    }
    writes.commit(&mut tx).await?;
    tx.commit().await?;
    let _ = app.updates.send(root);
    Ok(Json(json!({"ok": true, "deleted": sub_ids.len()})))
}

pub async fn restore_project(State(app): State<App>, Path(id): Path<Uuid>, h: HeaderMap) -> Reply {
    let a = project_actor(&app, &h).await?;
    if !a.can("projects:write") {
        return Err(denied());
    }
    let mut tx = app.pool.begin().await?;
    let row = query(
        "SELECT owner_id,parent,root FROM projects WHERE id=$1 AND deleted_at IS NOT NULL FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(not_found)?;
    let owner: Uuid = row.get("owner_id");
    let parent: Option<Uuid> = row.get("parent");
    let root: Uuid = row.get("root");
    if owner != a.uid || !a.allows_root(root) {
        return Err(denied());
    }
    // Detach restored subproject (and rebase root across its subtree) if its parent is still trashed.
    let branch: Vec<Uuid> = query_scalar(
        "WITH RECURSIVE tree AS (
           SELECT id FROM projects WHERE id=$1
           UNION ALL
           SELECT p.id FROM projects p JOIN tree t ON p.parent=t.id
         ) SELECT p.id FROM projects p JOIN tree t ON t.id=p.id ORDER BY p.id FOR UPDATE OF p",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let mut active_root = id;
    if let Some(pid) = parent {
        let parent_root: Option<Uuid> =
            query_scalar("SELECT root FROM projects WHERE id=$1 AND deleted_at IS NULL FOR SHARE")
                .bind(pid)
                .fetch_optional(&mut *tx)
                .await?;
        if let Some(current) = parent_root {
            if !a.allows_root(current) {
                return Err(denied());
            }
            active_root = current;
        } else {
            query("UPDATE projects SET parent=NULL WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
    }

    // All descendants inherit the new root, including those still in a separate trash group.
    query("UPDATE projects SET root=$1 WHERE id=ANY($2) AND root<>$1")
        .bind(active_root)
        .bind(&branch)
        .execute(&mut *tx)
        .await?;
    let sub_ids: Vec<Uuid> = query_scalar(
        "SELECT id FROM projects WHERE id=ANY($1) AND deleted_at=(SELECT deleted_at FROM projects WHERE id=$2)",
    )
    .bind(&branch)
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;

    let restored_rows = query(
        "UPDATE tasks SET deleted_at=NULL, \
         body=jsonb_set(body,'{deleted}','false'::jsonb,true) - 'deletedAt', rev=rev+1, updated=now() \
         WHERE project=ANY($1) AND deleted_at=(SELECT deleted_at FROM projects WHERE id=$2) RETURNING project, id",
    )
    .bind(&sub_ids).bind(id)
    .fetch_all(&mut *tx).await?;
    query("UPDATE projects SET deleted_at=NULL, updated_at=now() WHERE id=ANY($1)")
        .bind(&sub_ids)
        .execute(&mut *tx)
        .await?;
    let mut writes = delta::Writes::default();
    for r in restored_rows {
        writes.record(r.get("project"), r.get("id"));
    }
    writes.commit(&mut tx).await?;
    tx.commit().await?;
    let _ = app.updates.send(active_root);
    Ok(Json(json!({"ok": true, "restored": sub_ids.len()})))
}

pub async fn update_member_settings(
    State(app): State<App>,
    Path(root): Path<Uuid>,
    h: HeaderMap,
    Json(v): Json<V>,
) -> Reply {
    let a = project_actor(&app, &h).await?;
    if !a.can("projects:write") || !a.allows_root(root) {
        return Err(denied());
    }
    let mut tx = app.pool.begin().await?;
    let target_actor = if let Some(uid_val) = v.get("actor") {
        let target = api::id(uid_val)?;
        let is_owner: bool =
            query_scalar("SELECT EXISTS(SELECT 1 FROM projects WHERE id=$1 AND owner_id=$2)")
                .bind(root)
                .bind(a.uid)
                .fetch_one(&mut *tx)
                .await?;
        if target != a.uid && !is_owner {
            return Err(denied());
        }
        target
    } else {
        a.uid
    };
    let row = query(
        "SELECT role,color,notify_create,notify_edit,notify_delete,notify_complete,notify_comment,notify_invite \
         FROM members WHERE project=$1 AND actor=$2 FOR UPDATE",
    )
    .bind(root)
    .bind(target_actor)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(not_found)?;
    let next_role = if let Some(r_val) = v.get("role") {
        let is_owner: bool =
            query_scalar("SELECT EXISTS(SELECT 1 FROM projects WHERE id=$1 AND owner_id=$2)")
                .bind(root)
                .bind(a.uid)
                .fetch_one(&mut *tx)
                .await?;
        if !is_owner {
            return Err(denied());
        }
        let r = r_val.as_str().ok_or_else(invalid)?;
        if !matches!(r, "editor" | "viewer") {
            return Err(invalid());
        }
        r.to_owned()
    } else {
        row.get("role")
    };
    let color = v["color"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| row.get("color"));
    if !valid_color(&color) {
        return Err(invalid());
    }
    query(
        "UPDATE members SET role=$3, color=$4, notify_create=$5, notify_edit=$6, notify_delete=$7, \
         notify_complete=$8, notify_comment=$9, notify_invite=$10 WHERE project=$1 AND actor=$2",
    )
    .bind(root)
    .bind(target_actor)
    .bind(&next_role)
    .bind(&color)
    .bind(
        v["notifyCreate"]
            .as_bool()
            .unwrap_or_else(|| row.get("notify_create")),
    )
    .bind(
        v["notifyEdit"]
            .as_bool()
            .unwrap_or_else(|| row.get("notify_edit")),
    )
    .bind(
        v["notifyDelete"]
            .as_bool()
            .unwrap_or_else(|| row.get("notify_delete")),
    )
    .bind(
        v["notifyComplete"]
            .as_bool()
            .unwrap_or_else(|| row.get("notify_complete")),
    )
    .bind(
        v["notifyComment"]
            .as_bool()
            .unwrap_or_else(|| row.get("notify_comment")),
    )
    .bind(
        v["notifyInvite"]
            .as_bool()
            .unwrap_or_else(|| row.get("notify_invite")),
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let _ = app.updates.send(root);
    Ok(Json(json!({"ok": true})))
}

pub async fn sync(State(app): State<App>, h: HeaderMap, Json(v): Json<V>) -> Reply {
    let a = auth(&app, &h, "native").await?;
    run(&app, &a, &v).await
}

fn merge(old: &V, base: &V, edit: &V) -> Result<V> {
    let mut out = old.clone();
    if !out.is_object() {
        out = json!({})
    }
    for (k, v) in edit.as_object().ok_or_else(invalid)? {
        if matches!(
            k.as_str(),
            "rev"
                | "by"
                | "updated"
                | "successor"
                | "completedAt"
                | "byName"
                | "anchorDay"
                | "comments"
                | "deletedAt"
                | "completedCount"
        ) || v == &base[k]
        {
            continue;
        }
        if k == "subtasks" {
            if !v.is_null() && !v.is_array() {
                return Err(invalid());
            }
            out[k] = v.clone();
            continue;
        }
        if !old.is_null() && old[k] != base[k] && old[k] != *v {
            return Err(conflict("conflict"));
        }
        out[k] = v.clone()
    }
    if old["deleted"] == true && base["deleted"] != true && out["deleted"] != false {
        return Err(conflict("trashed"));
    }
    let title = out["title"].as_str().ok_or_else(invalid)?.trim();
    if title.is_empty() || title.len() > 2000 || out.to_string().len() > 65536 {
        return Err(invalid());
    }
    if let Some(d) = out["day"].as_str().filter(|s| !s.is_empty()) {
        chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").map_err(|_| invalid())?;
    }
    for key in [
        "day",
        "time",
        "description",
        "fileUrl",
        "url",
        "offset",
        "color",
        "sortOrder",
    ] {
        if out.get(key).is_some_and(|v| !v.is_string() && !v.is_null()) {
            return Err(invalid());
        }
    }
    if let Some(c) = out["color"].as_str() {
        if !valid_color(c) {
            return Err(invalid());
        }
    }
    if let Some(tags) = out.get("tags") {
        if !(tags.is_string()
            || tags.is_null()
            || tags
                .as_array()
                .is_some_and(|a| a.len() <= 50 && a.iter().all(|t| t.is_string())))
        {
            return Err(invalid());
        }
    }
    if let Some(reminders) = out.get("reminders").filter(|v| !v.is_null()) {
        let arr = reminders.as_array().ok_or_else(invalid)?;
        if arr.len() > 20 {
            return Err(invalid());
        }
        for r in arr {
            if !r.as_u64().is_some_and(|mins| mins <= 5_256_000) {
                return Err(invalid());
            }
        }
    }
    if out.get("repeat").is_some_and(|p| {
        !p.is_null()
            && !matches!(
                p.as_str(),
                Some("" | "daily" | "weekly" | "monthly" | "yearly")
            )
    }) {
        return Err(invalid());
    }
    if let Some(rec) = out.get("recurrence").filter(|v| !v.is_null()) {
        if out["daily"] == false
            || out["repeat"].as_str() == Some("")
                && old["repeat"].as_str().is_some_and(|s| !s.is_empty())
        {
            out.as_object_mut()
                .ok_or_else(invalid)?
                .remove("recurrence");
            out["daily"] = json!(false);
            out["repeat"] = json!("");
        } else {
            let parsed: repeats::RecurrenceRule =
                serde_json::from_value(rec.clone()).map_err(|_| invalid())?;
            if !repeats::validate_rule(&parsed) {
                return Err(invalid());
            }
            for counter in ["completedCount", "consumedCount"] {
                if let Some(n) = old["recurrence"][counter].as_u64() {
                    out["recurrence"][counter] = json!(n);
                } else if !old.is_null() {
                    out["recurrence"]
                        .as_object_mut()
                        .ok_or_else(invalid)?
                        .remove(counter);
                }
            }
            out["daily"] = json!(true);
            out["repeat"] = json!(parsed.freq);
        }
    }
    if old["daily"] == true && out["daily"] == false {
        out.as_object_mut()
            .ok_or_else(invalid)?
            .remove("completedCount");
    }
    // Older series could carry a null checklist after the first completion.
    if out.get("subtasks").is_some_and(V::is_null) {
        out.as_object_mut().ok_or_else(invalid)?.remove("subtasks");
    }
    for key in ["daily", "deleted", "done"] {
        if out
            .get(key)
            .is_some_and(|v| !v.is_boolean() && !v.is_null())
        {
            return Err(invalid());
        }
    }
    if out["daily"] == true && out["day"].as_str().unwrap_or("").is_empty() {
        return Err(invalid());
    }
    if out["daily"] == true && (out["day"] != old["day"] || !old["anchorDay"].is_number()) {
        let day = out["day"]
            .as_str()
            .and_then(|d| d.parse::<chrono::NaiveDate>().ok())
            .ok_or_else(invalid)?;
        out["anchorDay"] = json!(chrono::Datelike::day(&day));
    }
    if let Some(time) = out["time"].as_str().filter(|t| !t.is_empty()) {
        chrono::NaiveTime::parse_from_str(time, "%H:%M").map_err(|_| invalid())?;
    }
    if let Some(images) = out.get("images").filter(|v| !v.is_null()) {
        let images = images.as_array().ok_or_else(invalid)?;
        if images.len() > 100 {
            return Err(invalid());
        }
        for image in images {
            let valid_external = image["url"].as_str().is_some_and(|u| {
                url::Url::parse(u).is_ok_and(|v| {
                    v.scheme() == "https" && v.username().is_empty() && v.password().is_none()
                })
            });
            let valid_upload = api::id(&image["uploadId"]).is_ok();
            if image.get("local").is_some()
                || !(valid_external || valid_upload)
                || (valid_external && valid_upload)
            {
                return Err(invalid());
            }
        }
    }
    if let Some(p) = out.get("priority").filter(|v| !v.is_null()) {
        if !matches!(p.as_u64(), Some(1..=4)) {
            return Err(invalid());
        }
    }
    Ok(out)
}

pub async fn migrate_inline_subtasks(pool: &PgPool) -> Result<()> {
    let mut tx = pool.begin().await?;
    let rows = query(
        "SELECT id, project, body->'subtasks' AS items FROM tasks
         WHERE jsonb_typeof(body->'subtasks')='array' AND body->'subtasks'<>'[]'::jsonb
         ORDER BY id FOR UPDATE",
    )
    .fetch_all(&mut *tx)
    .await?;
    for row in rows {
        let root: Uuid = row.get("id");
        let project: Uuid = row.get("project");
        let items: V = row.get("items");
        query(
            "INSERT INTO legacy_subtask_backups(task,items) VALUES ($1,$2) ON CONFLICT DO NOTHING",
        )
        .bind(root)
        .bind(&items)
        .execute(&mut *tx)
        .await?;
        query("SAVEPOINT migrate_tree").execute(&mut *tx).await?;
        let mut writes = delta::Writes::default();
        let subs = items.as_array().ok_or_else(invalid)?;
        match materialize_inline_subtasks(&mut tx, root, project, subs, &mut writes).await {
            Ok(()) => {
                query("UPDATE tasks SET body=body-'subtasks',rev=rev+1,updated=now() WHERE id=$1")
                    .bind(root)
                    .execute(&mut *tx)
                    .await?;
                writes.record(project, root);
                writes.commit(&mut tx).await?;
            }
            Err(err) if err.status.is_client_error() => {
                query("ROLLBACK TO SAVEPOINT migrate_tree")
                    .execute(&mut *tx)
                    .await?;
                eprintln!("HINA-DB07 legacy subtask tree retained for repair");
            }
            Err(err) => return Err(err),
        }
        query("RELEASE SAVEPOINT migrate_tree")
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn materialize_inline_subtasks(
    tx: &mut security::Tx<'_>,
    root_id: Uuid,
    project: Uuid,
    subs: &[V],
    writes: &mut delta::Writes,
) -> Result<()> {
    let mut known_ids = std::collections::HashSet::from([root_id]);
    for item in subs {
        let cid = match item.get("id") {
            None | Some(V::Null) => Uuid::new_v4(),
            Some(value) => api::id(value)?,
        };
        if !known_ids.insert(cid) {
            return Err(conflict("subtask_conflict"));
        }
        let parent = match item.get("parent") {
            None | Some(V::Null) => root_id,
            Some(v) if v.as_str() == Some("") => root_id,
            Some(v) => api::id(v)?,
        };
        if parent == cid || !known_ids.contains(&parent) {
            return Err(invalid());
        }
        let mut child = merge(&V::Null, &V::Null, item)?;
        if child.as_object().ok_or_else(invalid)?.keys().any(|key| {
            !matches!(
                key.as_str(),
                "id" | "parent"
                    | "title"
                    | "done"
                    | "day"
                    | "time"
                    | "priority"
                    | "sortOrder"
                    | "description"
                    | "url"
                    | "fileUrl"
                    | "tags"
                    | "color"
                    | "reminders"
                    | "offset"
                    | "zone"
            )
        }) {
            return Err(invalid());
        }
        child["id"] = json!(cid);
        child["project"] = json!(project);
        child["parent"] = json!(parent);
        child["done"] = json!(child["done"] == true);
        child["rev"] = json!(1);
        let sort = child["sortOrder"].as_str().unwrap_or("n").to_owned();
        child["sortOrder"] = json!(sort);
        let due = child["day"].as_str().filter(|d| !d.is_empty());
        let inserted = query(
            "INSERT INTO tasks(id,project,parent,body,due_day,done,deleted_at,sort_order,tags)
             SELECT $1,$2,$3, CASE WHEN deleted_at IS NULL THEN $4::jsonb ELSE
                $4::jsonb || jsonb_build_object('deleted',true,'deletedAt',deleted_at) END,
                $5::text::date,$6,deleted_at,$7,$8
             FROM tasks WHERE id=$9 ON CONFLICT(id) DO NOTHING",
        )
        .bind(cid)
        .bind(project)
        .bind(parent)
        .bind(&child)
        .bind(due)
        .bind(child["done"] == true)
        .bind(sort)
        .bind(extract_tags(&child))
        .bind(root_id)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        if inserted != 1 {
            return Err(conflict("subtask_conflict"));
        }
        writes.record(project, cid);
    }
    Ok(())
}

async fn validate_parent_chain(
    tx: &mut security::Tx<'_>,
    task_id: Uuid,
    parent_id: Uuid,
) -> Result<Uuid> {
    if parent_id == task_id {
        return Err(invalid());
    }
    let mut cur = Some(parent_id);
    let mut root_project: Option<Uuid> = None;
    for _ in 0..64 {
        let Some(cid) = cur else {
            return root_project.ok_or_else(invalid);
        };
        if cid == task_id {
            return Err(invalid());
        }
        let row = query("SELECT project, parent FROM tasks WHERE id=$1 FOR SHARE")
            .bind(cid)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(invalid)?;
        if root_project.is_none() {
            root_project = Some(row.get("project"));
        }
        cur = row.get("parent");
    }
    Err(invalid())
}

async fn fetch_descendants(
    tx: &mut security::Tx<'_>,
    root_id: Uuid,
    expected_project: Uuid,
) -> Result<Vec<(Uuid, Uuid)>> {
    let rows = query(
        "WITH RECURSIVE tree AS ( \
           SELECT t.id, t.project, 1 AS depth FROM tasks t \
           WHERE t.parent = $1 AND t.project = $2 \
           UNION ALL \
           SELECT t.id, t.project, tree.depth + 1 FROM tasks t \
           JOIN tree ON t.parent = tree.id WHERE t.project = $2 AND tree.depth < 64 \
         ) SELECT id, project FROM tree",
    )
    .bind(root_id)
    .bind(expected_project)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.get("id"), r.get("project")))
        .collect())
}

// A repeated task may still need the same bytes in the original project.
async fn relocate_images(
    tx: &mut security::Tx<'_>,
    task: Uuid,
    from: Uuid,
    to: Uuid,
    body: &mut V,
) -> Result<bool> {
    let Some(images) = body["images"].as_array_mut() else {
        return Ok(false);
    };
    let mut mapped = HashMap::new();
    for image in images {
        let Some(value) = image.get("uploadId") else {
            continue;
        };
        let id = api::id(value)?;
        if let Some(other) = mapped.get(&id) {
            image["uploadId"] = json!(other);
            continue;
        }
        let source: Uuid = query_scalar("SELECT project FROM images WHERE id=$1 FOR UPDATE")
            .bind(id)
            .fetch_one(&mut **tx)
            .await?;
        if source == to {
            continue;
        }
        if source != from {
            return Err(denied());
        }
        let shared: bool = query_scalar(
            "SELECT EXISTS(SELECT 1 FROM tasks WHERE id<>$1 AND body->'images' @> $2)",
        )
        .bind(task)
        .bind(json!([{"uploadId":id}]))
        .fetch_one(&mut **tx)
        .await?;
        if shared {
            let new_id = Uuid::new_v4();
            query("INSERT INTO images(id,actor,project,mime,content,storage_key,thumb_key,size_bytes,width,height,sha256) SELECT $2,actor,$3,mime,content,storage_key,thumb_key,size_bytes,width,height,sha256 FROM images WHERE id=$1").bind(id).bind(new_id).bind(to).execute(&mut **tx).await?;
            image["uploadId"] = json!(new_id);
            mapped.insert(id, new_id);
        } else {
            query("UPDATE images SET project=$2 WHERE id=$1")
                .bind(id)
                .bind(to)
                .execute(&mut **tx)
                .await?;
        }
    }
    Ok(!mapped.is_empty())
}

// Keep the source branch separate from subtasks already living in the destination.
async fn move_descendants(
    tx: &mut security::Tx<'_>,
    parent: Uuid,
    from: Uuid,
    to: Uuid,
    writes: &mut delta::Writes,
) -> Result<Vec<Uuid>> {
    let ids: Vec<_> = fetch_descendants(tx, parent, from)
        .await?
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    if ids.is_empty() {
        return Ok(ids);
    }
    let moved = query(
        "UPDATE tasks SET project=$2, body=jsonb_set(body,'{project}',to_jsonb($2::text)),
         rev=rev+1, updated=now() WHERE id=ANY($1) AND project=$3",
    )
    .bind(&ids)
    .bind(to)
    .bind(from)
    .execute(&mut **tx)
    .await?;
    if moved.rows_affected() != ids.len() as u64 {
        return Err(conflict("conflict"));
    }
    let rows = query(
        "SELECT id,body FROM tasks WHERE id=ANY($1)
         AND jsonb_array_length(coalesce(nullif(body->'images','null'::jsonb),'[]'))>0",
    )
    .bind(&ids)
    .fetch_all(&mut **tx)
    .await?;
    for row in rows {
        let id = row.get("id");
        let mut doc = row.get("body");
        if relocate_images(tx, id, from, to, &mut doc).await? {
            query("UPDATE tasks SET body=$2 WHERE id=$1")
                .bind(id)
                .bind(doc)
                .execute(&mut **tx)
                .await?;
        }
    }
    for &id in &ids {
        writes.record(from, id);
        writes.record(to, id);
    }
    Ok(ids)
}

fn completion_clock(
    task: &V,
    instant: chrono::DateTime<chrono::FixedOffset>,
) -> Result<chrono::NaiveDateTime> {
    let Some(zone) = task["zone"].as_str().filter(|s| !s.is_empty()) else {
        return Ok(instant.naive_local());
    };
    let zone = jiff::tz::TimeZone::get(zone).map_err(|_| invalid())?;
    let timestamp = jiff::Timestamp::from_second(instant.timestamp()).map_err(|_| invalid())?;
    let offset =
        chrono::FixedOffset::east_opt(zone.to_offset(timestamp).seconds()).ok_or_else(invalid)?;
    Ok(instant.with_timezone(&offset).naive_local())
}

fn allows_edit(a: &Auth, old: &V, base: &V, edit: &V) -> bool {
    let delete = edit["deleted"] == true && old["deleted"] != true;
    if delete && !a.can("tasks:delete") {
        return false;
    }
    if a.can("tasks:update") {
        return true;
    }
    let field = if delete {
        "deleted"
    } else if edit.get("comments").is_some() && a.can("comments:write") {
        "comments"
    } else {
        return false;
    };
    edit.as_object()
        .is_some_and(|fields| fields.iter().all(|(k, v)| k == field || *v == base[k]))
}

pub async fn run(app: &App, a: &Auth, v: &V) -> Reply {
    let changes = v["changes"].as_array().ok_or_else(invalid)?;
    if changes.len() > 256 {
        return Err(invalid());
    }
    let mut tx = app.pool.begin().await?;
    if v["page"].is_number() || changes.iter().any(|c| c["privateOnly"] == true) {
        query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *tx)
            .await?;
    }
    query("SELECT actor FROM members WHERE actor=$1 FOR SHARE")
        .bind(a.uid)
        .execute(&mut *tx)
        .await?;
    let projects = fetch_projects(&mut tx, a).await?;
    let allowed = |id: Uuid| projects.iter().any(|p| p["id"] == id.to_string());
    let can_write_proj = |id: Uuid| {
        projects
            .iter()
            .find(|p| p["id"] == id.to_string())
            .is_some_and(|p| {
                p["owner"] == a.uid.to_string()
                    || p["members"].as_array().is_some_and(|ms| {
                        ms.iter()
                            .any(|m| m["id"] == a.uid.to_string() && m["role"] != "viewer")
                    })
            })
    };
    if !a.all_projects && !a.scopes.is_empty() && projects.is_empty() {
        return Err(denied());
    }
    let actor: String = query_scalar("SELECT login FROM accounts WHERE id=$1 AND NOT disabled")
        .bind(a.uid)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(denied)?;
    let mut writes = delta::Writes::default();
    let mut touched = std::collections::HashSet::new();
    let mut event_projects = Vec::new();
    let mut event_tasks = Vec::new();
    let mut event_actions = Vec::new();
    let mut private_projects = std::collections::HashSet::new();
    let mut root_actions: std::collections::BTreeMap<
        Uuid,
        std::collections::BTreeSet<&'static str>,
    > = std::collections::BTreeMap::new();

    for c in changes {
        let edit = &c["body"];
        let id = api::id(&edit["id"])?;
        let m = api::id(&c["mutation"])?;
        let d = digest(&c.to_string());
        if query("INSERT INTO receipts VALUES($1,$2,$3) ON CONFLICT DO NOTHING")
            .bind(a.uid)
            .bind(m)
            .bind(&d)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            == 0
        {
            let prior: String =
                query_scalar("SELECT digest FROM receipts WHERE actor=$1 AND mutation=$2")
                    .bind(a.uid)
                    .bind(m)
                    .fetch_one(&mut *tx)
                    .await?;
            if prior != d {
                return Err(conflict("key_reuse"));
            }
            continue;
        }
        let row = query("SELECT project,body,rev,deleted_at::text AS trash_stamp FROM tasks WHERE id=$1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
        let trash_stamp = row
            .as_ref()
            .and_then(|r| r.get::<Option<String>, _>("trash_stamp"));
        let (old, rev) = if let Some(r) = row {
            if !allowed(r.get("project")) || !can_write_proj(r.get("project")) {
                return Err(denied());
            }
            (r.get::<V, _>("body"), r.get::<i64, _>("rev"))
        } else {
            (V::Null, 0)
        };
        // Check granular permissions for create / update / delete / comment.
        if rev == 0 && !a.can("tasks:create") {
            return Err(denied());
        }
        if rev > 0 && !allows_edit(a, &old, &c["base"], edit) {
            return Err(denied());
        }
        if old.is_null() != c["base"].is_null() {
            return Err(conflict("conflict"));
        }
        let mut body = merge(&old, &c["base"], edit)?;
        let mut comment_added = false;
        if edit.get("comments").is_some() {
            let old_len = old["comments"].as_array().map(|a| a.len()).unwrap_or(0);
            let next_comments = details::comments(&old, edit, &actor)?;
            let new_len = next_comments.as_array().map(|a| a.len()).unwrap_or(0);
            if new_len > old_len {
                if !a.can("comments:write") && !a.can("tasks:update") {
                    return Err(denied());
                }
                comment_added = true;
            }
            body["comments"] = next_comments;
            if body.to_string().len() > 65536 {
                return Err(invalid());
            }
        }
        // Keep arbitrary extension keys out of stored task documents.
        if body.as_object().unwrap().keys().any(|k| {
            !matches!(
                k.as_str(),
                "id" | "project"
                    | "parent"
                    | "title"
                    | "priority"
                    | "day"
                    | "time"
                    | "zone"
                    | "description"
                    | "fileUrl"
                    | "url"
                    | "tags"
                    | "offset"
                    | "reminders"
                    | "daily"
                    | "repeat"
                    | "recurrence"
                    | "anchorDay"
                    | "completedCount"
                    | "images"
                    | "deleted"
                    | "deletedAt"
                    | "done"
                    | "color"
                    | "sortOrder"
                    | "subtasks"
                    | "comments"
                    | "icsUid"
                    | "rev"
                    | "by"
                    | "byName"
                    | "completedAt"
                    | "successor"
                    | "dueDate"
            )
        }) {
            return Err(invalid());
        }
        if let Some(zone) = body
            .get("zone")
            .and_then(V::as_str)
            .filter(|z| !z.is_empty())
        {
            if zone.len() > 64
                || !zone
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'+' | b'-'))
            {
                return Err(invalid());
            }
        }
        if let Some(offset) = body["offset"].as_str().filter(|s| !s.is_empty()) {
            if !matches!(offset.parse::<u32>(), Ok(0..=5_256_000)) {
                return Err(invalid());
            }
        }
        if let Some(path) = body["fileUrl"].as_str() {
            if path.contains("://")
                && path
                    .split_once("://")
                    .unwrap()
                    .1
                    .split('/')
                    .next()
                    .is_some_and(|s| s.contains('@'))
            {
                return Err(invalid());
            }
        }
        let project = api::id(&body["project"])?;
        if api::id(&body["id"])? != id {
            return Err(denied());
        }
        // Normalize and validate optional parent link; allow cross-project subtasks when caller can read parent.
        let parent_uuid: Option<Uuid> = match body.get("parent") {
            None | Some(V::Null) => None,
            Some(V::String(s)) if s.trim().is_empty() => None,
            Some(val) => Some(api::id(val)?),
        };
        if let Some(pid) = parent_uuid {
            let parent_proj = validate_parent_chain(&mut tx, id, pid).await?;
            if !allowed(parent_proj) {
                return Err(denied());
            }
            if !allowed(project) || !can_write_proj(project) {
                return Err(denied());
            }
            body["project"] = json!(project);
            body["parent"] = json!(pid);
        } else if let Some(obj) = body.as_object_mut() {
            obj.remove("parent");
        }
        if !allowed(project) || !can_write_proj(project) {
            return Err(denied());
        }
        if c["privateOnly"] == true && private_projects.insert(project) {
            query(
                "SELECT root.id FROM projects p JOIN projects root ON root.id=p.root
                   WHERE p.id=$1 AND p.owner_id=$2 AND root.owner_id=$2
                   AND p.deleted_at IS NULL AND root.deleted_at IS NULL
                   AND NOT EXISTS (SELECT 1 FROM members WHERE project=root.id)
                   FOR SHARE OF p, root",
            )
            .bind(project)
            .bind(a.uid)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(denied)?;
        }
        // Materialize any legacy inline subtasks into real child task rows.
        let inline_subtasks = body
            .as_object_mut()
            .and_then(|o| o.remove("subtasks"))
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        let moving_across = !old.is_null() && old["project"] != body["project"];
        let moved_ids = if moving_across {
            let same_root = projects
                .iter()
                .find(|p| p["id"] == old["project"])
                .zip(projects.iter().find(|p| p["id"] == body["project"]))
                .is_some_and(|(a_p, b_p)| a_p["root"] == b_p["root"]);
            let owners = projects
                .iter()
                .filter(|p| p["id"] == old["project"] || p["id"] == body["project"])
                .all(|p| p["owner"] == a.uid.to_string());
            if !owners && !same_root {
                return Err(denied());
            }
            let from = api::id(&old["project"])?;
            relocate_images(&mut tx, id, from, project, &mut body).await?;
            Some(move_descendants(&mut tx, id, from, project, &mut writes).await?)
        } else {
            None
        };
        if let Some(images) = body["images"].as_array() {
            let uploads = images
                .iter()
                .filter(|img| img.get("uploadId").is_some())
                .map(|img| api::id(&img["uploadId"]))
                .collect::<Result<std::collections::HashSet<_>>>()?;
            if !uploads.is_empty() {
                let ids_vec: Vec<Uuid> = uploads.iter().copied().collect();
                let count: i64 =
                    query_scalar("SELECT count(*) FROM (SELECT id FROM images WHERE id=ANY($1) AND project=$2 FOR SHARE) locked")
                        .bind(&ids_vec)
                        .bind(project)
                        .fetch_one(&mut *tx)
                        .await?;
                if count != uploads.len() as i64 {
                    return Err(denied());
                }
            }
        }
        if !old.is_null() && old == body && inline_subtasks.is_empty() {
            continue;
        }
        if old["successor"].is_string() && body["done"] != true {
            return Err(conflict("series_already_advanced"));
        }
        if body["deleted"] == true && old["deleted"] != true {
            body["deletedAt"] = json!(chrono::Utc::now().to_rfc3339());
        } else if body["deleted"] != true {
            body.as_object_mut().unwrap().remove("deletedAt");
        }
        if body["done"] == true && old["done"] != true {
            body["by"] = json!(a.uid);
            body["byName"] = json!(actor);
            let imported = rev == 0 && edit["icsUid"].is_string();
            let original_time = edit["completedAt"]
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .filter(|dt| *dt <= chrono::Utc::now());
            let completed = original_time.unwrap_or_else(|| chrono::Utc::now().fixed_offset());
            body["completedAt"] = if imported && original_time.is_none() {
                V::Null
            } else {
                json!(completed.to_rfc3339())
            };
            if !imported && body["daily"] == true && body["deleted"] != true {
                let local = completion_clock(&body, completed)?;
                if let Some((next, consumed)) =
                    repeats::advance(&body, local).map_err(|_| invalid())?
                {
                    let child = Uuid::new_v4();
                    writes.record(project, child);
                    let mut successor = body.clone();
                    for k in ["by", "byName", "completedAt", "successor", "deletedAt"] {
                        successor[k] = V::Null;
                    }
                    successor.as_object_mut().unwrap().remove("comments");
                    successor["done"] = json!(false);
                    if let Some(rec) = successor.get_mut("recurrence").and_then(V::as_object_mut) {
                        let prev_cnt = rec.get("completedCount").and_then(V::as_u64).unwrap_or(0);
                        rec.insert("completedCount".into(), json!(prev_cnt.saturating_add(1)));
                        rec.insert("consumedCount".into(), json!(consumed));
                    }
                    let prev_cnt = successor["completedCount"].as_u64().unwrap_or(0);
                    successor["completedCount"] = json!(prev_cnt.saturating_add(1));
                    successor["day"] = json!(next.to_string());
                    successor["id"] = json!(child);
                    successor["rev"] = json!(1);
                    body["successor"] = json!(child);
                    let s_tags = extract_tags(&successor);
                    let s_sort = successor["sortOrder"].as_str().unwrap_or("n").to_owned();
                    let s_parent: Option<Uuid> = successor
                        .get("parent")
                        .and_then(V::as_str)
                        .and_then(|s| Uuid::parse_str(s).ok());
                    query(
                        "INSERT INTO tasks(id,project,parent,body,due_day,done,deleted_at,sort_order,tags) \
                         VALUES($1,$2,$3,$4,$5::date,false,NULL,$6,$7)",
                    )
                    .bind(child)
                    .bind(project)
                    .bind(s_parent)
                    .bind(&successor)
                    .bind(next.to_string())
                    .bind(&s_sort)
                    .bind(&s_tags)
                    .execute(&mut *tx)
                    .await?;
                    // Clone non-deleted descendant subtasks in the same project onto the successor occurrence.
                    let desc_rows = query(
                        "WITH RECURSIVE tree AS ( \
                           SELECT id, parent, body, sort_order, tags, 1 AS depth FROM tasks \
                           WHERE parent=$1 AND project=$2 AND deleted_at IS NULL AND ($3::uuid[] IS NULL OR id=ANY($3)) \
                           UNION ALL \
                           SELECT t.id, t.parent, t.body, t.sort_order, t.tags, tree.depth + 1 FROM tasks t \
                           JOIN tree ON t.parent = tree.id \
                           WHERE t.project=$2 AND t.deleted_at IS NULL AND tree.depth < 64 AND ($3::uuid[] IS NULL OR t.id=ANY($3)) \
                         ) SELECT id, parent, body, sort_order, tags FROM tree ORDER BY depth, id",
                    )
                    .bind(id)
                    .bind(project)
                    .bind(moved_ids.as_deref())
                    .fetch_all(&mut *tx)
                    .await?;
                    let mut id_map = std::collections::HashMap::new();
                    id_map.insert(id, child);
                    for dr in desc_rows {
                        let old_cid: Uuid = dr.get("id");
                        let old_pid: Uuid = dr.get("parent");
                        let Some(&new_pid) = id_map.get(&old_pid) else {
                            continue;
                        };
                        let new_cid = Uuid::new_v4();
                        id_map.insert(old_cid, new_cid);
                        let mut cbody: V = dr.get("body");
                        for k in ["by", "byName", "completedAt", "successor", "deletedAt"] {
                            if let Some(o) = cbody.as_object_mut() {
                                o.remove(k);
                            }
                        }
                        if let Some(o) = cbody.as_object_mut() {
                            o.remove("comments");
                            o.remove("icsUid");
                        }
                        cbody["id"] = json!(new_cid);
                        cbody["project"] = json!(project);
                        cbody["parent"] = json!(new_pid);
                        cbody["done"] = json!(false);
                        cbody["rev"] = json!(1);
                        let c_due: Option<String> = cbody["day"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .and_then(|d| chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
                            .map(|d| d.to_string());
                        let c_sort: String = dr.get("sort_order");
                        let c_tags: Vec<String> = dr.get("tags");
                        query(
                            "INSERT INTO tasks(id,project,parent,body,due_day,done,deleted_at,sort_order,tags) \
                             VALUES($1,$2,$3,$4,$5::date,false,NULL,$6,$7)",
                        )
                        .bind(new_cid)
                        .bind(project)
                        .bind(new_pid)
                        .bind(&cbody)
                        .bind(&c_due)
                        .bind(&c_sort)
                        .bind(&c_tags)
                        .execute(&mut *tx)
                        .await?;
                        writes.record(project, new_cid);
                    }
                    id_map.remove(&id);
                    query("UPDATE tasks SET generated_children=$2 WHERE id=$1")
                        .bind(child)
                        .bind(id_map.into_values().collect::<Vec<_>>())
                        .execute(&mut *tx)
                        .await?;
                }
            }
        } else if body["done"] != true {
            for k in ["by", "byName", "completedAt"] {
                body[k] = V::Null
            }
        }
        writes.record(project, id);
        if !old.is_null() {
            writes.record(api::id(&old["project"])?, id);
        }
        body["rev"] = json!(rev + 1);
        let due_day: Option<String> = body["day"]
            .as_str()
            .filter(|s| !s.is_empty())
            .and_then(|d| chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
            .map(|d| d.to_string());
        let done_flag = body["done"] == true;
        let deleted_flag = body["deleted"] == true;
        let sort_order = body["sortOrder"].as_str().unwrap_or("n").to_owned();
        let tags = extract_tags(&body);

        // If restoring a child whose parent is still trashed, detach it so it becomes visible.
        let mut effective_parent = parent_uuid;
        if old["deleted"] == true && body["deleted"] != true {
            if let Some(pid) = effective_parent {
                let p_deleted: Option<bool> =
                    query_scalar("SELECT deleted_at IS NOT NULL FROM tasks WHERE id=$1")
                        .bind(pid)
                        .fetch_optional(&mut *tx)
                        .await?;
                if p_deleted == Some(true) {
                    effective_parent = None;
                    if let Some(obj) = body.as_object_mut() {
                        obj.remove("parent");
                    }
                }
            }
        }

        if rev == 0 {
            query(
                "INSERT INTO tasks(id,project,parent,body,due_day,done,deleted_at,sort_order,tags) \
                 VALUES($1,$2,$3,$4,$5::date,$6,CASE WHEN $7 THEN now() ELSE NULL END,$8,$9)",
            )
            .bind(id)
            .bind(project)
            .bind(effective_parent)
            .bind(&body)
            .bind(&due_day)
            .bind(done_flag)
            .bind(deleted_flag)
            .bind(&sort_order)
            .bind(&tags)
            .execute(&mut *tx)
            .await?;
        } else {
            query(
                "UPDATE tasks SET project=$2,parent=$3,body=$4,rev=rev+1,updated=now(),\
                 due_day=$5::date,done=$6,deleted_at=CASE WHEN $7 THEN COALESCE(deleted_at,clock_timestamp()) ELSE NULL END,sort_order=$8,tags=$9 WHERE id=$1",
            )
            .bind(id)
            .bind(project)
            .bind(effective_parent)
            .bind(&body)
            .bind(&due_day)
            .bind(done_flag)
            .bind(deleted_flag)
            .bind(&sort_order)
            .bind(&tags)
            .execute(&mut *tx)
            .await?;
        }

        if !inline_subtasks.is_empty() {
            if !a.can("tasks:create") {
                return Err(denied());
            }
            materialize_inline_subtasks(&mut tx, id, project, &inline_subtasks, &mut writes)
                .await?;
        }

        let trashed_now = body["deleted"] == true && old["deleted"] != true;
        let restored_now = old["deleted"] == true && body["deleted"] != true;
        if rev > 0 && (trashed_now || restored_now) {
            let desc_ids = if let Some(ids) = moved_ids {
                ids
            } else {
                fetch_descendants(&mut tx, id, project)
                    .await?
                    .into_iter()
                    .map(|(id, _)| id)
                    .collect()
            };
            if !desc_ids.is_empty() {
                if trashed_now {
                    let ts = chrono::Utc::now().to_rfc3339();
                    query(
                        "UPDATE tasks SET deleted_at=(SELECT deleted_at FROM tasks WHERE id=$3), \
                         body=jsonb_set(jsonb_set(body,'{deleted}','true'::jsonb),'{deletedAt}',to_jsonb($2::text)), \
                         rev=rev+1, updated=now() WHERE id=ANY($1) AND deleted_at IS NULL",
                    )
                    .bind(&desc_ids)
                    .bind(&ts).bind(id)
                    .execute(&mut *tx)
                    .await?;
                }
                if restored_now {
                    query(
                        "UPDATE tasks SET deleted_at=NULL, \
                         body=jsonb_set(body,'{deleted}','false'::jsonb) - 'deletedAt', \
                         rev=rev+1, updated=now() WHERE id=ANY($1) AND deleted_at=$2::text::timestamptz",
                    )
                    .bind(&desc_ids).bind(trash_stamp)
                    .execute(&mut *tx)
                    .await?;
                }
                for child in desc_ids {
                    writes.record(project, child);
                }
            }
        }
        let mut current_root = project;
        for p in &projects {
            if p["id"] == body["project"] {
                current_root = api::id(&p["root"])?;
                touched.insert(current_root);
            } else if p["id"] == old["project"] {
                touched.insert(api::id(&p["root"])?);
            }
        }
        let action = if body["deleted"] == true && old["deleted"] != true {
            "trash"
        } else if old["deleted"] == true && body["deleted"] != true {
            "restore"
        } else if body["done"] == true && old["done"] != true {
            "complete"
        } else if comment_added {
            "comment"
        } else if rev == 0 {
            "create"
        } else {
            "edit"
        };
        root_actions.entry(current_root).or_default().insert(action);
        event_projects.push(project);
        event_tasks.push(id);
        event_actions.push(action);

        let wh_event = match action {
            "create" => "task.created",
            "complete" => "task.completed",
            "trash" => "task.deleted",
            "restore" => "task.restored",
            "comment" => "comment.added",
            _ => "task.updated",
        };
        webhooks::enqueue(
            &mut tx,
            project,
            current_root,
            wh_event,
            json!({"actor": actor, "task": body}),
        )
        .await?;
    }
    writes.commit(&mut tx).await?;
    let ids = projects
        .iter()
        .map(|p| api::id(&p["id"]))
        .collect::<Result<Vec<_>>>()?;
    let mut cursor: i64 =
        query_scalar("SELECT coalesce(max(seq),0) FROM events WHERE project=ANY($1)")
            .bind(&ids)
            .fetch_one(&mut *tx)
            .await?;
    let (tasks, versions, removed, delta, more_tasks) = delta::snapshot(&mut tx, &ids, v).await?;
    let after = v["afterEvent"].as_i64().filter(|p| *p >= 0);
    let mut events: Vec<V> = query_scalar(
        "SELECT jsonb_build_object('id',seq,'actor',login,'task',task,'action',action,'project',project,'created',created)
         FROM events JOIN accounts ON actor=id WHERE project=ANY($1) AND actor!=$2
         AND (recipient IS NULL OR recipient=$2) AND ($3::bigint IS NULL OR seq>$3)
         ORDER BY CASE WHEN $3 IS NOT NULL THEN seq END ASC,seq DESC LIMIT 101",
    ).bind(&ids).bind(a.uid).bind(after).fetch_all(&mut *tx).await?;
    let more_events = after.is_some() && events.len() > 100;
    events.truncate(100);
    let trash: Vec<V> = if a.kind == "native" && v["includeTrash"] == true {
        query_scalar("SELECT jsonb_build_object('id',id,'name',name,'deleted',true,'owner',owner_id,'parent',parent,'root',root,'deletedAt',deleted_at) FROM projects WHERE owner_id=$1 AND deleted_at IS NOT NULL ORDER BY deleted_at DESC,id").bind(a.uid).fetch_all(&mut *tx).await?
    } else {
        vec![]
    };
    let preferences = fetch_preferences(&mut tx, a.uid).await?;
    for (root_id, actions) in &root_actions {
        for act in actions {
            push::enqueue(&mut tx, &[*root_id], a.family, Some(act)).await?;
        }
    }
    // Allocate event numbers only after the task writes, snapshot and wake queues are ready.
    if !event_tasks.is_empty() {
        lock_event_references(&mut tx, &[a.uid], &event_projects).await?;
        let seq: i64 = query_scalar(
            "WITH appended AS (
            INSERT INTO events(project,actor,task,action)
            SELECT p,$1,t,a FROM unnest($2::uuid[],$3::uuid[],$4::text[]) AS u(p,t,a)
            RETURNING seq) SELECT max(seq) FROM appended",
        )
        .bind(a.uid)
        .bind(event_projects)
        .bind(event_tasks)
        .bind(event_actions)
        .fetch_one(&mut *tx)
        .await?;
        cursor = cursor.max(seq);
    }
    tx.commit().await?;
    for root in touched {
        let _ = app.updates.send(root);
    }
    Ok(Json(json!({
        "serverId": app.server_id,
        "protocolVersion": 2,
        "trashedProjects":trash,
        "supportsAcknowledgedIds":true,
        "supportsPrivateOnly":true,
        "moreTasks":more_tasks,
        "moreEvents":more_events,
        "projects": projects,
        "tasks": tasks,
        "events": events,
        "preferences": preferences,
        "cursor": cursor,
        "versions": versions,
        "delta": delta,
        "removed": removed
    })))
}

/// Revert a completed recurring task when its generated successor is still untouched.
pub async fn undo_task(app: &App, a: &Auth, task_id: Uuid) -> Reply {
    if !a.can("tasks:update") {
        return Err(denied());
    }
    let mut tx = app.pool.begin().await?;
    let projects = fetch_projects(&mut tx, a).await?;
    let allowed = |id: Uuid| projects.iter().any(|p| p["id"] == id.to_string());
    let can_write_proj = |id: Uuid| {
        projects
            .iter()
            .find(|p| p["id"] == id.to_string())
            .is_some_and(|p| {
                p["owner"] == a.uid.to_string()
                    || p["members"].as_array().is_some_and(|ms| {
                        ms.iter()
                            .any(|m| m["id"] == a.uid.to_string() && m["role"] != "viewer")
                    })
            })
    };
    let row = query("SELECT project, body, rev FROM tasks WHERE id=$1 FOR UPDATE")
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(not_found)?;
    let proj: Uuid = row.get("project");
    if !allowed(proj) || !can_write_proj(proj) {
        return Err(denied());
    }
    let mut body: V = row.get("body");
    let mut writes = delta::Writes::default();
    if let Some(succ_str) = body["successor"].as_str() {
        let succ_id = Uuid::parse_str(succ_str).map_err(|_| invalid())?;
        if let Some(srow) = query("SELECT rev, done, project,generated_children,(deleted_at IS NOT NULL) AS is_deleted FROM tasks WHERE id=$1 FOR UPDATE")
            .bind(succ_id)
            .fetch_optional(&mut *tx)
            .await?
        {
            let srev: i64 = srow.get("rev");
            let sdone: bool = srow.get("done");
            let sdel: bool = srow.get("is_deleted");
            if srev > 1 || sdone || sdel {
                return Err(conflict("successor_modified"));
            }
            let sdescs = fetch_descendants(&mut tx, succ_id, proj).await?;
            let sdesc_ids: Vec<Uuid> = sdescs.iter().map(|(d, _)| *d).collect();
            let mut expected = srow.get::<Option<Vec<Uuid>>,_>("generated_children").ok_or_else(|| conflict("successor_modified"))?;
            expected.sort_unstable();
            let locked:Vec<Uuid>=query_scalar("SELECT id FROM tasks WHERE id=ANY($1) ORDER BY id FOR UPDATE").bind(&sdesc_ids).fetch_all(&mut *tx).await?;
            let actual:Vec<Uuid>=query_scalar("SELECT id FROM tasks WHERE parent=$1 OR parent=ANY($2) ORDER BY id").bind(succ_id).bind(&sdesc_ids).fetch_all(&mut *tx).await?;
            if srow.get::<Uuid,_>("project")!=proj || expected!=locked || expected!=actual {return Err(conflict("successor_modified"))}
            if !sdesc_ids.is_empty() {
                let touched_any: bool = query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM tasks WHERE id=ANY($1) AND (rev>1 OR done OR deleted_at IS NOT NULL))",
                )
                .bind(&sdesc_ids)
                .fetch_one(&mut *tx)
                .await?;
                if touched_any {
                    return Err(conflict("successor_modified"));
                }
                query("DELETE FROM tasks WHERE id=ANY($1)")
                    .bind(&sdesc_ids)
                    .execute(&mut *tx)
                    .await?;
                for (did, dproj) in sdescs {
                    writes.record(dproj, did);
                }
            }
            query("DELETE FROM tasks WHERE id=$1")
                .bind(succ_id)
                .execute(&mut *tx)
                .await?;
            writes.record(proj, succ_id);
        } else {
            return Err(conflict("successor_modified"));
        }
        if let Some(o) = body.as_object_mut() {
            o.remove("successor");
        }
    } else if body["done"] != true {
        return Err(conflict("not_completed"));
    }
    body["done"] = json!(false);
    for k in ["by", "byName", "completedAt"] {
        if let Some(o) = body.as_object_mut() {
            o.remove(k);
        }
    }
    let rev: i64 = row.get("rev");
    if body["deleted"] == true {
        return Err(conflict("trashed"));
    }
    body["rev"] = json!(rev + 1);
    query("UPDATE tasks SET body=$2, done=false, rev=rev+1, updated=now() WHERE id=$1")
        .bind(task_id)
        .bind(&body)
        .execute(&mut *tx)
        .await?;
    writes.record(proj, task_id);
    writes.commit(&mut tx).await?;
    lock_event_references(&mut tx, &[a.uid], &[proj]).await?;
    query("INSERT INTO events(project,actor,task,action) VALUES($1,$2,$3,'edit')")
        .bind(proj)
        .bind(a.uid)
        .bind(task_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let root_opt = projects
        .iter()
        .find(|p| p["id"] == proj.to_string())
        .and_then(|p| api::id(&p["root"]).ok());
    if let Some(r) = root_opt {
        let _ = app.updates.send(r);
    }
    Ok(Json(body))
}

/// Permanently delete a single already-trashed task (and its trashed descendants).
pub async fn purge_trash_item(
    State(app): State<App>,
    axum::extract::Path(task_id): axum::extract::Path<Uuid>,
    h: HeaderMap,
) -> Reply {
    let a = project_actor(&app, &h).await?;
    if !a.can("tasks:delete") {
        return Err(denied());
    }
    let mut tx = app.pool.begin().await?;
    query("SELECT actor FROM members WHERE actor=$1 FOR SHARE")
        .bind(a.uid)
        .execute(&mut *tx)
        .await?;
    let projects = fetch_projects(&mut tx, &a).await?;
    let can_write_proj = |id: Uuid| {
        projects
            .iter()
            .find(|p| p["id"] == id.to_string())
            .is_some_and(|p| {
                p["owner"] == a.uid.to_string()
                    || p["members"].as_array().is_some_and(|ms| {
                        ms.iter()
                            .any(|m| m["id"] == a.uid.to_string() && m["role"] != "viewer")
                    })
            })
    };
    let row = query(
        "SELECT project, (deleted_at IS NOT NULL) AS is_deleted FROM tasks WHERE id=$1 FOR UPDATE",
    )
    .bind(task_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(not_found)?;
    let proj: Uuid = row.get("project");
    let is_del: bool = row.get("is_deleted");
    if !is_del || !can_write_proj(proj) {
        return Err(denied());
    }
    let descs = fetch_descendants(&mut tx, task_id, proj).await?;
    let mut ids: Vec<Uuid> = descs
        .iter()
        .filter(|(_, p)| *p == proj)
        .map(|(d, _)| *d)
        .collect();
    ids.push(task_id);
    let deleted_rows = query(
        "DELETE FROM tasks WHERE id=ANY($1) AND project=$2 AND deleted_at IS NOT NULL RETURNING project, id",
    )
    .bind(&ids)
    .bind(proj)
    .fetch_all(&mut *tx)
    .await?;
    let removed = deleted_rows.len() as u64;
    let removed_ids: Vec<Uuid> = deleted_rows.iter().map(|r| r.get("id")).collect();
    let mut writes = delta::Writes::default();
    for r in deleted_rows {
        writes.record(r.get("project"), r.get("id"));
    }
    writes.commit(&mut tx).await?;
    tx.commit().await?;
    if let Some(root) = projects
        .iter()
        .find(|p| p["id"] == proj.to_string())
        .and_then(|p| api::id(&p["root"]).ok())
    {
        let _ = app.updates.send(root);
    }
    Ok(Json(
        json!({"purged": removed,"removedIds":removed_ids,"removedProjects":[]}),
    ))
}

/// Permanently purge all trashed tasks belonging to projects owned by the caller.
pub async fn purge_all_trash(State(app): State<App>, h: HeaderMap) -> Reply {
    let a = project_actor(&app, &h).await?;
    if !a.can("tasks:delete") {
        return Err(denied());
    }
    let mut tx = app.pool.begin().await?;
    let owned_projects: Vec<(Uuid, Uuid)> =
        query("SELECT id, root FROM projects WHERE owner_id=$1")
            .bind(a.uid)
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .map(|r| (r.get::<Uuid, _>("id"), r.get::<Uuid, _>("root")))
            .filter(|(_, root)| a.allows_root(*root))
            .collect();
    if owned_projects.is_empty() {
        return Ok(Json(
            json!({"purged": 0,"removedIds":[],"removedProjects":[]}),
        ));
    }
    let proj_ids: Vec<Uuid> = owned_projects.iter().map(|(id, _)| *id).collect();
    let deleted_rows = query(
        "DELETE FROM tasks WHERE project=ANY($1) AND deleted_at IS NOT NULL RETURNING project, id",
    )
    .bind(&proj_ids)
    .fetch_all(&mut *tx)
    .await?;
    let purged_tasks = deleted_rows.len() as u64;
    let removed_ids: Vec<Uuid> = deleted_rows.iter().map(|r| r.get("id")).collect();
    let mut writes = delta::Writes::default();
    for r in deleted_rows {
        writes.record(r.get("project"), r.get("id"));
    }
    writes.commit(&mut tx).await?;
    let mut blobs = Vec::new();
    let mut purged_projects = 0u64;
    let mut removed_projects = Vec::new();
    loop {
        let empty_proj_ids: Vec<Uuid> = query_scalar(
        "SELECT p.id FROM projects p WHERE p.id=ANY($1) AND p.owner_id=$2 AND p.deleted_at IS NOT NULL \
         AND NOT EXISTS(SELECT 1 FROM tasks t WHERE t.project=p.id) \
         AND NOT EXISTS(SELECT 1 FROM projects c WHERE c.parent=p.id)",
    )
    .bind(&proj_ids)
    .bind(a.uid)
    .fetch_all(&mut *tx)
    .await?;
        if empty_proj_ids.is_empty() {
            break;
        }
        removed_projects.extend(empty_proj_ids.iter().copied());
        blobs.extend(
            query("DELETE FROM images WHERE project=ANY($1) RETURNING storage_key, thumb_key")
                .bind(&empty_proj_ids)
                .fetch_all(&mut *tx)
                .await?,
        );
        query("DELETE FROM events WHERE project=ANY($1)")
            .bind(&empty_proj_ids)
            .execute(&mut *tx)
            .await?;
        query("DELETE FROM members WHERE project=ANY($1)")
            .bind(&empty_proj_ids)
            .execute(&mut *tx)
            .await?;
        query("DELETE FROM task_changes WHERE project=ANY($1)")
            .bind(&empty_proj_ids)
            .execute(&mut *tx)
            .await?;
        query("DELETE FROM project_clocks WHERE project=ANY($1)")
            .bind(&empty_proj_ids)
            .execute(&mut *tx)
            .await?;
        query("DELETE FROM push_wakes WHERE root=ANY($1)")
            .bind(&empty_proj_ids)
            .execute(&mut *tx)
            .await?;
        purged_projects += query("DELETE FROM projects WHERE id=ANY($1)")
            .bind(&empty_proj_ids)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    }
    tx.commit().await?;
    for row in blobs {
        if let Some(sk) = row.get::<Option<String>, _>("storage_key") {
            media::delete_unreferenced(&app, &sk).await;
        }
        if let Some(tk) = row.get::<Option<String>, _>("thumb_key") {
            media::delete_unreferenced(&app, &tk).await;
        }
    }
    for (_, root) in owned_projects {
        let _ = app.updates.send(root);
    }
    Ok(Json(
        json!({"purged": purged_tasks + purged_projects,"removedIds":removed_ids,"removedProjects":removed_projects}),
    ))
}

// A wake-up carries no task data. The subsequent pull rechecks authorization.
pub async fn watch(State(app): State<App>, h: HeaderMap, Json(v): Json<V>) -> Reply {
    let a = auth(&app, &h, "native").await?;
    let mut rx = app.updates.subscribe();
    let roots: Vec<Uuid> = query_scalar(sqlx_core::sql_str::AssertSqlSafe(format!(
        "SELECT DISTINCT root FROM projects WHERE id IN ({ACCESS})"
    )))
    .bind(a.uid)
    .fetch_all(&app.pool)
    .await?;
    let current: i64 = query_scalar(
        "SELECT coalesce(max(seq),0) FROM events WHERE project IN (SELECT id FROM projects WHERE root=ANY($1) AND deleted_at IS NULL)",
    )
    .bind(&roots)
    .fetch_one(&app.pool)
    .await?;
    if v["cursor"] != current {
        return Ok(Json(json!({"changed": true})));
    }
    let wait = async {
        while let Ok(root) = rx.recv().await {
            if roots.contains(&root) {
                break;
            }
        }
    };
    let changed = tokio::time::timeout(std::time::Duration::from_secs(12), wait)
        .await
        .is_ok();
    Ok(Json(json!({"changed": changed})))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completion_uses_offline_time_and_task_zone() {
        let instant = chrono::DateTime::parse_from_rfc3339("2026-03-26T23:45:00-03:00").unwrap();
        let local = completion_clock(&json!({"zone":"Europe/Berlin"}), instant)
            .ok()
            .unwrap();
        assert_eq!(local.to_string(), "2026-03-27 03:45:00");
        assert_eq!(
            completion_clock(&json!({}), instant).ok(),
            Some(instant.naive_local())
        );
    }

    #[test]
    fn disable_repeat_resets_counters() {
        let old = json!({"title":"a","day":"2026-12-19","daily":true,"completedCount":3,
            "recurrence":{"freq":"daily","completedCount":3,"consumedCount":5}});
        let updated = merge(&old, &old, &json!({"daily":false})).ok().unwrap();
        assert!(updated.get("completedCount").is_none());
        assert!(updated.get("recurrence").is_none());
    }

    #[test]
    fn delete_permission_only_allows_delete() {
        let auth = Auth {
            uid: Uuid::new_v4(),
            kind: "api".into(),
            permissions: vec!["tasks:delete".into()],
            scopes: vec![],
            all_projects: true,
            write: true,
            family: None,
            fresh: false,
        };
        let old = json!({"title":"old"});
        assert!(allows_edit(
            &auth,
            &old,
            &old,
            &json!({"title":"old","deleted":true})
        ));
        assert!(!allows_edit(
            &auth,
            &old,
            &old,
            &json!({"title":"new","deleted":true})
        ));
        assert!(!allows_edit(&auth, &old, &old, &json!({"title":"new"})));
    }

    #[test]
    fn documented_reminders_are_valid() {
        let raw = include_str!("../docs/access.md");
        let body = raw
            .split("```json")
            .nth(1)
            .unwrap()
            .split("```")
            .next()
            .unwrap();
        let sample: V = serde_json::from_str(body).unwrap();
        assert_eq!(sample["reminders"], json!([75]));
        assert!(merge(&V::Null, &V::Null, &sample).is_ok());
    }
    #[test]
    fn separate_fields() {
        let b = json!({"title":"a","priority":4});
        assert_eq!(
            merge(
                &json!({"title":"b","priority":4}),
                &b,
                &json!({"title":"a","priority":1})
            )
            .ok(),
            Some(json!({"title":"b","priority":1}))
        )
    }
    #[test]
    fn same_field() {
        assert!(
            merge(
                &json!({"title":"b"}),
                &json!({"title":"a"}),
                &json!({"title":"c"})
            )
            .is_err()
        )
    }
    #[test]
    fn no_resurrection() {
        assert!(
            merge(
                &json!({"title":"a","deleted":true}),
                &json!({"title":"a"}),
                &json!({"title":"b"})
            )
            .is_err()
        )
    }
    #[test]
    fn restore_from_trash_allowed() {
        let out = merge(
            &json!({"title":"a","deleted":true}),
            &json!({"title":"a","deleted":true}),
            &json!({"title":"a","deleted":false}),
        )
        .ok()
        .unwrap();
        assert_eq!(out["deleted"], false);
    }
}
