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
        "SELECT inbox_project, date_project, default_reminder_time, sort_mode, extra, rev \
         FROM user_preferences WHERE actor=$1",
    )
    .bind(uid)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(r) = row {
        Ok(json!({
            "inboxProject": r.get::<Option<Uuid>, _>("inbox_project"),
            "dateProject": r.get::<Option<Uuid>, _>("date_project"),
            "defaultReminderTime": r.get::<String, _>("default_reminder_time"),
            "sortMode": r.get::<String, _>("sort_mode"),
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
        Ok(json!({
            "inboxProject": inbox,
            "dateProject": date,
            "defaultReminderTime": "09:00",
            "sortMode": "manual",
            "extra": {},
            "rev": 0
        }))
    }
}

pub async fn get_preferences(State(app): State<App>, h: HeaderMap) -> Reply {
    let a = auth(&app, &h, "native").await?;
    let mut tx = app.pool.begin().await?;
    let prefs = fetch_preferences(&mut tx, a.uid).await?;
    tx.commit().await?;
    Ok(Json(prefs))
}

pub async fn patch_preferences(State(app): State<App>, h: HeaderMap, Json(v): Json<V>) -> Reply {
    let a = auth(&app, &h, "native").await?;
    let mut tx = app.pool.begin().await?;
    let current = fetch_preferences(&mut tx, a.uid).await?;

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
    for pid in [inbox_project, date_project].into_iter().flatten() {
        let ok: bool = query_scalar(
            "SELECT EXISTS(SELECT 1 FROM projects p WHERE p.id=$1 AND p.deleted_at IS NULL \
             AND (p.owner_id=$2 OR EXISTS(SELECT 1 FROM members m WHERE m.actor=$2 AND m.project=p.root)))",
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

pub async fn list_projects_api(State(app): State<App>, h: HeaderMap) -> Reply {
    let a = project_actor(&app, &h).await?;
    if !a.can("projects:read") {
        return Err(denied());
    }
    let mut tx = app.pool.begin().await?;
    let projects = fetch_projects(&mut tx, &a).await?;
    tx.commit().await?;
    Ok(Json(json!({"projects": projects})))
}

pub async fn create_or_share_project(app: &App, a: &Auth, v: &V) -> Reply {
    let mut tx = app.pool.begin().await?;
    if let Some(login) = v["share"].as_str() {
        let root = api::id(&v["project"])?;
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
        if v["remove"] == true {
            query("DELETE FROM members WHERE project=$1 AND actor=$2")
                .bind(root)
                .bind(user)
                .execute(&mut *tx)
                .await?;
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
             AND (owner_id=$2 OR EXISTS(SELECT 1 FROM members m WHERE m.actor=$2 AND m.project=root))",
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
    let is_member: bool =
        query_scalar("SELECT EXISTS(SELECT 1 FROM members WHERE project=$1 AND actor=$2)")
            .bind(root)
            .bind(a.uid)
            .fetch_one(&mut *tx)
            .await?;
    if (owner != a.uid && !is_member) || !a.allows_root(root) {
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
    query("UPDATE projects SET deleted_at=now(), updated_at=now() WHERE id=ANY($1)")
        .bind(&sub_ids)
        .execute(&mut *tx)
        .await?;
    query(
        "UPDATE tasks SET deleted_at=COALESCE(deleted_at,now()), \
         body=jsonb_set(body,'{deleted}','true'::jsonb,true), rev=rev+1, updated=now() \
         WHERE project=ANY($1)",
    )
    .bind(&sub_ids)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let _ = app.updates.send(root);
    Ok(Json(json!({"ok": true, "deleted": sub_ids.len()})))
}

pub async fn update_member_settings(
    State(app): State<App>,
    Path(root): Path<Uuid>,
    h: HeaderMap,
    Json(v): Json<V>,
) -> Reply {
    let a = auth(&app, &h, "native").await?;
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
        "SELECT color,notify_create,notify_edit,notify_delete,notify_complete,notify_comment,notify_invite \
         FROM members WHERE project=$1 AND actor=$2 FOR UPDATE",
    )
    .bind(root)
    .bind(target_actor)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(not_found)?;
    let color = v["color"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| row.get("color"));
    if !valid_color(&color) {
        return Err(invalid());
    }
    query(
        "UPDATE members SET color=$3, notify_create=$4, notify_edit=$5, notify_delete=$6, \
         notify_complete=$7, notify_comment=$8, notify_invite=$9 WHERE project=$1 AND actor=$2",
    )
    .bind(root)
    .bind(target_actor)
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
            out[k] = details::children(old, base, edit)?;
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
        let parsed: repeats::RecurrenceRule =
            serde_json::from_value(rec.clone()).map_err(|_| invalid())?;
        if !repeats::validate_rule(&parsed) {
            return Err(invalid());
        }
        out["daily"] = json!(true);
        out["repeat"] = json!(parsed.freq);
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
    if out["daily"] == true
        && (out["day"] != old["day"]
            || out["repeat"] != old["repeat"]
            || out["recurrence"] != old["recurrence"]
            || !old["anchorDay"].is_number())
    {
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

pub async fn run(app: &App, a: &Auth, v: &V) -> Reply {
    let mut tx = app.pool.begin().await?;
    query("SELECT actor FROM members WHERE actor=$1 FOR SHARE")
        .bind(a.uid)
        .execute(&mut *tx)
        .await?;
    let changes = v["changes"].as_array().ok_or_else(invalid)?;
    if changes.len() > 256 {
        return Err(invalid());
    }
    let projects = fetch_projects(&mut tx, a).await?;
    let allowed = |id: Uuid| projects.iter().any(|p| p["id"] == id.to_string());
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
    let mut last_action: Option<&'static str> = None;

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
        let row = query("SELECT project,body,rev FROM tasks WHERE id=$1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
        let (old, rev) = if let Some(r) = row {
            if !allowed(r.get("project")) {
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
        if rev > 0 {
            if edit["deleted"] == true && old["deleted"] != true && !a.can("tasks:delete") {
                return Err(denied());
            }
            if !a.can("tasks:update")
                && !(edit.get("comments").is_some() && a.can("comments:write"))
            {
                return Err(denied());
            }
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
                    | "title"
                    | "priority"
                    | "day"
                    | "time"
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
        if !allowed(project) || api::id(&body["id"])? != id {
            return Err(denied());
        }
        if let Some(images) = body["images"].as_array() {
            let uploads = images
                .iter()
                .filter(|img| img.get("uploadId").is_some())
                .map(|img| api::id(&img["uploadId"]))
                .collect::<Result<std::collections::HashSet<_>>>()?;
            if !uploads.is_empty() {
                let count: i64 =
                    query_scalar("SELECT count(*) FROM images WHERE id=ANY($1) AND project=$2")
                        .bind(uploads.iter().copied().collect::<Vec<_>>())
                        .bind(project)
                        .fetch_one(&mut *tx)
                        .await?;
                if count != uploads.len() as i64 {
                    return Err(denied());
                }
            }
        }
        if !old.is_null() && old["project"] != body["project"] {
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
        }
        if !old.is_null() && old == body {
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
            body["completedAt"] = json!(chrono::Utc::now().to_rfc3339());
            if body["daily"] == true && body["deleted"] != true {
                let next_date =
                    repeats::next_after_completion(&body, chrono::Utc::now().date_naive())
                        .map_err(|_| invalid())?;
                if let Some(next) = next_date {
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
                        rec.insert("completedCount".into(), json!(prev_cnt + 1));
                    }
                    let prev_cnt = successor["completedCount"].as_u64().unwrap_or(0);
                    successor["completedCount"] = json!(prev_cnt + 1);
                    if let Some(children) = successor.get_mut("subtasks").and_then(V::as_array_mut)
                    {
                        for item in children {
                            item["done"] = json!(false)
                        }
                    }
                    successor["day"] = json!(next.to_string());
                    successor["id"] = json!(child);
                    successor["rev"] = json!(1);
                    body["successor"] = json!(child);
                    let s_tags = extract_tags(&successor);
                    let s_sort = successor["sortOrder"].as_str().unwrap_or("n").to_owned();
                    query(
                        "INSERT INTO tasks(id,project,body,due_day,done,deleted_at,sort_order,tags) \
                         VALUES($1,$2,$3,$4::date,false,NULL,$5,$6)",
                    )
                    .bind(child)
                    .bind(project)
                    .bind(&successor)
                    .bind(next.to_string())
                    .bind(&s_sort)
                    .bind(&s_tags)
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

        if rev == 0 {
            query(
                "INSERT INTO tasks(id,project,body,due_day,done,deleted_at,sort_order,tags) \
                 VALUES($1,$2,$3,$4::date,$5,CASE WHEN $6 THEN now() ELSE NULL END,$7,$8)",
            )
            .bind(id)
            .bind(project)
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
                "UPDATE tasks SET project=$2,body=$3,rev=rev+1,updated=now(),\
                 due_day=$4::date,done=$5,deleted_at=CASE WHEN $6 THEN COALESCE(deleted_at,now()) ELSE NULL END,sort_order=$7,tags=$8 WHERE id=$1",
            )
            .bind(id)
            .bind(project)
            .bind(&body)
            .bind(&due_day)
            .bind(done_flag)
            .bind(deleted_flag)
            .bind(&sort_order)
            .bind(&tags)
            .execute(&mut *tx)
            .await?;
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
        last_action = Some(action);
        query("INSERT INTO events(project,actor,task,action) VALUES($1,$2,$3,$4)")
            .bind(project)
            .bind(a.uid)
            .bind(id)
            .bind(action)
            .execute(&mut *tx)
            .await?;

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
    let cursor: i64 = query_scalar("SELECT coalesce(max(seq),0) FROM events WHERE project=ANY($1)")
        .bind(&ids)
        .fetch_one(&mut *tx)
        .await?;
    let (tasks, versions, removed, delta) = delta::snapshot(&mut tx, &ids, v).await?;
    let events: Vec<V> = query_scalar(
        "SELECT jsonb_build_object('id',seq,'actor',login,'task',task,'action',action,'project',project,'created',created) \
         FROM events JOIN accounts ON actor=id WHERE project=ANY($1) AND actor!=$2 ORDER BY seq DESC LIMIT 50",
    )
    .bind(&ids)
    .bind(a.uid)
    .fetch_all(&mut *tx)
    .await?;
    let preferences = fetch_preferences(&mut tx, a.uid).await?;
    push::enqueue(
        &mut tx,
        &touched.iter().copied().collect::<Vec<_>>(),
        a.family,
        last_action,
    )
    .await?;
    tx.commit().await?;
    for root in touched {
        let _ = app.updates.send(root);
    }
    Ok(Json(json!({
        "serverId": app.server_id,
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
        "SELECT coalesce(max(seq),0) FROM events WHERE project IN (SELECT id FROM projects WHERE root=ANY($1))",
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
