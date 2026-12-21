use super::*;
const ACCESS: &str = "SELECT p.id FROM projects p WHERE p.owner_id=$1 OR EXISTS(SELECT 1 FROM members m WHERE m.actor=$1 AND m.project=p.root)";
pub async fn project(State(app): State<App>, h: HeaderMap, Json(v): Json<V>) -> Reply {
    let a = auth(&app, &h, "native").await?;
    let mut tx = app.pool.begin().await?;
    if let Some(login) = v["share"].as_str() {
        let root = api::id(&v["project"])?;
        let allowed:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM projects WHERE owner_id=$1 AND id=$2 AND root=id AND name NOT IN ('inbox','date'))").bind(a.uid).bind(root).fetch_one(&mut *tx).await?;
        if !allowed {
            return Err(denied());
        }
        let user: Uuid = sqlx::query_scalar(
            "SELECT id FROM accounts WHERE login=$1 AND NOT admin AND NOT disabled",
        )
        .bind(login.to_ascii_lowercase())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(invalid)?;
        let q = if v["remove"] == true {
            "DELETE FROM members WHERE project=$1 AND actor=$2"
        } else {
            "INSERT INTO members VALUES($1,$2) ON CONFLICT DO NOTHING"
        };
        sqlx::query(q)
            .bind(root)
            .bind(user)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(Json(json!({"ok":true})));
    }
    let id = api::id(&v["id"])?;
    let name = v["name"].as_str().ok_or_else(invalid)?.trim();
    if matches!(name, "" | "date" | "inbox") || name.len() > 256 {
        return Err(invalid());
    }
    let parent = if v["parent"].is_string() {
        Some(api::id(&v["parent"])?)
    } else {
        None
    };
    let root = if let Some(p) = parent {
        sqlx::query_scalar("SELECT root FROM projects WHERE id=$1 AND owner_id=$2 AND name NOT IN ('inbox','date')").bind(p).bind(a.uid).fetch_optional(&mut *tx).await?.ok_or_else(denied)?
    } else {
        id
    };
    let icon = v["icon"].as_str().unwrap_or("📂");
    if icon.len() > 128 {
        return Err(invalid());
    }
    sqlx::query("INSERT INTO projects VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING")
        .bind(id)
        .bind(a.uid)
        .bind(name)
        .bind(icon)
        .bind(parent)
        .bind(root)
        .execute(&mut *tx)
        .await?;
    let same:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM projects WHERE id=$1 AND owner_id=$2 AND name=$3 AND root=$4 AND parent IS NOT DISTINCT FROM $5)").bind(id).bind(a.uid).bind(name).bind(root).bind(parent).fetch_one(&mut *tx).await?;
    if !same {
        return Err(denied());
    }
    tx.commit().await?;
    Ok(Json(json!({"id":id})))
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
            "rev" | "by" | "updated" | "successor" | "completedAt" | "byName"
        ) || v == &base[k]
        {
            continue;
        }
        if !old.is_null() && old[k] != base[k] && old[k] != *v {
            return Err(Error(StatusCode::CONFLICT, "conflict"));
        }
        out[k] = v.clone()
    }
    if old["deleted"] == true && base["deleted"] != true {
        return Err(Error(StatusCode::CONFLICT, "trashed"));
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
        "tags",
        "offset",
    ] {
        if out.get(key).is_some_and(|v| !v.is_string()) {
            return Err(invalid());
        }
    }
    for key in ["daily", "deleted", "done"] {
        if out.get(key).is_some_and(|v| !v.is_boolean()) {
            return Err(invalid());
        }
    }
    if out["daily"] == true && out["day"].as_str().unwrap_or("").is_empty() {
        return Err(invalid());
    }
    if let Some(time) = out["time"].as_str().filter(|t| !t.is_empty()) {
        chrono::NaiveTime::parse_from_str(time, "%H:%M").map_err(|_| invalid())?;
    }
    if let Some(images) = out.get("images") {
        let images = images.as_array().ok_or_else(invalid)?;
        if images.len() > 100 {
            return Err(invalid());
        }
        for image in images {
            if image.get("local").is_some()
                || !(image["url"]
                    .as_str()
                    .is_some_and(|u| u.starts_with("https://"))
                    || api::id(&image["uploadId"]).is_ok())
            {
                return Err(invalid());
            }
        }
    }
    if let Some(p) = out.get("priority") {
        if !matches!(p.as_u64(), Some(1..=4)) {
            return Err(invalid());
        }
    }
    Ok(out)
}
pub async fn run(app: &App, a: &Auth, v: &V) -> Reply {
    let mut tx = app.pool.begin().await?;
    let changes = v["changes"].as_array().ok_or_else(invalid)?;
    if changes.len() > 256 {
        return Err(invalid());
    }
    if !a.write && !changes.is_empty() {
        return Err(denied());
    }
    let scope = a
        .scope
        .as_ref()
        .map(|x| Uuid::parse_str(x).map_err(|_| invalid()))
        .transpose()?;
    let projects:Vec<V>=sqlx::query_scalar(&format!("SELECT jsonb_build_object('id',id,'name',name,'icon',icon,'parent',parent,'root',root,'owner',owner_id,'shared',EXISTS(SELECT 1 FROM members WHERE project=p.root)) FROM projects p WHERE id IN ({ACCESS}) AND ($2::uuid IS NULL OR root=$2) ORDER BY name,id")).bind(a.uid).bind(scope).fetch_all(&mut *tx).await?;
    let allowed = |id: Uuid| projects.iter().any(|p| p["id"] == id.to_string());
    if scope.is_some() && projects.is_empty() {
        return Err(denied());
    }
    for c in changes {
        let edit = &c["body"];
        let id = api::id(&edit["id"])?;
        let m = api::id(&c["mutation"])?;
        let d = digest(&c.to_string());
        if sqlx::query("INSERT INTO receipts VALUES($1,$2,$3) ON CONFLICT DO NOTHING")
            .bind(a.uid)
            .bind(m)
            .bind(&d)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            == 0
        {
            let prior: String =
                sqlx::query_scalar("SELECT digest FROM receipts WHERE actor=$1 AND mutation=$2")
                    .bind(a.uid)
                    .bind(m)
                    .fetch_one(&mut *tx)
                    .await?;
            if prior != d {
                return Err(Error(StatusCode::CONFLICT, "key_reuse"));
            }
            continue;
        }
        let row = sqlx::query("SELECT project,body,rev FROM tasks WHERE id=$1 FOR UPDATE")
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
        if old.is_null() != c["base"].is_null() {
            return Err(Error(StatusCode::CONFLICT, "conflict"));
        }
        let mut body = merge(&old, &c["base"], edit)?;
        let project = api::id(&body["project"])?;
        if !allowed(project) || api::id(&body["id"])? != id {
            return Err(denied());
        }
        if !old.is_null() && old == body {
            continue;
        }
        if old["successor"].is_string() && body["done"] != true {
            return Err(Error(StatusCode::CONFLICT, "series_already_advanced"));
        }
        if body["done"] == true && old["done"] != true {
            body["by"] = json!(a.uid);
            let name: String = sqlx::query_scalar("SELECT login FROM accounts WHERE id=$1")
                .bind(a.uid)
                .fetch_one(&mut *tx)
                .await?;
            body["byName"] = json!(name);
            body["completedAt"] = json!(chrono::Utc::now().to_rfc3339());
            if body["daily"] == true && body["deleted"] != true {
                let first = body["day"]
                    .as_str()
                    .ok_or_else(invalid)?
                    .parse::<chrono::NaiveDate>()
                    .map_err(|_| invalid())?;
                let next = first
                    .max(chrono::Utc::now().date_naive())
                    .succ_opt()
                    .ok_or_else(invalid)?;
                let child = Uuid::new_v4();
                let mut successor = body.clone();
                for k in ["by", "byName", "completedAt", "successor"] {
                    successor[k] = V::Null
                }
                successor["done"] = json!(false);
                successor["day"] = json!(next.to_string());
                successor["id"] = json!(child);
                successor["rev"] = json!(1);
                body["successor"] = json!(child);
                sqlx::query("INSERT INTO tasks(id,project,body) VALUES($1,$2,$3)")
                    .bind(child)
                    .bind(project)
                    .bind(successor)
                    .execute(&mut *tx)
                    .await?;
            }
        } else if body["done"] != true {
            for k in ["by", "byName", "completedAt"] {
                body[k] = V::Null
            }
        }
        body["rev"] = json!(rev + 1);
        if rev == 0 {
            sqlx::query("INSERT INTO tasks(id,project,body) VALUES($1,$2,$3)")
                .bind(id)
                .bind(project)
                .bind(&body)
                .execute(&mut *tx)
                .await?;
        } else {
            sqlx::query("UPDATE tasks SET project=$2,body=$3,rev=rev+1,updated=now() WHERE id=$1")
                .bind(id)
                .bind(project)
                .bind(&body)
                .execute(&mut *tx)
                .await?;
        }
        let action = if body["deleted"] == true {
            "trash"
        } else if body["done"] == true && old["done"] != true {
            "complete"
        } else if rev == 0 {
            "create"
        } else {
            "edit"
        };
        sqlx::query("INSERT INTO events(project,actor,task,action) VALUES($1,$2,$3,$4)")
            .bind(project)
            .bind(a.uid)
            .bind(id)
            .bind(action)
            .execute(&mut *tx)
            .await?;
    }
    let ids = projects
        .iter()
        .map(|p| api::id(&p["id"]))
        .collect::<Result<Vec<_>>>()?;
    let tasks: Vec<V> =
        sqlx::query_scalar("SELECT body FROM tasks WHERE project=ANY($1) ORDER BY updated DESC,id")
            .bind(&ids)
            .fetch_all(&mut *tx)
            .await?;
    let events:Vec<V>=sqlx::query_scalar("SELECT jsonb_build_object('id',seq,'actor',login,'task',task,'action',action) FROM events JOIN accounts ON actor=id WHERE project=ANY($1) AND actor!=$2 ORDER BY seq DESC LIMIT 50").bind(ids).bind(a.uid).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"projects":projects,"tasks":tasks,"events":events}),
    ))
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
}
