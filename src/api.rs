use super::*;
pub fn id(v: &V) -> Result<Uuid> {
    Uuid::parse_str(v.as_str().ok_or_else(invalid)?).map_err(|_| invalid())
}
pub async fn grants(State(app): State<App>, h: HeaderMap, Json(v): Json<V>) -> Reply {
    let a = auth(&app, &h, "native").await?;
    if v["revoke"] == true {
        sqlx::query("DELETE FROM sessions WHERE actor=$1 AND kind IN ('api','mcp')")
            .bind(a.uid)
            .execute(&app.pool)
            .await?;
        return Ok(Json(json!({"revoked":true})));
    }
    let kind = v["kind"].as_str().ok_or_else(invalid)?;
    if !matches!(kind, "api" | "mcp") {
        return Err(invalid());
    }
    let root = id(&v["project"])?;
    let key = token();
    if sqlx::query("INSERT INTO sessions(digest,actor,expires,kind,scope,writable) SELECT $1,$2,now()+interval '30 days',$3,$4,$5 FROM projects WHERE id=$6 AND root=id AND owner_id=$2").bind(digest(&key)).bind(a.uid).bind(kind).bind(root.to_string()).bind(v["write"]==true).bind(root).execute(&app.pool).await?.rows_affected()!=1{return Err(denied())}
    Ok(Json(json!({"token":key})))
}
pub async fn list(State(app): State<App>, h: HeaderMap) -> Reply {
    let a = auth(&app, &h, "api").await?;
    tasks::run(&app, &a, &json!({"changes":[]})).await
}
async fn add(app: &App, a: &Auth, mut body: V, key: Uuid) -> Reply {
    if !body.is_object() {
        return Err(invalid());
    }
    if body["project"].is_null() {
        body["project"] = json!(a.scope)
    }
    body["id"] = json!(key);
    if let Some(day) = body.get("dueDate") {
        body["day"] = day.clone()
    }
    let r = tasks::run(app, a, &json!({"changes":[{"mutation":key,"body":body}]})).await?;
    Ok(Json(
        r.0["tasks"]
            .as_array()
            .and_then(|ts| ts.iter().find(|t| t["id"] == key.to_string()))
            .cloned()
            .ok_or_else(denied)?,
    ))
}
pub async fn create(State(app): State<App>, h: HeaderMap, Json(body): Json<V>) -> Reply {
    let a = auth(&app, &h, "api").await?;
    let key = h
        .get("idempotency-key")
        .map(|x| Uuid::parse_str(x.to_str().unwrap_or("")).map_err(|_| invalid()))
        .transpose()?
        .unwrap_or_else(Uuid::new_v4);
    add(&app, &a, body, key).await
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
        "initialize" => {
            json!({"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"hina","version":env!("CARGO_PKG_VERSION")}})
        }
        "ping" => json!({}),
        "tools/list" => {
            let mut tools = vec![
                json!({"name":"list_tasks","description":"Read tasks in the authorized project","inputSchema":{"type":"object","properties":{}}}),
            ];
            if a.write {
                tools.push(json!({"name":"update_task","description":"Update one task at the specified revision","inputSchema":{"type":"object","properties":{"id":{"type":"string"},"rev":{"type":"integer"},"title":{"type":"string"},"done":{"type":"boolean"},"day":{"type":"string"},"priority":{"type":"integer"}},"required":["id","rev"],"additionalProperties":false}}));
                tools.push(json!({"name":"create_task","description":"Create a task","inputSchema":{"type":"object","properties":{"title":{"type":"string"},"day":{"type":"string"},"priority":{"type":"integer"}},"required":["title"],"additionalProperties":false}}))
            }
            json!({"tools":tools})
        }
        "tools/call" => {
            let args = &v["params"]["arguments"];
            let r = match v["params"]["name"].as_str() {
                Some("list_tasks") => tasks::run(&app, &a, &json!({"changes":[]})).await?.0,
                Some("update_task") if a.write => update(&app, &a, id(&args["id"])?, args).await?.0,
                Some("create_task") if a.write => {
                    let mut b = json!({"title":args["title"]});
                    for field in ["day", "priority"] {
                        if let Some(value) = args.get(field) {
                            b[field] = value.clone()
                        }
                    }
                    add(&app, &a, b, Uuid::new_v4()).await?.0
                }
                _ => return Err(denied()),
            };
            json!({"content":[{"type":"text","text":r.to_string()}]})
        }
        _ => return Ok(Json(
            json!({"jsonrpc":"2.0","id":rid,"error":{"code":-32601,"message":"Unknown method"}}),
        )
        .into_response()),
    };
    Ok(Json(json!({"jsonrpc":"2.0","id":rid,"result":result})).into_response())
}

async fn update(app: &App, a: &Auth, task: Uuid, patch: &V) -> Reply {
    if !a.write {
        return Err(denied());
    }
    let rev = patch["rev"].as_i64().ok_or_else(invalid)?;
    let current = tasks::run(app, a, &json!({"changes":[]})).await?.0;
    let base = current["tasks"]
        .as_array()
        .and_then(|ts| ts.iter().find(|t| t["id"] == task.to_string()))
        .ok_or_else(denied)?;
    if base["rev"] != rev {
        return Err(Error(StatusCode::CONFLICT, "conflict"));
    }
    let mut edit = base.clone();
    for k in [
        "title",
        "day",
        "time",
        "description",
        "priority",
        "color",
        "url",
        "fileUrl",
        "images",
        "done",
        "tags",
        "daily",
        "offset",
    ] {
        if let Some(value) = patch.get(k) {
            edit[k] = value.clone()
        }
    }
    let changed = tasks::run(
        app,
        a,
        &json!({"changes":[{"mutation":Uuid::new_v4(),"base":base,"body":edit}]}),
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
    axum::extract::Path(task): axum::extract::Path<Uuid>,
    h: HeaderMap,
    Json(body): Json<V>,
) -> Reply {
    let a = auth(&app, &h, "api").await?;
    update(&app, &a, task, &body).await
}
