use super::*;
use axum::extract::Path;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs},
    time::Duration,
};

const VALID_EVENTS: &[&str] = &[
    "task.created",
    "task.updated",
    "task.completed",
    "task.deleted",
    "task.restored",
    "comment.added",
    "project.created",
    "project.updated",
    "project.shared",
];

pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || v4.is_unspecified()
                || (o[0] == 100 && (64..=127).contains(&o[1])) // RFC 6598 CG-NAT
                || o[0] == 0
                || o[0] >= 240
                || v4 == Ipv4Addr::new(169, 254, 169, 254)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation
                || (seg[0] == 0x2001 && seg[1] == 0x0000) // Teredo
                || seg[0] == 0x2002 // 6to4
                || (seg[0] == 0x0064 && seg[1] == 0xff9b) // NAT64
                || (seg[0] == 0
                    && seg[1] == 0
                    && seg[2] == 0
                    && seg[3] == 0
                    && seg[4] == 0
                    && seg[5] == 0) // deprecated IPv4-compatible ::/96
                || v6 == Ipv6Addr::LOCALHOST
        }
    }
}

async fn load_allowed_origins(pool: &PgPool) -> Vec<String> {
    query_scalar::<_, V>("SELECT value FROM server_settings WHERE key='webhook_allowed_origins'")
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .and_then(|v| v.as_array().cloned())
        .map(|arr| {
            arr.into_iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn origin_matches(parsed: &url::Url, allowed: &[String]) -> bool {
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let port = parsed.port_or_known_default();
    allowed.iter().any(|raw| {
        url::Url::parse(raw.trim()).ok().is_some_and(|a| {
            a.scheme() == parsed.scheme()
                && a.host_str().is_some_and(|ah| ah.eq_ignore_ascii_case(host))
                && a.port_or_known_default() == port
        })
    })
}

pub fn validate_webhook_url_with_allowlist(
    raw: &str,
    allowed_origins: &[String],
) -> Result<url::Url> {
    let allow_local = env::var("HINA_ALLOW_LOOPBACK_WEBHOOKS").as_deref() == Ok("yes");
    let parsed = url::Url::parse(raw).map_err(|_| ssrf_blocked())?;
    let explicit_ok = origin_matches(&parsed, allowed_origins);
    let scheme_ok =
        parsed.scheme() == "https" || ((allow_local || explicit_ok) && parsed.scheme() == "http");
    if !scheme_ok
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || raw.len() > 2048
    {
        return Err(ssrf_blocked());
    }
    let host = parsed.host_str().ok_or_else(ssrf_blocked)?;
    let clean_host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if !allow_local && !explicit_ok {
        if clean_host.eq_ignore_ascii_case("localhost")
            || clean_host.ends_with(".local")
            || clean_host.ends_with(".internal")
        {
            return Err(ssrf_blocked());
        }
        if let Ok(ip) = clean_host.parse::<IpAddr>() {
            if is_private_ip(ip) {
                return Err(ssrf_blocked());
            }
        }
    }
    Ok(parsed)
}

#[derive(Debug)]
struct PinnedResolver(Vec<std::net::SocketAddr>);

impl ureq::unversioned::resolver::Resolver for PinnedResolver {
    fn resolve(
        &self,
        _uri: &ureq::http::Uri,
        _config: &ureq::config::Config,
        _timeout: ureq::unversioned::transport::NextTimeout,
    ) -> std::result::Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let mut out = self.empty();
        for addr in &self.0 {
            if out.len() < 16 {
                out.push(*addr);
            }
        }
        if out.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(out)
    }
}

fn resolve_and_validate_with_allowlist(
    url: &url::Url,
    allowed_origins: &[String],
) -> Result<Vec<std::net::SocketAddr>> {
    let allow_local = env::var("HINA_ALLOW_LOOPBACK_WEBHOOKS").as_deref() == Ok("yes");
    let raw_host = url.host_str().ok_or_else(ssrf_blocked)?;
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs: Vec<std::net::SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![std::net::SocketAddr::new(ip, port)]
    } else {
        (host, port)
            .to_socket_addrs()
            .map_err(|_| ssrf_blocked())?
            .collect()
    };
    if addrs.is_empty() {
        return Err(ssrf_blocked());
    }
    if !allow_local && !origin_matches(url, allowed_origins) {
        for addr in &addrs {
            if is_private_ip(addr.ip()) {
                return Err(ssrf_blocked());
            }
        }
    }
    Ok(addrs)
}

async fn webhook_actor(app: &App, h: &HeaderMap) -> Result<Auth> {
    match auth(app, h, "native").await {
        Ok(a) => Ok(a),
        Err(Error {
            status: StatusCode::FORBIDDEN,
            ..
        }) => auth(app, h, "api").await,
        Err(e) => Err(e),
    }
}

pub async fn list(State(app): State<App>, h: HeaderMap) -> Reply {
    let a = webhook_actor(&app, &h).await?;
    if !a.can("webhooks:manage") {
        return Err(denied());
    }
    let rows: Vec<V> = query_scalar(
        "SELECT jsonb_build_object('id',id,'name',name,'url',url,'projectIds',project_ids,\
         'events',events,'active',active,'createdAt',created_at,'lastStatus',last_status,\
         'lastError',last_error,'lastTriggeredAt',last_triggered_at) \
         FROM webhooks WHERE actor=$1 ORDER BY created_at DESC",
    )
    .bind(a.uid)
    .fetch_all(&app.pool)
    .await?;
    Ok(Json(json!({"webhooks": rows})))
}

pub async fn create(State(app): State<App>, h: HeaderMap, Json(v): Json<V>) -> Reply {
    let a = webhook_actor(&app, &h).await?;
    if !a.can("webhooks:manage") {
        return Err(denied());
    }
    let name = v["name"].as_str().unwrap_or("").trim();
    if name.is_empty() || name.len() > 120 {
        return Err(invalid());
    }
    let url_str = v["url"].as_str().ok_or_else(invalid)?.trim();
    let allowed_origins = load_allowed_origins(&app.pool).await;
    validate_webhook_url_with_allowlist(url_str, &allowed_origins)?;
    let events: Vec<String> = match v["events"].as_array() {
        Some(arr) if !arr.is_empty() => {
            let mut out = Vec::new();
            for item in arr {
                let s = item.as_str().ok_or_else(invalid)?;
                if !VALID_EVENTS.contains(&s) {
                    return Err(invalid());
                }
                if !out.iter().any(|x| x == s) {
                    out.push(s.to_owned());
                }
            }
            out
        }
        _ => VALID_EVENTS.iter().map(|s| (*s).to_owned()).collect(),
    };
    let mut project_ids: Vec<Uuid> = Vec::new();
    if let Some(raw_pids) = v.get("projectIds").filter(|x| !x.is_null()) {
        let arr = raw_pids.as_array().ok_or_else(invalid)?;
        for item in arr {
            let pid = api::id(item)?;
            let root: Option<Uuid> = query_scalar(
                "SELECT p.root FROM projects p WHERE p.id=$1 AND p.deleted_at IS NULL \
                 AND (p.owner_id=$2 OR EXISTS(SELECT 1 FROM members m WHERE m.actor=$2 AND m.project=p.root))",
            )
            .bind(pid)
            .bind(a.uid)
            .fetch_optional(&app.pool)
            .await?;
            let Some(root) = root else {
                return Err(denied());
            };
            if !a.allows_root(root) {
                return Err(denied());
            }
            project_ids.push(pid);
        }
    }
    if project_ids.is_empty() && !a.all_projects {
        return Err(denied());
    }
    let count: i64 = query_scalar("SELECT count(*) FROM webhooks WHERE actor=$1")
        .bind(a.uid)
        .fetch_one(&app.pool)
        .await?;
    if count >= 25 {
        return Err(payload_too_large("webhooks"));
    }
    let secret = v["secret"]
        .as_str()
        .filter(|s| (16..=128).contains(&s.len()))
        .map(str::to_owned)
        .unwrap_or_else(token);
    let id = Uuid::new_v4();
    let mut tx = app.pool.begin().await?;
    query(
        "INSERT INTO webhooks(id,actor,name,url,secret_enc,project_ids,events,active) \
         VALUES($1,$2,$3,$4,$5,$6,$7,true)",
    )
    .bind(id)
    .bind(a.uid)
    .bind(name)
    .bind(url_str)
    .bind(seal(&app, &secret)?)
    .bind(&project_ids)
    .bind(&events)
    .execute(&mut *tx)
    .await?;
    security::audit(&mut tx, a.uid, "webhook_create", Some(id)).await?;
    tx.commit().await?;
    Ok(Json(json!({
        "id": id,
        "name": name,
        "url": url_str,
        "secret": secret,
        "projectIds": project_ids,
        "events": events,
        "active": true
    })))
}

pub async fn remove(State(app): State<App>, Path(id): Path<Uuid>, h: HeaderMap) -> Reply {
    let a = webhook_actor(&app, &h).await?;
    if !a.can("webhooks:manage") {
        return Err(denied());
    }
    let mut tx = app.pool.begin().await?;
    let deleted = query("DELETE FROM webhooks WHERE id=$1 AND actor=$2")
        .bind(id)
        .bind(a.uid)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if deleted == 0 {
        return Err(not_found());
    }
    security::audit(&mut tx, a.uid, "webhook_delete", Some(id)).await?;
    tx.commit().await?;
    Ok(Json(json!({"ok": true})))
}

pub async fn enqueue(
    tx: &mut security::Tx<'_>,
    project: Uuid,
    root: Uuid,
    event_name: &str,
    payload: V,
) -> Result<()> {
    let hooks: Vec<Uuid> = query_scalar(
        "SELECT w.id FROM webhooks w JOIN accounts a ON a.id=w.actor \
         WHERE w.active AND NOT a.disabled \
         AND $1 = ANY(w.events) \
         AND (cardinality(w.project_ids)=0 OR $2 = ANY(w.project_ids) OR $3 = ANY(w.project_ids)) \
         AND (EXISTS(SELECT 1 FROM projects p WHERE p.id=$2 AND p.owner_id=w.actor) \
              OR EXISTS(SELECT 1 FROM members m WHERE m.project=$3 AND m.actor=w.actor))",
    )
    .bind(event_name)
    .bind(project)
    .bind(root)
    .fetch_all(&mut **tx)
    .await?;
    for hook in hooks {
        query(
            "INSERT INTO webhook_deliveries(id,webhook_id,event_name,payload,project,root) VALUES($1,$2,$3,$4,$5,$6)",
        )
        .bind(Uuid::new_v4())
        .bind(hook)
        .bind(event_name)
        .bind(&payload)
        .bind(project)
        .bind(root)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

async fn dispatch_once(app: &App) -> Result<usize> {
    let jobs = query(
        "WITH claimed AS ( \
           SELECT id FROM webhook_deliveries WHERE next_due <= now() \
           ORDER BY next_due LIMIT 12 FOR UPDATE SKIP LOCKED \
         ) \
         UPDATE webhook_deliveries SET attempts = attempts + 1, \
           next_due = now() + (interval '15 seconds' * greatest(1, power(2, least(attempts, 6))::int)) \
         WHERE id IN (SELECT id FROM claimed) \
         RETURNING id, webhook_id, event_name, payload, attempts, project, root",
    )
    .fetch_all(&app.pool)
    .await?;
    let count = jobs.len();
    for row in jobs {
        let delivery_id: Uuid = row.get("id");
        let webhook_id: Uuid = row.get("webhook_id");
        let event_name: String = row.get("event_name");
        let payload: V = row.get("payload");
        let attempts: i32 = row.get("attempts");
        let del_project: Option<Uuid> = row.get("project");
        let del_root: Option<Uuid> = row.get("root");

        let hook = query(
            "SELECT w.url, w.secret_enc, w.active, w.actor, a.disabled FROM webhooks w \
             JOIN accounts a ON a.id=w.actor WHERE w.id=$1",
        )
        .bind(webhook_id)
        .fetch_optional(&app.pool)
        .await?;
        let Some(hook) = hook else {
            query("DELETE FROM webhook_deliveries WHERE id=$1")
                .bind(delivery_id)
                .execute(&app.pool)
                .await?;
            continue;
        };
        let active: bool = hook.get("active");
        let disabled: bool = hook.get("disabled");
        let actor: Uuid = hook.get("actor");
        if !active || disabled {
            query("DELETE FROM webhook_deliveries WHERE id=$1")
                .bind(delivery_id)
                .execute(&app.pool)
                .await?;
            continue;
        }
        if let (Some(dp), Some(dr)) = (del_project, del_root) {
            let still_member: bool = query_scalar(
                "SELECT EXISTS(SELECT 1 FROM projects p WHERE p.id=$1 AND p.owner_id=$3) \
                 OR EXISTS(SELECT 1 FROM members m WHERE m.project=$2 AND m.actor=$3)",
            )
            .bind(dp)
            .bind(dr)
            .bind(actor)
            .fetch_one(&app.pool)
            .await?;
            if !still_member {
                query("DELETE FROM webhook_deliveries WHERE id=$1")
                    .bind(delivery_id)
                    .execute(&app.pool)
                    .await?;
                continue;
            }
        }
        let url_str: String = hook.get("url");
        let secret_blob: Vec<u8> = hook.get("secret_enc");
        let Ok(secret) = unseal(app, &secret_blob) else {
            query("UPDATE webhooks SET last_error='decrypt_failed', last_triggered_at=now() WHERE id=$1")
                .bind(webhook_id)
                .execute(&app.pool)
                .await?;
            query("DELETE FROM webhook_deliveries WHERE id=$1")
                .bind(delivery_id)
                .execute(&app.pool)
                .await?;
            continue;
        };

        let body_bytes = serde_json::to_vec(&json!({
            "id": delivery_id,
            "event": event_name,
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "data": payload
        }))
        .unwrap_or_default();
        let sig = format!(
            "sha256={}",
            hex::encode(hmac_sha256(secret.as_bytes(), &body_bytes))
        );
        let delivery_hdr = delivery_id.to_string();
        let event_hdr = event_name.clone();
        let url_clone = url_str.clone();
        let allowed_origins = load_allowed_origins(&app.pool).await;

        let outcome = tokio::task::spawn_blocking(move || -> std::result::Result<u16, String> {
            let parsed = validate_webhook_url_with_allowlist(&url_clone, &allowed_origins)
                .map_err(|_| "blocked_url".to_owned())?;
            let pinned_addrs = resolve_and_validate_with_allowlist(&parsed, &allowed_origins)
                .map_err(|_| "ssrf_blocked".to_owned())?;
            let cfg = ureq::config::Config::builder()
                .max_redirects(0)
                .timeout_global(Some(Duration::from_secs(10)))
                .build();
            let agent = ureq::Agent::with_parts(
                cfg,
                ureq::unversioned::transport::DefaultConnector::default(),
                PinnedResolver(pinned_addrs),
            );
            let resp = agent
                .post(&url_clone)
                .header("content-type", "application/json")
                .header("x-hina-event", &event_hdr)
                .header("x-hina-delivery", &delivery_hdr)
                .header("x-hina-signature-256", &sig)
                .send(body_bytes.as_slice())
                .map_err(|e| match e {
                    ureq::Error::StatusCode(c) => format!("HTTP {c}"),
                    _ => "network_error".to_owned(),
                })?;
            Ok(resp.status().as_u16())
        })
        .await
        .unwrap_or_else(|_| Err("worker_error".into()));

        match outcome {
            Ok(status) if (200..300).contains(&status) => {
                query("UPDATE webhooks SET last_status=$2,last_error=NULL,last_triggered_at=now() WHERE id=$1")
                    .bind(webhook_id)
                    .bind(status as i32)
                    .execute(&app.pool)
                    .await?;
                query("DELETE FROM webhook_deliveries WHERE id=$1")
                    .bind(delivery_id)
                    .execute(&app.pool)
                    .await?;
            }
            Ok(status) => {
                let err_msg = format!("HTTP {status}");
                query("UPDATE webhooks SET last_status=$2,last_error=$3,last_triggered_at=now() WHERE id=$1")
                    .bind(webhook_id)
                    .bind(status as i32)
                    .bind(&err_msg)
                    .execute(&app.pool)
                    .await?;
                if attempts >= 5 {
                    query("DELETE FROM webhook_deliveries WHERE id=$1")
                        .bind(delivery_id)
                        .execute(&app.pool)
                        .await?;
                } else {
                    query("UPDATE webhook_deliveries SET last_error=$2 WHERE id=$1")
                        .bind(delivery_id)
                        .bind(&err_msg)
                        .execute(&app.pool)
                        .await?;
                }
            }
            Err(err) => {
                query("UPDATE webhooks SET last_status=NULL,last_error=$2,last_triggered_at=now() WHERE id=$1")
                    .bind(webhook_id)
                    .bind(&err)
                    .execute(&app.pool)
                    .await?;
                if attempts >= 5 || err == "blocked_url" || err == "ssrf_blocked" {
                    query("DELETE FROM webhook_deliveries WHERE id=$1")
                        .bind(delivery_id)
                        .execute(&app.pool)
                        .await?;
                } else {
                    query("UPDATE webhook_deliveries SET last_error=$2 WHERE id=$1")
                        .bind(delivery_id)
                        .bind(&err)
                        .execute(&app.pool)
                        .await?;
                }
            }
        }
    }
    Ok(count)
}

pub async fn worker(app: App) {
    loop {
        let delay = match dispatch_once(&app).await {
            Ok(12) => 200,
            Ok(_) => 1500,
            Err(_) => {
                eprintln!("HINA-WH01 webhook worker queue error");
                10_000
            }
        };
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_and_loopback_ips() {
        assert!(is_private_ip("127.0.0.1".parse().unwrap()));
        assert!(is_private_ip("10.0.0.5".parse().unwrap()));
        assert!(is_private_ip("192.168.1.1".parse().unwrap()));
        assert!(is_private_ip("169.254.169.254".parse().unwrap()));
        assert!(is_private_ip("100.64.0.1".parse().unwrap()));
        assert!(is_private_ip("::1".parse().unwrap()));
        assert!(is_private_ip("fc00::1".parse().unwrap()));
        assert!(!is_private_ip("93.184.216.34".parse().unwrap()));
        assert!(is_private_ip("::127.0.0.1".parse().unwrap()));
        assert!(is_private_ip("64:ff9b::1".parse().unwrap()));
        assert!(is_private_ip("2002::1".parse().unwrap()));
        assert!(is_private_ip("2001:db8::1".parse().unwrap()));
        assert!(validate_webhook_url_with_allowlist("https://[::1]/hook", &[]).is_err());
        assert!(validate_webhook_url_with_allowlist("https://localhost./hook", &[]).is_err());
    }
}
