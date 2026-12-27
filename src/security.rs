use super::*;
use axum::{
    extract::{ConnectInfo, Path, Request},
    middleware::Next,
    response::Response,
};
use std::net::{IpAddr, SocketAddr};
use subtle::ConstantTimeEq;

#[derive(Clone)]
pub struct Proxy {
    host: String,
    key: Option<String>,
}

#[derive(Clone)]
pub struct Gate {
    admin: bool,
    proxy: Option<Proxy>,
    pool: PgPool,
    slots: Arc<Semaphore>,
    watch: Arc<Semaphore>,
    budget: Arc<Mutex<HashMap<IpAddr, (Instant, u32)>>>,
}
impl Gate {
    pub fn new(pool: PgPool, admin: bool, proxy: Option<Proxy>) -> Self {
        Self {
            admin,
            proxy,
            pool,
            watch: Arc::new(Semaphore::new(2048)),
            slots: Arc::new(Semaphore::new(if admin { 12 } else { 64 })),
            budget: Default::default(),
        }
    }
    fn client(&self, h: &HeaderMap, peer: IpAddr) -> Result<(IpAddr, bool)> {
        let header = |k: &str| {
            let mut values = h.get_all(k).iter();
            let v = values
                .next()
                .and_then(|v| v.to_str().ok())
                .ok_or_else(denied)?;
            if values.next().is_some() {
                return Err(denied());
            }
            Ok(v)
        };
        let host_hdr = header("host")?;
        let authority = host_hdr
            .parse::<axum::http::uri::Authority>()
            .map_err(|_| denied())?;
        if host_hdr.contains('@') {
            return Err(denied());
        }
        if h.contains_key("origin") {
            if !self.admin {
                return Err(denied());
            }
            let origin = url::Url::parse(header("origin")?).map_err(|_| denied())?;
            if !matches!(origin.scheme(), "http" | "https")
                || !origin
                    .origin()
                    .ascii_serialization()
                    .eq_ignore_ascii_case(&format!("{}://{}", origin.scheme(), authority.as_str()))
            {
                return Err(denied());
            }
        }
        if self.admin
            && h.get("sec-fetch-site")
                .is_some_and(|s| s != "same-origin" && s != "none")
        {
            return Err(denied());
        }
        if self.admin {
            // Trust X-Real-IP and X-Forwarded-Proto only when the configured proxy secret matches.
            if h.contains_key("x-hina-proxy") {
                let Some(Proxy {
                    key: Some(secret), ..
                }) = &self.proxy
                else {
                    return Err(denied());
                };
                if !bool::from(secret.as_bytes().ct_eq(header("x-hina-proxy")?.as_bytes())) {
                    return Err(denied());
                }
                let https = h
                    .get("x-forwarded-proto")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v == "https");
                return Ok((header("x-real-ip")?.parse().map_err(|_| denied())?, https));
            }
            return Ok((peer, false));
        }
        if let Some(Proxy { host, key: secret }) = &self.proxy {
            if !host.eq_ignore_ascii_case(host_hdr) || header("x-forwarded-proto")? != "https" {
                return Err(denied());
            }
            // Without a shared key only the transport peer is authoritative.
            let Some(secret) = secret else {
                if h.contains_key("x-hina-proxy") {
                    return Err(denied());
                }
                return Ok((peer, false));
            };
            if !bool::from(secret.as_bytes().ct_eq(header("x-hina-proxy")?.as_bytes())) {
                return Err(denied());
            }
            return Ok((header("x-real-ip")?.parse().map_err(|_| denied())?, true));
        }
        Ok((peer, false))
    }
}
pub async fn limit(pool: &PgPool, key: &str, max: i32) -> Result<()> {
    let count:i32=query_scalar("INSERT INTO login_limits AS l(bucket,started,attempts) VALUES($1,now(),1)
        ON CONFLICT(bucket) DO UPDATE SET
        started=CASE WHEN l.started<=now()-interval '1 minute' THEN now() ELSE l.started END,
        attempts=CASE WHEN l.started<=now()-interval '1 minute' THEN 1 ELSE l.attempts+1 END RETURNING attempts")
        .bind(digest(key)).fetch_one(pool).await?;
    if count > max {
        return Err(busy());
    }
    Ok(())
}
pub async fn check_lock(pool: &PgPool, key: &str) -> Result<()> {
    let locked: Option<bool> = query_scalar(
        "SELECT COALESCE(locked_until > now(), false) FROM login_limits WHERE bucket=$1",
    )
    .bind(digest(key))
    .fetch_optional(pool)
    .await?;
    if locked == Some(true) {
        return Err(busy());
    }
    Ok(())
}
pub async fn record_failure(
    pool: &PgPool,
    key: &str,
    max_free: i32,
    base_secs: i64,
    max_secs: i64,
) -> Result<bool> {
    let bucket = digest(key);
    let attempts: i32 = query_scalar(
        "INSERT INTO login_limits AS l(bucket,started,attempts,locked_until) VALUES($1,now(),1,NULL)
         ON CONFLICT(bucket) DO UPDATE SET
         started=CASE WHEN l.started<=now()-interval '1 hour' AND (l.locked_until IS NULL OR l.locked_until<=now()-interval '1 hour') THEN now() ELSE l.started END,
         attempts=CASE WHEN l.started<=now()-interval '1 hour' AND (l.locked_until IS NULL OR l.locked_until<=now()-interval '1 hour') THEN 1 ELSE l.attempts+1 END,
         locked_until=CASE WHEN l.started<=now()-interval '1 hour' AND (l.locked_until IS NULL OR l.locked_until<=now()-interval '1 hour') THEN NULL ELSE l.locked_until END
         RETURNING attempts",
    )
    .bind(&bucket)
    .fetch_one(pool)
    .await?;
    if attempts < max_free {
        return Ok(false);
    }
    let exp = (attempts - max_free).min(10) as u32;
    let secs = base_secs.saturating_mul(1i64 << exp).min(max_secs);
    query("UPDATE login_limits SET locked_until=now() + make_interval(secs => $2) WHERE bucket=$1")
        .bind(&bucket)
        .bind(secs as f64)
        .execute(pool)
        .await?;
    Ok(true)
}
pub async fn clear_limit(pool: &PgPool, key: &str) {
    let _ = query("DELETE FROM login_limits WHERE bucket=$1")
        .bind(digest(key))
        .execute(pool)
        .await;
}
pub async fn guard(
    State(g): State<Gate>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let mut via_https = false;
    let mut res = async {
        let _slot = if req.uri().path() == "/api/v1/watch" {
            g.watch.try_acquire().map_err(|_| busy())?
        } else {
            g.slots.try_acquire().map_err(|_| busy())?
        };
        let (raw_ip, https) = g.client(req.headers(), addr.ip())?;
        via_https = https;
        let ip = raw_ip.to_canonical();
        let ip = match ip {
            IpAddr::V6(v) => IpAddr::V6((u128::from(v) & (u128::MAX << 64)).into()),
            _ => ip,
        };
        {
            let mut map = g.budget.lock().await;
            if map.len() >= 8192 {
                map.retain(|_, v| v.0.elapsed().as_secs() < 60)
            }
            if map.len() >= 8192 && !map.contains_key(&ip) {
                return Err(busy());
            }
            let slot = map.entry(ip).or_insert((Instant::now(), 0));
            if slot.0.elapsed().as_secs() >= 60 {
                *slot = (Instant::now(), 0)
            }
            slot.1 = slot.1.saturating_add(1);
            if slot.1 > 600 {
                return Err(busy());
            }
        }
        let path = req.uri().path();
        if path.starts_with("/api/v1/")
            && !matches!(
                path,
                "/api/v1/login"
                    | "/api/v1/refresh"
                    | "/api/v1/info"
                    | "/api/v1/identity/verify"
                    | "/api/v1/openapi.json"
            )
        {
            let bearer = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .ok_or_else(unauthorized)?;
            if bearer.len() != 64 || !bearer.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(unauthorized());
            }
        }
        if matches!(
            path,
            "/api/v1/login"
                | "/login"
                | "/setup/start"
                | "/setup/finish"
                | "/api/v1/refresh"
                | "/api/v1/identity/verify"
        ) {
            if g.admin && matches!(path, "/login" | "/setup/start" | "/setup/finish") {
                check_lock(&g.pool, &format!("admin_fail_ip:{ip}")).await?;
                limit(&g.pool, &format!("ip:true:{ip}:{path}"), 10).await?;
            } else {
                limit(&g.pool, &format!("ip:{}:{ip}:{path}", g.admin), 30).await?;
            }
        }
        let login = matches!(
            path,
            "/api/v1/login" | "/login" | "/setup/start" | "/setup/finish"
        );
        let res = tokio::time::timeout(std::time::Duration::from_secs(30), next.run(req))
            .await
            .map_err(|_| timeout())?;
        if login && res.status() == StatusCode::UNAUTHORIZED {
            query("INSERT INTO security_events(action) VALUES($1)")
                .bind(if g.admin {
                    "admin_denied"
                } else {
                    "login_denied"
                })
                .execute(&g.pool)
                .await?;
            if g.admin {
                if record_failure(&g.pool, &format!("admin_fail_ip:{ip}"), 5, 60, 3600)
                    .await
                    .unwrap_or(false)
                {
                    let _ = query("INSERT INTO security_events(action) VALUES('admin_lockout')")
                        .execute(&g.pool)
                        .await;
                }
            }
        } else if login && g.admin && res.status() == StatusCode::OK {
            clear_limit(&g.pool, &format!("admin_fail_ip:{ip}")).await;
        }
        Ok(res)
    }
    .await
    .unwrap_or_else(Error::into_response);
    let h = res.headers_mut();
    h.insert("cache-control", "private, no-store".parse().unwrap());
    h.insert("referrer-policy", "no-referrer".parse().unwrap());
    h.insert("x-frame-options", "DENY".parse().unwrap());
    h.insert("x-content-type-options", "nosniff".parse().unwrap());
    if g.admin {
        h.insert("cross-origin-opener-policy", "same-origin".parse().unwrap());
        h.insert(
            "cross-origin-resource-policy",
            "same-origin".parse().unwrap(),
        );
        h.insert(
            "permissions-policy",
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
                .parse()
                .unwrap(),
        );
    }
    if via_https {
        h.insert(
            "strict-transport-security",
            "max-age=31536000".parse().unwrap(),
        );
    }
    if res.status() == StatusCode::TOO_MANY_REQUESTS {
        res.headers_mut()
            .insert("retry-after", "60".parse().unwrap());
    }
    res
}
pub async fn proxy_config(
    pool: &PgPool,
) -> std::result::Result<Option<Proxy>, Box<dyn std::error::Error>> {
    let host = env::var("HINA_PUBLIC_HOST").unwrap_or_default();
    let key = env::var("HINA_PROXY_KEY").unwrap_or_default();
    if key.is_empty() {
        let bind = env::var("HINA_PUBLISHED_BIND").unwrap_or_else(|_| "127.0.0.1".into());
        if !bind.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
            return Err("Non-loopback publication requires a verified proxy key".into());
        }
        if host.is_empty() {
            return Ok(None);
        }
    }
    if !matches!(url::Host::parse(&host),Ok(url::Host::Domain(ref domain)) if domain==&host && host.contains('.'))
        || (!key.is_empty() && (key.len() != 64 || hex::decode(&key).is_err()))
    {
        return Err(
            "Check HINA_PUBLIC_HOST (lowercase DNS name) and optional HINA_PROXY_KEY".into(),
        );
    }
    let unsafe_role:bool=query_scalar("SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls FROM pg_roles WHERE rolname=current_user").fetch_one(pool).await?;
    if unsafe_role {
        return Err("Refusing privileged PostgreSQL role in proxy mode".into());
    }
    Ok(Some(Proxy {
        host,
        key: (!key.is_empty()).then_some(key),
    }))
}
pub type Tx<'a> = sqlx_core::transaction::Transaction<'a, sqlx_postgres::Postgres>;
pub async fn audit(
    tx: &mut Tx<'_>,
    actor: Uuid,
    action: &str,
    subject: Option<Uuid>,
) -> Result<()> {
    query("INSERT INTO security_events(actor,action,subject) VALUES($1,$2,$3)")
        .bind(actor)
        .bind(action)
        .bind(subject)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn issue_single_recovery_code(tx: &mut Tx<'_>, uid: Uuid) -> Result<String> {
    let alphabet = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let raw: [u8; 8] = rand::random();
    let s: String = raw
        .iter()
        .map(|b| alphabet[(*b as usize) % alphabet.len()] as char)
        .collect();
    let code = format!("{}-{}", &s[..4], &s[4..]);
    let code_digest = digest(&format!("rc:{uid}:{code}"));
    query("INSERT INTO recovery_codes(id,actor,digest) VALUES($1,$2,$3)")
        .bind(Uuid::new_v4())
        .bind(uid)
        .bind(code_digest)
        .execute(&mut **tx)
        .await?;
    Ok(code)
}

pub async fn generate_recovery_codes(tx: &mut Tx<'_>, uid: Uuid) -> Result<Vec<String>> {
    query("DELETE FROM recovery_codes WHERE actor=$1")
        .bind(uid)
        .execute(&mut **tx)
        .await?;
    let mut plain = Vec::with_capacity(8);
    for _ in 0..8 {
        plain.push(issue_single_recovery_code(tx, uid).await?);
    }
    Ok(plain)
}

pub async fn consume_recovery_code(tx: &mut Tx<'_>, uid: Uuid, raw: &str) -> Result<bool> {
    let normalized: String = raw
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if normalized.len() != 8 {
        return Ok(false);
    }
    let formatted = format!("{}-{}", &normalized[..4], &normalized[4..]);
    let code_digest = digest(&format!("rc:{uid}:{formatted}"));
    let updated = query(
        "UPDATE recovery_codes SET used_at=now() WHERE actor=$1 AND digest=$2 AND used_at IS NULL",
    )
    .bind(uid)
    .bind(code_digest)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if updated == 1 {
        audit(tx, uid, "recovery_code_used", None).await?;
        return Ok(true);
    }
    Ok(false)
}

pub async fn issue(
    app: &App,
    tx: &mut Tx<'_>,
    uid: Uuid,
    admin: bool,
    label: &str,
    prior: Option<&str>,
) -> Result<V> {
    let access = token();
    let refresh = token();
    let mut family = Uuid::new_v4();
    let mut proof_key_plain = None;
    if let Some(prev) = prior {
        family=query_scalar("INSERT INTO refresh_tokens SELECT $1,actor,family,issued,expires,false,label FROM refresh_tokens WHERE digest=$2 RETURNING family")
            .bind(digest(&refresh)).bind(prev).fetch_one(&mut **tx).await?;
        query("DELETE FROM sessions WHERE family=$1")
            .bind(family)
            .execute(&mut **tx)
            .await?;
    } else {
        if !admin {
            query("INSERT INTO refresh_tokens VALUES($1,$2,$3,now(),now()+interval '30 days',false,$4)")
                .bind(digest(&refresh))
                .bind(uid)
                .bind(family)
                .bind(label)
                .execute(&mut **tx)
                .await?;
            let pk = token();
            query("INSERT INTO device_proofs(family,actor,proof_key) VALUES($1,$2,$3) ON CONFLICT(family) DO UPDATE SET proof_key=EXCLUDED.proof_key")
                .bind(family)
                .bind(uid)
                .bind(seal(app, &pk)?)
                .execute(&mut **tx)
                .await?;
            proof_key_plain = Some(pk);
        }
        audit(
            tx,
            uid,
            if admin { "admin_login" } else { "login" },
            Some(family),
        )
        .await?;
    }
    query("INSERT INTO sessions(digest,actor,expires,kind,writable,family,label,issued) VALUES($1,$2,now()+interval '15 minutes',$3,true,$4,$5,COALESCE((SELECT issued FROM refresh_tokens WHERE digest=$6),now()))")
        .bind(digest(&access)).bind(uid).bind(if admin{"admin"}else{"native"}).bind(family).bind(label).bind(prior).execute(&mut **tx).await?;
    let mut result = json!({
        "id": uid,
        "serverId": app.server_id,
        "family": family,
        "token": access,
        "expiresIn": 900
    });
    if !admin {
        result["refresh"] = json!(refresh);
        if let Some(pk) = proof_key_plain {
            result["serverProofKey"] = json!(pk);
        }
    }
    Ok(result)
}

pub async fn revoke(tx: &mut Tx<'_>, family: Uuid) -> Result<()> {
    query("DELETE FROM refresh_tokens WHERE family=$1")
        .bind(family)
        .execute(&mut **tx)
        .await?;
    query("DELETE FROM sessions WHERE family=$1")
        .bind(family)
        .execute(&mut **tx)
        .await?;
    query("DELETE FROM device_proofs WHERE family=$1")
        .bind(family)
        .execute(&mut **tx)
        .await?;
    query("DELETE FROM push_devices WHERE family=$1")
        .bind(family)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn rotate(State(app): State<App>, Json(v): Json<V>) -> Reply {
    let refresh = v["refresh"]
        .as_str()
        .filter(|s| s.len() == 64)
        .ok_or_else(unauthorized)?;
    let prev = digest(refresh);
    let mut tx = app.pool.begin().await?;
    let uid:Uuid=query_scalar("SELECT id FROM accounts WHERE id=(SELECT actor FROM refresh_tokens WHERE digest=$1) AND NOT disabled AND NOT admin FOR UPDATE").bind(&prev).fetch_optional(&mut *tx).await?.ok_or_else(unauthorized)?;
    let row=query("UPDATE refresh_tokens SET used=true WHERE digest=$1 AND NOT used AND expires>now() RETURNING label")
        .bind(&prev).fetch_optional(&mut *tx).await?;
    let Some(row) = row else {
        if let Some(family) =
            query_scalar("SELECT family FROM refresh_tokens WHERE digest=$1 AND used")
                .bind(&prev)
                .fetch_optional(&mut *tx)
                .await?
        {
            revoke(&mut tx, family).await?;
            audit(&mut tx, uid, "refresh_reuse", Some(family)).await?;
            tx.commit().await?;
        }
        return Err(unauthorized());
    };
    let result = issue(&app, &mut tx, uid, false, row.get("label"), Some(&prev)).await?;
    tx.commit().await?;
    Ok(Json(result))
}

/// Cryptographically prove to a client changing domain that this endpoint is the same Hina instance,
/// before the client sends any bearer or refresh token to the new domain.
pub async fn verify_identity(State(app): State<App>, Json(v): Json<V>) -> Reply {
    let family = api::id(&v["family"])?;
    let nonce = v["nonce"].as_str().ok_or_else(invalid)?;
    if !(16..=128).contains(&nonce.len()) || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let blob: Option<Vec<u8>> = query_scalar(
        "SELECT d.proof_key FROM device_proofs d JOIN accounts a ON a.id=d.actor \
         WHERE d.family=$1 AND NOT a.disabled \
         AND EXISTS(SELECT 1 FROM refresh_tokens r WHERE r.family=d.family AND NOT r.used AND r.expires>now())",
    )
    .bind(family)
    .fetch_optional(&app.pool)
    .await?;
    let Some(blob) = blob else {
        return Err(unauthorized());
    };
    let secret = unseal(&app, &blob)?;
    let msg = format!("{}:{family}:{nonce}", app.server_id);
    let proof = hex::encode(hmac_sha256(secret.as_bytes(), msg.as_bytes()));
    Ok(Json(json!({
        "serverId": app.server_id,
        "proof": proof
    })))
}

pub async fn list_sessions(State(app): State<App>, h: HeaderMap) -> Reply {
    let a = auth(&app, &h, "native").await?;
    let rows: Vec<V> = query_scalar(
        "SELECT jsonb_build_object('id',family,'label',label,'issued',issued,'expires',expires,'current',family=$2) \
         FROM refresh_tokens WHERE actor=$1 AND NOT used AND expires>now() ORDER BY issued DESC",
    )
    .bind(a.uid)
    .bind(a.family)
    .fetch_all(&app.pool)
    .await?;
    let remaining_codes: i64 =
        query_scalar("SELECT count(*) FROM recovery_codes WHERE actor=$1 AND used_at IS NULL")
            .bind(a.uid)
            .fetch_one(&app.pool)
            .await?;
    Ok(Json(json!({
        "serverId": app.server_id,
        "sessions": rows,
        "recoveryCodesRemaining": remaining_codes
    })))
}

pub async fn revoke_session(
    State(app): State<App>,
    Path(family): Path<Uuid>,
    h: HeaderMap,
) -> Reply {
    let a = auth(&app, &h, "native").await?;
    let mut tx = app.pool.begin().await?;
    let owned: bool = query_scalar(
        "SELECT EXISTS(SELECT 1 FROM refresh_tokens WHERE family=$1 AND actor=$2 \
         UNION SELECT 1 FROM sessions WHERE family=$1 AND actor=$2)",
    )
    .bind(family)
    .bind(a.uid)
    .fetch_one(&mut *tx)
    .await?;
    if !owned {
        return Err(not_found());
    }
    revoke(&mut tx, family).await?;
    audit(&mut tx, a.uid, "session_revoke", Some(family)).await?;
    tx.commit().await?;
    Ok(Json(json!({"ok": true})))
}

pub async fn regenerate_recovery_codes(
    State(app): State<App>,
    h: HeaderMap,
    Json(v): Json<V>,
) -> Reply {
    let a = auth(&app, &h, "native").await?;
    if !a.fresh {
        return Err(Error::new(
            StatusCode::FORBIDDEN,
            "HINA-AUTH02",
            "login_required",
        ));
    }
    let code = v["code"].as_str().ok_or_else(invalid)?;
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let mut tx = app.pool.begin().await?;
    let row = query("SELECT secret FROM accounts WHERE id=$1 AND NOT disabled FOR UPDATE")
        .bind(a.uid)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(unauthorized)?;
    let blob: Vec<u8> = row.get("secret");
    let secret = unseal(&app, &blob)?;
    let step = verify(secret, code)?;
    if query("UPDATE accounts SET last_step=$2 WHERE id=$1 AND last_step<$2")
        .bind(a.uid)
        .bind(step)
        .execute(&mut *tx)
        .await?
        .rows_affected()
        != 1
    {
        return Err(unauthorized());
    }
    let codes = generate_recovery_codes(&mut tx, a.uid).await?;
    audit(&mut tx, a.uid, "recovery_codes_rotated", None).await?;
    tx.commit().await?;
    Ok(Json(json!({"recoveryCodes": codes})))
}

pub async fn purge_expired_trash(app: &App) -> Result<u64> {
    let days: i64 =
        query_scalar("SELECT value FROM server_settings WHERE key='trash_retention_days'")
            .fetch_optional(&app.pool)
            .await?
            .and_then(|v: V| v.as_i64())
            .filter(|&d| (1..=3650).contains(&d))
            .unwrap_or(30);
    let mut tx = app.pool.begin().await?;
    let expired=query("DELETE FROM tasks WHERE deleted_at < now() - make_interval(days => $1) RETURNING project,id").bind(days as i32).fetch_all(&mut *tx).await?;
    let deleted_tasks = expired.len() as u64;
    let mut writes = delta::Writes::default();
    let mut projects = Vec::new();
    for row in expired {
        let project = row.get("project");
        projects.push(project);
        writes.record(project, row.get("id"));
    }
    writes.commit(&mut tx).await?;
    let roots: Vec<Uuid> = query_scalar("SELECT DISTINCT root FROM projects WHERE id=ANY($1)")
        .bind(&projects)
        .fetch_all(&mut *tx)
        .await?;
    let mut blobs = Vec::new();
    let mut deleted_projects = 0u64;
    loop {
        let proj_ids: Vec<Uuid> = query_scalar(
            "SELECT p.id FROM projects p WHERE p.deleted_at IS NOT NULL \
         AND p.deleted_at < now() - make_interval(days => $1) \
         AND NOT EXISTS(SELECT 1 FROM tasks t WHERE t.project=p.id) \
         AND NOT EXISTS(SELECT 1 FROM projects c WHERE c.parent=p.id)",
        )
        .bind(days as i32)
        .fetch_all(&mut *tx)
        .await?;
        if proj_ids.is_empty() {
            break;
        }
        blobs.extend(
            query("DELETE FROM images WHERE project=ANY($1) RETURNING storage_key, thumb_key")
                .bind(&proj_ids)
                .fetch_all(&mut *tx)
                .await?,
        );
        query("DELETE FROM events WHERE project=ANY($1)")
            .bind(&proj_ids)
            .execute(&mut *tx)
            .await?;
        query("DELETE FROM members WHERE project=ANY($1)")
            .bind(&proj_ids)
            .execute(&mut *tx)
            .await?;
        query("DELETE FROM task_changes WHERE project=ANY($1)")
            .bind(&proj_ids)
            .execute(&mut *tx)
            .await?;
        query("DELETE FROM project_clocks WHERE project=ANY($1)")
            .bind(&proj_ids)
            .execute(&mut *tx)
            .await?;
        query("DELETE FROM push_wakes WHERE root=ANY($1)")
            .bind(&proj_ids)
            .execute(&mut *tx)
            .await?;
        deleted_projects += query("DELETE FROM projects WHERE id=ANY($1)")
            .bind(&proj_ids)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    }
    // Writers lock uploads FOR SHARE. Re-check references in a fresh statement
    // after locking candidates, including references committed while we waited.
    let orphans:Vec<Uuid>=query_scalar(
        "SELECT id FROM images i WHERE i.created < now() - interval '24 hours'
         AND NOT EXISTS(SELECT 1 FROM tasks t WHERE t.body->'images' @> jsonb_build_array(jsonb_build_object('uploadId',i.id)))
         ORDER BY i.created,i.id LIMIT 500 FOR UPDATE SKIP LOCKED"
    ).fetch_all(&mut *tx).await?;
    if !orphans.is_empty() {
        blobs.extend(query(
            "DELETE FROM images i WHERE id=ANY($1)
             AND NOT EXISTS(SELECT 1 FROM tasks t WHERE t.body->'images' @> jsonb_build_array(jsonb_build_object('uploadId',i.id)))
             RETURNING storage_key, thumb_key"
        ).bind(orphans).fetch_all(&mut *tx).await?);
    }
    tx.commit().await?;
    for root in roots {
        let _ = app.updates.send(root);
    }
    for key in query_scalar::<_, String>("SELECT object_key FROM blob_cleanup LIMIT 200")
        .fetch_all(&app.pool)
        .await?
    {
        media::delete_unreferenced(app, &key).await;
    }
    for row in blobs {
        if let Some(sk) = row.get::<Option<String>, _>("storage_key") {
            media::delete_unreferenced(&app, &sk).await;
        }
        if let Some(tk) = row.get::<Option<String>, _>("thumb_key") {
            media::delete_unreferenced(&app, &tk).await;
        }
    }
    Ok(deleted_tasks + deleted_projects)
}

pub async fn cleanup(app: App) {
    loop {
        let log_days: i32 = query_scalar(
            "SELECT value FROM server_settings WHERE key='security_log_retention_days'",
        )
        .fetch_optional(&app.pool)
        .await
        .ok()
        .flatten()
        .and_then(|v: V| v.as_i64())
        .filter(|&d| (1..=3650).contains(&d))
        .unwrap_or(90) as i32;
        if raw_sql(
            "DELETE FROM sessions WHERE expires IS NOT NULL AND expires<=now(); \
             DELETE FROM refresh_tokens WHERE expires<=now(); \
             DELETE FROM device_proofs d WHERE NOT EXISTS(SELECT 1 FROM refresh_tokens r WHERE r.family=d.family AND NOT r.used AND r.expires>now()); \
             DELETE FROM push_devices d WHERE NOT EXISTS(SELECT 1 FROM refresh_tokens r WHERE r.family=d.family AND NOT r.used AND r.expires>now()); \
             DELETE FROM invitations WHERE expires<=now(); \
             DELETE FROM login_limits WHERE started<now()-interval '2 hours' AND (locked_until IS NULL OR locked_until<now()); \
             DELETE FROM events WHERE created<now()-interval '90 days';",
        )
        .execute(&app.pool)
        .await
        .is_err()
        {
            eprintln!("HINA-DB01 session cleanup failed");
        }
        if query("DELETE FROM security_events WHERE created < now() - make_interval(days => $1)")
            .bind(log_days)
            .execute(&app.pool)
            .await
            .is_err()
        {
            eprintln!("HINA-DB01 audit cleanup failed");
        }
        if let Err(e) = purge_expired_trash(&app).await {
            eprintln!("HINA-DB01 trash purge failed: {}", e.slug);
        }
        tokio::time::sleep(std::time::Duration::from_secs(300)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn host_only_proxy_rates_the_connection_peer() {
        let pool = PgPool::connect_lazy("postgresql://localhost/hina").unwrap();
        let proxy = Proxy {
            host: "tasks.example.com".into(),
            key: None,
        };
        let gate = Gate::new(pool, false, Some(proxy));
        let peer = "192.0.2.1".parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert("host", "tasks.example.com".parse().unwrap());
        assert!(gate.client(&h, peer).is_err());
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        h.insert("x-real-ip", "192.0.2.10".parse().unwrap());
        assert_eq!(gate.client(&h, peer).ok(), Some((peer, false)));
        h.insert("x-hina-proxy", "unknown".parse().unwrap());
        assert!(gate.client(&h, peer).is_err());
        h.remove("x-hina-proxy");
        h.insert("host", "other.example.com".parse().unwrap());
        assert!(gate.client(&h, peer).is_err());
    }
}
