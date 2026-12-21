use super::*;
use axum::{
    extract::{ConnectInfo, Request},
    middleware::Next,
    response::Response,
};
use std::net::{IpAddr, SocketAddr};
use subtle::ConstantTimeEq;

#[derive(Clone)]
pub struct Gate {
    admin: bool,
    proxy: Option<(String, String)>,
    pool: PgPool,
    slots: Arc<Semaphore>,
    watch: Arc<Semaphore>,
    budget: Arc<Mutex<HashMap<IpAddr, (Instant, u32)>>>,
}
impl Gate {
    pub fn new(pool: PgPool, admin: bool, proxy: Option<(String, String)>) -> Self {
        Self {
            admin,
            proxy,
            pool,
            watch: Arc::new(Semaphore::new(2048)),
            slots: Arc::new(Semaphore::new(if admin { 12 } else { 64 })),
            budget: Default::default(),
        }
    }
    fn client(&self, h: &HeaderMap, peer: IpAddr) -> Result<IpAddr> {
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
        if self.admin {
            let authority = header("host")?
                .parse::<axum::http::uri::Authority>()
                .map_err(|_| denied())?;
            if !matches!(authority.host(), "127.0.0.1" | "localhost" | "[::1]") {
                return Err(denied());
            }
        }
        if h.contains_key("origin") {
            if !self.admin {
                return Err(denied());
            }
            let origin = url::Url::parse(header("origin")?).map_err(|_| denied())?;
            if !matches!(origin.scheme(), "http" | "https")
                || origin.origin().ascii_serialization()
                    != format!("{}://{}", origin.scheme(), header("host")?)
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
        if let Some((host, secret)) = &self.proxy {
            if !host.eq_ignore_ascii_case(header("host")?)
                || header("x-forwarded-proto")? != "https"
                || !bool::from(secret.as_bytes().ct_eq(header("x-hina-proxy")?.as_bytes()))
            {
                return Err(denied());
            }
            return header("x-real-ip")?.parse().map_err(|_| denied());
        }
        Ok(peer)
    }
}
pub async fn limit(pool: &PgPool, key: &str, max: i32) -> Result<()> {
    let count:i32=query_scalar("INSERT INTO login_limits AS l VALUES($1,now(),1)
        ON CONFLICT(bucket) DO UPDATE SET
        started=CASE WHEN l.started<=now()-interval '1 minute' THEN now() ELSE l.started END,
        attempts=CASE WHEN l.started<=now()-interval '1 minute' THEN 1 ELSE l.attempts+1 END RETURNING attempts")
        .bind(digest(key)).fetch_one(pool).await?;
    if count > max {
        return Err(busy());
    }
    Ok(())
}
pub async fn guard(
    State(g): State<Gate>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let mut res = async {
        let _slot = if req.uri().path() == "/api/v1/watch" {
            g.watch.try_acquire().map_err(|_| busy())?
        } else {
            g.slots.try_acquire().map_err(|_| busy())?
        };
        let ip = g.client(req.headers(), addr.ip())?.to_canonical();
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
        if req.uri().path().starts_with("/api/v1/")
            && !matches!(req.uri().path(), "/api/v1/login" | "/api/v1/refresh")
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
            req.uri().path(),
            "/api/v1/login" | "/login" | "/api/v1/refresh"
        ) {
            limit(
                &g.pool,
                &format!("ip:{}:{ip}:{}", g.admin, req.uri().path()),
                30,
            )
            .await?;
        }
        let login = matches!(req.uri().path(), "/api/v1/login" | "/login");
        let res = tokio::time::timeout(std::time::Duration::from_secs(30), next.run(req))
            .await
            .map_err(|_| Error(StatusCode::REQUEST_TIMEOUT, "timeout"))?;
        if login && res.status() == StatusCode::UNAUTHORIZED {
            query("INSERT INTO security_events(action) VALUES($1)")
                .bind(if g.admin {
                    "admin_denied"
                } else {
                    "login_denied"
                })
                .execute(&g.pool)
                .await?;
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
    if g.proxy.is_some() {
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
) -> std::result::Result<Option<(String, String)>, Box<dyn std::error::Error>> {
    let host = env::var("HINA_PUBLIC_HOST").unwrap_or_default();
    let key = env::var("HINA_PROXY_KEY").unwrap_or_default();
    if host.is_empty() && key.is_empty() {
        let bind = env::var("HINA_PUBLISHED_BIND").unwrap_or_else(|_| "127.0.0.1".into());
        if !bind.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
            return Err("Non-loopback publication requires proxy mode".into());
        }
        return Ok(None);
    }
    if !matches!(url::Host::parse(&host),Ok(url::Host::Domain(ref domain)) if domain==&host && host.contains('.'))
        || key.len() != 64
        || hex::decode(&key).is_err()
        || Some(&key) == env::var("HINA_KEY").ok().as_ref()
    {
        return Err("Configure both HINA_PUBLIC_HOST (lowercase DNS name) and a separate random HINA_PROXY_KEY".into());
    }
    let unsafe_role:bool=query_scalar("SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls FROM pg_roles WHERE rolname=current_user").fetch_one(pool).await?;
    if unsafe_role {
        return Err("Refusing privileged PostgreSQL role in proxy mode".into());
    }
    Ok(Some((host, key)))
}
type Tx<'a> = sqlx_core::transaction::Transaction<'a, sqlx_postgres::Postgres>;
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
pub async fn issue(
    tx: &mut Tx<'_>,
    uid: Uuid,
    admin: bool,
    label: &str,
    prior: Option<&str>,
) -> Result<V> {
    let access = token();
    let refresh = token();
    let mut family = Uuid::new_v4();
    if let Some(prev) = prior {
        family=query_scalar("INSERT INTO refresh_tokens SELECT $1,actor,family,issued,expires,false,label FROM refresh_tokens WHERE digest=$2 RETURNING family")
            .bind(digest(&refresh)).bind(prev).fetch_one(&mut **tx).await?;
        query("DELETE FROM sessions WHERE family=$1")
            .bind(family)
            .execute(&mut **tx)
            .await?;
    } else {
        if !admin {
            query("INSERT INTO refresh_tokens VALUES($1,$2,$3,now(),now()+interval '30 days',false,$4)").bind(digest(&refresh)).bind(uid).bind(family).bind(label).execute(&mut **tx).await?;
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
    let mut result = json!({"id":uid,"token":access,"expiresIn":900});
    if !admin {
        result["refresh"] = json!(refresh)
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
    let result = issue(&mut tx, uid, false, row.get("label"), Some(&prev)).await?;
    tx.commit().await?;
    Ok(Json(result))
}
pub async fn cleanup(pool: PgPool) {
    loop {
        if raw_sql("DELETE FROM sessions WHERE expires<=now(); DELETE FROM refresh_tokens WHERE expires<=now();
            DELETE FROM invitations WHERE expires<=now(); DELETE FROM login_limits WHERE started<now()-interval '5 minutes';
            DELETE FROM security_events WHERE created<now()-interval '90 days'; DELETE FROM events WHERE created<now()-interval '90 days';")
            .execute(&pool).await.is_err(){eprintln!("Session cleanup failed")}
        tokio::time::sleep(std::time::Duration::from_secs(300)).await;
    }
}
