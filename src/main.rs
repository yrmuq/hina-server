mod admin;
mod api;
mod delta;
mod details;
mod errors;
mod media;
mod proxy_conf;
mod push;
mod qr;
mod repeats;
mod security;
mod tasks;
mod webhooks;

use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse},
    routing::{delete, get, patch, post},
};
use errors::*;
use serde::Deserialize;
use serde_json::{Value as V, json};
use sha2::{Digest, Sha256};
use sqlx_core::{query::query, query_scalar::query_scalar, raw_sql::raw_sql, row::Row};
use sqlx_postgres::PgPool;
use std::{collections::HashMap, env, sync::Arc, time::Instant};
use tokio::sync::{Mutex, Semaphore};
use totp_rs::{Algorithm, Builder as TotpBuilder, Secret};
use uuid::Uuid;

#[derive(Clone)]
pub struct App {
    pub server_id: Uuid,
    pub started_at: Instant,
    pub push: Arc<push::Config>,
    pub blobs: media::BlobStore,
    pub pool: PgPool,
    pub key: Aes256Gcm,
    pub dummy: String,
    pub decoders: Arc<Semaphore>,
    pub updates: tokio::sync::broadcast::Sender<Uuid>,
    pub capacity: Arc<Semaphore>,
}

pub type Result<T> = std::result::Result<T, Error>;
pub type Reply = Result<Json<V>>;

pub fn digest(x: &str) -> String {
    hex::encode(Sha256::digest(x.as_bytes()))
}

pub fn token() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut o_key_pad = [0x5cu8; 64];
    let mut i_key_pad = [0x36u8; 64];
    for i in 0..64 {
        o_key_pad[i] ^= key_block[i];
        i_key_pad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(i_key_pad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_key_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

pub fn seal(app: &App, x: &str) -> Result<Vec<u8>> {
    let n: [u8; 12] = rand::random();
    let mut out = n.to_vec();
    out.extend(
        app.key
            .encrypt(&Nonce::from(n), x.as_bytes())
            .map_err(|_| invalid())?,
    );
    Ok(out)
}

pub fn unseal(app: &App, blob: &[u8]) -> Result<String> {
    if blob.len() < 28 {
        return Err(unauthorized());
    }
    let n: [u8; 12] = blob[..12].try_into().map_err(|_| unauthorized())?;
    let bytes = app
        .key
        .decrypt(&Nonce::from(n), &blob[12..])
        .map_err(|_| unauthorized())?;
    String::from_utf8(bytes).map_err(|_| invalid())
}

pub fn verify(seed: String, code: &str) -> Result<i64> {
    let secret = Secret::try_from_base32(&seed).map_err(|_| invalid())?;
    let otp = TotpBuilder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(0)
        .with_step_duration(30)
        .with_secret(secret)
        .with_account_name("Hina")
        .build()
        .map_err(|_| invalid())?;
    let step = chrono::Utc::now().timestamp() / 30;
    // A code entered just before rollover can arrive after password verification.
    // Persist the matched counter so the grace period cannot enable replay.
    [step, step - 1]
        .into_iter()
        .find(|counter| otp.check(code, (counter * 30) as u64).is_some())
        .ok_or_else(unauthorized)
}

async fn hash(password: String) -> Result<String> {
    if !(12..=256).contains(&password.len()) {
        return Err(invalid());
    }
    tokio::task::spawn_blocking(move || {
        Argon2::default()
            .hash_password(password.as_bytes())
            .map(|x| x.to_string())
            .map_err(|_| invalid())
    })
    .await
    .map_err(|_| invalid())?
}

#[derive(Deserialize)]
struct Credentials {
    login: String,
    password: String,
    #[serde(default)]
    code: String,
    #[serde(rename = "recoveryCode")]
    recovery_code: Option<String>,
    invite: Option<String>,
    secret: Option<String>,
    device: Option<String>,
}

async fn authenticate(app: App, c: Credentials, admin: bool) -> Reply {
    let login = c.login.trim().to_ascii_lowercase();
    if !(2..=64).contains(&login.len())
        || !login
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
    {
        return Err(invalid());
    }
    let _slot = app.capacity.try_acquire().map_err(|_| busy())?;
    let label = c.device.as_deref().unwrap_or("Hina");
    let using_recovery = c
        .recovery_code
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if label.len() > 80
        || label.chars().any(char::is_control)
        || c.password.len() > 256
        || (!using_recovery && (c.code.len() != 6 || !c.code.bytes().all(|b| b.is_ascii_digit())))
    {
        return Err(invalid());
    }
    security::limit(
        &app.pool,
        &format!("login:{admin}:{login}"),
        if admin { 20 } else { 8 },
    )
    .await?;
    let mut tx = app.pool.begin().await?;
    let mut new_recovery_codes: Option<Vec<String>> = None;
    let uid = if let Some(invite) = c.invite {
        if admin || using_recovery {
            return Err(denied());
        }
        if query("DELETE FROM invitations WHERE digest=$1 AND expires>now()")
            .bind(digest(&invite))
            .execute(&mut *tx)
            .await?
            .rows_affected()
            != 1
        {
            return Err(unauthorized());
        }
        let secret = c.secret.ok_or_else(invalid)?;
        if secret.len() != 32 {
            return Err(invalid());
        }
        let step = verify(secret.clone(), &c.code)?;
        let id = Uuid::new_v4();
        query("INSERT INTO accounts(id,login,password,secret,last_step) VALUES($1,$2,$3,$4,$5)")
            .bind(id)
            .bind(&login)
            .bind(hash(c.password).await?)
            .bind(seal(&app, &secret)?)
            .bind(step)
            .execute(&mut *tx)
            .await?;
        let inbox_id = Uuid::new_v4();
        let date_id = Uuid::new_v4();
        for (pid, name) in [(inbox_id, "inbox"), (date_id, "date")] {
            query("INSERT INTO projects(id,owner_id,name,icon,root) VALUES($1,$2,$3,'',$1)")
                .bind(pid)
                .bind(id)
                .bind(name)
                .execute(&mut *tx)
                .await?;
        }
        query(
            "INSERT INTO user_preferences(actor,inbox_project,date_project) VALUES($1,$2,$3) ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(inbox_id)
        .bind(date_id)
        .execute(&mut *tx)
        .await?;
        new_recovery_codes = Some(security::generate_recovery_codes(&mut tx, id).await?);
        id
    } else {
        let row = query(
            "SELECT id,password,secret FROM accounts WHERE login=$1 AND admin=$2 AND NOT disabled",
        )
        .bind(&login)
        .bind(admin)
        .fetch_optional(&mut *tx)
        .await?;
        let pw: String = row
            .as_ref()
            .map(|r| r.get("password"))
            .unwrap_or_else(|| app.dummy.clone());
        let valid = tokio::task::spawn_blocking(move || {
            PasswordHash::new(&pw).is_ok_and(|ph| {
                Argon2::default()
                    .verify_password(c.password.as_bytes(), &ph)
                    .is_ok()
            })
        })
        .await
        .map_err(|_| invalid())?;
        if !valid {
            return Err(unauthorized());
        }
        let row = row.ok_or_else(unauthorized)?;
        let id: Uuid = row.get("id");
        if using_recovery && !admin {
            let rc = c.recovery_code.as_deref().unwrap_or("");
            if !security::consume_recovery_code(&mut tx, id, rc).await? {
                return Err(unauthorized());
            }
        } else {
            if admin {
                security::check_lock(&app.pool, &format!("admin_totp_fail:{login}")).await?;
            }
            let blob: Vec<u8> = row.get("secret");
            let secret = unseal(&app, &blob)?;
            let step = match verify(secret, &c.code) {
                Ok(s) => s,
                Err(e) => {
                    if admin {
                        if security::record_failure(
                            &app.pool,
                            &format!("admin_totp_fail:{login}"),
                            5,
                            300,
                            1800,
                        )
                        .await
                        .unwrap_or(false)
                        {
                            let _ = query(
                                "INSERT INTO security_events(action) VALUES('admin_lockout')",
                            )
                            .execute(&app.pool)
                            .await;
                        }
                    }
                    return Err(e);
                }
            };
            if query(
                "UPDATE accounts SET last_step=$2 WHERE id=$1 AND last_step<$2 AND NOT disabled",
            )
            .bind(id)
            .bind(step)
            .execute(&mut *tx)
            .await?
            .rows_affected()
                != 1
            {
                if admin {
                    if security::record_failure(
                        &app.pool,
                        &format!("admin_totp_fail:{login}"),
                        5,
                        300,
                        1800,
                    )
                    .await
                    .unwrap_or(false)
                    {
                        let _ =
                            query("INSERT INTO security_events(action) VALUES('admin_lockout')")
                                .execute(&app.pool)
                                .await;
                    }
                }
                return Err(unauthorized());
            }
            if admin {
                security::clear_limit(&app.pool, &format!("admin_totp_fail:{login}")).await;
            }
        }
        id
    };
    let mut result = security::issue(&app, &mut tx, uid, admin, label, None).await?;
    result["login"] = json!(login);
    if let Some(codes) = new_recovery_codes {
        result["recoveryCodes"] = json!(codes);
    }
    tx.commit().await?;
    Ok(Json(result))
}

pub struct Auth {
    pub uid: Uuid,
    pub kind: String,
    pub scopes: Vec<Uuid>,
    pub all_projects: bool,
    pub permissions: Vec<String>,
    pub write: bool,
    pub family: Option<Uuid>,
    pub fresh: bool,
}

impl Auth {
    pub fn allows_root(&self, root: Uuid) -> bool {
        if self.kind == "native" || self.all_projects {
            return true;
        }
        self.scopes.contains(&root)
    }

    pub fn can(&self, permission: &str) -> bool {
        if self.kind == "native" {
            return true;
        }
        if !self.permissions.is_empty() {
            return self.permissions.iter().any(|p| p == permission);
        }
        // Backward compatibility for legacy sessions without explicit permissions array.
        match permission {
            "tasks:read" | "projects:read" => true,
            "webhooks:manage" => false,
            _ => self.write,
        }
    }
}

pub async fn auth(app: &App, h: &HeaderMap, realm: &str) -> Result<Auth> {
    let t = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(unauthorized)?;
    let dig = digest(t);
    let r = query(
        "SELECT actor,kind,scope,scopes,permissions,all_projects,writable,family,\
         issued>now()-interval '5 minutes' AS fresh \
         FROM sessions JOIN accounts ON actor=id \
         WHERE digest=$1 AND (expires>now() OR (expires IS NULL AND kind IN ('api','mcp'))) AND NOT disabled AND admin=$2",
    )
    .bind(&dig)
    .bind(realm == "admin")
    .fetch_optional(&app.pool)
    .await?
    .ok_or_else(unauthorized)?;
    let kind: String = r.get("kind");
    if kind != realm {
        return Err(denied());
    }
    if matches!(kind.as_str(), "api" | "mcp") {
        let _ = query("UPDATE sessions SET last_used_at=now() WHERE digest=$1")
            .bind(&dig)
            .execute(&app.pool)
            .await;
    }
    let mut scopes: Vec<Uuid> = r.get::<Option<Vec<Uuid>>, _>("scopes").unwrap_or_default();
    if scopes.is_empty() {
        if let Some(legacy_scope) = r.get::<Option<String>, _>("scope") {
            if let Ok(u) = Uuid::parse_str(&legacy_scope) {
                scopes.push(u);
            }
        }
    }
    Ok(Auth {
        uid: r.get("actor"),
        kind,
        scopes,
        all_projects: r.get("all_projects"),
        permissions: r
            .get::<Option<Vec<String>>, _>("permissions")
            .unwrap_or_default(),
        write: r.get("writable"),
        family: r.get("family"),
        fresh: r.get("fresh"),
    })
}

async fn info(State(app): State<App>) -> Reply {
    Ok(Json(json!({
        "serverId": app.server_id,
        "version": env!("CARGO_PKG_VERSION"),
        "protocolVersion": 2,
        "storageBackend": app.blobs.backend_name()
    })))
}

async fn logout(State(app): State<App>, h: HeaderMap) -> Reply {
    let a = auth(&app, &h, "native").await?;
    let mut tx = app.pool.begin().await?;
    query("SELECT id FROM accounts WHERE id=$1 FOR UPDATE")
        .bind(a.uid)
        .execute(&mut *tx)
        .await?;
    security::revoke(&mut tx, a.family.ok_or_else(unauthorized)?).await?;
    security::audit(&mut tx, a.uid, "logout", a.family).await?;
    tx.commit().await?;
    Ok(Json(json!({"ok": true})))
}

async fn ensure_server_id(pool: &PgPool) -> std::result::Result<Uuid, Box<dyn std::error::Error>> {
    if let Some(val) =
        query_scalar::<_, V>("SELECT value FROM server_settings WHERE key='server_id'")
            .fetch_optional(pool)
            .await?
    {
        if let Some(s) = val.as_str() {
            return Ok(Uuid::parse_str(s)?);
        }
    }
    let generated = Uuid::new_v4();
    query(
        "INSERT INTO server_settings(key,value) VALUES('server_id',$1) ON CONFLICT(key) DO NOTHING",
    )
    .bind(json!(generated))
    .execute(pool)
    .await?;
    let val: V = query_scalar("SELECT value FROM server_settings WHERE key='server_id'")
        .fetch_one(pool)
        .await?;
    Ok(Uuid::parse_str(val.as_str().ok_or("invalid server_id")?)?)
}

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let command = env::args().nth(1);
    if command.as_deref() == Some("configure-proxy") {
        let host = env::args()
            .nth(2)
            .ok_or("Usage: hina-server configure-proxy <hostname> [dir]")?;
        let dir = env::args()
            .nth(3)
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| ".".into()));
        return proxy_conf::run(&host, &dir);
    }
    let pool = PgPool::connect(&env::var("DATABASE_URL")?).await?;
    let proxy = security::proxy_config(&pool).await?;
    raw_sql(include_str!("schema.sql")).execute(&pool).await?;
    tasks::migrate_inline_subtasks(&pool)
        .await
        .map_err(|e| format!("{} {}", e.code, e.slug))?;
    let server_id = ensure_server_id(&pool).await?;
    let key = Aes256Gcm::new_from_slice(&hex::decode(env::var("HINA_KEY")?)?)
        .map_err(|_| "HINA_KEY must have 32 bytes")?;
    let blobs = media::BlobStore::from_env()?;
    let app = App {
        server_id,
        started_at: Instant::now(),
        push: Arc::new(push::Config::load()?),
        blobs,
        pool,
        key,
        dummy: hash(token()).await.map_err(|_| "password hashing failed")?,
        decoders: Arc::new(Semaphore::new(2)),
        updates: tokio::sync::broadcast::channel(2048).0,
        capacity: Arc::new(Semaphore::new(4)),
    };
    if matches!(command.as_deref(), Some("bootstrap" | "reset-admin")) {
        let login = env::var("HINA_ADMIN")?.to_ascii_lowercase();
        if !(2..=64).contains(&login.len())
            || !login
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        {
            return Err("invalid admin login".into());
        }
        let secret = env::var("HINA_ADMIN_TOTP")?;
        if secret.len() != 32 {
            return Err("Expected a 20-byte Base32 secret".into());
        }
        Secret::try_from_base32(&secret).map_err(|_| "invalid seed")?;
        let pw = hash(env::var("HINA_ADMIN_PASSWORD")?)
            .await
            .map_err(|_| "Password length 12..256 bytes")?;
        if command.as_deref() == Some("reset-admin") {
            let mut tx = app.pool.begin().await?;
            let admin_id: Uuid = query_scalar(
                "UPDATE accounts SET password=$2,secret=$3,last_step=0 WHERE login=$1 AND admin RETURNING id",
            )
            .bind(login)
            .bind(pw)
            .bind(seal(&app, &secret).map_err(|_| "secret")?)
            .fetch_one(&mut *tx)
            .await?;
            query("DELETE FROM sessions WHERE actor=$1")
                .bind(admin_id)
                .execute(&mut *tx)
                .await?;
            query("DELETE FROM invitations").execute(&mut *tx).await?;
            security::audit(&mut tx, admin_id, "admin_reset", None)
                .await
                .map_err(|_| "audit failed")?;
            tx.commit().await?;
            return Ok(());
        }
        query("INSERT INTO accounts(id,login,password,secret,admin) SELECT $1,$2,$3,$4,true WHERE NOT EXISTS(SELECT 1 FROM accounts WHERE admin)")
            .bind(Uuid::new_v4())
            .bind(login)
            .bind(pw)
            .bind(seal(&app, &secret).map_err(|_| "secret")?)
            .execute(&app.pool)
            .await?;
        return Ok(());
    }
    if command.is_some() {
        return Err("Unknown server command".into());
    }
    let gate = security::Gate::new(app.pool.clone(), false, proxy.clone());
    let internal = security::Gate::new(app.pool.clone(), true, proxy);
    tokio::spawn(security::cleanup(app.clone()));
    tokio::spawn(push::worker(app.clone()));
    tokio::spawn(webhooks::worker(app.clone()));

    let public = Router::new()
        .route("/api/v1/info", get(info))
        .route("/api/v1/openapi.json", get(api::openapi))
        .route(
            "/api/v1/identity/verify",
            post(security::verify_identity).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/api/v1/push",
            post(push::register).layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/api/v1/refresh",
            post(security::rotate).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/api/v1/login",
            post(|State(app), Json(c)| authenticate(app, c, false))
                .layer(DefaultBodyLimit::max(4096)),
        )
        .route("/api/v1/logout", post(logout))
        .route("/api/v1/sessions", get(security::list_sessions))
        .route(
            "/api/v1/sessions/{family}",
            delete(security::revoke_session),
        )
        .route(
            "/api/v1/account/recovery-codes",
            post(security::regenerate_recovery_codes),
        )
        .route(
            "/api/v1/preferences",
            get(tasks::get_preferences).patch(tasks::patch_preferences),
        )
        .route(
            "/api/v1/watch",
            post(tasks::watch).layer(DefaultBodyLimit::max(1024)),
        )
        .route("/api/v1/sync", post(tasks::sync))
        .route(
            "/api/v1/projects",
            get(tasks::list_projects_api).post(tasks::project),
        )
        .route(
            "/api/v1/projects/{id}",
            patch(tasks::patch_project).delete(tasks::delete_project),
        )
        .route(
            "/api/v1/projects/{id}/restore",
            post(tasks::restore_project),
        )
        .route(
            "/api/v1/projects/{id}/member",
            patch(tasks::update_member_settings),
        )
        .route("/api/v1/grants", get(api::list_grants).post(api::grants))
        .route("/api/v1/grants/{id}", delete(api::revoke_grant))
        .route("/api/v1/tasks", get(api::list).post(api::create))
        .route(
            "/api/v1/tasks/{id}",
            get(api::get_task)
                .patch(api::patch)
                .delete(api::delete_task),
        )
        .route("/api/v1/tasks/{id}/complete", post(api::complete_task))
        .route("/api/v1/tasks/{id}/undo", post(api::undo_task))
        .route("/api/v1/tasks/{id}/restore", post(api::restore_task))
        .route("/api/v1/tasks/{id}/comments", post(api::add_comment))
        .route("/api/v1/trash/purge", post(tasks::purge_all_trash))
        .route("/api/v1/trash/{id}", delete(tasks::purge_trash_item))
        .route("/api/v1/tags", get(api::list_tags))
        .route(
            "/api/v1/webhooks",
            get(webhooks::list).post(webhooks::create),
        )
        .route("/api/v1/webhooks/{id}", delete(webhooks::remove))
        .route("/mcp", post(api::mcp))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .route("/api/v1/images/{id}", get(media::get_image))
        .route(
            "/api/v1/uploads/{project}",
            post(media::upload).layer(DefaultBodyLimit::max(8 * 1024 * 1024)),
        )
        .layer(axum::middleware::from_fn_with_state(gate, security::guard))
        .route("/health", get(|| async { "ok" }))
        .with_state(app.clone());

    let panel = Router::new()
        .route(
            "/",
            get(|| async {
                (
                    [
                        (
                            "content-security-policy",
                            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; style-src 'unsafe-inline'",
                        ),
                        ("cache-control", "no-store"),
                    ],
                    Html(include_str!("admin.html")),
                )
            }),
        )
        .route(
            "/app.js",
            get(|| async { ([("content-type", "text/javascript")], include_str!("admin.js")) }),
        )
        .route(
            "/login",
            post(|State(app), Json(c)| authenticate(app, c, true)),
        )
        .route("/manage", post(admin::manage))
        .layer(DefaultBodyLimit::max(4096))
        .layer(axum::middleware::from_fn_with_state(internal, security::guard))
        .with_state(app);

    let bind = |key: &str, default: &str| env::var(key).unwrap_or_else(|_| default.into());
    let s = tokio::net::TcpListener::bind(bind("HINA_PUBLIC", "127.0.0.1:17840")).await?;
    let a = tokio::net::TcpListener::bind(bind("HINA_PANEL", "127.0.0.1:17841")).await?;
    tokio::try_join!(
        axum::serve(
            s,
            public.into_make_service_with_connect_info::<std::net::SocketAddr>()
        )
        .into_future(),
        axum::serve(
            a,
            panel.into_make_service_with_connect_info::<std::net::SocketAddr>()
        )
        .into_future()
    )?;
    Ok(())
}
