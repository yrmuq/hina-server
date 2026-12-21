use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse},
    routing::{get, post},
};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{Value as V, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::{collections::HashMap, env, sync::Arc, time::Instant};
use tokio::sync::{Mutex, Semaphore};
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
mod api;
mod media;
mod tasks;

#[derive(Clone)]
struct App {
    pool: PgPool,
    key: Aes256Gcm,
    attempts: Arc<Mutex<HashMap<String, (Instant, u32)>>>,
    capacity: Arc<Semaphore>,
}
struct Error(StatusCode, &'static str);
impl From<sqlx::Error> for Error {
    fn from(e: sqlx::Error) -> Self {
        if e.as_database_error()
            .is_some_and(|x| x.is_unique_violation())
        {
            return Error(StatusCode::CONFLICT, "duplicate");
        }
        eprintln!(
            "Database operation failed: {:?}",
            e.as_database_error().and_then(|x| x.code())
        );
        Error(StatusCode::INTERNAL_SERVER_ERROR, "database")
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> axum::response::Response {
        (self.0, Json(json!({"error":self.1}))).into_response()
    }
}
type Result<T> = std::result::Result<T, Error>;
type Reply = Result<Json<V>>;
fn invalid() -> Error {
    Error(StatusCode::BAD_REQUEST, "invalid")
}
fn denied() -> Error {
    Error(StatusCode::FORBIDDEN, "denied")
}
fn unauthorized() -> Error {
    Error(StatusCode::UNAUTHORIZED, "credentials")
}
fn busy() -> Error {
    Error(StatusCode::TOO_MANY_REQUESTS, "slow_down")
}
fn digest(x: &str) -> String {
    hex::encode(Sha256::digest(x.as_bytes()))
}
fn token() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}
fn seal(app: &App, x: &str) -> Result<Vec<u8>> {
    let mut n = [0; 12];
    rand::thread_rng().fill_bytes(&mut n);
    let mut out = n.to_vec();
    out.extend(
        app.key
            .encrypt(Nonce::from_slice(&n), x.as_bytes())
            .map_err(|_| invalid())?,
    );
    Ok(out)
}
fn verify(seed: String, code: &str) -> Result<i64> {
    let raw = Secret::Encoded(seed).to_bytes().map_err(|_| invalid())?;
    let otp =
        TOTP::new(Algorithm::SHA1, 6, 0, 30, raw, None, "Hina".into()).map_err(|_| invalid())?;
    let step = chrono::Utc::now().timestamp() / 30;
    // A code entered just before rollover can arrive after password verification.
    // Persist the matched counter so the grace period cannot enable replay.
    [step, step - 1]
        .into_iter()
        .find(|counter| otp.check(code, (counter * 30) as u64))
        .ok_or_else(unauthorized)
}
async fn hash(password: String) -> Result<String> {
    if !(12..=256).contains(&password.len()) {
        return Err(invalid());
    }
    tokio::task::spawn_blocking(move || {
        Argon2::default()
            .hash_password(
                password.as_bytes(),
                &SaltString::generate(&mut rand::rngs::OsRng),
            )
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
    code: String,
    invite: Option<String>,
    secret: Option<String>,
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
    {
        let mut map = app.attempts.lock().await;
        map.retain(|_, v| v.0.elapsed().as_secs() < 60);
        if map.len() > 2000 {
            return Err(busy());
        }
        let attempts = map.entry(login.clone()).or_insert((Instant::now(), 0));
        attempts.1 += 1;
        if attempts.1 > 8 {
            return Err(busy());
        }
    }
    let mut tx = app.pool.begin().await?;
    let uid = if let Some(invite) = c.invite {
        if admin {
            return Err(denied());
        }
        if sqlx::query("DELETE FROM invitations WHERE digest=$1 AND expires>now()")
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
        sqlx::query(
            "INSERT INTO accounts(id,login,password,secret,last_step) VALUES($1,$2,$3,$4,$5)",
        )
        .bind(id)
        .bind(&login)
        .bind(hash(c.password).await?)
        .bind(seal(&app, &secret)?)
        .bind(step)
        .execute(&mut *tx)
        .await?;
        for name in ["inbox", "date"] {
            sqlx::query("INSERT INTO projects(id,owner_id,name,icon,root) VALUES($1,$2,$3,'',$1)")
                .bind(Uuid::new_v4())
                .bind(id)
                .bind(name)
                .execute(&mut *tx)
                .await?;
        }
        id
    } else {
        let row = sqlx::query(
            "SELECT id,password,secret FROM accounts WHERE login=$1 AND admin=$2 AND NOT disabled",
        )
        .bind(&login)
        .bind(admin)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(unauthorized)?;
        let id: Uuid = row.get("id");
        let pw: String = row.get("password");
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
        let blob: Vec<u8> = row.get("secret");
        if blob.len() < 28 {
            return Err(unauthorized());
        }
        let secret = app
            .key
            .decrypt(Nonce::from_slice(&blob[..12]), &blob[12..])
            .map_err(|_| unauthorized())?;
        let step = verify(String::from_utf8(secret).map_err(|_| invalid())?, &c.code)?;
        if sqlx::query(
            "UPDATE accounts SET last_step=$2 WHERE id=$1 AND last_step<$2 AND NOT disabled",
        )
        .bind(id)
        .bind(step)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            != 1
        {
            return Err(unauthorized());
        }
        id
    };
    let t = token();
    sqlx::query("INSERT INTO sessions(digest,actor,expires,kind,writable) VALUES($1,$2,now()+$3*interval '1 second',$4,true)").bind(digest(&t)).bind(uid).bind(if admin{900f64}else{604800f64}).bind(if admin{"admin"}else{"native"}).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(json!({"token":t,"id":uid,"login":login})))
}
struct Auth {
    uid: Uuid,
    scope: Option<String>,
    write: bool,
}
async fn auth(app: &App, h: &HeaderMap, realm: &str) -> Result<Auth> {
    let t = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(unauthorized)?;
    let r=sqlx::query("SELECT actor,kind,scope,writable FROM sessions JOIN accounts ON actor=id WHERE digest=$1 AND expires>now() AND NOT disabled AND admin=$2").bind(digest(t)).bind(realm=="admin").fetch_optional(&app.pool).await?.ok_or_else(unauthorized)?;
    let kind: String = r.get("kind");
    if kind != realm {
        return Err(denied());
    }
    Ok(Auth {
        uid: r.get("actor"),
        scope: r.get("scope"),
        write: r.get("writable"),
    })
}
async fn logout(State(app): State<App>, h: HeaderMap) -> Reply {
    auth(&app, &h, "native").await?;
    let token = h["authorization"]
        .to_str()
        .map_err(|_| unauthorized())?
        .strip_prefix("Bearer ")
        .ok_or_else(unauthorized)?;
    sqlx::query("DELETE FROM sessions WHERE digest=$1")
        .bind(digest(token))
        .execute(&app.pool)
        .await?;
    Ok(Json(json!({"ok":true})))
}
async fn admin(State(app): State<App>, h: HeaderMap, Json(v): Json<V>) -> Reply {
    auth(&app, &h, "admin").await?;
    match v["action"].as_str() {
        Some("logout") => {
            sqlx::query("DELETE FROM sessions WHERE digest=$1")
                .bind(digest(
                    h["authorization"]
                        .to_str()
                        .unwrap()
                        .trim_start_matches("Bearer "),
                ))
                .execute(&app.pool)
                .await?;
            return Ok(Json(json!({"ok":true})));
        }
        Some("invite") => {
            let t = token();
            sqlx::query("INSERT INTO invitations VALUES($1,now()+interval '24 hours')")
                .bind(digest(&t))
                .execute(&app.pool)
                .await?;
            return Ok(Json(json!({"invite":t})));
        }
        Some("disable" | "enable" | "revoke") => {
            let id = api::id(&v["id"])?;
            let mut tx = app.pool.begin().await?;
            if v["action"] != "revoke" {
                sqlx::query("UPDATE accounts SET disabled=$2 WHERE id=$1 AND NOT admin")
                    .bind(id)
                    .bind(v["action"] == "disable")
                    .execute(&mut *tx)
                    .await?;
            }
            sqlx::query("DELETE FROM sessions WHERE actor=$1 AND kind!='admin'")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }
        Some("list") => (),
        _ => return Err(invalid()),
    }
    let rows:Vec<V>=sqlx::query_scalar("SELECT jsonb_build_object('id',id,'login',login,'disabled',disabled,'sessions',(SELECT count(*) FROM sessions WHERE actor=id AND expires>now())) FROM accounts WHERE NOT admin ORDER BY login").fetch_all(&app.pool).await?;
    Ok(Json(json!({"users":rows})))
}
#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let pool = PgPool::connect(&env::var("DATABASE_URL")?).await?;
    sqlx::raw_sql(include_str!("schema.sql"))
        .execute(&pool)
        .await?;
    let key = Aes256Gcm::new_from_slice(&hex::decode(env::var("HINA_KEY")?)?)
        .map_err(|_| "HINA_KEY must have 32 bytes")?;
    let app = App {
        pool,
        key,
        attempts: Default::default(),
        capacity: Arc::new(Semaphore::new(4)),
    };
    if env::args().nth(1).as_deref() == Some("bootstrap") {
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
        Secret::Encoded(secret.clone())
            .to_bytes()
            .map_err(|_| "invalid seed")?;
        let pw = hash(env::var("HINA_ADMIN_PASSWORD")?)
            .await
            .map_err(|_| "Password length 12..256 bytes")?;
        sqlx::query("INSERT INTO accounts(id,login,password,secret,admin) SELECT $1,$2,$3,$4,true WHERE NOT EXISTS(SELECT 1 FROM accounts WHERE admin)").bind(Uuid::new_v4()).bind(login).bind(pw).bind(seal(&app,&secret).map_err(|_|"secret")?).execute(&app.pool).await?;
        return Ok(());
    }
    let public = Router::new()
        .route("/health", get(|| async { "ok" }))
        .route(
            "/api/v1/login",
            post(|State(app), Json(c)| authenticate(app, c, false)),
        )
        .route("/api/v1/logout", post(logout))
        .route("/api/v1/sync", post(tasks::sync))
        .route("/api/v1/projects", post(tasks::project))
        .route("/api/v1/grants", post(api::grants))
        .route("/api/v1/tasks", get(api::list).post(api::create))
        .route("/api/v1/tasks/{id}", axum::routing::patch(api::patch))
        .route("/mcp", post(api::mcp))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .route("/api/v1/images/{id}", get(media::get_image))
        .route(
            "/api/v1/uploads/{project}",
            post(media::upload).layer(DefaultBodyLimit::max(8 * 1024 * 1024)),
        )
        .with_state(app.clone());
    let panel=Router::new().route("/",get(||async{([("content-security-policy","default-src 'self'; frame-ancestors 'none'; base-uri 'none'; style-src 'unsafe-inline'"),("cache-control","no-store")],Html(include_str!("admin.html")))}))
 .route("/app.js",get(||async{([("content-type","text/javascript")],include_str!("admin.js"))})).route("/login",post(|State(app),Json(c)|authenticate(app,c,true))).route("/manage",post(admin)).layer(DefaultBodyLimit::max(4096)).with_state(app);
    let bind = |key: &str, default: &str| env::var(key).unwrap_or_else(|_| default.into());
    let s = tokio::net::TcpListener::bind(bind("HINA_PUBLIC", "127.0.0.1:17840")).await?;
    let a = tokio::net::TcpListener::bind(bind("HINA_PANEL", "127.0.0.1:17841")).await?;
    tokio::try_join!(
        axum::serve(s, public).into_future(),
        axum::serve(a, panel).into_future()
    )?;
    Ok(())
}
