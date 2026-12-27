use super::*;
use axum::extract::ConnectInfo;
use std::{
    fs,
    io::{self, Write},
    net::SocketAddr,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;

type Startup<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub async fn connect() -> Startup<PgPool> {
    let url = env::var("DATABASE_URL")?;
    let parsed = url::Url::parse(&url)?;
    let mut options = url.parse::<sqlx_postgres::PgConnectOptions>()?;
    if parsed.username() == "hina_app" && parsed.password().is_none() {
        let path = env::var_os("HINA_INTERNAL_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/run/hina/internal"))
            .join("app-password");
        if path.try_exists()? {
            if !path.symlink_metadata()?.is_file() {
                return Err("HINA-DB03 invalid internal database password file".into());
            }
            let raw = fs::read_to_string(path)?;
            let password = raw.trim_end();
            if password.len() != 64 || !password.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err("HINA-DB03 invalid internal database password file".into());
            }
            options = options.password(password);
        }
    }
    Ok(PgPool::connect_with(options).await?)
}

fn data_dir() -> PathBuf {
    env::var_os("HINA_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/data"))
}

// Publish a complete file without replacing anything left by an earlier startup.
fn private_file(path: &Path, length: usize, allow_create: bool) -> Startup<String> {
    if !path.try_exists()? && allow_create {
        let parent = path.parent().ok_or("missing data directory")?;
        fs::create_dir_all(parent)?;
        let tmp = parent.join(format!(".new-{}", Uuid::new_v4()));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        let result = (|| -> io::Result<()> {
            writeln!(file, "{}", &token()[..length])?;
            file.sync_all()?;
            match fs::hard_link(&tmp, path) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                other => other?,
            }
            Ok(())
        })();
        fs::remove_file(tmp)?;
        result?;
        fs::File::open(parent)?.sync_all()?;
    }
    if !path.symlink_metadata()?.is_file() {
        return Err("Expected a regular private file".into());
    }
    let raw = fs::read_to_string(path)?;
    let value = raw.trim_end();
    if value.len() != length || !value.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("Invalid private file".into());
    }
    Ok(value.to_owned())
}

pub async fn master_key(pool: &PgPool, id: Uuid) -> Startup<Aes256Gcm> {
    let mut tx = pool.begin().await?;
    query("SELECT key FROM server_settings WHERE key='server_id' FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    let recorded: Option<String> =
        query_scalar("SELECT value #>> '{}' FROM server_settings WHERE key='key_check'")
            .fetch_optional(&mut *tx)
            .await?;
    let sample: Option<Vec<u8>> = if recorded.is_none() {
        query_scalar("SELECT secret FROM accounts ORDER BY admin DESC LIMIT 1")
            .fetch_optional(&mut *tx)
            .await?
    } else {
        None
    };
    let supplied = env::var("HINA_KEY").ok().filter(|v| !v.is_empty());
    let path = env::var_os("HINA_KEY_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| data_dir().join("hina.key"));
    let raw = match supplied {
        Some(key) => key,
        None => private_file(&path, 64, recorded.is_none() && sample.is_none()).map_err(
            |_| "HINA-KEY01 restore the original HINA_KEY or check the persistent hina.key file",
        )?,
    };
    if env::var("HINA_PROXY_KEY")
        .ok()
        .is_some_and(|k| k.eq_ignore_ascii_case(&raw))
    {
        return Err("Use a separate proxy key".into());
    }
    let bytes = hex::decode(raw)?;
    let key = Aes256Gcm::new_from_slice(&bytes).map_err(|_| "HINA_KEY must have 32 bytes")?;
    let check = hex::encode(hmac_sha256(
        &bytes,
        format!("hina-key-check:{id}").as_bytes(),
    ));
    if let Some(previous) = recorded {
        if previous != check {
            return Err("HINA-KEY02 restore the original encryption key".into());
        }
    } else {
        if let Some(blob) = sample
            && (blob.len() < 28
                || key
                    .decrypt(
                        &Nonce::from(<[u8; 12]>::try_from(&blob[..12])?),
                        &blob[12..],
                    )
                    .is_err())
        {
            return Err("HINA-KEY02 restore the original encryption key".into());
        }
        query("INSERT INTO server_settings(key,value) VALUES ('key_check',to_jsonb($1::text))")
            .bind(check)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(key)
}

struct EnrollmentSession {
    challenge: String,
    secret: String,
    started: Instant,
}

pub struct Setup {
    proof: Option<String>,
    pending: Mutex<Option<EnrollmentSession>>,
}

impl Setup {
    fn required_proof(&self, peer: SocketAddr, headers: &HeaderMap) -> Option<&str> {
        self.proof.as_deref().filter(|_| !local(peer, headers))
    }
}

pub async fn prepare(pool: &PgPool) -> Startup<Option<Arc<Setup>>> {
    if query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM accounts WHERE admin)")
        .fetch_one(pool)
        .await?
    {
        return Ok(None);
    }
    // Only an explicit opt-out can disable proof for remote enrollment.
    let proof = if env::var("HINA_SETUP_CODE").as_deref() == Ok("false") {
        None
    } else {
        Some(
            private_file(&data_dir().join("setup-code.txt"), 16, true)
                .map_err(|_| "HINA-SET01 cannot prepare setup-code.txt in HINA_DATA_DIR")?,
        )
    };
    Ok(Some(Arc::new(Setup {
        proof,
        pending: Mutex::new(None),
    })))
}

async fn available(app: &App) -> Result<&Setup> {
    let setup = app.setup.as_deref().ok_or_else(not_found)?;
    if query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM accounts WHERE admin)")
        .fetch_one(&app.pool)
        .await?
    {
        return Err(not_found());
    }
    Ok(setup)
}

fn local(peer: SocketAddr, h: &HeaderMap) -> bool {
    peer.ip().to_canonical().is_loopback()
        && ![
            "forwarded",
            "x-forwarded-for",
            "x-real-ip",
            "x-hina-proxy",
            "x-forwarded-proto",
        ]
        .iter()
        .any(|k| h.contains_key(*k))
        && h.get("host")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<axum::http::uri::Authority>().ok())
            .is_some_and(|a| matches!(a.host(), "localhost" | "127.0.0.1" | "[::1]"))
}

pub async fn status(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
) -> Reply {
    let Some(setup) = app.setup.as_deref() else {
        return Ok(Json(json!({"required":false})));
    };
    let required: bool = query_scalar("SELECT NOT EXISTS(SELECT 1 FROM accounts WHERE admin)")
        .fetch_one(&app.pool)
        .await?;
    Ok(Json(
        json!({"required":required,"needsProof":required && setup.required_proof(peer, &h).is_some()}),
    ))
}

pub async fn start(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Json(body): Json<V>,
) -> Reply {
    let setup = available(&app).await?;
    let proof = body["proof"].as_str().unwrap_or("").trim();
    if let Some(expected) = setup.required_proof(peer, &h)
        && !bool::from(expected.as_bytes().ct_eq(proof.as_bytes()))
    {
        return Err(unauthorized());
    }
    let secret = Secret::generate().to_base32();
    let uri = format!("otpauth://totp/Hina:admin?secret={secret}&issuer=Hina");
    let qr = qr::encode_json(&uri).ok_or_else(invalid)?;
    let challenge = token();
    *setup.pending.lock().await = Some(EnrollmentSession {
        challenge: challenge.clone(),
        secret,
        started: Instant::now(),
    });
    Ok(Json(json!({"qr":qr,"challenge":challenge})))
}

#[derive(Deserialize)]
pub struct Enrollment {
    login: String,
    password: String,
    challenge: String,
    code: String,
}

pub async fn finish(State(app): State<App>, Json(data): Json<Enrollment>) -> Reply {
    let setup = available(&app).await?;
    let login = validate_login(&data.login)?;
    let mut pending = setup.pending.lock().await;
    let EnrollmentSession {
        challenge,
        secret,
        started,
    } = pending.as_ref().ok_or_else(unauthorized)?;
    if started.elapsed().as_secs() >= 600
        || !bool::from(challenge.as_bytes().ct_eq(data.challenge.as_bytes()))
    {
        return Err(unauthorized());
    }
    if data.code.len() != 6 || !data.code.bytes().all(|v| v.is_ascii_digit()) {
        return Err(unauthorized());
    }
    let step = verify(secret.to_owned(), &data.code)?;
    let password = hash(data.password).await?;
    let mut tx = app.pool.begin().await?;
    let uid = create_admin(&app, &mut tx, &login, password, secret, step)
        .await?
        .ok_or_else(not_found)?;
    let session = security::issue(&app, &mut tx, uid, true, "Admin", None).await?;
    tx.commit().await?;
    *pending = None;
    let _ = fs::remove_file(data_dir().join("setup-code.txt"));
    Ok(Json(session))
}

pub fn validate_login(name: &str) -> Result<String> {
    let name = name.trim().to_ascii_lowercase();
    if !(2..=64).contains(&name.len())
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
    {
        return Err(invalid());
    }
    Ok(name)
}

pub async fn create_admin(
    app: &App,
    tx: &mut security::Tx<'_>,
    login: &str,
    password: String,
    secret: &str,
    step: i64,
) -> Result<Option<Uuid>> {
    query("SELECT key FROM server_settings WHERE key='server_id' FOR UPDATE")
        .execute(&mut **tx)
        .await?;
    Ok(query_scalar("INSERT INTO accounts(id,login,password,secret,admin,last_step) SELECT $1,$2,$3,$4,true,$5 WHERE NOT EXISTS(SELECT 1 FROM accounts WHERE admin) RETURNING id")
        .bind(Uuid::new_v4()).bind(login).bind(password).bind(seal(app,secret)?).bind(step).fetch_optional(&mut **tx).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn local_setup_requires_direct_loopback_and_local_host() {
        let mut headers = HeaderMap::new();
        let peer = "127.0.0.1:1234".parse().unwrap();
        headers.insert("host", "localhost:17841".parse().unwrap());
        assert!(local(peer, &headers));
        assert!(!local("192.0.2.1:1234".parse().unwrap(), &headers));
        headers.insert("x-forwarded-for", "127.0.0.1".parse().unwrap());
        assert!(!local(peer, &headers));
        headers.remove("x-forwarded-for");
        headers.insert("host", "panel.example.com".parse().unwrap());
        assert!(!local(peer, &headers));
    }

    #[test]
    fn persistent_file_never_replaces_a_missing_or_malformed_existing_key() {
        let dir = env::temp_dir().join(format!("hina-keys-{}", Uuid::new_v4()));
        let path = dir.join("hina.key");
        assert!(private_file(&path, 64, false).is_err());
        let first = private_file(&path, 64, true).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        assert!(private_file(&path, 64, true).unwrap() == first);
        fs::write(&path, "incomplete").unwrap();
        assert!(private_file(&path, 64, true).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "incomplete");
        fs::remove_dir_all(dir).unwrap();
    }
}
