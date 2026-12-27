use super::*;
use sqlx_core::connection::Connection;
use sqlx_postgres::{PgConnectOptions, PgConnection};
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, chown},
    path::{Path, PathBuf},
    time::Duration,
};

type Startup<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const APP: &str = "hina_app";
const INVALID: &str = "HINA-DB03 invalid internal database password file";
const RESTORE: &str = "HINA-DB04 restore the original application password and database";
const PRIVILEGED: &str = "HINA-DB05 hina_app must be an unprivileged login";
const UNSAFE_ROLE: &str =
    "SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls
    OR EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members WHERE member=r.oid)
    FROM pg_catalog.pg_roles r WHERE rolname='hina_app'";

fn internal_dir() -> PathBuf {
    env::var_os("HINA_INTERNAL_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/hina/internal"))
}

fn password(path: &Path) -> Startup<String> {
    first_run::private_file(path, 64, false).map_err(|_| INVALID.into())
}

pub async fn connect() -> Startup<PgPool> {
    let url = env::var("DATABASE_URL")?;
    let parsed = url::Url::parse(&url)?;
    let mut options = url.parse::<PgConnectOptions>()?;
    let app = options.get_username() == APP;
    if app && parsed.password().is_none() {
        let dir = internal_dir();
        let file = dir.join("app-password");
        // Compose may start the server before its post_start hook.
        if dir.is_dir() {
            for _ in 0..300 {
                if file.exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            if !file.try_exists()? {
                return Err(
                    "HINA-DB06 waiting for init-db failed, check Compose post_start".into(),
                );
            }
            options = options.password(&password(&file)?);
        }
    }
    // With an explicit legacy password the hook can still be creating the role.
    let wait = app && parsed.password().is_some() && internal_dir().is_dir();
    let started = Instant::now();
    let pool = loop {
        match PgPool::connect_with(options.clone()).await {
            Ok(pool) => break pool,
            Err(e)
                if wait
                    && started.elapsed() < Duration::from_secs(30)
                    && e.as_database_error().and_then(|db| db.code()).as_deref()
                        == Some("28P01") =>
            {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => return Err(e.into()),
        }
    };
    if app
        && query_scalar::<_, bool>(UNSAFE_ROLE)
            .fetch_one(&pool)
            .await?
    {
        return Err(PRIVILEGED.into());
    }
    Ok(pool)
}

fn prepare_mounts(dir: &Path) -> Startup<()> {
    if !dir.symlink_metadata()?.is_dir() {
        return Err("HINA-DB06 expected a persistent internal directory".into());
    }
    // Limit ownership changes to mount roots. Keep existing files intact.
    if dir == Path::new("/run/hina/internal") {
        let data = Path::new("/data");
        let meta = data.symlink_metadata()?;
        if !meta.is_dir() {
            return Err("HINA-DB06 expected a persistent data directory".into());
        }
        if meta.uid() == 0 || (meta.uid() != 17840 && data.read_dir()?.next().is_none()) {
            chown(data, Some(17840), Some(17840))?;
        }
        if dir.metadata()?.uid() == 0 || dir.read_dir()?.next().is_none() {
            chown(dir, Some(0), Some(17840))?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o750))?;
        }
    }
    Ok(())
}

// Only the short-lived Compose hook receives owner credentials.
pub async fn initialize() -> Startup<()> {
    let url = env::var("DATABASE_URL")?;
    let parsed = url::Url::parse(&url)?;
    let options = url.parse::<PgConnectOptions>()?;
    if options.get_username() != APP || parsed.username() != APP || options.get_database().is_none()
    {
        return Err("HINA-DB06 init-db requires a database URL for hina_app".into());
    }
    let dir = internal_dir();
    prepare_mounts(&dir)?;
    let directory = fs::File::open(&dir)?;
    directory.lock()?;
    let file = dir.join("app-password");
    let explicit = parsed.password();
    if explicit.is_none() && file.try_exists()? {
        password(&file)?;
        return Ok(());
    }
    if let Some(value) = explicit {
        if value.len() != 64 || !value.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(INVALID.into());
        }
        if let Ok(conn) = PgConnection::connect_with(&options).await {
            conn.close().await?;
            return Ok(());
        }
    }
    let user = env::var("HINA_DB_USER")?;
    let owner = env::var("HINA_DB_PASSWORD")?;
    if user.is_empty() || user == APP || owner.is_empty() {
        return Err("HINA-DB06 choose a separate database owner and password".into());
    }
    let pending = dir.join(".app-password.pending");
    let mut db =
        PgConnection::connect_with(&options.clone().username(&user).password(&owner)).await?;
    let mut tx = db.begin().await?;
    raw_sql("SET LOCAL search_path = pg_catalog; SELECT pg_advisory_xact_lock(17840, 1);")
        .execute(&mut *tx)
        .await?;
    if let Some(unsafe_role) = query_scalar::<_, bool>(UNSAFE_ROLE)
        .fetch_optional(&mut *tx)
        .await?
    {
        if unsafe_role {
            return Err(PRIVILEGED.into());
        }
        // A crash after COMMIT can leave a pending file. Never reset a pre-existing role.
        if explicit.is_some() || !pending.try_exists()? {
            return Err(RESTORE.into());
        }
    } else {
        let secret = match explicit {
            Some(value) => value.to_owned(),
            None => first_run::private_file(&pending, 64, true)?,
        };
        query("SELECT set_config('hina.first_password', $1, true)")
            .bind(secret)
            .execute(&mut *tx)
            .await?;
        raw_sql(include_str!("db_setup.sql"))
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    db.close().await?;
    if explicit.is_none() {
        let secret = password(&pending)?;
        let app = PgConnection::connect_with(&options.password(&secret))
            .await
            .map_err(|_| RESTORE)?;
        app.close().await?;
        fs::set_permissions(&pending, fs::Permissions::from_mode(0o640))?;
        fs::hard_link(&pending, &file)?;
        fs::remove_file(pending)?;
        directory.sync_all()?;
    }
    Ok(())
}
