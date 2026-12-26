use super::*;
use axum::{
    body::{Bytes, to_bytes},
    extract::{Path, Query, Request},
};
use image::{ImageFormat, ImageReader, Limits, imageops::FilterType};
use std::{
    io::Cursor,
    path::{Path as FsPath, PathBuf},
    time::Duration,
};

const MAX: usize = 8 * 1024 * 1024;
const THUMB_MAX_DIM: u32 = 320;

#[derive(Clone)]
pub enum BlobStore {
    Local {
        root: PathBuf,
    },
    S3 {
        endpoint: String,
        bucket: String,
        region: String,
        access_key: String,
        secret_key: String,
    },
}

impl BlobStore {
    pub fn from_env() -> std::result::Result<Self, Box<dyn std::error::Error>> {
        let backend = env::var("HINA_STORAGE_BACKEND").unwrap_or_else(|_| "local".into());
        match backend.as_str() {
            "s3" => {
                let endpoint = env::var("HINA_S3_ENDPOINT")?
                    .trim_end_matches('/')
                    .to_owned();
                let bucket = env::var("HINA_S3_BUCKET")?;
                let region = env::var("HINA_S3_REGION").unwrap_or_else(|_| "us-east-1".into());
                let access_key = env::var("HINA_S3_ACCESS_KEY")?;
                let secret_key = env::var("HINA_S3_SECRET_KEY")?;
                let parsed = url::Url::parse(&endpoint)?;
                if !matches!(parsed.scheme(), "https" | "http") || bucket.is_empty() {
                    return Err("Invalid S3 configuration".into());
                }
                Ok(Self::S3 {
                    endpoint,
                    bucket,
                    region,
                    access_key,
                    secret_key,
                })
            }
            "local" => {
                let root = PathBuf::from(env::var("HINA_DATA_DIR").unwrap_or_else(|_| {
                    if FsPath::new("/data").is_dir() {
                        "/data".into()
                    } else {
                        std::env::temp_dir()
                            .join("hina-data")
                            .to_string_lossy()
                            .into_owned()
                    }
                }));
                std::fs::create_dir_all(root.join("attachments"))?;
                std::fs::create_dir_all(root.join("thumbnails"))?;
                Ok(Self::Local { root })
            }
            _ => Err("HINA_STORAGE_BACKEND must be local or s3".into()),
        }
    }

    pub fn backend_name(&self) -> &'static str {
        match self {
            Self::Local { .. } => "local",
            Self::S3 { .. } => "s3",
        }
    }

    fn safe_key(key: &str) -> Result<&str> {
        if key.is_empty()
            || key.contains("..")
            || key.starts_with('/')
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b))
        {
            return Err(invalid());
        }
        Ok(key)
    }

    pub async fn put(&self, key: &str, mime: &str, bytes: Vec<u8>) -> Result<()> {
        let key = Self::safe_key(key)?.to_owned();
        let mime = mime.to_owned();
        match self.clone() {
            Self::Local { root } => tokio::task::spawn_blocking(move || {
                let target = root.join(&key);
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent).map_err(|_| storage_io())?;
                }
                let tmp = target.with_extension(format!("tmp-{}", Uuid::new_v4()));
                std::fs::write(&tmp, &bytes).map_err(|_| storage_io())?;
                std::fs::rename(&tmp, &target).map_err(|_| {
                    let _ = std::fs::remove_file(&tmp);
                    storage_io()
                })
            })
            .await
            .map_err(|_| storage_io())?,
            Self::S3 {
                endpoint,
                bucket,
                region,
                access_key,
                secret_key,
            } => tokio::task::spawn_blocking(move || {
                s3_request(
                    "PUT",
                    &endpoint,
                    &bucket,
                    &region,
                    &access_key,
                    &secret_key,
                    &key,
                    Some((&mime, &bytes)),
                )
                .map(|_| ())
            })
            .await
            .map_err(|_| storage_io())?,
        }
    }

    pub async fn get(&self, key: &str) -> Result<Vec<u8>> {
        let key = Self::safe_key(key)?.to_owned();
        match self.clone() {
            Self::Local { root } => tokio::task::spawn_blocking(move || {
                std::fs::read(root.join(&key)).map_err(|_| storage_io())
            })
            .await
            .map_err(|_| storage_io())?,
            Self::S3 {
                endpoint,
                bucket,
                region,
                access_key,
                secret_key,
            } => tokio::task::spawn_blocking(move || {
                s3_request(
                    "GET",
                    &endpoint,
                    &bucket,
                    &region,
                    &access_key,
                    &secret_key,
                    &key,
                    None,
                )
            })
            .await
            .map_err(|_| storage_io())?,
        }
    }

    pub async fn delete(&self, key: &str) -> Result<()> {
        let key = Self::safe_key(key)?.to_owned();
        match self.clone() {
            Self::Local { root } => tokio::task::spawn_blocking(move || {
                let path = root.join(&key);
                if path.exists() {
                    std::fs::remove_file(path).map_err(|_| storage_io())?;
                }
                Ok(())
            })
            .await
            .map_err(|_| storage_io())?,
            Self::S3 {
                endpoint,
                bucket,
                region,
                access_key,
                secret_key,
            } => tokio::task::spawn_blocking(move || {
                let _ = s3_request(
                    "DELETE",
                    &endpoint,
                    &bucket,
                    &region,
                    &access_key,
                    &secret_key,
                    &key,
                    None,
                );
                Ok(())
            })
            .await
            .map_err(|_| storage_io())?,
        }
    }
}

fn s3_request(
    method: &str,
    endpoint: &str,
    bucket: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
    key: &str,
    body: Option<(&str, &[u8])>,
) -> Result<Vec<u8>> {
    let url_str = format!("{endpoint}/{bucket}/{key}");
    let parsed = url::Url::parse(&url_str).map_err(|_| storage_io())?;
    let host = match parsed.port() {
        Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("")),
        None => parsed.host_str().unwrap_or("").to_owned(),
    };
    let canonical_uri = parsed.path();
    let now = chrono::Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_bytes = body.map(|(_, b)| b).unwrap_or(&[]);
    let payload_hash = hex::encode(Sha256::digest(payload_bytes));
    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(20)))
        .build()
        .into();

    let mut resp = match method {
        "PUT" => {
            let (mime, bytes) = body.ok_or_else(storage_io)?;
            agent
                .put(&url_str)
                .header("x-amz-content-sha256", &payload_hash)
                .header("x-amz-date", &amz_date)
                .header("authorization", &authorization)
                .header("content-type", mime)
                .send(bytes)
                .map_err(|_| storage_io())?
        }
        "DELETE" => agent
            .delete(&url_str)
            .header("x-amz-content-sha256", &payload_hash)
            .header("x-amz-date", &amz_date)
            .header("authorization", &authorization)
            .call()
            .map_err(|_| storage_io())?,
        _ => agent
            .get(&url_str)
            .header("x-amz-content-sha256", &payload_hash)
            .header("x-amz-date", &amz_date)
            .header("authorization", &authorization)
            .call()
            .map_err(|_| storage_io())?,
    };
    if !resp.status().is_success() {
        return Err(storage_io());
    }
    if method == "GET" {
        resp.body_mut()
            .with_config()
            .limit(MAX as u64 + 65536)
            .read_to_vec()
            .map_err(|_| storage_io())
    } else {
        Ok(Vec::new())
    }
}

struct NormalizedImage {
    mime: &'static str,
    bytes: Vec<u8>,
    thumb_mime: &'static str,
    thumb_bytes: Vec<u8>,
    width: i32,
    height: i32,
    sha256: String,
}

fn normalize(bytes: Bytes) -> Result<NormalizedImage> {
    let fmt = image::guess_format(&bytes).map_err(|_| invalid())?;
    let (out, mime) = match fmt {
        ImageFormat::Jpeg => (fmt, "image/jpeg"),
        ImageFormat::Png | ImageFormat::WebP => (ImageFormat::Png, "image/png"),
        _ => return Err(invalid()),
    };
    let reader = || ImageReader::with_format(Cursor::new(&bytes), fmt);
    let (w, h) = reader().into_dimensions().map_err(|_| invalid())?;
    if w == 0 || h == 0 || w > 8192 || h > 8192 || w as u64 * h as u64 > 16_000_000 {
        return Err(invalid());
    }
    let mut limits = Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(128 * 1024 * 1024);
    let mut decoder = reader();
    decoder.limits(limits);
    let image = decoder.decode().map_err(|_| invalid())?;
    let mut data = Cursor::new(Vec::new());
    image.write_to(&mut data, out).map_err(|_| invalid())?;
    if data.position() > MAX as u64 {
        return Err(payload_too_large("image"));
    }
    let thumb = if w > THUMB_MAX_DIM || h > THUMB_MAX_DIM {
        image.resize(THUMB_MAX_DIM, THUMB_MAX_DIM, FilterType::Triangle)
    } else {
        image
    };
    let mut thumb_buf = Cursor::new(Vec::new());
    thumb.write_to(&mut thumb_buf, out).map_err(|_| invalid())?;
    let final_bytes = data.into_inner();
    let sha256 = hex::encode(Sha256::digest(&final_bytes));
    Ok(NormalizedImage {
        mime,
        bytes: final_bytes,
        thumb_mime: mime,
        thumb_bytes: thumb_buf.into_inner(),
        width: w as i32,
        height: h as i32,
        sha256,
    })
}

async fn principal(app: &App, h: &HeaderMap) -> Result<Auth> {
    match auth(app, h, "native").await {
        Ok(actor) => Ok(actor),
        Err(Error {
            status: StatusCode::FORBIDDEN,
            ..
        }) => auth(app, h, "api").await,
        Err(e) => Err(e),
    }
}

async fn allowed(app: &App, a: &Auth, project: Uuid) -> Result<()> {
    let root: Option<Uuid> = query_scalar(
        "SELECT p.root FROM projects p WHERE p.id=$1 AND p.deleted_at IS NULL \
         AND (p.owner_id=$2 OR EXISTS(SELECT 1 FROM members WHERE actor=$2 AND project=p.root))",
    )
    .bind(project)
    .bind(a.uid)
    .fetch_optional(&app.pool)
    .await?;
    let Some(root) = root else {
        return Err(denied());
    };
    if a.allows_root(root) {
        Ok(())
    } else {
        Err(denied())
    }
}

async fn allowed_write(app: &App, a: &Auth, project: Uuid) -> Result<()> {
    let root: Option<Uuid> = query_scalar(
        "SELECT p.root FROM projects p WHERE p.id=$1 AND p.deleted_at IS NULL \
         AND (p.owner_id=$2 OR EXISTS(SELECT 1 FROM members WHERE actor=$2 AND project=p.root AND role<>'viewer'))",
    )
    .bind(project)
    .bind(a.uid)
    .fetch_optional(&app.pool)
    .await?;
    let root = root.ok_or_else(denied)?;
    if a.allows_root(root) {
        Ok(())
    } else {
        Err(denied())
    }
}

pub async fn upload(
    State(app): State<App>,
    Path(project): Path<Uuid>,
    h: HeaderMap,
    req: Request,
) -> Reply {
    let a = principal(&app, &h).await?;
    if !a.can("attachments:write") {
        return Err(denied());
    }
    allowed_write(&app, &a, project).await?;
    let slot = app
        .decoders
        .clone()
        .try_acquire_owned()
        .map_err(|_| busy())?;
    let bytes = to_bytes(req.into_body(), MAX)
        .await
        .map_err(|_| payload_too_large("image"))?;
    let normalized = tokio::task::spawn_blocking(move || {
        let _permit = slot;
        normalize(bytes)
    })
    .await
    .map_err(|_| invalid())??;
    let id = Uuid::new_v4();
    let ext = if normalized.mime == "image/jpeg" {
        "jpg"
    } else {
        "png"
    };
    let storage_key = format!("attachments/{id}.{ext}");
    let thumb_key = format!("thumbnails/{id}.{ext}");
    let total_size = (normalized.bytes.len() + normalized.thumb_bytes.len()) as i64;

    // Check per-user or default server storage quota before writing blob.
    let quota = effective_user_quota(&app.pool, a.uid).await?;
    let current: i64 =
        query_scalar("SELECT coalesce(sum(size_bytes),0)::bigint FROM images WHERE actor=$1")
            .bind(a.uid)
            .fetch_one(&app.pool)
            .await?;
    if current + total_size > quota {
        return Err(payload_too_large("quota"));
    }

    app.blobs
        .put(&storage_key, normalized.mime, normalized.bytes)
        .await?;
    if let Err(e) = app
        .blobs
        .put(&thumb_key, normalized.thumb_mime, normalized.thumb_bytes)
        .await
    {
        let _ = app.blobs.delete(&storage_key).await;
        return Err(e);
    }

    let db_res: Result<()> = async {
        let mut tx = app.pool.begin().await?;
        query("SELECT id FROM accounts WHERE id=$1 FOR UPDATE")
            .bind(a.uid)
            .execute(&mut *tx)
            .await?;
        query("SELECT actor FROM members WHERE actor=$1 FOR SHARE")
            .bind(a.uid)
            .execute(&mut *tx)
            .await?;
        let root_ok: Option<Uuid> = query_scalar(
            "SELECT p.root FROM projects p WHERE p.id=$1 AND p.deleted_at IS NULL \
             AND (p.owner_id=$2 OR EXISTS(SELECT 1 FROM members WHERE actor=$2 AND project=p.root AND role<>'viewer'))",
        )
        .bind(project)
        .bind(a.uid)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(root_id) = root_ok else {
            return Err(denied());
        };
        if !a.allows_root(root_id) {
            return Err(denied());
        }
        let locked_total: i64 =
            query_scalar("SELECT coalesce(sum(size_bytes),0)::bigint FROM images WHERE actor=$1")
                .bind(a.uid)
                .fetch_one(&mut *tx)
                .await?;
        if locked_total + total_size > quota {
            return Err(payload_too_large("quota"));
        }
        query(
            "INSERT INTO images(id,actor,project,mime,content,storage_key,thumb_key,size_bytes,width,height,sha256) \
             VALUES($1,$2,$3,$4,NULL,$5,$6,$7,$8,$9,$10)",
        )
        .bind(id)
        .bind(a.uid)
        .bind(project)
        .bind(normalized.mime)
        .bind(&storage_key)
        .bind(&thumb_key)
        .bind(total_size)
        .bind(normalized.width)
        .bind(normalized.height)
        .bind(&normalized.sha256)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    .await;
    if let Err(e) = db_res {
        let _ = app.blobs.delete(&storage_key).await;
        let _ = app.blobs.delete(&thumb_key).await;
        return Err(e);
    }
    Ok(Json(json!({
        "uploadId": id,
        "mime": normalized.mime,
        "size": total_size,
        "width": normalized.width,
        "height": normalized.height
    })))
}

#[derive(Deserialize)]
pub struct ImageQuery {
    #[serde(default)]
    pub thumb: Option<String>,
}

pub async fn get_image(
    State(app): State<App>,
    Path(id): Path<Uuid>,
    Query(q): Query<ImageQuery>,
    h: HeaderMap,
) -> Result<axum::response::Response> {
    let a = principal(&app, &h).await?;
    let row = query("SELECT project,mime,content,storage_key,thumb_key FROM images WHERE id=$1")
        .bind(id)
        .fetch_optional(&app.pool)
        .await?
        .ok_or_else(denied)?;
    let p: Uuid = row.get("project");
    allowed(&app, &a, p).await?;
    let mime: String = row.get("mime");
    let want_thumb = matches!(q.thumb.as_deref(), Some("1" | "true" | "yes"));
    let storage_key: Option<String> = row.get("storage_key");
    let thumb_key: Option<String> = row.get("thumb_key");
    let legacy: Option<Vec<u8>> = row.get("content");

    let bytes = if want_thumb {
        if let Some(tk) = thumb_key {
            app.blobs.get(&tk).await?
        } else if let Some(sk) = storage_key {
            app.blobs.get(&sk).await?
        } else {
            legacy.ok_or_else(not_found)?
        }
    } else if let Some(sk) = storage_key {
        app.blobs.get(&sk).await?
    } else {
        legacy.ok_or_else(not_found)?
    };
    Ok((
        [
            ("content-type", mime.as_str()),
            ("x-content-type-options", "nosniff"),
            ("cache-control", "private, no-store"),
        ],
        bytes,
    )
        .into_response())
}

pub async fn effective_user_quota(pool: &PgPool, uid: Uuid) -> Result<i64> {
    let custom: Option<i64> = query_scalar("SELECT quota_bytes FROM accounts WHERE id=$1")
        .bind(uid)
        .fetch_optional(pool)
        .await?
        .flatten();
    if let Some(q) = custom {
        return Ok(q);
    }
    let default_q: Option<V> =
        query_scalar("SELECT value FROM server_settings WHERE key='default_quota_bytes'")
            .fetch_optional(pool)
            .await?;
    Ok(default_q
        .and_then(|v| v.as_i64())
        .filter(|&n| n > 0)
        .unwrap_or(512 * 1024 * 1024))
}

pub async fn delete_unreferenced(app: &App, key: &str) {
    if let Ok(false) = query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM images WHERE storage_key=$1 OR thumb_key=$1)",
    )
    .bind(key)
    .fetch_one(&app.pool)
    .await
    {
        if app.blobs.delete(key).await.is_ok() {
            let _ = query("DELETE FROM blob_cleanup WHERE object_key=$1")
                .bind(key)
                .execute(&app.pool)
                .await;
        } else {
            let _ = query("INSERT INTO blob_cleanup VALUES($1) ON CONFLICT DO NOTHING")
                .bind(key)
                .execute(&app.pool)
                .await;
        }
    }
}
