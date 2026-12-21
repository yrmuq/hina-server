use super::*;
use axum::{
    body::{Bytes, to_bytes},
    extract::{Path, Request},
};
use image::{ImageFormat, ImageReader, Limits};
use std::io::Cursor;
const MAX: usize = 8 * 1024 * 1024;
fn normalize(bytes: Bytes) -> Result<(&'static str, Vec<u8>)> {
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
        return Err(Error(StatusCode::PAYLOAD_TOO_LARGE, "image"));
    }
    Ok((mime, data.into_inner()))
}
async fn principal(app: &App, h: &HeaderMap) -> Result<Auth> {
    match auth(app, h, "native").await {
        Ok(actor) => Ok(actor),
        Err(Error(StatusCode::FORBIDDEN, _)) => auth(app, h, "api").await,
        Err(e) => Err(e),
    }
}
async fn allowed(app: &App, a: &Auth, project: Uuid) -> Result<()> {
    let access:bool=query_scalar("SELECT EXISTS(SELECT 1 FROM projects p WHERE p.id=$1 AND (owner_id=$2 OR EXISTS(SELECT FROM members WHERE actor=$2 AND project=p.root)) AND ($3::text IS NULL OR root::text=$3))")
 .bind(project).bind(a.uid).bind(&a.scope).fetch_one(&app.pool).await?;
    if access { Ok(()) } else { Err(denied()) }
}
pub async fn upload(
    State(app): State<App>,
    Path(project): Path<Uuid>,
    h: HeaderMap,
    req: Request,
) -> Reply {
    let a = principal(&app, &h).await?;
    if !a.write {
        return Err(denied());
    }
    allowed(&app, &a, project).await?;
    let slot = app
        .decoders
        .clone()
        .try_acquire_owned()
        .map_err(|_| busy())?;
    let bytes = to_bytes(req.into_body(), MAX)
        .await
        .map_err(|_| Error(StatusCode::PAYLOAD_TOO_LARGE, "image"))?;
    let (mime, b) = tokio::task::spawn_blocking(move || {
        let _permit = slot;
        normalize(bytes)
    })
    .await
    .map_err(|_| invalid())??;
    let id = Uuid::new_v4();
    let mut tx = app.pool.begin().await?;
    query("SELECT id FROM accounts WHERE id=$1 FOR UPDATE")
        .bind(a.uid)
        .execute(&mut *tx)
        .await?;
    allowed(&app, &a, project).await?;
    let total: i64 =
        query_scalar("SELECT coalesce(sum(octet_length(content)),0) FROM images WHERE actor=$1")
            .bind(a.uid)
            .fetch_one(&mut *tx)
            .await?;
    if total + b.len() as i64 > 536870912 {
        return Err(Error(StatusCode::PAYLOAD_TOO_LARGE, "quota"));
    }
    query("INSERT INTO images(id,actor,project,mime,content) VALUES($1,$2,$3,$4,$5)")
        .bind(id)
        .bind(a.uid)
        .bind(project)
        .bind(mime)
        .bind(b)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(json!({"uploadId":id})))
}
pub async fn get_image(
    State(app): State<App>,
    Path(id): Path<Uuid>,
    h: HeaderMap,
) -> Result<axum::response::Response> {
    let a = principal(&app, &h).await?;
    let p: Uuid = query_scalar("SELECT project FROM images WHERE id=$1")
        .bind(id)
        .fetch_optional(&app.pool)
        .await?
        .ok_or_else(denied)?;
    allowed(&app, &a, p).await?;
    let row = query("SELECT mime,content FROM images WHERE id=$1")
        .bind(id)
        .fetch_one(&app.pool)
        .await?;
    let mime: String = row.get("mime");
    let bytes: Vec<u8> = row.get("content");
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
