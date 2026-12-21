use super::*;
use axum::{body::Bytes, extract::Path};
async fn principal(app: &App, h: &HeaderMap) -> Result<Auth> {
    match auth(app, h, "native").await {
        Ok(actor) => Ok(actor),
        Err(Error(StatusCode::FORBIDDEN, _)) => auth(app, h, "api").await,
        Err(e) => Err(e),
    }
}
async fn allowed(app: &App, a: &Auth, project: Uuid) -> Result<()> {
    let access:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM projects p WHERE p.id=$1 AND (owner_id=$2 OR EXISTS(SELECT FROM members WHERE actor=$2 AND project=p.root)) AND ($3::text IS NULL OR root::text=$3))")
 .bind(project).bind(a.uid).bind(&a.scope).fetch_one(&app.pool).await?;
    if access { Ok(()) } else { Err(denied()) }
}
pub async fn upload(
    State(app): State<App>,
    Path(project): Path<Uuid>,
    h: HeaderMap,
    b: Bytes,
) -> Reply {
    let a = principal(&app, &h).await?;
    if !a.write {
        return Err(denied());
    }
    allowed(&app, &a, project).await?;
    let mime = if b.starts_with(b"\xff\xd8\xff") {
        "image/jpeg"
    } else if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if b.starts_with(b"RIFF") && b.get(8..12) == Some(b"WEBP") {
        "image/webp"
    } else {
        return Err(invalid());
    };
    let id = Uuid::new_v4();
    let mut tx = app.pool.begin().await?;
    sqlx::query("SELECT id FROM accounts WHERE id=$1 FOR UPDATE")
        .bind(a.uid)
        .execute(&mut *tx)
        .await?;
    let total: i64 = sqlx::query_scalar(
        "SELECT coalesce(sum(octet_length(content)),0) FROM images WHERE actor=$1",
    )
    .bind(a.uid)
    .fetch_one(&mut *tx)
    .await?;
    if total + b.len() as i64 > 536870912 {
        return Err(Error(StatusCode::PAYLOAD_TOO_LARGE, "quota"));
    }
    sqlx::query("INSERT INTO images(id,actor,project,mime,content) VALUES($1,$2,$3,$4,$5)")
        .bind(id)
        .bind(a.uid)
        .bind(project)
        .bind(mime)
        .bind(b.as_ref())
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
    let p: Uuid = sqlx::query_scalar("SELECT project FROM images WHERE id=$1")
        .bind(id)
        .fetch_optional(&app.pool)
        .await?
        .ok_or_else(denied)?;
    allowed(&app, &a, p).await?;
    let row = sqlx::query("SELECT mime,content FROM images WHERE id=$1")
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
