use axum::{Json, http::StatusCode, response::IntoResponse};
use serde_json::json;

pub struct Error {
    pub status: StatusCode,
    pub code: &'static str,
    pub slug: &'static str,
}

impl Error {
    pub const fn new(status: StatusCode, code: &'static str, slug: &'static str) -> Self {
        Self { status, code, slug }
    }
}

impl From<sqlx_core::error::Error> for Error {
    fn from(e: sqlx_core::error::Error) -> Self {
        if e.as_database_error()
            .is_some_and(|x| x.is_unique_violation())
        {
            return Error::new(StatusCode::CONFLICT, "HINA-DB02", "duplicate");
        }
        eprintln!(
            "HINA-DB01 database operation failed: {:?}",
            e.as_database_error().and_then(|x| x.code())
        );
        Error::new(StatusCode::INTERNAL_SERVER_ERROR, "HINA-DB01", "database")
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> axum::response::Response {
        (
            self.status,
            Json(json!({"error": self.slug, "code": self.code})),
        )
            .into_response()
    }
}

pub fn invalid() -> Error {
    Error::new(StatusCode::BAD_REQUEST, "HINA-REQ01", "invalid")
}
pub fn denied() -> Error {
    Error::new(StatusCode::FORBIDDEN, "HINA-AUTH02", "denied")
}
pub fn unauthorized() -> Error {
    Error::new(StatusCode::UNAUTHORIZED, "HINA-AUTH01", "credentials")
}
pub fn busy() -> Error {
    Error::new(StatusCode::TOO_MANY_REQUESTS, "HINA-RATE01", "slow_down")
}
pub fn conflict(slug: &'static str) -> Error {
    Error::new(StatusCode::CONFLICT, "HINA-SYNC01", slug)
}
pub fn not_found() -> Error {
    Error::new(StatusCode::NOT_FOUND, "HINA-REQ02", "not_found")
}
pub fn payload_too_large(slug: &'static str) -> Error {
    Error::new(StatusCode::PAYLOAD_TOO_LARGE, "HINA-STOR01", slug)
}
pub fn storage_io() -> Error {
    Error::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "HINA-STOR02",
        "storage_io",
    )
}
pub fn timeout() -> Error {
    Error::new(StatusCode::REQUEST_TIMEOUT, "HINA-REQ03", "timeout")
}
pub fn ssrf_blocked() -> Error {
    Error::new(StatusCode::BAD_REQUEST, "HINA-NET01", "unsafe_url")
}
