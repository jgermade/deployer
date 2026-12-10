//! Serves the embedded Vite+ / jq79 admin SPA built into `web/dist/`.

use axum::extract::Path;
use axum::http::header::LOCATION;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};

use super::with_security_headers;

include!(concat!(env!("OUT_DIR"), "/spa_assets.rs"));

pub(super) async fn index() -> Response {
    let Some((ct, bytes)) = get_asset("/index.html") else {
        return with_security_headers(
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Admin SPA bundle not built. Run `pnpm --dir web run build` and rebuild.",
            )
                .into_response(),
        );
    };
    let mut res = ([(CONTENT_TYPE, ct)], bytes).into_response();
    res = with_security_headers(res);
    res
}

/// Redirects a slash-less SPA URL to its canonical trailing-slash form.
/// The target is built from the request's own path, so it stays same-origin.
pub(super) async fn redirect_to_slash(uri: Uri) -> Response {
    let location = match uri.query() {
        Some(q) => format!("{}/?{q}", uri.path()),
        None => format!("{}/", uri.path()),
    };
    let Ok(value) = HeaderValue::from_str(&location) else {
        return with_security_headers(StatusCode::BAD_REQUEST.into_response());
    };
    with_security_headers((StatusCode::PERMANENT_REDIRECT, [(LOCATION, value)]).into_response())
}

pub(super) async fn asset(Path(tail): Path<String>) -> Response {
    let lookup = format!("/assets/{tail}");
    let Some((ct, bytes)) = get_asset(&lookup) else {
        return with_security_headers((StatusCode::NOT_FOUND, "not found").into_response());
    };
    let mut res = ([(CONTENT_TYPE, ct)], bytes).into_response();
    res = with_security_headers(res);
    // Vite hashed assets under /assets/ are immutable.
    res.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    res
}
