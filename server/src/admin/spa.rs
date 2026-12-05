//! Serves the embedded Vite+ / jq79 admin SPA built into `web/dist/`.

use axum::extract::Path;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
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
