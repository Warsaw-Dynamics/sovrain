//! Static assets, embedded at compile time (build.rs) and served at the URLs the Java module used:
//! its `static/` at the root, the idp-theme webjar and htmx under `/webjars/`. `Cache-Control: no-cache`
//! makes the browser revalidate, so new markup never meets a stale stylesheet.

use std::sync::OnceLock;

use axum::http::header::{self, HeaderMap};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::crypto;

include!(concat!(env!("OUT_DIR"), "/assets.rs"));

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or_default() {
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "svg" => "image/svg+xml",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "csv" => "text/csv",
        "json" | "map" => "application/json",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "html" => "text/html",
        "txt" => "text/plain",
        _ => "application/octet-stream",
    }
}

/// One validator per asset, computed on first use: the first 16 hex digits of its SHA-256.
fn etag(index: usize) -> &'static str {
    static TAGS: OnceLock<Vec<OnceLock<String>>> = OnceLock::new();
    let tags = TAGS.get_or_init(|| ASSETS.iter().map(|_| OnceLock::new()).collect());
    tags[index].get_or_init(|| format!("\"{}\"", &crypto::hex(&crypto::sha256(ASSETS[index].1))[..16]))
}

/// The asset at exactly this path, or `None`. Paths come from a fixed table, so there is nothing to traverse.
pub fn respond(path: &str, request: &HeaderMap, head_only: bool) -> Option<Response> {
    let index = ASSETS.binary_search_by(|(url, _)| (*url).cmp(path)).ok()?;
    let tag = etag(index);
    let headers = [
        (header::CONTENT_TYPE, HeaderValue::from_static(content_type(path))),
        (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
        (header::ETAG, HeaderValue::from_static(tag)),
    ];
    let unchanged = request
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|sent| sent.split(',').any(|one| one.trim() == tag));
    if unchanged {
        return Some((StatusCode::NOT_MODIFIED, headers).into_response());
    }
    let body: &'static [u8] = if head_only { &[] } else { ASSETS[index].1 };
    Some((headers, body).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_serve_every_asset_at_the_url_java_served_it() {
        // given
        let urls = [
            "/styles.css",
            "/toast.js",
            "/favicon-dark.svg",
            "/invite-template.csv",
            "/vault/app.js",
            "/webjars/idp-theme/2.0.0/theme.css",
            "/webjars/idp-theme/2.0.0/tom-select/tom-select.complete.min.js",
            "/webjars/idp-theme/2.0.0/fonts/geist-latin.woff2",
            "/webjars/htmx.org/4.0.0-beta2/dist/htmx.min.js",
        ];
        // when
        let missing: Vec<&str> = urls
            .into_iter()
            .filter(|url| respond(url, &HeaderMap::new(), false).is_none())
            .collect();
        // then
        assert!(missing.is_empty(), "{missing:?}");
        assert!(
            ASSETS.windows(2).all(|pair| pair[0].0 < pair[1].0),
            "the table must be sorted for the lookup"
        );
    }

    #[test]
    fn should_answer_with_type_no_cache_and_a_validator() {
        // given / when
        let css = respond("/styles.css", &HeaderMap::new(), false).unwrap();
        let font = respond(
            "/webjars/idp-theme/2.0.0/fonts/geist-latin.woff2",
            &HeaderMap::new(),
            false,
        )
        .unwrap();
        // then
        assert_eq!(css.headers()[header::CONTENT_TYPE], "text/css");
        assert_eq!(css.headers()[header::CACHE_CONTROL], "no-cache");
        assert_eq!(font.headers()[header::CONTENT_TYPE], "font/woff2");
        let mut revalidation = HeaderMap::new();
        revalidation.insert(header::IF_NONE_MATCH, css.headers()[header::ETAG].clone());
        assert_eq!(
            respond("/styles.css", &revalidation, false).unwrap().status(),
            StatusCode::NOT_MODIFIED
        );
    }

    #[test]
    fn should_know_nothing_outside_the_table() {
        // given
        let paths = [
            "/",
            "/styles.css/",
            "/../Cargo.toml",
            "/webjars/idp-theme/2.0.0/",
            "/webjars/htmx.org/4.0.0-beta2/dist/htmx.min.js.map",
            "/STYLES.CSS",
        ];
        // when / then
        assert!(
            paths
                .iter()
                .all(|path| respond(path, &HeaderMap::new(), false).is_none())
        );
    }
}
