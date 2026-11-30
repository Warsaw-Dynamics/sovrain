//! Confirms an escrowed master key is the live one: answers only match or mismatch (Java ServiceMekVerifyController).

use askama::Template;
use axum::Router;
use axum::extract::State;
use axum::response::Response;
use axum::routing::get;
use serde::Deserialize;

use crate::crypto;
use crate::web::page::{Page, filters};
use crate::web::{AppState, Error, Form, render};

pub fn routes() -> Router<AppState> {
    Router::new().route("/admin/service-mek/verify", get(form).post(verify))
}

#[derive(Template)]
#[template(path = "admin/service-mek-verify.html")]
struct ServiceMekVerify {
    page: Page,
    checked: bool,
    matched: bool,
}

#[derive(Deserialize)]
struct Pasted {
    #[serde(rename = "mekHex")]
    mek_hex: String,
}

async fn form(page: Page) -> Result<Response, Error> {
    render(&ServiceMekVerify {
        page,
        checked: false,
        matched: false,
    })
}

async fn verify(State(app): State<AppState>, page: Page, Form(pasted): Form<Pasted>) -> Result<Response, Error> {
    let live = app.tenancy.keys().mek().fingerprint();
    let matched = decode_hex(&pasted.mek_hex)
        .is_some_and(|key| crypto::ct_eq(crypto::fingerprint(&key).as_bytes(), live.as_bytes()));
    render(&ServiceMekVerify {
        page,
        checked: true,
        matched,
    })
}

/// A wrong length or a non-hex paste is a mismatch, not an error: the operator simply retypes it.
fn decode_hex(pasted: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = pasted.bytes().filter(|b| !b" \t\n\x0b\x0c\r".contains(b)).collect();
    if !digits.len().is_multiple_of(2) || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::decode_hex;

    #[test]
    fn should_decode_hex_ignoring_white_space_and_refuse_anything_else() {
        // given
        let pasted = [" 0a ff\n", "aab", "not a key", "+1"];
        // when
        let decoded: Vec<_> = pasted.iter().map(|text| decode_hex(text)).collect();
        // then
        assert_eq!(decoded, [Some(vec![10, 255]), None, None, None]);
    }
}
