//! Protocol endpoints: SAML SSO/SLO/metadata and OIDC authorize/token/userinfo/device/logout/discovery; thin wrappers over saml.rs and oidc.rs.
//!
//! Java: web/Saml*Controller, web/Oidc*Controller, web/device/**, web/delegation/**.

use axum::Router;

use super::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
}
