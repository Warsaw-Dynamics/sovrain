//! SAML endpoints (Java web/SamlSsoController, SamlSloController, SamlMetadataController, SloDispatchView and
//! the SAML half of SignOutJourney). Parses the request, calls `crate::saml` and renders; every decision is
//! in saml.rs.

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Path, Request, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE, SET_COOKIE};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};

use super::page::{Page, filters};
use super::{
    AppState, Error, OrgCtx, SESSION_COOKIE, SignedIn, encode_query_param, no_leak, parse_urlencoded, redirect, render,
};
use crate::delegation;
use crate::domain::accounts::{RequestMeta, Session};
use crate::domain::sessions;
use crate::mfa;
use crate::saml::{
    self, Binding, Idp, LaunchRequest, Leaving, Refusal, SloDelivery, SloRequest, SloResponse, SloStep, SsoOutcome,
    SsoRequest,
};
use crate::tenancy::Org;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/saml/{appSlug}/sso", get(sso).post(sso))
        .route("/saml/{appSlug}/metadata", get(metadata))
        .route("/saml/{appSlug}/logout", get(logout).post(logout))
        .route("/apps/{appSlug}/launch", post(launch))
}

/// What the deployment gives the SAML core for one request.
pub async fn idp_of(app: &AppState, org: &Arc<Org>) -> Result<Idp, Error> {
    Ok(Idp {
        org: org.clone(),
        keys: app.tenancy.keys().clone(),
        base_url: app.tenancy.org_url(org.slug(), "").await?,
        now: app.now(),
    })
}

/// The parameters of a binding, query first and then the form, as `HttpServletRequest.getParameter` reads
/// them: the first value of a name wins. Used to tell a request from a response and for the POST binding; on
/// HTTP-Redirect the core reads the message and RelayState from the raw query itself and refuses duplicates
/// and encoded names there.
struct Params(Vec<(String, String)>);

impl Params {
    fn of(query: &Option<String>, form: &[u8]) -> Params {
        let mut pairs = parse_urlencoded(query.as_deref().unwrap_or("").as_bytes());
        pairs.extend(parse_urlencoded(form));
        Params(pairs)
    }

    fn get(&self, name: &str) -> Option<String> {
        self.0.iter().find(|(n, _)| n == name).map(|(_, value)| value.clone())
    }
}

#[derive(Template)]
#[template(path = "saml/autopost.html")]
struct AutoPost {
    page: Page,
    acs_url: String,
    saml_response: String,
    relay_state: Option<String>,
}

#[derive(Template)]
#[template(path = "saml/logout-request-autopost.html")]
struct LogoutRequestAutoPost {
    page: Page,
    destination: String,
    saml_request: String,
    relay_state: Option<String>,
}

#[derive(Template)]
#[template(path = "saml/denied.html")]
struct Denied {
    page: Page,
    heading: &'static str,
    message: String,
}

#[derive(Template)]
#[template(path = "saml/protocol-error.html")]
struct ProtocolError {
    page: Page,
    heading: &'static str,
    message: String,
}

/// A refusal of the core is a 400 page with the message that is safe to show; anything else is a 500.
pub(crate) fn refused(page: Page, heading: &'static str, error: anyhow::Error) -> Result<Response, Error> {
    let Some(refusal) = error.downcast_ref::<Refusal>() else {
        return Err(error.into());
    };
    tracing::warn!("SAML {heading}: {}", refusal.detail);
    let message = refusal.user_message.clone();
    let mut response = render(&ProtocolError { page, heading, message })?;
    *response.status_mut() = StatusCode::BAD_REQUEST;
    Ok(response)
}

fn with_cleared_session(mut response: Response, app: &AppState) -> Result<Response, Error> {
    let cleared = SESSION_COOKIE
        .cleared(app)
        .parse()
        .map_err(|e| anyhow::anyhow!("cookie header: {e}"))?;
    response.headers_mut().append(SET_COOKIE, cleared);
    Ok(response)
}

/// A redirect to /login, not a forward: a forward keeps the SP's request method, so a POST-binding
/// AuthnRequest would land on the credential-submit handler. ForceAuthn asks for the credentials again and
/// leaves the current session alone: the request may be a link on anyone's page, so the session ends only
/// when the new sign-in replaces it.
fn login_redirect((encoded_next, reauthenticate): (&str, bool)) -> Response {
    if reauthenticate {
        let reauth = super::auth::REAUTH_PARAM;
        return redirect(&format!("/login?{reauth}=1&next={encoded_next}"));
    }
    redirect(&format!("/login?next={encoded_next}"))
}

async fn render_sso(idp: &Idp, page: Page, session: Option<&Session>, outcome: SsoOutcome) -> Result<Response, Error> {
    match outcome {
        SsoOutcome::Deliver {
            acs_url,
            saml_response,
            relay_state,
        } => render(&AutoPost {
            page,
            acs_url,
            saml_response,
            relay_state,
        }),
        SsoOutcome::LoginRequired {
            encoded_next,
            reauthenticate,
        } => Ok(login_redirect((&encoded_next, reauthenticate))),
        SsoOutcome::EnrolmentRequired { encoded_next } => Ok(redirect(&format!("/login/enrol?next={encoded_next}"))),
        // Someone with a factor signs in again with it, as ForceAuthn asks; someone without one sets one up.
        SsoOutcome::SecondFactorRequired { app_slug, encoded_next } => {
            let user_id = session
                .map(|s| s.user.id)
                .ok_or_else(|| Error::status(StatusCode::UNAUTHORIZED))?;
            let has_factor = idp.org.read(move |db| mfa::requires_second_factor(db, user_id)).await?;
            if has_factor {
                return Ok(login_redirect((&encoded_next, true)));
            }
            let app_slug = encode_query_param(&app_slug);
            Ok(redirect(&format!("/login/enrol?next={encoded_next}&app={app_slug}")))
        }
        // The marker and the request travel in the address, so neither may be cached or passed on in a referrer.
        SsoOutcome::ChooseAccount { chooser_path } => Ok(no_leak(redirect(&chooser_path))),
        SsoOutcome::Denied { message } => render(&Denied {
            page,
            heading: "Access denied",
            message,
        }),
    }
}

/// One request to a binding endpoint: GET is HTTP-Redirect, POST is HTTP-POST.
struct Inbound {
    app_slug: String,
    binding: Binding,
    params: Params,
    /// The query string exactly as it was sent: a redirect-binding signature covers these octets.
    raw_query: Option<String>,
    source_ip: Option<String>,
}

impl FromRequest<AppState> for Inbound {
    type Rejection = Error;

    async fn from_request(request: Request, app: &AppState) -> Result<Self, Error> {
        let (mut parts, body) = request.into_parts();
        let Path(app_slug) = Path::<String>::from_request_parts(&mut parts, app)
            .await
            .map_err(|_| Error::not_found())?;
        let meta = RequestMeta::from_request_parts(&mut parts, app).await?;
        let raw_query = parts.uri.query().map(str::to_string);
        let binding = if parts.method == Method::POST {
            Binding::Post
        } else {
            Binding::Redirect
        };
        let form = Bytes::from_request(Request::from_parts(parts, body), app)
            .await
            .map_err(|_| Error::status(StatusCode::BAD_REQUEST))?;
        Ok(Inbound {
            app_slug,
            binding,
            params: Params::of(&raw_query, &form),
            raw_query,
            source_ip: meta.source_ip,
        })
    }
}

async fn sso(
    State(app): State<AppState>,
    org: OrgCtx,
    page: Page,
    session: Option<SignedIn>,
    inbound: Inbound,
) -> Result<Response, Error> {
    let idp = idp_of(&app, &org).await?;
    let session = session.map(|SignedIn(session)| session);
    let request = SsoRequest {
        app_slug: inbound.app_slug,
        binding: inbound.binding,
        saml_request: inbound.params.get("SAMLRequest"),
        relay_state: inbound.params.get("RelayState"),
        raw_query: inbound.raw_query.filter(|_| inbound.binding == Binding::Redirect),
        source_ip: inbound.source_ip,
        chosen: session.as_ref().and_then(|session| {
            let of = (org.slug(), session.session_token_id);
            delegation::chosen(&app.marker, of, inbound.params.get("_as").as_deref(), app.now())
        }),
    };
    match saml::sso(&idp, request, session.clone()).await {
        Ok(outcome) => render_sso(&idp, page, session.as_deref(), outcome).await,
        Err(e) => refused(page, "Sign-in failed", e),
    }
}

async fn launch(
    State(app): State<AppState>,
    org: OrgCtx,
    page: Page,
    SignedIn(session): SignedIn,
    inbound: Inbound,
) -> Result<Response, Error> {
    let idp = idp_of(&app, &org).await?;
    let request = LaunchRequest {
        app_slug: inbound.app_slug,
        source_ip: inbound.source_ip,
        chosen: delegation::chosen(
            &app.marker,
            (org.slug(), session.session_token_id),
            inbound.params.get("_as").as_deref(),
            app.now(),
        ),
    };
    match saml::launch(&idp, request, session.clone()).await {
        Ok(outcome) => render_sso(&idp, page, Some(&session), outcome).await,
        Err(e) => refused(page, "Sign-in failed", e),
    }
}

/// Public (no session); an unknown slug and an application that does not speak SAML are both 404.
async fn metadata(State(app): State<AppState>, org: OrgCtx, Path(app_slug): Path<String>) -> Result<Response, Error> {
    let idp = idp_of(&app, &org).await?;
    let slug = app_slug.clone();
    let document = idp
        .org
        .clone()
        .read(move |db| saml::idp_metadata(db, &idp, &slug))
        .await?;
    let Some(document) = document else {
        return Err(Error::not_found());
    };
    let headers = [
        (CONTENT_TYPE, "application/samlmetadata+xml".to_string()),
        (
            CONTENT_DISPOSITION,
            format!("inline; filename=\"{app_slug}-metadata.xml\""),
        ),
    ];
    Ok((headers, document).into_response())
}

/// One outbound logout message: a redirect, or the auto-submitting form (Java SloDispatchView for a
/// LogoutRequest, `saml/autopost` for a LogoutResponse).
fn deliver(page: Page, delivery: SloDelivery, kind: saml::MessageType) -> Result<Response, Error> {
    match delivery {
        SloDelivery::Redirect { location } => Ok(redirect(&location)),
        SloDelivery::Post {
            destination,
            message,
            relay_state,
        } => match kind {
            saml::MessageType::Request => render(&LogoutRequestAutoPost {
                page,
                destination,
                saml_request: message,
                relay_state,
            }),
            saml::MessageType::Response => render(&AutoPost {
                page,
                acs_url: destination,
                saml_response: message,
                relay_state,
            }),
        },
    }
}

/// Answers an SP's LogoutRequest, or carries an IdP-initiated cascade when the SP sends a LogoutResponse.
async fn logout(
    State(app): State<AppState>,
    org: OrgCtx,
    page: Page,
    session: Option<SignedIn>,
    inbound: Inbound,
) -> Result<Response, Error> {
    let idp = idp_of(&app, &org).await?;
    let (params, relay_state) = (&inbound.params, inbound.params.get("RelayState"));
    if let Some(saml_response) = params.get("SAMLResponse") {
        let response = SloResponse {
            app_slug: inbound.app_slug,
            binding: inbound.binding,
            saml_response: Some(saml_response),
            relay_state,
            raw_query: inbound.raw_query,
            source_ip: inbound.source_ip,
        };
        return match saml::logout_response_received(&idp, response).await {
            Ok(SloStep::Continue(delivery)) => deliver(page, delivery, saml::MessageType::Request),
            // An OIDC sign-out that started this cascade named where to return; the address was matched
            // against its client's registered list before the cascade began.
            Ok(SloStep::Done { final_redirect }) => Ok(redirect(final_redirect.as_deref().unwrap_or("/"))),
            Err(e) => refused(page, "Sign-out failed", e),
        };
    }
    let session = session.map(|SignedIn(session)| session);
    let request = SloRequest {
        app_slug: inbound.app_slug,
        binding: inbound.binding,
        saml_request: params.get("SAMLRequest"),
        relay_state,
        raw_query: inbound.raw_query,
        source_ip: inbound.source_ip,
        browser: session.as_ref().map(|s| (s.user.id, s.session_token_id)),
    };
    let answer = match saml::logout_request_received(&idp, request).await {
        Ok(answer) => answer,
        Err(e) => return refused(page, "Sign-out failed", e),
    };
    let response = deliver(page, answer.delivery, saml::MessageType::Response)?;
    // Only the named principal's own session is ended; an SP may not sign out whoever holds the browser.
    match (answer.ends_browser_session, session) {
        (true, Some(session)) => {
            sessions::terminate(&idp.org, session.user.id, session.session_token_id).await?;
            with_cleared_session(response, &app)
        }
        _ => Ok(response),
    }
}

/// The SAML half of Java SignOutJourney, for `POST /logout` and the OIDC end-session endpoint: call AFTER
/// the session `ended` has ended. Returns the first leg of the SAML logout cascade, or None when no
/// application has to be told. `destination` is where the browser lands after the last leg. The cascade is
/// best-effort: an application we cannot reach must never turn a completed sign-out into an error page.
pub async fn cascade_leg(
    app: &AppState,
    org: &Arc<Org>,
    ended: Option<&Session>,
    destination: Option<String>,
) -> Option<SloDelivery> {
    let ended = ended?;
    let leaving = Leaving::Session(ended.session_token_id);
    let started = match idp_of(app, org).await {
        Ok(idp) => saml::begin_logout(&idp, ended.user.id, leaving, destination).await,
        Err(_) => Err(anyhow::anyhow!("the organization's address is unknown")),
    };
    // Logged because nothing else records it: the person is signed out here while the SAML applications
    // are not.
    started.unwrap_or_else(|unreachable| {
        tracing::warn!(
            "SAML logout cascade could not be started for org {}: {unreachable}",
            org.slug()
        );
        None
    })
}

/// The page or redirect that sends one LogoutRequest of a cascade to its SP (Java SloDispatchView).
pub fn deliver_logout_request(page: Page, delivery: SloDelivery) -> Result<Response, Error> {
    deliver(page, delivery, saml::MessageType::Request)
}
