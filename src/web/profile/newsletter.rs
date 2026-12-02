//! `/profile/newsletter`: the signed-in user's own newsletter settings, kept in Trafly (its only copy), so they match
//! the settings page a newsletter email links to. An active subscription changes at once; a new one gets an email with the
//! link to confirm, as a sign-up on the website does.

use std::sync::OnceLock;
use std::time::Duration;

use askama::Template;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;
use serde_json::json;

use super::super::page::{Page, filters};
use super::super::{AppState, Error, Form, Htmx, OrgCtx, SignedIn, render};
use super::{with_nav, with_status};
use crate::config::Trafly;
use crate::domain::accounts::User;

const PATH: &str = "/api/v1/newsletter";
const NO_DIGEST: &str = "none";
const TIMEOUT: Duration = Duration::from_secs(10);
const UNAVAILABLE: &str = "Newsletter settings are unavailable right now. Try again later.";

/// One choice of the newsletter: a topic or a digest frequency, as Trafly lists it.
#[derive(Deserialize, Clone)]
pub struct Choice {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub about: String,
    #[serde(default)]
    pub on: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Newsletter {
    name: String,
    topics: Vec<Choice>,
    digests: Vec<Choice>,
    terms_url: String,
    consent_text: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Subscription {
    status: String,
    topics: Vec<String>,
    digest: String,
    terms_current: bool,
}

#[derive(Template)]
#[template(path = "profile/newsletter.html")]
struct NewsletterPage {
    page: Page,
    notice: Option<String>,
    error: Option<String>,
    form: Option<NewsletterForm>,
}

/// The form for an account with a verified address.
struct NewsletterForm {
    name: String,
    email: String,
    topics: Vec<(Choice, bool)>,
    digests: Vec<(Choice, bool)>,
    no_digest: bool,
    subscribed: bool,
    pending: bool,
    terms_needed: bool,
    terms_url: String,
    consent_text: String,
}

/// What the page says above the form, and the choices it shows instead of the stored ones.
struct Said {
    notice: Option<String>,
    error: Option<String>,
    chosen: Option<Chosen>,
}

/// Choices the person submitted, shown again when Trafly refused them.
struct Chosen {
    topics: Vec<String>,
    digest: String,
}

impl Said {
    fn notice(text: &str) -> Said {
        Said { notice: Some(text.into()), error: None, chosen: None }
    }

    fn nothing() -> Said {
        Said { notice: None, error: None, chosen: None }
    }
}

/// The newsletter API, the page with its navigation, and the account's verified address (`None` while unverified).
async fn open<'a>(app: &'a AppState, org: &OrgCtx, user: &User, page: Page, htmx: Htmx) -> Result<(&'a Trafly, Page, Option<String>), Error> {
    let trafly = newsletter_api(app)?;
    let page = with_nav(org, page, htmx).await?;
    Ok((trafly, page, verified_email(user)))
}

pub(super) async fn show(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    htmx: Htmx,
    page: Page,
) -> Result<Response, Error> {
    let (trafly, page, email) = open(&app, &org, &session.user, page, htmx).await?;
    let Some(email) = email else {
        return unverified(page);
    };
    view(trafly, page, &email, Said::nothing()).await
}

pub(super) async fn save(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    page: Page,
    Form(fields): Form<Vec<(String, String)>>,
) -> Result<Response, Error> {
    let (trafly, page, email) = open(&app, &org, &session.user, page, Htmx(false)).await?;
    let Some(email) = email else {
        return unverified(page);
    };
    if posted_email(&fields) != Some(email.as_str()) {
        return stale(trafly, page, &email).await;
    }
    let pick = |name: &str| fields.iter().filter(|(key, _)| key == name).map(|(_, value)| value.clone()).collect::<Vec<_>>();
    let chosen = Chosen { topics: pick("topic"), digest: pick("digest").into_iter().next().unwrap_or_default() };
    let body = json!({
        "topics": chosen.topics,
        "digest": chosen.digest,
        "termsAccepted": pick("terms").iter().any(|value| value == "on"),
    });
    let answer = send(client()?.put(subscriber_url(trafly, &email)?).json(&body), trafly).await?;
    let said = match answer.status().as_u16() {
        200 => Said::notice(match answer.json::<Subscription>().await {
            Ok(state) if state.status == "pending" => "Check your inbox: we sent you a link to confirm. Nothing is sent until you click it.",
            _ => "Saved.",
        }),
        422 => Said { notice: None, error: Some(refusal(answer).await), chosen: Some(chosen) },
        other => return Err(unavailable(&format!("answered a choice with {other}"))),
    };
    let failed = said.error.is_some();
    let response = view(trafly, page, &email, said).await?;
    Ok(if failed { with_status(StatusCode::UNPROCESSABLE_ENTITY, response) } else { response })
}

pub(super) async fn unsubscribe(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    page: Page,
    Form(fields): Form<Vec<(String, String)>>,
) -> Result<Response, Error> {
    let (trafly, page, email) = open(&app, &org, &session.user, page, Htmx(false)).await?;
    let Some(email) = email else {
        return unverified(page);
    };
    if posted_email(&fields) != Some(email.as_str()) {
        return stale(trafly, page, &email).await;
    }
    let status = send(client()?.delete(subscriber_url(trafly, &email)?), trafly).await?.status().as_u16();
    if !matches!(status, 204 | 404) {
        return Err(unavailable(&format!("answered an unsubscribe with {status}")));
    }
    view(trafly, page, &email, Said::notice("You are unsubscribed.")).await
}

fn posted_email(fields: &[(String, String)]) -> Option<&str> {
    fields.iter().find(|(key, _)| key == "email").map(|(_, value)| value.as_str())
}

/// A form opened for the account's earlier address: nothing is sent, the page shows the current one.
async fn stale(trafly: &Trafly, page: Page, email: &str) -> Result<Response, Error> {
    let said = Said { notice: None, error: Some(format!("Your email address is now {email}. Check the choices below and save again.")), chosen: None };
    Ok(with_status(StatusCode::CONFLICT, view(trafly, page, email, said).await?))
}

async fn view(trafly: &Trafly, page: Page, email: &str, said: Said) -> Result<Response, Error> {
    let (newsletter, subscription) = tokio::try_join!(
        get::<Newsletter>(trafly, client()?.get(format!("{}{PATH}", trafly.url))),
        get::<Subscription>(trafly, client()?.get(subscriber_url(trafly, email)?)),
    )?;
    let newsletter = newsletter.ok_or_else(|| unavailable("has no newsletter set up"))?;
    let active = subscription.as_ref().filter(|s| s.status == "active");
    let shown = said.chosen.or_else(|| active.map(|s| Chosen { topics: s.topics.clone(), digest: s.digest.clone() }));
    let topic_on = |choice: &Choice| shown.as_ref().map_or(choice.on, |c| c.topics.contains(&choice.id));
    let digest = shown.as_ref().map_or_else(
        || newsletter.digests.iter().find(|d| d.on).map_or(NO_DIGEST.to_string(), |d| d.id.clone()),
        |c| c.digest.clone(),
    );
    render(&NewsletterPage {
        page,
        notice: said.notice,
        error: said.error,
        form: Some(NewsletterForm {
            name: newsletter.name,
            email: email.to_string(),
            topics: newsletter.topics.iter().map(|t| (t.clone(), topic_on(t))).collect(),
            digests: newsletter.digests.iter().map(|d| (d.clone(), d.id == digest)).collect(),
            no_digest: digest == NO_DIGEST,
            subscribed: active.is_some(),
            pending: subscription.as_ref().is_some_and(|s| s.status == "pending"),
            terms_needed: active.is_none_or(|s| !s.terms_current),
            terms_url: newsletter.terms_url,
            consent_text: newsletter.consent_text,
        }),
    })
}

fn unverified(page: Page) -> Result<Response, Error> {
    render(&NewsletterPage {
        page,
        notice: None,
        error: Some("Verify your email address on the Profile page first; the newsletter goes to a verified address only.".into()),
        form: None,
    })
}

/// A JSON answer of Trafly; `None` for a 404.
async fn get<T: serde::de::DeserializeOwned>(trafly: &Trafly, request: reqwest::RequestBuilder) -> Result<Option<T>, Error> {
    let answer = send(request, trafly).await?;
    match answer.status().as_u16() {
        404 => Ok(None),
        200 => Ok(Some(answer.json().await.map_err(|e| unavailable(&format!("sent an unreadable answer: {}", e.without_url())))?)),
        other => Err(unavailable(&format!("answered a read with {other}"))),
    }
}

async fn send(request: reqwest::RequestBuilder, trafly: &Trafly) -> Result<reqwest::Response, Error> {
    request
        .bearer_auth(&trafly.token)
        .timeout(TIMEOUT)
        .send()
        .await
        .map_err(|e| unavailable(&format!("could not be reached: {}", e.without_url())))
}

/// Logs what went wrong with Trafly and answers the person that the page is unavailable for now.
fn unavailable(what: &str) -> Error {
    tracing::error!("Trafly's newsletter {what}");
    Error::Status(StatusCode::SERVICE_UNAVAILABLE, Some(UNAVAILABLE.into()))
}

async fn refusal(answer: reqwest::Response) -> String {
    #[derive(Deserialize)]
    struct Refusal {
        message: String,
    }
    answer.json::<Refusal>().await.map_or_else(|_| "Trafly refused the choice.".into(), |r| r.message)
}

fn subscriber_url(trafly: &Trafly, email: &str) -> Result<reqwest::Url, Error> {
    let mut url = reqwest::Url::parse(&format!("{}{PATH}/subscribers", trafly.url)).map_err(|e| Error::Internal(e.into()))?;
    url.path_segments_mut().map_err(|()| Error::Internal(anyhow::anyhow!("IDP_TRAFLY_URL {} has no path", trafly.url)))?.push(email);
    Ok(url)
}

fn newsletter_api(app: &AppState) -> Result<&Trafly, Error> {
    app.cfg.newsletter.as_ref().ok_or_else(|| Error::status(StatusCode::NOT_FOUND))
}

/// The account's address in lower case, which the newsletter keeps; `None` while it is not verified.
fn verified_email(user: &User) -> Option<String> {
    user.email.as_ref().filter(|_| user.has_verified_email()).map(|(canonical, _)| canonical.clone())
}

fn client() -> Result<&'static reqwest::Client, Error> {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    if let Some(client) = CLIENT.get() {
        return Ok(client);
    }
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| Error::Internal(e.into()))?;
    Ok(CLIENT.get_or_init(|| client))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_put_the_whole_address_in_one_path_segment() {
        // given
        let trafly = Trafly { url: "https://trafly.app".into(), token: "t".into() };
        // when
        let url = subscriber_url(&trafly, "ada+news/x@example.com").unwrap();
        // then
        assert_eq!(url.as_str(), "https://trafly.app/api/v1/newsletter/subscribers/ada+news%2Fx@example.com");
    }
}
