//! View structs of the account journeys: registration, password reset, two-step recovery, email
//! verification and restore, invitations, account deletion (Java templates `auth/**`, `account/deleted`,
//! `accept-invite`). The handlers that build them live elsewhere; nothing here touches a request.

use askama::Template;
use serde::{Deserialize, Serialize};

use super::page::{Page, filters, is_blank};
use super::with_next;
use crate::domain::avatars::AvatarStyle;

/// Java `PasswordRules.MIN_LENGTH`.
const PASSWORD_MIN_LENGTH: usize = 8;
/// Java `SecondFactorController.PATH`.
const SECOND_FACTOR_PATH: &str = "/login/verify";

/// Why a screen sends the user to an administrator: each value is a dead end the self-service policy leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskAdminReason {
    PasswordResetOff,
    NoVerifiedEmail,
    BothLost,
    TwoStepResetOff,
    TwoStepNoEmail,
    TwoStepUnproven,
}

impl AskAdminReason {
    pub const PATH: &'static str = "/login/ask-admin";

    pub const ALL: [AskAdminReason; 6] = [
        AskAdminReason::PasswordResetOff,
        AskAdminReason::NoVerifiedEmail,
        AskAdminReason::BothLost,
        AskAdminReason::TwoStepResetOff,
        AskAdminReason::TwoStepNoEmail,
        AskAdminReason::TwoStepUnproven,
    ];

    /// None for an unknown `reason` parameter.
    pub fn find(value: &str) -> Option<AskAdminReason> {
        AskAdminReason::ALL.into_iter().find(|reason| reason.value() == value)
    }

    pub fn value(&self) -> &'static str {
        match self {
            AskAdminReason::PasswordResetOff => "password-reset-off",
            AskAdminReason::NoVerifiedEmail => "no-email",
            AskAdminReason::BothLost => "both-lost",
            AskAdminReason::TwoStepResetOff => "two-step-reset-off",
            AskAdminReason::TwoStepNoEmail => "two-step-no-email",
            AskAdminReason::TwoStepUnproven => "two-step-unproven",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            AskAdminReason::PasswordResetOff => "Password reset by email is turned off for this organization.",
            AskAdminReason::NoVerifiedEmail => {
                "Your account has no verified email, so only an administrator can reset the password."
            }
            AskAdminReason::BothLost => "Without your password and your two-step sign-in we cannot confirm it is you.",
            AskAdminReason::TwoStepResetOff => {
                "Resetting two-step sign-in by email is turned off for this organization."
            }
            AskAdminReason::TwoStepNoEmail => {
                "Your account has no verified email to confirm a reset of two-step sign-in with."
            }
            AskAdminReason::TwoStepUnproven => {
                "Your password was reset from your email without two-step sign-in, so only an administrator can reset two-step sign-in for you."
            }
        }
    }

    /// The page explaining this reason, for links from other screens.
    pub fn href(&self) -> String {
        format!("{}?reason={}", AskAdminReason::PATH, self.value())
    }
}

#[derive(Template)]
#[template(path = "auth/ask-admin.html")]
pub struct AskAdmin {
    pub page: Page,
    pub reason: AskAdminReason,
    pub org: String,
}

/// A two-step recovery link opened in a browser other than the one that asked for it.
#[derive(Template)]
#[template(path = "auth/recover-elsewhere.html")]
pub struct RecoverElsewhere {
    pub page: Page,
}

#[derive(Template)]
#[template(path = "auth/recover-lost.html")]
pub struct RecoverLost {
    pub page: Page,
    pub masked_email: String,
    pub mail_error: Option<String>,
    /// Where to go after signing in; already checked to be a same-origin path.
    pub next: Option<String>,
}

impl RecoverLost {
    /// The second step the user came from, keeping `next`.
    pub fn back_href(&self) -> String {
        with_next(SECOND_FACTOR_PATH, self.next.as_deref())
    }
}

#[derive(Template)]
#[template(path = "auth/recover-sent.html")]
pub struct RecoverSent {
    pub page: Page,
    pub minutes: u32,
}

#[derive(Template)]
#[template(path = "auth/recover-start.html")]
pub struct RecoverStart {
    pub page: Page,
    pub token: String,
    pub code_error: Option<String>,
}

/// The sign-up form as posted; field names on the wire are Java's (`organizationName`, `powToken`, …).
#[derive(Clone, Default, Debug, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RegisterForm {
    pub organization_name: String,
    pub slug: String,
    pub login: String,
    pub email: String,
    pub password: String,
    pub confirm_password: String,
    pub timezone: String,
    pub locale: String,
    pub region: String,
    pub pow_token: String,
    pub pow_answer: String,
    pub accept_terms: String,
    pub terms_version: String,
    pub dpa_version: String,
    pub avatar_style: String,
}

impl RegisterForm {
    pub fn selected_avatar_style(&self) -> AvatarStyle {
        AvatarStyle::from_slug(&self.avatar_style).unwrap_or(AvatarStyle::DEFAULT)
    }

    /// The region the form shows as chosen: the user's pick, or this node's own region.
    pub fn selected_region<'a>(&'a self, own_region: &'a str) -> &'a str {
        if is_blank(&self.region) {
            return own_region;
        }
        &self.region
    }

    /// Whether the user supplied an email (it is optional).
    pub fn has_email(&self) -> bool {
        !is_blank(&self.email)
    }

    pub fn posted_version(&self, document: &str) -> &str {
        match document {
            "terms" => self.terms_version.trim(),
            "dpa" => self.dpa_version.trim(),
            _ => "",
        }
    }
}

/// A proof-of-work challenge as the register page receives it: on the form, and as the renewal endpoint's
/// JSON. `expires_in_millis` is the lifetime left when it was sent; `answer` is empty until solved.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PowChallenge {
    pub token: String,
    pub challenge: String,
    #[serde(rename = "memoryMiB")]
    pub memory_mib: u32,
    pub zero_bits: u32,
    pub expires_in_millis: i64,
    pub answer: String,
}

/// The messages of a rejected sign-up, one per field (Java: the `BindingResult` of `RegisterForm`).
#[derive(Default, Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterErrors {
    pub global: Option<String>,
    pub organization_name: Option<String>,
    pub login: Option<String>,
    pub slug: Option<String>,
    pub email: Option<String>,
    pub password: Option<String>,
    pub confirm_password: Option<String>,
    pub region: Option<String>,
    #[serde(rename = "acceptTerms")]
    pub terms: Option<String>,
}

impl RegisterErrors {
    pub fn is_empty(&self) -> bool {
        [
            &self.global,
            &self.organization_name,
            &self.login,
            &self.slug,
            &self.email,
            &self.password,
            &self.confirm_password,
            &self.region,
            &self.terms,
        ]
        .into_iter()
        .all(Option::is_none)
    }
}

/// What the website's sign-up form needs before it is filled in: `GET /register/json`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignupSetup {
    pub regions: Vec<String>,
    pub own_region: String,
    pub host_suffix: String,
    pub pow: PowChallenge,
}

/// A sign-up the website posted to `POST /register/json`: the new organization, or why it was refused with
/// the challenge to solve for the next try.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase", tag = "result")]
pub enum SignupAnswer {
    Registered(crate::node::RegistrationOutcome),
    Refused { errors: RegisterErrors, pow: PowChallenge },
}

#[derive(Template)]
#[template(path = "auth/register.html")]
pub struct Register {
    pub page: Page,
    pub form: RegisterForm,
    pub pow: PowChallenge,
    pub errors: RegisterErrors,
    pub regions: Vec<String>,
    pub own_region: String,
    /// What follows the slug in an organization's host name, e.g. `.idp.example.com`.
    pub host_suffix: String,
}

impl Register {
    /// The slug status of a freshly rendered form: the browser asks for the real one while typing.
    pub fn no_slug_check(&self) -> SlugCheck {
        SlugCheck::none()
    }

    pub fn is_selected(&self, region: &str) -> bool {
        region == self.form.selected_region(&self.own_region)
    }
}

#[derive(Template)]
#[template(path = "auth/registered.html")]
pub struct Registered {
    pub page: Page,
    pub login_name: String,
    pub login_url: String,
    pub org_url: String,
    pub has_email: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlugKind {
    None,
    Available,
    Taken,
    Invalid,
}

impl SlugKind {
    pub fn is_none(&self) -> bool {
        matches!(self, SlugKind::None)
    }

    pub fn is_available(&self) -> bool {
        matches!(self, SlugKind::Available)
    }

    pub fn is_taken(&self) -> bool {
        matches!(self, SlugKind::Taken)
    }

    pub fn is_invalid(&self) -> bool {
        matches!(self, SlugKind::Invalid)
    }
}

/// The live answer for the URL field on the sign-up form: free, taken, not a valid slug, or nothing typed
/// yet. `label` is the few words shown beside the field label, `detail` the full sentence for an invalid slug.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlugCheck {
    pub kind: SlugKind,
    pub slug: String,
    pub label: String,
    pub detail: String,
}

impl SlugCheck {
    pub fn none() -> SlugCheck {
        SlugCheck::of(SlugKind::None, "", "", "")
    }

    pub fn available(slug: &str) -> SlugCheck {
        SlugCheck::of(SlugKind::Available, slug, "Available", "")
    }

    pub fn taken(slug: &str) -> SlugCheck {
        SlugCheck::of(SlugKind::Taken, slug, "Already taken", "")
    }

    /// E.g. `invalid("Too short", "Slug must be at least 2 characters.")`.
    pub fn invalid(label: &str, detail: &str) -> SlugCheck {
        SlugCheck::of(SlugKind::Invalid, "", label, detail)
    }

    /// The modifier of the `slug-status` line, e.g. `ok`.
    pub fn tone(&self) -> &'static str {
        match self.kind {
            SlugKind::None => "muted",
            SlugKind::Available => "ok",
            SlugKind::Taken | SlugKind::Invalid => "bad",
        }
    }

    fn of(kind: SlugKind, slug: &str, label: &str, detail: &str) -> SlugCheck {
        SlugCheck {
            kind,
            slug: slug.to_owned(),
            label: label.to_owned(),
            detail: detail.to_owned(),
        }
    }
}

/// The status line alone: the answer to the sign-up form's `GET /register/slug`.
#[derive(Template)]
#[template(path = "auth/slug-status.html")]
pub struct SlugStatus {
    pub check: SlugCheck,
}

#[derive(Template)]
#[template(path = "auth/reset-invalid.html")]
pub struct ResetInvalid {
    pub page: Page,
}

#[derive(Template)]
#[template(path = "auth/reset-password.html")]
pub struct ResetPassword {
    pub page: Page,
    pub token: String,
    pub login: String,
    pub password_error: Option<String>,
}

impl ResetPassword {
    pub fn min_length(&self) -> usize {
        PASSWORD_MIN_LENGTH
    }
}

#[derive(Template)]
#[template(path = "auth/reset-request.html")]
pub struct ResetRequest {
    pub page: Page,
    pub identifier_error: Option<String>,
}

#[derive(Template)]
#[template(path = "auth/reset-sent.html")]
pub struct ResetSent {
    pub page: Page,
    pub minutes: u32,
}

impl ResetSent {
    /// Where an account without a verified email is sent.
    pub fn ask_admin_href(&self) -> String {
        AskAdminReason::NoVerifiedEmail.href()
    }
}

/// The form restoring email delivery to a suppressed address.
#[derive(Template)]
#[template(path = "auth/resume.html")]
pub struct Resume {
    pub page: Page,
    pub code: String,
    pub global_error: Option<String>,
    pub code_error: Option<String>,
}

#[derive(Template)]
#[template(path = "auth/resume-done.html")]
pub struct ResumeDone {
    pub page: Page,
    pub recipient: String,
}

#[derive(Template)]
#[template(path = "auth/verify-code.html")]
pub struct VerifyCode {
    pub page: Page,
    pub code: String,
    pub code_error: Option<String>,
}

/// The outcome of an email verification; `result_state` is `verified`, `already_verified`, `email_taken`
/// or anything else for an invalid or expired link.
#[derive(Template)]
#[template(path = "auth/verify-result.html")]
pub struct VerifyResult {
    pub page: Page,
    pub result_state: String,
}

impl VerifyResult {
    pub fn title(&self) -> &'static str {
        match self.result_state.as_str() {
            "verified" => "Email verified",
            "already_verified" => "Email already verified",
            "email_taken" => "Email already in use",
            _ => "Invalid or expired link",
        }
    }

    pub fn subtitle(&self) -> &'static str {
        match self.result_state.as_str() {
            "verified" => "You can now sign in to continue.",
            "already_verified" => "This email is verified. Sign in to continue.",
            "email_taken" => {
                "This email is already verified on another account. Sign in with that account, or verify a different email."
            }
            _ => {
                "This verification link is invalid or has expired. Sign in and choose Resend verification email in Profile & settings."
            }
        }
    }

    pub fn cta_label(&self) -> &'static str {
        match self.result_state.as_str() {
            "verified" | "already_verified" => "Sign in",
            _ => "Go to sign in",
        }
    }
}

#[derive(Template)]
#[template(path = "account/deleted.html")]
pub struct Deleted {
    pub page: Page,
    /// The organization a member left; `None` when the organization was deleted too.
    pub left: Option<String>,
}

#[derive(Template)]
#[template(path = "accept-invite.html")]
pub struct AcceptInvite {
    pub page: Page,
    pub token: String,
    pub error: Option<String>,
    /// Whether the invited account has no email yet and may add one here.
    pub collect_email: bool,
}

#[cfg(test)]
mod tests {
    use askama::Template;

    use super::*;
    use crate::web::page::{CurrentUser, EmailStatus, Quote};

    const NASTY: &str = "<b>\"o'&";
    const NASTY_ESCAPED: &str = "&#60;b&#62;&#34;o&#39;&#38;";
    const HX_HEADERS: &str = "hx-headers:inherited=";

    fn page(csrf_token: &str) -> Page {
        Page {
            csrf_token: csrf_token.to_owned(),
            quote: Quote::pick(0),
            ..Page::default()
        }
    }

    fn signed_in(login: &str) -> Page {
        let user = CurrentUser {
            id: 42,
            login: login.to_owned(),
            email: EmailStatus::None,
            timezone: "UTC".to_owned(),
            locale: "en".to_owned(),
        };
        Page {
            current_user: Some(user),
            ..page("tok")
        }
    }

    fn pow() -> PowChallenge {
        PowChallenge {
            token: "pow-token".to_owned(),
            challenge: "pow-challenge".to_owned(),
            memory_mib: 19,
            zero_bits: 12,
            expires_in_millis: 240_000,
            answer: String::new(),
        }
    }

    fn register(page: Page) -> Register {
        Register {
            page,
            form: RegisterForm::default(),
            pow: pow(),
            errors: RegisterErrors::default(),
            regions: vec!["fr-1".to_owned(), "fr-2".to_owned()],
            own_region: "fr-1".to_owned(),
            host_suffix: ".idp.example.com".to_owned(),
        }
    }

    fn all_register_errors() -> RegisterErrors {
        RegisterErrors {
            global: Some("global wrong".to_owned()),
            organization_name: Some("name wrong".to_owned()),
            login: Some("login wrong".to_owned()),
            slug: Some("slug wrong".to_owned()),
            email: Some("email wrong".to_owned()),
            password: Some("password wrong".to_owned()),
            confirm_password: Some("confirm wrong".to_owned()),
            region: Some("region wrong".to_owned()),
            terms: Some("terms wrong".to_owned()),
        }
    }

    fn assert_contains(html: &str, fragments: &[&str]) {
        for fragment in fragments {
            assert!(html.contains(fragment), "missing `{fragment}` in:\n{html}");
        }
    }

    fn assert_lacks(html: &str, fragments: &[&str]) {
        for fragment in fragments {
            assert!(!html.contains(fragment), "unexpected `{fragment}` in:\n{html}");
        }
    }

    #[test]
    fn should_find_every_ask_admin_reason_by_its_value() {
        // given
        let values = [
            "password-reset-off",
            "no-email",
            "both-lost",
            "two-step-reset-off",
            "two-step-no-email",
            "two-step-unproven",
        ];
        // when
        let found = values.map(AskAdminReason::find);
        // then
        assert_eq!(found, AskAdminReason::ALL.map(Some));
    }

    #[test]
    fn should_find_no_ask_admin_reason_for_unknown_value() {
        // given
        let value = "NO_VERIFIED_EMAIL";
        // when
        let found = AskAdminReason::find(value);
        // then
        assert_eq!(found, None);
    }

    #[test]
    fn should_link_ask_admin_reason_to_its_page() {
        // given
        let reason = AskAdminReason::TwoStepUnproven;
        // when
        let href = reason.href();
        // then
        assert_eq!(href, "/login/ask-admin?reason=two-step-unproven");
    }

    #[test]
    fn should_render_ask_admin_with_reason_and_org() {
        // given
        let view = AskAdmin {
            page: page("tok"),
            reason: AskAdminReason::BothLost,
            org: NASTY.to_owned(),
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "<title>Sovrain · Ask your administrator",
                "<p class=\"login-subtitle\">Without your password and your two-step sign-in we cannot confirm it is you.</p>",
                &format!("An administrator of <strong>{NASTY_ESCAPED}</strong> can reset"),
                HX_HEADERS,
            ],
        );
    }

    #[test]
    fn should_render_recover_elsewhere() {
        // given
        let view = RecoverElsewhere { page: page("tok") };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "<title>Sovrain · Link not usable here",
                "Open this link in the browser where you signed in",
                HX_HEADERS,
            ],
        );
    }

    #[test]
    fn should_render_recover_lost_without_error_and_next() {
        // given
        let view = RecoverLost {
            page: page("tok"),
            masked_email: "j***@example.com".to_owned(),
            mail_error: None,
            next: None,
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "send a link to <strong>j***@example.com</strong> to finish.",
                "<input type=\"hidden\" name=\"csrf\" value=\"tok\" />",
                "<a href=\"/login/verify\">Back to the code</a>",
            ],
        );
        assert_lacks(&html, &["alert-danger", "name=\"next\""]);
    }

    #[test]
    fn should_render_recover_lost_with_error_and_next() {
        // given
        let view = RecoverLost {
            page: page("tok"),
            masked_email: NASTY.to_owned(),
            mail_error: Some("Mail is down".to_owned()),
            next: Some("/oauth/authorize?a=1&b=2".to_owned()),
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                &format!("<strong>{NASTY_ESCAPED}</strong>"),
                "<div class=\"alert alert-danger\" role=\"alert\">Mail is down</div>",
                "<input type=\"hidden\" name=\"next\" value=\"/oauth/authorize?a=1&#38;b=2\" />",
                "<a href=\"/login/verify?next=/oauth/authorize?a%3D1%26b%3D2\">Back to the code</a>",
            ],
        );
    }

    #[test]
    fn should_render_recover_sent_with_minutes() {
        // given
        let view = RecoverSent {
            page: page("tok"),
            minutes: 15,
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(&html, &["Open the link in this browser within 15 minutes.", HX_HEADERS]);
    }

    #[test]
    fn should_render_recover_start_without_error() {
        // given
        let view = RecoverStart {
            page: page("tok"),
            token: "rec-1".to_owned(),
            code_error: None,
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "action=\"/login/recover/begin\"",
                "<input type=\"hidden\" name=\"csrf\" value=\"tok\" />",
                "<input type=\"hidden\" name=\"token\" value=\"rec-1\" />",
            ],
        );
        assert_lacks(&html, &["alert-danger"]);
    }

    #[test]
    fn should_render_recover_start_with_error() {
        // given
        let view = RecoverStart {
            page: page("tok"),
            token: "rec-1".to_owned(),
            code_error: Some("That code is wrong".to_owned()),
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &["<div class=\"alert alert-danger\" role=\"alert\">That code is wrong</div>"],
        );
    }

    #[test]
    fn should_select_own_region_when_form_has_none() {
        // given
        let form = RegisterForm {
            region: " \t".to_owned(),
            ..RegisterForm::default()
        };
        // when
        let selected = form.selected_region("fr-1");
        // then
        assert_eq!(selected, "fr-1");
    }

    #[test]
    fn should_select_region_of_form_when_set() {
        // given
        let form = RegisterForm {
            region: "fr-2".to_owned(),
            ..RegisterForm::default()
        };
        // when
        let selected = form.selected_region("fr-1");
        // then
        assert_eq!(selected, "fr-2");
    }

    #[test]
    fn should_tell_whether_form_has_email() {
        // given
        let blank = RegisterForm {
            email: "  ".to_owned(),
            ..RegisterForm::default()
        };
        let filled = RegisterForm {
            email: "jane@example.com".to_owned(),
            ..RegisterForm::default()
        };
        // when
        let answers = (blank.has_email(), filled.has_email());
        // then
        assert_eq!(answers, (false, true));
    }

    #[test]
    fn should_read_register_form_with_java_field_names() {
        // given
        let json = r#"{"organizationName":"Acme","slug":"acme","confirmPassword":"pw","powToken":"t","powAnswer":"a"}"#;
        // when
        let form: RegisterForm = serde_json::from_str(json).unwrap();
        // then
        assert_eq!(form.organization_name, "Acme");
        assert_eq!(form.confirm_password, "pw");
        assert_eq!(form.pow_token, "t");
        assert_eq!(form.pow_answer, "a");
        assert_eq!(form.email, "");
    }

    #[test]
    fn should_write_pow_challenge_json_as_jackson_does() {
        // given
        let challenge = PowChallenge {
            answer: "0f".to_owned(),
            ..pow()
        };
        // when
        let json = serde_json::to_string(&challenge).unwrap();
        // then
        assert_eq!(
            json,
            r#"{"token":"pow-token","challenge":"pow-challenge","memoryMiB":19,"zeroBits":12,"expiresInMillis":240000,"answer":"0f"}"#
        );
    }

    #[test]
    fn should_tell_whether_register_errors_are_empty() {
        // given
        let none = RegisterErrors::default();
        let one = RegisterErrors {
            region: Some("Unknown region".to_owned()),
            ..RegisterErrors::default()
        };
        // when
        let answers = (none.is_empty(), one.is_empty());
        // then
        assert_eq!(answers, (true, false));
    }

    #[test]
    fn should_render_blank_register_form() {
        // given
        let view = register(page("tok"));
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "<title>Sovrain · Create organization",
                "data-pow-challenge=\"pow-challenge\" data-pow-memory=\"19\"",
                "data-pow-bits=\"12\" data-pow-expires-in=\"240000\"",
                "<input type=\"hidden\" name=\"csrf\" value=\"tok\" />",
                "<input type=\"hidden\" name=\"powToken\" value=\"pow-token\" />",
                "<input type=\"hidden\" name=\"powAnswer\" value=\"\" />",
                "<input class=\"form-control\" id=\"organizationName\"",
                "name=\"organizationName\" type=\"text\" value=\"\"",
                "aria-describedby=\"tip-organization-name\"",
                "<span class=\"slug-status slug-status-muted\" id=\"slug-status\" aria-live=\"polite\">",
                "<div class=\"input-affix\" id=\"slug-box\">",
                "pattern=\"[a-zA-Z0-9\\-]{2,}\" aria-describedby=\"slug-status\" />",
                "<span class=\"input-affix-suffix\">.idp.example.com</span>",
                "<select class=\"form-select\" id=\"region\" name=\"region\">",
                "<option value=\"fr-1\" selected>fr-1</option>",
                "<option value=\"fr-2\">fr-2</option>",
                "<input class=\"form-control\" id=\"email\" name=\"email\" type=\"email\"",
                "<input class=\"form-control\" id=\"login\" name=\"login\" type=\"text\"",
                "<input class=\"form-control\" id=\"password\" name=\"password\"",
                "<input class=\"form-control\" id=\"confirmPassword\"",
                "tz.value = Intl.DateTimeFormat().resolvedOptions().timeZone || '';",
                HX_HEADERS,
            ],
        );
        assert_lacks(
            &html,
            &[
                "is-invalid",
                "invalid-feedback d-block\">",
                "alert-info",
                "alert alert-danger\">g",
            ],
        );
    }

    #[test]
    fn should_leave_out_the_region_choice_when_there_is_one_region() {
        // given
        let view = Register {
            regions: vec!["local".to_owned()],
            own_region: "local".to_owned(),
            ..register(page("tok"))
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_lacks(&html, &["Data region", "name=\"region\""]);
    }

    #[test]
    fn should_promise_a_free_trial_only_where_a_license_starts_one() {
        // given
        let unlicensed = register(page("tok"));
        let mut licensed = register(page("tok"));
        licensed.page.chrome.license_nav = true;
        // when
        let (without, with) = (unlicensed.render().unwrap(), licensed.render().unwrap());
        // then
        assert_contains(&without, &["type=\"submit\">Create organization</button>"]);
        assert_contains(
            &with,
            &["type=\"submit\">Create organization and start free trial</button>"],
        );
    }

    #[test]
    fn should_render_register_form_with_errors_and_values() {
        // given
        let view = Register {
            form: RegisterForm {
                organization_name: NASTY.to_owned(),
                slug: "acme".to_owned(),
                login: "jane".to_owned(),
                email: "jane@example.com".to_owned(),
                region: "fr-2".to_owned(),
                ..RegisterForm::default()
            },
            errors: all_register_errors(),
            ..register(page("tok"))
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "<div class=\"alert alert-danger\">global wrong</div>",
                "<input class=\"form-control is-invalid\" id=\"organizationName\"",
                &format!("value=\"{NASTY_ESCAPED}\""),
                "<span class=\"invalid-feedback d-block\">name wrong</span>",
                "<div class=\"input-affix is-invalid\" id=\"slug-box\">",
                "value=\"acme\"",
                "aria-describedby=\"slug-status slug-error\" />",
                "<span class=\"invalid-feedback d-block\" id=\"slug-error\">slug wrong</span>",
                "<select class=\"form-select is-invalid\" id=\"region\" name=\"region\">",
                "<option value=\"fr-1\">fr-1</option>",
                "<option value=\"fr-2\" selected>fr-2</option>",
                "<span class=\"invalid-feedback d-block\">region wrong</span>",
                "<input class=\"form-control is-invalid\" id=\"email\" name=\"email\" type=\"email\"",
                "value=\"jane@example.com\"",
                "<span class=\"invalid-feedback d-block\">email wrong</span>",
                "<input class=\"form-control is-invalid\" id=\"login\" name=\"login\" type=\"text\"",
                "value=\"jane\"",
                "<span class=\"invalid-feedback d-block\">login wrong</span>",
                "<input class=\"form-control is-invalid\" id=\"password\" name=\"password\"",
                "<span class=\"invalid-feedback d-block\">password wrong</span>",
                "<input class=\"form-control is-invalid\" id=\"confirmPassword\"",
                "<span class=\"invalid-feedback d-block\">confirm wrong</span>",
                "<span class=\"invalid-feedback d-block\" id=\"terms-error\">terms wrong</span>",
            ],
        );
    }

    #[test]
    fn should_render_register_notice_for_signed_in_user() {
        // given
        let view = register(signed_in("jane"));
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &["You're signed in as jane.", "<a href=\"/home\">Go to home</a>."],
        );
    }

    #[test]
    fn should_render_registered_without_email_notice_and_csrf() {
        // given
        let view = Registered {
            page: page("tok"),
            login_name: "jane".to_owned(),
            login_url: "https://acme.idp.example.com/login".to_owned(),
            org_url: "https://acme.idp.example.com".to_owned(),
            has_email: false,
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "<title>Sovrain · Account created",
                "<a href=\"https://acme.idp.example.com\"><code>https://acme.idp.example.com</code></a>",
                "<code>jane</code>",
                "<a class=\"btn btn-primary w-100\" href=\"https://acme.idp.example.com/login\">Go to sign in</a>",
            ],
        );
        assert_lacks(&html, &["verification email", HX_HEADERS]);
    }

    #[test]
    fn should_render_registered_with_email_notice() {
        // given
        let view = Registered {
            page: page("tok"),
            login_name: "jane".to_owned(),
            login_url: "javascript:alert(1)".to_owned(),
            org_url: " JavaScript:alert(2)".to_owned(),
            has_email: true,
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "We also sent a verification email. Verifying activates your email address — your",
                "<a href=\"\"><code> JavaScript:alert(2)</code></a>",
                "<a class=\"btn btn-primary w-100\" href=\"\">Go to sign in</a>",
            ],
        );
    }

    #[test]
    fn should_render_slug_status_for_nothing_typed() {
        // given
        let view = SlugStatus {
            check: SlugCheck::none(),
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "<span class=\"slug-status slug-status-muted\" id=\"slug-status\" aria-live=\"polite\">",
                "<span></span>",
            ],
        );
        assert_lacks(&html, &["<svg", "title=", "visually-hidden", "<!doctype"]);
    }

    #[test]
    fn should_render_slug_status_for_available_slug() {
        // given
        let view = SlugStatus {
            check: SlugCheck::available("acme"),
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "slug-status-ok",
                "width=\"14\" height=\"14\" viewBox=\"0 0 14 14\"",
                "M2.625 7.4375L5.425 10.0625L11.375 3.9375",
                "<span>Available</span>",
            ],
        );
        assert_lacks(&html, &["title=", "visually-hidden"]);
    }

    #[test]
    fn should_render_slug_status_for_taken_slug() {
        // given
        let view = SlugStatus {
            check: SlugCheck::taken("acme"),
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &["slug-status-bad", "M12 4L4 12M4 4L12 12", "<span>Already taken</span>"],
        );
        assert_lacks(&html, &["title=", "visually-hidden"]);
    }

    #[test]
    fn should_render_slug_status_for_invalid_slug() {
        // given
        let view = SlugStatus {
            check: SlugCheck::invalid("Too short", "Slug must be at least 2 characters."),
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "slug-status-bad",
                "title=\"Slug must be at least 2 characters.\">",
                "M12 4L4 12M4 4L12 12",
                "<span>Too short</span>",
                "<span class=\"visually-hidden\">Slug must be at least 2 characters.</span>",
            ],
        );
    }

    #[test]
    fn should_render_reset_invalid() {
        // given
        let view = ResetInvalid { page: page("tok") };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "<title>Sovrain · Link expired",
                "<a class=\"btn btn-primary w-100\" href=\"/login/reset\">Send a new link</a>",
                HX_HEADERS,
            ],
        );
    }

    #[test]
    fn should_render_reset_password_without_error() {
        // given
        let view = ResetPassword {
            page: page("tok"),
            token: "reset-1".to_owned(),
            login: NASTY.to_owned(),
            password_error: None,
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                &format!("<p class=\"login-subtitle\">For {NASTY_ESCAPED}.</p>"),
                "<input type=\"hidden\" name=\"csrf\" value=\"tok\" />",
                "<input type=\"hidden\" name=\"token\" value=\"reset-1\" />",
                "minlength=\"8\"\n                 autocomplete=\"new-password\" autofocus required />",
                "minlength=\"8\"\n                 autocomplete=\"new-password\" required />",
            ],
        );
        assert_lacks(&html, &["invalid-feedback"]);
    }

    #[test]
    fn should_render_reset_password_with_error() {
        // given
        let view = ResetPassword {
            page: page("tok"),
            token: "reset-1".to_owned(),
            login: "jane".to_owned(),
            password_error: Some("Passwords differ".to_owned()),
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &["<span class=\"invalid-feedback d-block\">Passwords differ</span>"],
        );
    }

    #[test]
    fn should_render_reset_request_without_error() {
        // given
        let view = ResetRequest {
            page: page("tok"),
            identifier_error: None,
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "<form class=\"form\" method=\"post\" action=\"/login/reset\">",
                "<input type=\"hidden\" name=\"csrf\" value=\"tok\" />",
            ],
        );
        assert_lacks(&html, &["invalid-feedback"]);
    }

    #[test]
    fn should_render_reset_request_with_error() {
        // given
        let view = ResetRequest {
            page: page("tok"),
            identifier_error: Some("Enter your email or login name".to_owned()),
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &["<span class=\"invalid-feedback d-block\">Enter your email or login name</span>"],
        );
    }

    #[test]
    fn should_render_reset_sent_with_minutes_and_ask_admin_link() {
        // given
        let view = ResetSent {
            page: page("tok"),
            minutes: 30,
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "It works once, for 30 minutes.",
                "<a href=\"/login/ask-admin?reason=no-email\">Ask your administrator</a>.</div>",
                HX_HEADERS,
            ],
        );
    }

    #[test]
    fn should_render_resume_without_errors() {
        // given
        let view = Resume {
            page: page("tok"),
            code: String::new(),
            global_error: None,
            code_error: None,
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "<form class=\"form\" method=\"post\" action=\"/restore-email\" autocomplete=\"off\">",
                "<input type=\"hidden\" name=\"csrf\" value=\"tok\" />",
                "value=\"\" autocomplete=\"off\"",
            ],
        );
        assert_lacks(&html, &["alert-danger", "invalid-feedback"]);
    }

    #[test]
    fn should_render_resume_with_errors() {
        // given
        let view = Resume {
            page: page("tok"),
            code: NASTY.to_owned(),
            global_error: Some("Too many attempts".to_owned()),
            code_error: Some("Unknown code".to_owned()),
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "<div class=\"alert alert-danger\">Too many attempts</div>",
                &format!("value=\"{NASTY_ESCAPED}\" autocomplete=\"off\""),
                "<span class=\"invalid-feedback d-block\">Unknown code</span>",
            ],
        );
    }

    #[test]
    fn should_render_resume_done_with_recipient() {
        // given
        let view = ResumeDone {
            page: page("tok"),
            recipient: NASTY.to_owned(),
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                &format!("login emails to <strong>{NASTY_ESCAPED}</strong> for the next 24 hours."),
                "<a class=\"btn btn-secondary w-100\" href=\"/register\">Try it for free</a>",
                HX_HEADERS,
            ],
        );
    }

    #[test]
    fn should_render_verify_code_without_error() {
        // given
        let view = VerifyCode {
            page: page("tok"),
            code: String::new(),
            code_error: None,
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "<form id=\"verify-code-form\" class=\"form\" method=\"post\" action=\"/verify-email\" autocomplete=\"off\">",
                "<input type=\"hidden\" name=\"csrf\" value=\"tok\" />",
                "value=\"\" autocomplete=\"off\" inputmode=\"text\" maxlength=\"20\" required />",
            ],
        );
        assert_lacks(&html, &["invalid-feedback"]);
    }

    #[test]
    fn should_render_verify_code_with_error() {
        // given
        let view = VerifyCode {
            page: page("tok"),
            code: "ABCD-1234".to_owned(),
            code_error: Some("Unknown code".to_owned()),
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "value=\"ABCD-1234\" autocomplete=\"off\"",
                "<span class=\"invalid-feedback d-block\">Unknown code</span>",
            ],
        );
    }

    #[test]
    fn should_word_verify_result_per_state() {
        // given
        let states = ["verified", "already_verified", "email_taken", "expired"];
        // when
        let worded = states.map(|state| {
            let view = VerifyResult {
                page: page("tok"),
                result_state: state.to_owned(),
            };
            (view.title(), view.subtitle(), view.cta_label())
        });
        // then
        assert_eq!(
            worded,
            [
                ("Email verified", "You can now sign in to continue.", "Sign in"),
                (
                    "Email already verified",
                    "This email is verified. Sign in to continue.",
                    "Sign in"
                ),
                (
                    "Email already in use",
                    "This email is already verified on another account. Sign in with that account, or verify a different email.",
                    "Go to sign in"
                ),
                (
                    "Invalid or expired link",
                    "This verification link is invalid or has expired. Sign in and choose Resend verification email in Profile & settings.",
                    "Go to sign in"
                ),
            ]
        );
    }

    #[test]
    fn should_render_verify_result() {
        // given
        let view = VerifyResult {
            page: page("tok"),
            result_state: "verified".to_owned(),
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "<title>Sovrain · Email verified",
                "<h1 class=\"login-title\">Email verified</h1>",
                "<p class=\"login-subtitle\">You can now sign in to continue.</p>",
                "<a class=\"btn btn-primary w-100\" href=\"/login\">Sign in</a>",
                HX_HEADERS,
            ],
        );
    }

    #[test]
    fn should_render_deleted_with_csrf_header() {
        // given
        let view = Deleted {
            page: page("tok"),
            left: None,
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "<title>Sovrain · Account deleted",
                "<h1 class=\"login-title\">Your account has been deleted</h1>",
                "<a class=\"btn btn-primary w-100\" href=\"/\">Back to home</a>",
                HX_HEADERS,
            ],
        );
    }

    #[test]
    fn should_tell_a_member_how_to_come_back_and_an_owner_that_the_organization_is_gone() {
        // given
        let member = Deleted {
            page: page("tok"),
            left: Some("Acme".to_owned()),
        };
        let owner = Deleted {
            page: page("tok"),
            left: None,
        };
        // when
        let (member, owner) = (member.render().unwrap(), owner.render().unwrap());
        // then
        assert_contains(
            &member,
            &["You are no longer a member of Acme.", "for a new invitation."],
        );
        assert_contains(&owner, &["Your organization was deleted with it."]);
        assert_lacks(&member, &["sign up again", "create a new organization"]);
        assert_lacks(&owner, &["sign up again", "invitation"]);
    }

    #[test]
    fn should_render_accept_invite_without_error_and_email() {
        // given
        let view = AcceptInvite {
            page: page("tok"),
            token: "inv-1".to_owned(),
            error: None,
            collect_email: false,
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "<form class=\"form\" method=\"post\" action=\"/accept-invite\">",
                "<input type=\"hidden\" name=\"csrf\" value=\"tok\" />",
                "<input type=\"hidden\" name=\"token\" value=\"inv-1\" />",
                "name=\"confirm\" type=\"password\" minlength=\"8\" required />",
                HX_HEADERS,
            ],
        );
        assert_lacks(&html, &["alert-danger", "name=\"email\""]);
    }

    #[test]
    fn should_render_accept_invite_with_error_and_email() {
        // given
        let view = AcceptInvite {
            page: page("tok"),
            token: "inv-1".to_owned(),
            error: Some("Passwords differ".to_owned()),
            collect_email: true,
        };
        // when
        let html = view.render().unwrap();
        // then
        assert_contains(
            &html,
            &[
                "<div class=\"alert alert-danger\" role=\"alert\">Passwords differ</div>",
                "<input class=\"form-control\" id=\"email\" name=\"email\" type=\"email\"",
                "placeholder=\"you@company.com\" />",
            ],
        );
    }
}
