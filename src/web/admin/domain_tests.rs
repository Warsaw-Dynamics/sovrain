//! Cases of Java CustomDomainViewTest and CustomDomainRenderTest.

use super::*;

const HOST: &str = "login.acme.com";
const PLATFORM: &str = "acme.sovrain.net";
const CHALLENGE: &str = "acme._acme-delegation.sovrain.net";

fn ts(text: &str) -> Ts {
    Ts::parse(text).unwrap()
}

fn check(kind: CheckKind, passed: bool, found: Option<&str>) -> DomainCheck {
    DomainCheck {
        kind,
        passed,
        detail: if passed { "ok".into() } else { "failing".into() },
        found: found.map(|value| ("CNAME", value.to_string())),
        expected: String::new(),
    }
}

fn dns(routing: bool, delegation: bool) -> Vec<DomainCheck> {
    vec![
        check(CheckKind::Routing, routing, None),
        check(CheckKind::Delegation, delegation, None),
        check(CheckKind::Certificate, false, None),
    ]
}

fn valid() -> CertificateStatus {
    CertificateStatus::Valid {
        not_after: ts("2027-01-20T10:00:00Z"),
        renewal_start: ts("2026-12-21T10:00:00Z"),
        renewal_error: String::new(),
    }
}

fn view(state: Option<DomainState>, checks: Vec<DomainCheck>, certificate: CertificateStatus) -> DomainView {
    let status = state.map(|state| DomainStatus {
        host: HOST.into(),
        state,
        checks,
        certificate,
    });
    let ask = Ask {
        error: String::new(),
        typed: String::new(),
        requested: Requested::Any,
    };
    view_of(
        status,
        PLATFORM.into(),
        format!("https://{PLATFORM}"),
        CHALLENGE.into(),
        Vec::new(),
        ts("2026-10-21T10:00:00Z"),
        ask,
    )
}

fn asking(mut view: DomainView, requested: Requested) -> DomainView {
    view.requested = requested;
    view
}

#[test]
fn should_pick_the_wizard_step_from_the_state() {
    // given
    let pending_with_none = view(
        Some(DomainState::Pending),
        dns(false, false),
        CertificateStatus::Issuing,
    );
    let pending_with_one = view(Some(DomainState::Pending), dns(true, false), CertificateStatus::Issuing);
    let ready = view(Some(DomainState::Ready), dns(true, true), valid());
    let primary = view(Some(DomainState::Primary), dns(true, true), valid());
    // when
    let stages = [
        view(None, vec![], CertificateStatus::Issuing),
        pending_with_none,
        pending_with_one,
        ready,
        primary,
    ]
    .map(|v| v.stage());
    // then
    assert_eq!(stages, ["DOMAIN", "RECORDS", "VERIFY", "VERIFY", "OVERVIEW"]);
}

#[test]
fn should_honour_the_requested_step_until_primary() {
    // given
    let pending = || {
        view(
            Some(DomainState::Pending),
            dns(false, false),
            CertificateStatus::Issuing,
        )
    };
    let ready = || view(Some(DomainState::Ready), dns(true, true), valid());
    let primary = view(Some(DomainState::Primary), dns(true, true), valid());
    // when
    let verify = asking(pending(), Requested::Verify);
    let records = asking(ready(), Requested::Records);
    // then
    assert_eq!((verify.stage(), verify.is_polling()), ("VERIFY", true));
    assert_eq!(records.stage(), "RECORDS");
    assert_eq!(asking(primary, Requested::Records).stage(), "OVERVIEW");
    assert!(!ready().is_polling());
    assert!(Requested::of(Some("overview")) == Requested::Any && Requested::of(None) == Requested::Any);
}

#[test]
fn should_mark_done_steps_in_the_stepper() {
    // given
    let verify = view(Some(DomainState::Ready), dns(true, true), valid());
    // when
    let steps = verify.steps();
    // then
    assert_eq!(
        steps.iter().map(|s| s.css_class()).collect::<Vec<_>>(),
        ["step is-done", "step is-done", "step is-now"]
    );
    assert_eq!(
        steps.iter().map(|s| s.number.as_str()).collect::<Vec<_>>(),
        ["✓", "✓", "3"]
    );
    assert!(
        view(Some(DomainState::Primary), dns(true, true), valid())
            .steps()
            .is_empty()
    );
}

#[test]
fn should_give_record_names_relative_to_the_zone() {
    // given
    let mut inside = view(
        Some(DomainState::Pending),
        dns(false, false),
        CertificateStatus::Issuing,
    );
    inside.zone = "acme.com".into();
    let mut apex = view(
        Some(DomainState::Pending),
        dns(false, false),
        CertificateStatus::Issuing,
    );
    apex.host = "acme.com".into();
    apex.zone = "acme.com".into();
    let mut outside = view(
        Some(DomainState::Pending),
        dns(false, false),
        CertificateStatus::Issuing,
    );
    outside.zone = "other.org".into();
    // when
    let (a, b, c) = (inside.records(), apex.records(), outside.records());
    // then
    assert_eq!(
        a.iter().map(|r| r.relative_name.as_str()).collect::<Vec<_>>(),
        ["login", "_acme-challenge.login"]
    );
    assert_eq!(
        a.iter().map(DnsRecord::zone_suffix).collect::<Vec<_>>(),
        [".acme.com", ".acme.com"]
    );
    assert_eq!(
        (b[0].relative_name.as_str(), b[0].zone_suffix()),
        ("@", " acme.com".to_string())
    );
    assert_eq!((c[0].relative_name.as_str(), c[0].zone_suffix()), (HOST, String::new()));
    assert!(!view(Some(DomainState::Pending), vec![], CertificateStatus::Issuing).has_zone());
}

#[test]
fn should_say_what_was_found_and_what_is_expected() {
    // given
    let mut checks = dns(true, false);
    checks[1] = check(CheckKind::Delegation, false, Some(PLATFORM));
    let view = view(Some(DomainState::Pending), checks, CertificateStatus::Issuing);
    // when
    let rows = view.checklist();
    // then
    assert_eq!(rows.iter().map(|r| r.state).collect::<Vec<_>>(), ["ok", "bad", "todo"]);
    assert_eq!(rows[0].code, format!("{HOST} → {PLATFORM}"));
    assert_eq!(
        rows[1].detail,
        format!(
            "Found CNAME {PLATFORM}. Change it to {CHALLENGE}; this record lets us issue and renew the certificate."
        )
    );
    assert_eq!(view.dns_found(), 1);
}

#[test]
fn should_call_it_issuing_only_while_no_attempt_has_failed() {
    // given
    let issuing = view(Some(DomainState::Pending), dns(true, true), CertificateStatus::Issuing);
    let failed = view(
        Some(DomainState::Pending),
        dns(true, true),
        CertificateStatus::Missing("rate limited".into()),
    );
    let waiting = view(Some(DomainState::Pending), dns(true, false), CertificateStatus::Issuing);
    // then
    assert_eq!(
        (issuing.state_label(), issuing.state_badge()),
        ("Issuing certificate", "text-bg-info")
    );
    assert_eq!(
        (failed.state_label(), failed.state_badge()),
        ("Certificate failing", "text-bg-warning")
    );
    assert_eq!(failed.checklist()[2].title, "Certificate not issued yet");
    assert_eq!(failed.checklist()[2].detail, "rate limited");
    assert_eq!(waiting.state_label(), "Pending DNS");
    assert!(waiting.lede().starts_with("1 of 2 DNS records found."));
}

#[test]
fn should_offer_another_domain_only_while_no_certificate_is_issued() {
    // given
    let pending = view(
        Some(DomainState::Pending),
        dns(false, false),
        CertificateStatus::Issuing,
    );
    let certified = view(Some(DomainState::Pending), dns(false, true), valid());
    let ready = view(Some(DomainState::Ready), dns(true, true), valid());
    // then
    assert_eq!(
        [
            pending.can_change_host(),
            certified.can_change_host(),
            ready.can_change_host()
        ],
        [true, false, false]
    );
}

#[test]
fn should_format_dates_and_count_calendar_days() {
    // given
    let view = view(Some(DomainState::Primary), dns(true, true), valid());
    // when
    let text = view.expiry_text(ts("2027-01-20T10:00:00Z"), ts("2026-12-21T10:00:00Z"));
    // then
    assert_eq!(date(ts("2026-01-05T23:59:59Z")), "5 Jan 2026");
    assert!(text.contains("Renewal starts on 21 Dec 2026 (in 61 days)"), "{text}");
    assert!(text.contains("20 Jan 2027 (in 91 days)"), "{text}");
    assert_eq!(view.in_days(ts("2026-10-21T23:00:00Z")), "today");
    assert_eq!(view.in_days(ts("2026-10-22T00:00:00Z")), "in 1 day");
}

#[test]
fn should_not_promise_sign_in_after_the_certificate_expired() {
    // given
    let expired = CertificateStatus::Valid {
        not_after: ts("2026-10-20T10:00:00Z"),
        renewal_start: ts("2026-09-20T10:00:00Z"),
        renewal_error: String::new(),
    };
    let view = view(Some(DomainState::Primary), dns(true, false), expired);
    // when
    let text = view.warning_text();
    // then
    assert!(
        text.contains("Renewal is due now; the certificate expired on 20 Oct 2026."),
        "{text}"
    );
    assert!(!text.contains("Sign-in keeps working"));
}

#[test]
fn should_flag_a_primary_domain_whose_challenge_record_is_gone() {
    // given
    let view = view(Some(DomainState::Primary), dns(true, false), valid());
    // when
    let health = view.health();
    // then
    assert!(view.has_renewal_warning());
    assert_eq!(
        view.warning_title(),
        "The certificate cannot renew: the challenge record is missing"
    );
    assert!(view.warning_text().starts_with(&format!(
        "No CNAME at _acme-challenge.{HOST}; add one pointing to {CHALLENGE}"
    )));
    assert_eq!(
        health[1].detail,
        format!("No CNAME at _acme-challenge.{HOST}; add one pointing to {CHALLENGE}")
    );
    assert_eq!(
        view.challenge_record_text(),
        format!("_acme-challenge.{HOST} CNAME {CHALLENGE}")
    );
}

#[test]
fn should_flag_routing_without_calling_it_a_renewal_problem() {
    // given
    let view = view(Some(DomainState::Primary), dns(false, true), valid());
    // then
    assert!(!view.has_renewal_warning() && view.has_routing_warning());
    assert!(!view.health()[0].ok);
}

#[test]
fn should_stay_quiet_when_a_primary_domain_is_healthy() {
    // given
    let mut checks = dns(true, true);
    checks[2] = check(CheckKind::Certificate, true, None);
    let view = view(Some(DomainState::Primary), checks, valid());
    // then
    assert!(!view.has_renewal_warning() && !view.has_routing_warning());
    assert_eq!(view.state_label(), "Active");
    assert_eq!(
        view.health().iter().map(|r| r.label).collect::<Vec<_>>(),
        ["Routing record", "Challenge record", "Certificate"]
    );
    assert_eq!(view.recovery_url(), format!("https://{PLATFORM}/admin/domain"));
    assert_eq!(
        view.discovery_url(),
        format!("https://{HOST}/.well-known/openid-configuration")
    );
    assert_eq!(view.landing_host(), "sovrain.net");
}

#[test]
fn should_name_five_applications_and_count_the_rest() {
    // given
    let mut view = view(Some(DomainState::Ready), dns(true, true), valid());
    view.app_names = (1..=12).map(|n| format!("App {n}")).collect();
    // then
    assert_eq!(view.app_chips().len(), 5);
    assert_eq!(
        (view.more_apps(), view.apps_title()),
        (7, "Update 12 applications".to_string())
    );
    assert!(view.apps_text().starts_with("They stop working"));
    view.app_names.truncate(1);
    assert_eq!(view.apps_title(), "Update 1 application");
    assert!(view.apps_text().starts_with("It stops working"));
}

#[test]
fn should_mention_old_settings_only_when_there_are_applications() {
    // given
    let mut view = view(Some(DomainState::Primary), dns(true, true), valid());
    // then
    assert_eq!(
        view.remove_text(),
        format!(
            "Every URL goes back to {PLATFORM}, including the OIDC issuer and SAML entity IDs. Everyone signs in again."
        )
    );
    view.app_names = vec!["Jira".into()];
    assert!(
        view.remove_text()
            .contains("Your 1 application needs its old settings again. Everyone signs in again.")
    );
    view.app_names.push("Grafana".into());
    assert!(
        view.remove_text()
            .contains("All 2 applications need their old settings again.")
    );
}

#[test]
fn should_move_the_org_to_a_ready_domain_and_back_from_the_active_one() {
    // given
    let ready = view(Some(DomainState::Ready), dns(true, true), valid());
    let primary = view(Some(DomainState::Primary), dns(true, true), valid());
    let pending = view(Some(DomainState::Pending), dns(true, false), CertificateStatus::Issuing);
    // then
    assert_eq!((ready.moves_org(), ready.move_target()), (true, HOST));
    assert_eq!((primary.moves_org(), primary.move_target()), (true, PLATFORM));
    assert!(!pending.moves_org());
}

#[test]
fn should_say_how_many_people_lose_their_security_keys_and_who_has_no_app() {
    // given
    let mut view = view(Some(DomainState::Ready), dns(true, true), valid());
    let mut text = |holders, keys_only| {
        (view.key_holders, view.keys_only) = (holders, keys_only);
        view.keys_text()
    };
    // then
    assert_eq!(text(3, 0), "3 people will have to add theirs again.");
    assert_eq!(
        text(3, 2),
        "3 people will have to add theirs again. 2 of them have no authenticator app, so they cannot sign in without a backup code."
    );
    assert_eq!(
        text(3, 1),
        "3 people will have to add theirs again. 1 of them has no authenticator app, so they cannot sign in without a backup code."
    );
    assert_eq!(
        text(1, 1),
        "1 person will have to add theirs again. They have no authenticator app, so they cannot sign in without a backup code."
    );
    assert_eq!(
        text(3, 3),
        "3 people will have to add theirs again. None of them has an authenticator app, so they cannot sign in without a backup code."
    );
}

#[test]
fn should_render_the_activate_dialog_with_the_stranded_keys_and_apps() {
    // given
    let mut view = view(Some(DomainState::Ready), dns(true, true), valid());
    view.app_names = vec!["Jira".into(), "A<b>\"o'&".into()];
    (view.key_holders, view.keys_only) = (2, 1);
    // when
    let html = DomainRegion { view }.render().unwrap();
    // then
    assert!(html.contains(r#"id="domain-promote-modal""#) && html.contains("Activate login.acme.com?"));
    assert!(html.contains("Passkeys and security keys stop working"));
    assert!(html.contains("2 people will have to add theirs again. 1 of them has no authenticator app"));
    assert!(
        html.contains("Update 2 applications")
            && html.contains("Jira")
            && html.contains("A&#60;b&#62;&#34;o&#39;&#38;"),
        "{html}"
    );
    assert!(
        html.contains(r#"id="domain-remove-modal" aria-labelledby="domain-remove-title" data-confirm-host="">"#),
        "{html}"
    );
    assert!(html.contains("Keep both DNS records"));
}

#[test]
fn should_render_the_overview_of_a_primary_domain_with_a_typed_confirmation() {
    // given
    let mut view = view(Some(DomainState::Primary), dns(true, false), valid());
    (view.key_holders, view.keys_only) = (1, 0);
    // when
    let html = DomainRegion { view }.render().unwrap();
    // then
    assert!(html.contains(r#"<span class="badge text-bg-success">Active</span>"#));
    assert!(
        html.contains("Renewal at risk")
            && html.contains("The certificate cannot renew: the challenge record is missing")
    );
    assert!(html.contains(r#"data-confirm-host="login.acme.com""#) && html.contains("data-confirm-typed"));
    assert!(html.contains("data-confirm-ok disabled"), "{html}");
    assert!(html.contains("1 person will have to add theirs again."));
    assert!(!html.contains("domain-promote-modal"));
}
