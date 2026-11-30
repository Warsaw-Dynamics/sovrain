//! View logic of the second-factor screens: Java SecondFactorScreenTest, SecondFactorScreensTest (the pure
//! cases), SecurityKeyRowViewTest and the rendering cases of SecurityKeyRenderTest that need no organization.
//! The pages themselves are driven over HTTP in tests/mfa.rs.

use std::time::Duration;

use super::*;
use crate::mfa::{Offer, TotpDeviceSummary};

fn option(method: SecondFactorMethod) -> MethodOption {
    MethodOption {
        method,
        description: method.title().to_string(),
    }
}

fn group(kind: KeyKind, names: &[&str]) -> KeyGroup {
    KeyGroup {
        kind,
        key_names: names.iter().map(|name| name.to_string()).collect(),
    }
}

fn ready(groups: Vec<KeyGroup>) -> KeyPromptView {
    KeyPromptView::of(KeyPrompt::Ready {
        offers: groups
            .into_iter()
            .map(|group| Offer {
                options_json: format!("{{\"publicKey\":{{\"kind\":\"{}\"}}}}", group.kind.param()),
                group,
            })
            .collect(),
        time_left: Duration::from_secs(300),
        account: "Ada <L> (ada)".into(),
    })
}

#[test]
fn should_show_the_strongest_method_first_and_the_list_only_when_asked() {
    // given
    use SecondFactorMethod::*;
    let all = || vec![option(BackupCode), option(Key), option(Authenticator)];
    let screen = |options, request| SecondFactorScreen::of(KeyPromptView::default(), options, request);
    // when
    let default = screen(all(), MethodRequest::NoPreference);
    let asked = screen(all(), MethodRequest::One(Authenticator));
    let list = screen(all(), MethodRequest::List);
    let missing = screen(vec![option(BackupCode)], MethodRequest::One(Key));
    let lone_list = screen(vec![option(Authenticator)], MethodRequest::List);
    let none = SecondFactorScreen::none();
    // then
    assert!(default.shows(Key) && default.offers_other_methods() && default.other_way() == "Use another method.");
    assert_eq!(
        default.options.iter().map(|o| o.method).collect::<Vec<_>>(),
        [Key, Authenticator, BackupCode]
    );
    assert!(asked.shows(Authenticator));
    assert_eq!(
        asked.instruction(),
        "Enter the 6-digit code from your authenticator app."
    );
    assert!(list.shows_list() && !list.shows(Key) && !list.offers_other_methods());
    assert_eq!(list.instruction(), "Choose how to confirm it is you.");
    assert!(missing.shows(BackupCode) && !missing.offers_other_methods() && missing.other_way().is_empty());
    assert!(lone_list.shows(Authenticator) && !lone_list.shows_list());
    assert!(none.shows(BackupCode) && none.options.is_empty());
    assert_eq!(none.instruction(), "Enter one of your backup codes.");
}

#[test]
fn should_read_the_method_parameter() {
    // given / when / then
    assert_eq!(
        MethodRequest::parse(Some("key")),
        MethodRequest::One(SecondFactorMethod::Key)
    );
    assert_eq!(
        MethodRequest::parse(Some("app")),
        MethodRequest::One(SecondFactorMethod::Authenticator)
    );
    assert_eq!(
        MethodRequest::parse(Some("backup")),
        MethodRequest::One(SecondFactorMethod::BackupCode)
    );
    assert_eq!(MethodRequest::parse(Some("choose")), MethodRequest::List);
    assert_eq!(MethodRequest::parse(Some("sms")), MethodRequest::NoPreference);
    assert_eq!(MethodRequest::parse(None), MethodRequest::NoPreference);
}

#[test]
fn should_link_the_methods_of_a_sign_in_and_post_those_of_the_chooser() {
    // given
    let post = MethodLinks::Post {
        action: "/delegation/choose".into(),
        fields: vec![("owner".into(), "7".into())],
    };
    // when / then
    assert_eq!(method_url(None, "app"), "/login/verify?method=app");
    assert_eq!(
        method_url(Some("/home?a=b"), "choose"),
        "/login/verify?next=/home?a%3Db&method=choose"
    );
    assert_eq!(
        MethodLinks::sign_in(Some("/x")).href("key").as_deref(),
        Some("/login/verify?next=/x&method=key")
    );
    assert_eq!(
        (post.href("key"), post.post_action()),
        (None, Some("/delegation/choose"))
    );
    assert_eq!(enrol_path_for(None, None), "/login/enrol");
    assert_eq!(enrol_path_for(Some("demo app"), None), "/login/enrol?app=demo%20app");
    assert_eq!(
        enrol_path_for(Some("demo"), Some("/home")),
        "/login/enrol?next=/home&app=demo"
    );
}

#[test]
fn should_say_which_keys_can_answer_in_one_line() {
    // given
    use KeyKind::*;
    // when / then
    assert_eq!(
        keys_line(&[group(SecurityKey, &["Security key"])]),
        "Use your security key"
    );
    assert_eq!(
        keys_line(&[group(Passkey, &["Passkey"]), group(SecurityKey, &[])]),
        "Use your passkey or security key"
    );
    assert_eq!(
        keys_line(&[group(SecurityKey, &["YubiKey", "Security key"])]),
        "Use YubiKey"
    );
    assert_eq!(
        keys_line(&[group(SecurityKey, &["YubiKey"]), group(Passkey, &["Hello"])]),
        "Use YubiKey or Hello"
    );
    assert_eq!(keys_line(&[group(Passkey, &["A", "B", "C", "A"])]), "Use A, B or C");
    assert_eq!(
        keys_line(&[group(Passkey, &["A", "B", "C", "D", "E"])]),
        "Use A, B or 3 more keys"
    );
    assert_eq!(codes_left(1), "1 code left");
    assert_eq!(codes_left(7), "7 codes left");
}

#[test]
fn should_flatten_a_key_prompt_and_hide_names_on_a_page_anyone_can_open() {
    // given
    let prompt = ready(vec![
        group(KeyKind::SecurityKey, &["A", "B"]),
        group(KeyKind::Passkey, &["P"]),
    ]);
    // when
    let anonymous = prompt.clone().anonymous();
    let elsewhere = KeyPromptView::of(KeyPrompt::OnlyElsewhere(vec![
        "old.example".into(),
        "older.example".into(),
    ]));
    // then
    assert_eq!(prompt.expires_in_millis, 300_000);
    assert!(prompt.named());
    assert_eq!(prompt.subtitle(), "Use your passkey or security key.");
    assert_eq!(
        (prompt.groups[0].heading(), prompt.groups[0].button_label()),
        ("Security keys", "Use security key")
    );
    assert_eq!(
        (prompt.groups[1].heading(), prompt.groups[1].button_label()),
        ("Passkey", "Use passkey")
    );
    assert!(!anonymous.named() && anonymous.groups.iter().all(|group| group.key_names.is_empty()));
    assert_eq!(anonymous.groups[1].options_json, prompt.groups[1].options_json);
    assert!(elsewhere.only_elsewhere());
    assert_eq!(elsewhere.hosts(), "old.example, older.example");
    assert_eq!(KeyPromptView::of(KeyPrompt::Usable(vec![])), KeyPromptView::default());
}

#[test]
fn should_word_a_refusal_by_what_was_refused() {
    // given
    let code = Proof::Code("1".into());
    let key = Proof::of(None, Some("{}"), Binding::sign_in("t"));
    // when / then
    assert_eq!(message_for(Outcome::Rejected, &code), "That code is not right.");
    assert_eq!(
        message_for(Outcome::Rejected, &key),
        "That passkey or security key was not accepted."
    );
    assert_eq!(
        message_for(Outcome::Blocked, &key),
        "Too many attempts. Wait a while before trying again."
    );
    assert_eq!(message_for(Outcome::Expired, &key), "That took too long. Try again.");
}

#[test]
fn should_draw_the_keys_view_with_what_webauthn_js_reads() {
    // given
    let screen = SecondFactorScreen::of(
        ready(vec![group(KeyKind::SecurityKey, &["Yubi <5>"])]),
        vec![
            option(SecondFactorMethod::Key),
            option(SecondFactorMethod::Authenticator),
        ],
        MethodRequest::NoPreference,
    );
    let card = |screen: SecondFactorScreen, links: MethodLinks, key_error: Option<&str>| SecondFactorCard {
        screen,
        links,
        action: "/login/verify".into(),
        hidden: vec![("csrf".into(), "tok".into())],
        code_error: None,
        key_error: key_error.map(String::from),
    };
    let post = MethodLinks::Post {
        action: "/delegation/choose".into(),
        fields: vec![("owner".into(), "7".into())],
    };
    // when
    let linked = card(screen.clone(), MethodLinks::sign_in(None), None).render().unwrap();
    let posted = card(screen, post, Some("That took too long. Try again."))
        .render()
        .unwrap();
    // then
    for expected in [
        "<form class=\"form\" method=\"post\" action=\"/login/verify\" autocomplete=\"off\">",
        "<input type=\"hidden\" name=\"csrf\" value=\"tok\" />",
        "data-webauthn-box=\"get\"",
        "data-webauthn-expires-in=\"300000\"",
        "data-webauthn-restart=\"/login/verify?method=key\"",
        "data-webauthn-other-way=\"Use another method.\"",
        "data-webauthn-kind=\"security-key\"",
        "data-webauthn-options=\"{&#34;publicKey&#34;:{&#34;kind&#34;:&#34;security-key&#34;}}\"",
        "<li>Yubi &#60;5&#62;</li>",
        "Ada &#60;L&#62; (ada)",
        "role=\"status\" data-webauthn-status></p>",
        "<input type=\"hidden\" name=\"method\" value=\"key\" />",
        "<input type=\"hidden\" name=\"credential\" value=\"\" data-webauthn-credential />",
        "<script src=\"/webauthn.js\" defer></script>",
        "<a class=\"muted-link\" href=\"/login/verify?method=choose\">Use another method</a>",
    ] {
        assert!(linked.contains(expected), "missing {expected} in {linked}");
    }
    assert!(!linked.contains("data-webauthn-restart-post"));
    for expected in [
        "data-webauthn-restart-post=\"/delegation/choose\"",
        "role=\"alert\" data-webauthn-status>That took too long. Try again.</p>",
        "<input type=\"hidden\" name=\"owner\" value=\"7\" />",
        "name=\"method\" value=\"choose\">Use another method</button>",
    ] {
        assert!(posted.contains(expected), "missing {expected} in {posted}");
    }
    assert!(!posted.contains("data-webauthn-restart=\""));
}

#[test]
fn should_draw_the_code_field_the_list_and_the_stranded_keys_note() {
    // given
    use SecondFactorMethod::*;
    let card = |screen: SecondFactorScreen, code_error: Option<&str>| {
        let card = SecondFactorCard {
            screen,
            links: MethodLinks::sign_in(None),
            action: "/login/verify".into(),
            hidden: vec![],
            code_error: code_error.map(String::from),
            key_error: None,
        };
        card.render().unwrap()
    };
    let elsewhere = KeyPromptView::of(KeyPrompt::OnlyElsewhere(vec!["old.example".into()]));
    let options = || vec![option(Authenticator), option(BackupCode)];
    // when
    let app = card(
        SecondFactorScreen::of(KeyPromptView::default(), options(), MethodRequest::NoPreference),
        None,
    );
    let backup = card(
        SecondFactorScreen::of(elsewhere, vec![], MethodRequest::NoPreference),
        Some("That code is not right."),
    );
    let list = card(
        SecondFactorScreen::of(KeyPromptView::default(), options(), MethodRequest::List),
        None,
    );
    // then
    assert!(
        app.contains("inputmode=\"numeric\"")
            && app.contains("<input type=\"hidden\" name=\"method\" value=\"app\" />")
    );
    assert!(!app.contains("aria-invalid") && !app.contains("webauthn"), "{app}");
    assert!(
        backup.contains("were added on old.example and") && !backup.contains("inputmode"),
        "{backup}"
    );
    assert!(backup.contains("aria-invalid=\"true\"") && backup.contains("aria-describedby=\"code-error\""));
    assert!(backup.contains("id=\"code-error\" role=\"alert\">That code is not right.</span>"));
    assert!(backup.contains("<label class=\"form-label\" for=\"code\">Backup code</label>"));
    assert!(
        list.contains("<a class=\"method-list__item\" href=\"/login/verify?method=backup\">"),
        "{list}"
    );
    assert!(list.contains("<span class=\"method-list__title\">Authenticator app</span>") && !list.contains("<form"));
}

#[test]
fn should_say_when_a_key_was_added_and_used_and_where() {
    // given
    let at = |text: &str| Ts::parse(text).unwrap();
    let key = SecurityKeySummary {
        id: 7,
        kind: KeyKind::SecurityKey,
        name: "YubiKey".into(),
        rp_id: "old.example".into(),
        created_at: at("2026-11-05T23:30:00.000000000Z"),
        last_used_at: None,
    };
    let used = SecurityKeySummary {
        last_used_at: Some(at("2026-11-06T10:00:00.000000000Z")),
        ..key.clone()
    };
    // when / then: the day is the reader's, not UTC's
    assert_eq!(
        SecurityKeyRow::from(&key, "old.example", "Europe/Warsaw"),
        SecurityKeyRow {
            name: "YubiKey".into(),
            usage: "Added Nov 6, 2026 · Never used".into(),
            elsewhere: String::new()
        }
    );
    let moved = SecurityKeyRow::from(&used, "acme.example", "UTC");
    assert_eq!(moved.usage, "Added Nov 5, 2026 · Last used Nov 6, 2026");
    assert_eq!(moved.elsewhere, "old.example");
    assert_eq!(day_of(None, "UTC"), "—");
    assert_eq!(
        date_time_of(at("2026-11-14T01:05:00.382660042Z"), "UTC"),
        "Nov 14, 2026, 1:05:00\u{202f}AM"
    );
    assert_eq!(
        date_time_of(at("2026-11-14T13:05:09.000000000Z"), "Nowhere/Unknown"),
        "Nov 14, 2026, 1:05:09\u{202f}PM"
    );
}

#[test]
fn should_offer_the_factors_to_remove_grouped_and_told_apart() {
    // given an authenticator and a passkey of one name, and a key made on an earlier address
    let at = Ts::from_epoch_second(0).unwrap();
    let key = |id, kind, name: &str, rp_id: &str| SecurityKeySummary {
        id,
        kind,
        name: name.into(),
        rp_id: rp_id.into(),
        created_at: at,
        last_used_at: None,
    };
    let factors = Factors {
        authenticators: vec![TotpDeviceSummary {
            id: 1,
            name: "Phone".into(),
            created_at: at,
            last_used_at: None,
        }],
        keys: vec![
            key(3, KeyKind::Passkey, "Phone", "acme.example"),
            key(4, KeyKind::SecurityKey, "YubiKey", "old.example"),
        ],
        backup_codes: None,
    };
    // when
    let groups = removable_factors(&factors, "acme.example");
    // then
    let flat: Vec<(&str, &str, &str)> = groups
        .iter()
        .flat_map(|group| {
            group
                .options
                .iter()
                .map(|o| (group.label.as_str(), o.value.as_str(), o.label.as_str()))
        })
        .collect();
    assert_eq!(
        flat,
        [
            ("Authenticator apps", "totp:1", "Phone (authenticator app)"),
            (
                "Security keys",
                "key:4",
                "YubiKey (added on old.example, no longer works)"
            ),
            ("Passkeys", "key:3", "Phone (passkey)"),
        ]
    );
}

#[test]
fn should_warn_about_backup_codes_running_out_and_offer_them_as_a_file() {
    // given
    let card = |remaining| BackupCodesCard {
        remaining,
        confirmed: true,
    };
    // when / then
    assert!(card(0).none() && card(0).low());
    assert!(card(3).low() && !card(3).none());
    assert!(!card(4).low());
    assert_eq!(
        backup_codes_data_uri(&["9T915-K7397".into(), "00NTS-9S4MX".into()]),
        "data:text/plain;charset=utf-8,9T915-K7397%0A00NTS-9S4MX%0A"
    );
}
