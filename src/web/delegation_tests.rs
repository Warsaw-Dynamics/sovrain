//! Unit tests of the delegation pages: the Java `DelegationViewsTest`, `DelegationDatesTest`,
//! `DelegationActivityTextTest` and the `withMarker` / `safeNext` cases of `DelegationChooserControllerTest`.

use super::*;

fn ts(text: &str) -> Ts {
    Ts::parse(text).unwrap()
}

fn row(event_type: EventType, actor: Option<i64>, detail: Option<&str>) -> ActivityRow {
    ActivityRow {
        id: 1,
        event_type,
        actor_user_id: actor,
        owner_user_id: Some(1),
        delegate_user_id: Some(2),
        detail: detail.map(String::from),
        source_ip: None,
        occurred_at: ts("2026-10-19T08:00:00Z"),
        application_name: Some("Jira".into()),
        owner_name: Some("Anna".into()),
        delegate_name: Some("Bartek".into()),
        actor_name: actor.map(|id| if id == 9 { "Ada" } else { "x" }.to_string()),
    }
}

fn said(parts: Vec<TextPart>) -> String {
    let piece = |part: &TextPart| {
        if part.strong {
            format!("*{}*", part.text)
        } else {
            part.text.clone()
        }
    };
    parts.iter().map(piece).collect()
}

#[test]
fn should_say_each_event_from_the_viewers_side() {
    // given: Anna (1) owns, Bartek (2) is the delegate, Ada (9) is an admin
    let as_owner = |row: &ActivityRow| said(activity_text(row, 1));
    let as_delegate = |row: &ActivityRow| said(activity_text(row, 2));
    // then
    let signed_in = row(EventType::SignedInAs, Some(2), None);
    assert_eq!(as_owner(&signed_in), "*Bartek* signed in to Jira as you");
    assert_eq!(as_delegate(&signed_in), "You signed in to Jira as *Anna*");
    let asked = row(EventType::Created, Some(1), Some("PENDING"));
    assert_eq!(
        as_owner(&asked),
        "You asked to share Jira with *Bartek*, waiting for approval"
    );
    assert_eq!(
        as_delegate(&asked),
        "*Anna* asked to share Jira with you, waiting for approval"
    );
    let shared = row(EventType::Created, Some(1), Some("ACTIVE"));
    assert_eq!(as_owner(&shared), "You shared Jira with *Bartek*");
    assert_eq!(as_delegate(&shared), "*Anna* shared Jira with you");
    assert_eq!(
        as_owner(&row(EventType::Created, Some(9), Some("ACTIVE"))),
        "*Ada* shared Jira with *Bartek* for you"
    );
    let approved = row(EventType::Approved, Some(9), None);
    assert_eq!(
        as_owner(&approved),
        "Your request to share Jira with *Bartek* was approved"
    );
    assert_eq!(as_delegate(&approved), "*Anna* shared Jira with you");
    let rejected = row(EventType::Rejected, Some(9), None);
    assert_eq!(
        as_owner(&rejected),
        "Your request to share Jira with *Bartek* was rejected"
    );
    assert_eq!(
        as_delegate(&rejected),
        "*Anna*’s request to share Jira with you was rejected"
    );
    let expired = row(EventType::Expired, None, None);
    assert_eq!(as_owner(&expired), "Your delegation to *Bartek* for Jira expired");
    assert_eq!(as_delegate(&expired), "*Anna*’s Jira account expired");
    let by_owner = row(EventType::Revoked, Some(1), None);
    assert_eq!(as_owner(&by_owner), "You revoked the delegation to *Bartek*");
    assert_eq!(as_delegate(&by_owner), "*Anna* revoked the delegation to you for Jira");
    let by_delegate = row(EventType::Revoked, Some(2), None);
    assert_eq!(as_owner(&by_delegate), "*Bartek* stopped using your Jira account");
    assert_eq!(as_delegate(&by_delegate), "You stopped using *Anna*’s Jira account");
    let by_admin = row(EventType::Revoked, Some(9), None);
    assert_eq!(
        as_owner(&by_admin),
        "Your delegation to *Bartek* for Jira was revoked by an administrator"
    );
    assert_eq!(
        as_delegate(&by_admin),
        "*Anna*’s Jira account was revoked by an administrator"
    );
    let by_system = row(EventType::Revoked, None, None);
    assert_eq!(
        as_owner(&by_system),
        "Your delegation to *Bartek* for Jira ended: an account or application changed"
    );
    assert_eq!(
        as_delegate(&by_system),
        "*Anna*’s Jira account ended: an account or application changed"
    );
    // what is gone is named plainly
    let gone = ActivityRow {
        application_name: None,
        owner_name: None,
        ..row(EventType::SignedInAs, Some(2), None)
    };
    assert_eq!(
        said(activity_text(&gone, 2)),
        "You signed in to an application as *someone*"
    );
}

#[test]
fn should_say_each_event_from_the_admins_side() {
    // then
    let text = |row: ActivityRow| said(admin_event_text(&row));
    assert_eq!(
        text(row(EventType::SignedInAs, Some(2), None)),
        "*Bartek* signed in to Jira as *Anna*"
    );
    assert_eq!(
        text(row(EventType::Created, Some(9), Some("PENDING"))),
        "*Ada* created a delegation from Anna to Bartek for Jira, waiting for approval"
    );
    assert_eq!(
        text(row(EventType::Approved, Some(9), None)),
        "*Ada* approved the delegation from Anna to Bartek for Jira"
    );
    assert_eq!(
        text(row(EventType::Rejected, Some(9), None)),
        "*Ada* rejected the delegation from Anna to Bartek for Jira"
    );
    assert_eq!(
        text(row(EventType::Revoked, None, None)),
        "*The system* revoked a delegation from Anna to Bartek for Jira"
    );
    assert_eq!(
        text(row(EventType::Expired, None, None)),
        "*Anna*’s delegation to Bartek for Jira expired"
    );
}

#[test]
fn should_print_names_dates_and_states_as_the_pages_do() {
    // given
    let now = ts("2026-10-19T08:00:00Z");
    // then
    assert_eq!(
        when(ts("2026-10-19T08:05:00Z"), "Europe/Warsaw", now),
        "19\u{a0}Oct, 10:05"
    );
    assert_eq!(
        when(ts("2027-01-02T23:30:00Z"), "Europe/Warsaw", now),
        "3\u{a0}Jan 2027, 00:30"
    );
    assert_eq!(when(ts("2026-10-19T08:05:00Z"), "No/Zone", now), "19\u{a0}Oct, 08:05");
    assert_eq!(
        [
            initials("Anna Kowalska"),
            initials("anna"),
            initials("  Ada  Maria Lovelace "),
            initials(" "),
            initials("")
        ],
        ["AK", "A", "AM", "?", "?"]
    );
    assert_eq!(
        [first_name("Anna Kowalska"), first_name(" bartek "), first_name("  ")],
        ["Anna", "bartek", "them"]
    );
    let labels: Vec<(&str, &str)> = Standing::ALL
        .iter()
        .map(|state| (state_label(*state), badge_class(*state)))
        .collect();
    assert_eq!(
        labels,
        [
            ("Pending approval", "text-bg-warning"),
            ("Scheduled", "text-bg-info"),
            ("Active", "text-bg-success"),
            ("Expired", ""),
            ("Rejected", "text-bg-danger"),
            ("Revoked", "text-bg-danger"),
        ]
    );
    assert_eq!(reason_of(Some("  on call ")), "on call");
    assert_eq!(reason_of(None), "");
}

#[test]
fn should_read_and_prefill_the_date_fields_in_the_persons_own_zone() {
    // given: Monday 19 October 2026, 10:00 in Warsaw
    let now = ts("2026-10-19T08:00:30Z");
    // then
    assert_eq!(
        parse_local("2026-10-19T10:00", "Europe/Warsaw"),
        Some(ts("2026-10-19T08:00:00Z"))
    );
    assert_eq!(
        parse_local(" 2026-10-19T10:00:30 ", "UTC"),
        Some(ts("2026-10-19T10:00:30Z"))
    );
    for odd in ["", "tomorrow", "2026-10-19", "2026-13-01T10:00", "10:00"] {
        assert_eq!(parse_local(odd, "UTC"), None, "{odd}");
    }
    assert_eq!(local_input(&zoned(now, "Europe/Warsaw")), "2026-10-19T10:00");
    // the default end is 7 local days ahead, or max_days when that is shorter; the week crosses the clock change
    assert_eq!(default_until(now, "Europe/Warsaw", 30), "2026-10-26T10:00");
    assert_eq!(default_until(now, "Europe/Warsaw", 3), "2026-10-22T10:00");
    assert_eq!(default_until(now, "Europe/Warsaw", 0), "2026-10-26T10:00");
    // out of office: next Monday 08:00 to that Friday 18:00, never today, cut back to the policy's limit
    assert_eq!(
        out_of_office(now, "Europe/Warsaw", 30),
        ("2026-10-26T08:00".to_string(), "2026-10-30T18:00".to_string())
    );
    assert_eq!(
        out_of_office(now, "Europe/Warsaw", 2),
        ("2026-10-26T08:00".to_string(), "2026-10-28T08:00".to_string())
    );
    assert_eq!(
        out_of_office(ts("2026-10-25T12:00:00Z"), "UTC", 0).0,
        "2026-10-26T08:00"
    );
}

#[test]
fn should_send_the_answer_only_where_the_application_asked_from() {
    // then: only the three places that ask for a choice, and only for this application
    let safe = |app: Option<&str>, next: &str| safe_next(app, Some(next)).map(|(_, next)| next);
    for next in [
        "/saml/wiki/sso?SAMLRequest=abc",
        "/oidc/authorize?client_id=x",
        "/oidc/authorize",
        "/apps/wiki/launch",
    ] {
        assert_eq!(safe(Some("wiki"), next).as_deref(), Some(next));
    }
    for next in [
        "/saml/other/sso",
        "/apps/other/launch",
        "/saml/wiki/sso/extra",
        "/oidc/authorize#_as=x",
        "/home",
        "https://evil.example/oidc/authorize",
        "//evil.example/oidc/authorize",
        "/oidc/authorize\\..",
    ] {
        assert_eq!(safe(Some("wiki"), next), None, "{next}");
    }
    assert_eq!(safe(None, "/oidc/authorize"), None);
    assert_eq!(safe(Some(" "), "/oidc/authorize"), None);
    assert_eq!(safe_next(Some("wiki"), None), None);
}

#[test]
fn should_replace_any_marker_the_address_already_carried() {
    // then
    assert_eq!(with_marker("/oidc/authorize", "m"), "/oidc/authorize?_as=m");
    assert_eq!(
        with_marker("/oidc/authorize?a=1&b=2", "m"),
        "/oidc/authorize?a=1&b=2&_as=m"
    );
    assert_eq!(
        with_marker("/oidc/authorize?_as=old&a=1", "m"),
        "/oidc/authorize?a=1&_as=m"
    );
    assert_eq!(
        with_marker("/oidc/authorize?a=1&%5Fas=old&_as=older&&b=2", "m"),
        "/oidc/authorize?a=1&b=2&_as=m"
    );
    assert_eq!(with_marker("/oidc/authorize?_as=old", "m"), "/oidc/authorize?_as=m");
    assert_eq!(
        with_marker("/oidc/authorize?_asx=keep", "m"),
        "/oidc/authorize?_asx=keep&_as=m"
    );
}

#[test]
fn should_preselect_only_a_row_that_is_listed_and_usable() {
    // given
    let row = |value: &str, disabled: bool, warn: Option<&str>| ChooserRow {
        value: value.into(),
        name: value.into(),
        sub: String::new(),
        warn: warn.map(String::from),
        initials: "A".into(),
        disabled,
        owner_first_name: None,
        filter_key: String::new(),
    };
    let page = |rows: Vec<ChooserRow>| ChooserPage {
        application_name: "Wiki".into(),
        application_slug: "wiki".into(),
        signed_in_as: "bob".into(),
        rows,
        notify_owner: true,
        actor_claim: false,
    };
    let mixed = page(vec![
        row("self", true, Some("no access to Wiki")),
        row("7", false, None),
        row("8", false, None),
    ]);
    let stuck = page(vec![row("self", true, None), row("7", true, Some(SET_UP_TWO_FACTOR))]);
    // then
    assert_eq!(mixed.preselected(Some("8")), "8");
    assert_eq!(
        mixed.preselected(Some("self")),
        "7",
        "a disabled row is never preselected"
    );
    assert_eq!(mixed.preselected(Some("99")), "7");
    assert_eq!(mixed.preselected(None), "7");
    assert!(mixed.can_continue() && !mixed.needs_two_factor_setup() && !mixed.shows_filter());
    assert_eq!((mixed.own().value.as_str(), mixed.shared().len()), ("self", 2));
    assert!(!stuck.can_continue() && stuck.needs_two_factor_setup());
    assert_eq!(stuck.preselected(Some("7")), "");
}
