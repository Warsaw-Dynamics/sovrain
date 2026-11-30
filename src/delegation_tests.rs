//! Unit tests of the delegation core: the Java `DelegationChoiceMarkerTest`, `DelegationDecisionTest`,
//! `DelegationPolicyServiceTest` and the state cases of `DelegationsDaoTest`. The lifecycle, the gates and the
//! sweep are tested over HTTP in `tests/delegation.rs`.

use std::time::Duration;

use super::*;

fn at(seconds: i64) -> Ts {
    Ts::from_epoch_second(1_800_000_000 + seconds).unwrap()
}

fn usable(id: i64) -> Usable {
    let owner = User {
        id: 2,
        login: "anna".into(),
        email: None,
        hashed_password: Some("x".into()),
        email_verified_at: None,
        invited_at: None,
        suspended_at: None,
        deleted_at: None,
        timezone: "UTC".into(),
        locale: "en".into(),
        inserted_at: at(0),
        updated_at: at(0),
    };
    Usable {
        id,
        delegate_user_id: 1,
        application_id: 3,
        ends_at: at(600),
        owner,
        require_mfa: true,
        notify_owner: true,
        actor_claim: false,
    }
}

#[test]
fn should_read_back_only_the_marker_it_stamped_for_this_org_session_and_answer() {
    // given
    let marker = Marker::with_key(b"0123456789abcdef0123456789abcdef");
    let stamped = stamp_choice(&marker, ("acme", 7), Choice::AsOwner(42), at(0));
    let own = stamp_choice(&marker, ("acme", 7), Choice::Own, at(0));
    let parts: Vec<&str> = stamped.split('.').collect();
    let read = |slug: &str, session: i64, raw: &str, now: Ts| read_choice(&marker, (slug, session), Some(raw), now);
    // when
    let cases = [
        read("acme", 7, &stamped, at(1)),
        read("acme", 7, &own, at(299)),
        read("acme", 7, &stamped, at(300)),
        read("other", 7, &stamped, at(1)),
        read("acme", 8, &stamped, at(1)),
        read("acme", 7, &stamped.replacen("42", "43", 1), at(1)),
        read("acme", 7, &format!("self.{}.{}", parts[1], parts[2]), at(1)),
        read(
            "acme",
            7,
            &format!("42.{}.{}", parts[1].parse::<i64>().unwrap() + 600, parts[2]),
            at(1),
        ),
        read("acme", 7, &format!("{stamped}.x"), at(1)),
        read("acme", 7, "42.abc.sig", at(1)),
        read("acme", 7, "", at(1)),
        read_choice(&Marker::random(), ("acme", 7), Some(&stamped), at(1)),
        read_choice(&marker, ("acme", 7), None, at(1)),
    ];
    // then: valid for five minutes, for one org, one session and one answer, under one key
    assert_eq!(cases[..2], [Some(Choice::AsOwner(42)), Some(Choice::Own)]);
    assert!(cases[2..].iter().all(Option::is_none), "{cases:?}");
    assert_eq!(parts[1], (at(0).epoch_second() + 300).to_string());
    assert_eq!(
        choice_marker::RULES,
        [
            "has_three_parts",
            "expiry_is_1_to_18_digits",
            "signed_for_this_org_session_and_answer",
            "not_expired"
        ]
    );
}

#[test]
fn should_give_a_delegated_saml_sign_in_an_index_of_its_own() {
    // given
    let marker = Marker::with_key(b"0123456789abcdef0123456789abcdef");
    // when
    let index = delegated_session_index(&marker, 7, 42);
    let chosen = chosen(
        &marker,
        ("acme", 7),
        Some(&stamp_choice(&marker, ("acme", 7), Choice::AsOwner(42), at(0))),
        at(1),
    );
    let own = super::chosen(
        &marker,
        ("acme", 7),
        Some(&stamp_choice(&marker, ("acme", 7), Choice::Own, at(0))),
        at(1),
    );
    // then: stable for the pair, different for another session or delegation, and what `chosen` hands on
    assert!(index.starts_with('_') && index.len() > 20);
    assert_eq!(index, delegated_session_index(&marker, 7, 42));
    assert_ne!(index, delegated_session_index(&marker, 8, 42));
    assert_ne!(index, delegated_session_index(&marker, 7, 43));
    assert_eq!(chosen.unwrap().session_index, Some(index));
    assert_eq!(
        own.unwrap(),
        Chosen {
            choice: Choice::Own,
            session_index: None
        }
    );
}

#[test]
fn should_parse_only_self_or_an_id_of_up_to_18_digits() {
    // given
    let values = [
        "self",
        "7",
        "999999999999999999",
        "1234567890123456789",
        "",
        "-1",
        "7a",
        " 7",
        "SELF",
        "٧",
    ];
    // when
    let parsed: Vec<Option<Choice>> = values.iter().map(|value| Choice::parse(Some(value))).collect();
    // then
    assert_eq!(
        parsed[..3],
        [
            Some(Choice::Own),
            Some(Choice::AsOwner(7)),
            Some(Choice::AsOwner(999_999_999_999_999_999))
        ]
    );
    assert!(parsed[3..].iter().all(Option::is_none), "{parsed:?}");
    assert_eq!(Choice::parse(None), None);
    assert_eq!(
        (Choice::Own.value(), Choice::AsOwner(7).value()),
        ("self".to_string(), "7".to_string())
    );
}

#[test]
fn should_decide_between_own_account_chooser_and_acting_as_the_owner() {
    // given
    let shared = vec![usable(7)];
    // when
    let decisions = [
        decide(Vec::new(), None, false),
        decide(Vec::new(), Some(Choice::Own), true),
        decide(Vec::new(), Some(Choice::AsOwner(7)), true),
        decide(Vec::new(), Some(Choice::AsOwner(7)), false),
        decide(shared.clone(), None, true),
        decide(shared.clone(), Some(Choice::Own), true),
        decide(shared.clone(), Some(Choice::Own), false),
        decide(shared.clone(), Some(Choice::AsOwner(7)), false),
        decide(shared.clone(), Some(Choice::AsOwner(8)), true),
    ];
    // then: a pick of an owner whose share ended shows the chooser again to someone with access of their own
    let choose = Decision::Choose(shared.clone());
    assert_eq!(
        decisions,
        [
            Decision::Own,
            Decision::Own,
            Decision::Choose(Vec::new()),
            Decision::Own,
            choose.clone(),
            Decision::Own,
            choose.clone(),
            Decision::Act(Box::new(usable(7))),
            choose,
        ]
    );
}

#[test]
fn should_derive_the_state_from_the_status_and_the_window() {
    // given
    let (start, end) = (at(100), at(200));
    let state = |status: Status, now: i64| State::of(status, start, end, at(now));
    // when
    let states = [
        state(Status::Active, 99),
        state(Status::Active, 100),
        state(Status::Active, 199),
        state(Status::Active, 200),
        state(Status::Pending, 500),
        state(Status::Rejected, 150),
        state(Status::Revoked, 150),
        state(Status::Expired, 150),
    ];
    // then: live is starts_at <= now < ends_at, never the status column alone
    assert_eq!(
        states,
        [
            State::Scheduled,
            State::Active,
            State::Active,
            State::Expired,
            State::Pending,
            State::Rejected,
            State::Revoked,
            State::Expired
        ]
    );
    let revocable: Vec<bool> = states.iter().map(|state| state.is_revocable()).collect();
    assert_eq!(revocable, [true, true, true, false, true, false, false, false]);
}

#[test]
fn should_validate_a_policy_form_and_know_when_it_loosens() {
    // given
    let stored = Policy {
        mode: Mode::UserWithApproval,
        max_days: 30,
        require_mfa: true,
        notify_owner: true,
        actor_claim: true,
    };
    let form = |mode: Option<Mode>, days: &str, switches: (bool, bool, bool)| PolicyForm {
        mode,
        max_days: Some(days.to_string()),
        require_mfa: switches.0,
        notify_owner: switches.1,
        actor_claim: switches.2,
    };
    let same = form(Some(Mode::UserWithApproval), " 30 ", (true, true, true));
    // when
    let loosening = [
        form(Some(Mode::UserFree), "30", (true, true, true)),
        form(Some(Mode::UserWithApproval), "31", (true, true, true)),
        form(Some(Mode::UserWithApproval), "30", (false, true, true)),
        form(Some(Mode::UserWithApproval), "30", (true, false, true)),
        form(Some(Mode::UserWithApproval), "30", (true, true, false)),
    ];
    let tightening = [
        same.clone(),
        form(Some(Mode::Off), "30", (true, true, true)),
        form(Some(Mode::AdminOnly), "1", (true, true, true)),
        form(None, "x", (true, true, true)),
    ];
    // then
    assert!(loosening.iter().all(|form| form.loosens(&stored)));
    assert!(tightening.iter().all(|form| !form.loosens(&stored)));
    assert_eq!(same.validated(), Ok(stored));
    for days in ["0", "366", "", "ten", "-3"] {
        let refused = form(Some(Mode::Off), days, (false, false, false)).validated();
        assert_eq!(
            refused,
            Err(PolicyRefusal::MaxDays("Enter a number from 1 to 365.")),
            "{days}"
        );
    }
    assert_eq!(
        form(None, "30", (true, true, true)).validated(),
        Err(PolicyRefusal::Mode("Choose who may share accounts."))
    );
    assert_eq!(form(None, "0", (true, true, true)).shown_over(&stored), stored);
    assert_eq!(policy_form::RULES, ["day_count_is_1_to_365", "mode_is_known"]);
    assert_eq!(
        Policy::DEFAULT.describe(),
        "mode: OFF; max 30 days; require 2FA on; email the owner on; actor claim off"
    );
}

#[test]
fn should_keep_the_checks_in_javas_order() {
    // then: the names are the delegation checklist, in order
    assert_eq!(
        usable_gate::RULES,
        [
            "policy_not_off",
            "delegate_active",
            "application_active_and_allows_delegation",
            "owner_active",
            "owner_has_access",
            "owner_not_protected"
        ]
    );
    assert_eq!(
        may_create::RULES,
        ["delegation_is_on", "users_may_share", "own_account_only"]
    );
    assert_eq!(
        requested_app::RULES,
        [
            "listed_for_the_asker",
            "allows_delegation",
            "owner_has_access",
            "no_overlap_for_the_same_trio"
        ]
    );
    assert_eq!(
        requested_window::RULES,
        [
            "start_not_in_the_past",
            "start_within_a_year",
            "end_after_start",
            "within_max_days"
        ]
    );
    assert_eq!(
        may_decide::RULES,
        [
            "decided_by_an_admin",
            "still_pending",
            "not_the_admins_own_request",
            "end_not_passed",
            "delegation_is_on",
            "application_open_to_delegation",
            "owner_still_has_access"
        ]
    );
    assert_eq!(may_revoke::RULES, ["owner_delegate_or_admin", "not_ended_yet"]);
}

#[test]
fn should_bound_a_share_by_local_days_and_refuse_odd_windows() {
    // given: a limit of 2 days, typed in Warsaw across the end of summer time (25 October 2026, a 25-hour day)
    let now = Ts::parse("2026-10-24T10:00:00Z").unwrap();
    let from = Ts::parse("2026-10-24T10:00:00Z").unwrap();
    let latest = from
        .timestamp()
        .to_zoned(zone_of("Europe/Warsaw"))
        .checked_add(jiff::Span::new().days(2))
        .unwrap()
        .timestamp();
    let window = |from: Ts, until: Ts| {
        requested_window(from, until, latest, 2, now).map_err(|(field, message)| format!("{field}: {message}"))
    };
    // when
    let exact = window(from, from.plus(Duration::from_secs(49 * 3600)));
    let over = window(from, from.plus(Duration::from_secs(49 * 3600 + 60)));
    let backwards = window(from, from);
    let past = window(
        now.minus(Duration::from_secs(11 * 60)),
        from.plus(Duration::from_secs(3600)),
    );
    let tolerated = window(
        now.minus(Duration::from_secs(9 * 60)),
        from.plus(Duration::from_secs(3600)),
    );
    let far = window(
        now.plus(Duration::from_secs(366 * 86_400)),
        now.plus(Duration::from_secs(367 * 86_400)),
    );
    // then: two local days are 49 hours long that weekend
    assert_eq!(exact, Ok(()));
    assert_eq!(over, Err("until: Too long: the limit is 2 days.".to_string()));
    assert_eq!(backwards, Err("until: End must be after the start.".to_string()));
    assert_eq!(past, Err("from: Start cannot be in the past.".to_string()));
    assert_eq!(tolerated, Ok(()));
    assert_eq!(far, Err("from: Start cannot be more than 365 days ahead.".to_string()));
}

#[test]
fn should_clean_names_for_a_subject_line_and_escape_search_text() {
    // then
    assert_eq!(clean("  Anna\r\nBcc: x\u{7}y  "), "Anna Bcc: x y");
    assert_eq!(like_pattern("50%_Off!"), "%50!%!_off!!%");
    assert_eq!(search_text(Some("  ")), None);
    assert_eq!(search_text(Some(" ann ")), Some("ann".to_string()));
    assert_eq!(
        protected_owner_message("Anna", "Admins"),
        "Anna is in Admins. Accounts of Admins members can’t be shared."
    );
    assert_eq!(
        mail_time(Ts::parse("2026-10-19T08:05:00Z").unwrap(), "Europe/Warsaw"),
        "19 Oct 2026, 10:05 CEST"
    );
    assert_eq!(
        mail_time(Ts::parse("2026-01-09T08:05:00Z").unwrap(), "Nowhere/Land"),
        "9 Jan 2026, 08:05 UTC"
    );
}
