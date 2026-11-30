use crate::billing::period::days_left;
use crate::license::{Row, State, Variant, WARN_ALL_DAYS, WARN_BEFORE_EXPIRY_DAYS, WARN_BEFORE_TRIAL_END_DAYS};
use crate::tenancy::Ts;

const LICENSE_PAGE: &str = "/admin/license";
const ORGANIZATION_PAGE: &str = "/admin/organization";
pub const TERMS_TO_ACCEPT: &str =
    "Accept the Terms of Service and the Data Processing Agreement to keep using Sovrain.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Closes {
    UntilReload,
    Forever,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Banner {
    pub text: String,
    pub link_text: String,
    pub link_href: String,
    pub urgent: bool,
    pub closes: Closes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Viewer {
    pub signed_in: bool,
    pub is_admin: bool,
}

impl Banner {
    fn linked(text: String, link_text: &str, urgent: bool, closes: Closes) -> Banner {
        Banner { text, link_text: link_text.into(), link_href: LICENSE_PAGE.into(), urgent, closes }
    }

    fn plain(text: String, urgent: bool, closes: Closes) -> Banner {
        Banner { text, link_text: String::new(), link_href: String::new(), urgent, closes }
    }

    pub fn terms_to_accept() -> Banner {
        Banner {
            text: TERMS_TO_ACCEPT.into(),
            link_text: "Accept".into(),
            link_href: ORGANIZATION_PAGE.into(),
            urgent: false,
            closes: Closes::UntilReload,
        }
    }
}

pub fn banner(variant: Variant, state: &State, row: &Row, viewer: Viewer, now: Ts) -> Option<Banner> {
    if viewer.signed_in {
        return match state {
            State::Trial { ready: true, .. } => None,
            State::Trial { ends, .. } => trial(variant, row, viewer, *ends, now),
            State::Active { .. } if row.pending.is_some() => None,
            State::Active { until, .. } => expiring(variant, viewer, *until, now),
            State::Grace { locks, .. } => grace(variant, viewer, *locks, now),
            State::Locked { .. } => None,
        };
    }
    None
}

fn trial(variant: Variant, row: &Row, viewer: Viewer, ends: Ts, now: Ts) -> Option<Banner> {
    if viewer.is_admin {
        let days = days_left(ends, now);
        if days <= WARN_BEFORE_TRIAL_END_DAYS {
            return Some(trial_ending(variant, days));
        }
        if row.trial_notice_closed_at.is_none() {
            return Some(trial_started(variant, ends));
        }
    }
    None
}

fn trial_started(variant: Variant, ends: Ts) -> Banner {
    let text = format!("Your 30-day trial has started. It ends on {}.", date(ends));
    Banner::linked(text, missing_step(variant), false, Closes::Forever)
}

fn trial_ending(variant: Variant, days: i64) -> Banner {
    let (before, link) = (format!("Your trial ends in {}.", counted(days)), missing_step(variant));
    let until = match variant {
        Variant::Cloud => "billing details are added",
        Variant::SelfHosted => "a license is activated",
    };
    Banner::linked(format!("{before} After that the service is locked until {until}."), link, true, Closes::UntilReload)
}

fn expiring(variant: Variant, viewer: Viewer, until: Ts, now: Ts) -> Option<Banner> {
    let days = days_left(until, now);
    if variant == Variant::SelfHosted && viewer.is_admin && days <= WARN_BEFORE_EXPIRY_DAYS {
        let text = format!("Your license expires in {}. Generate a new one at releases.sovrain.app.", counted(days));
        return Some(Banner::linked(text, "Replace the license", true, Closes::UntilReload));
    }
    None
}

fn grace(variant: Variant, viewer: Viewer, locks: Ts, now: Ts) -> Option<Banner> {
    let days = days_left(locks, now);
    if viewer.is_admin {
        let how = match variant {
            Variant::Cloud => "pay",
            Variant::SelfHosted => "pay for the new license and activate it",
        };
        let text = format!("{} left to {how}. Without it everyone loses access to the service.", counted(days));
        return Some(Banner::linked(text, "Open License", true, Closes::UntilReload));
    }
    if days > WARN_ALL_DAYS {
        return None;
    }
    let how = match variant {
        Variant::Cloud => "complete the payment",
        Variant::SelfHosted => "renew the license",
    };
    let text = format!("{} left before this service is locked. Ask your administrator to {how}.", counted(days));
    Some(Banner::plain(text, true, Closes::UntilReload))
}

fn missing_step(variant: Variant) -> &'static str {
    match variant {
        Variant::Cloud => "Add billing details",
        Variant::SelfHosted => "Activate a license",
    }
}

fn counted(days: i64) -> String {
    if days == 1 {
        return "1 day".into();
    }
    format!("{days} days")
}

fn date(at: Ts) -> String {
    at.to_string()[..10].to_owned()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::license::{LockReason, TRIAL};

    const DAY: Duration = Duration::from_secs(86_400);

    fn at(text: &str) -> Ts {
        Ts::parse(text).unwrap()
    }

    fn row(closed: bool) -> Row {
        let started = at("2026-11-01T00:00:00Z");
        Row {
            first_started_at: started,
            latest_seen_at: started,
            license: None,
            last_check_at: None,
            last_check_status: None,
            trial_notice_closed_at: closed.then_some(started),
            valid_from: None,
            valid_until: None,
            term_subject: None,
            pending: None,
        }
    }

    fn trial_ends() -> Ts {
        row(false).first_started_at.plus(TRIAL)
    }

    fn trial_state(ready: bool) -> State {
        State::Trial { ends: trial_ends(), ready, seats: None }
    }

    fn days_before_trial_end(days: u64) -> Ts {
        trial_ends().minus(DAY * days as u32)
    }

    fn admin() -> Viewer {
        Viewer { signed_in: true, is_admin: true }
    }

    fn member() -> Viewer {
        Viewer { signed_in: true, is_admin: false }
    }

    fn visitor() -> Viewer {
        Viewer { signed_in: false, is_admin: false }
    }

    fn grace_state(days: u64, now: Ts) -> State {
        State::Grace { expired: now.minus(DAY), locks: now.plus(DAY * days as u32), seats: None }
    }

    #[test]
    fn should_announce_the_trial_once() {
        let now = days_before_trial_end(29);
        let cloud = banner(Variant::Cloud, &trial_state(false), &row(false), admin(), now).unwrap();
        let hosted = banner(Variant::SelfHosted, &trial_state(false), &row(false), admin(), now).unwrap();
        assert_eq!(cloud.text, "Your 30-day trial has started. It ends on 2026-12-01.");
        assert_eq!((cloud.link_text.as_str(), cloud.link_href.as_str()), ("Add billing details", "/admin/license"));
        assert_eq!((cloud.urgent, cloud.closes), (false, Closes::Forever));
        assert_eq!(hosted.link_text, "Activate a license");
    }

    #[test]
    fn should_not_announce_the_trial_after_it_was_closed() {
        let now = days_before_trial_end(20);
        let shown = banner(Variant::Cloud, &trial_state(false), &row(true), admin(), now);
        assert_eq!(shown, None);
    }

    #[test]
    fn should_warn_three_two_and_one_day_before_the_trial_ends() {
        let texts: Vec<String> = [3, 2, 1]
            .into_iter()
            .map(|days| {
                let now = days_before_trial_end(days);
                banner(Variant::Cloud, &trial_state(false), &row(true), admin(), now).unwrap().text
            })
            .collect();
        assert_eq!(
            texts,
            [
                "Your trial ends in 3 days. After that the service is locked until billing details are added.",
                "Your trial ends in 2 days. After that the service is locked until billing details are added.",
                "Your trial ends in 1 day. After that the service is locked until billing details are added.",
            ]
        );
    }

    #[test]
    fn should_show_no_trial_banner_once_the_organization_is_ready() {
        // given
        let starting = days_before_trial_end(29);
        let ending = days_before_trial_end(2);
        // when
        let shown: Vec<Option<Banner>> = [Variant::Cloud, Variant::SelfHosted]
            .into_iter()
            .flat_map(|variant| {
                [starting, ending].map(|now| banner(variant, &trial_state(true), &row(false), admin(), now))
            })
            .collect();
        // then
        assert_eq!(shown, [None, None, None, None]);
    }

    #[test]
    fn should_not_warn_about_the_end_of_a_license_that_has_a_next_one_waiting() {
        // given
        let until = at("2027-11-01T00:00:00Z");
        let active = State::Active { until, seats: Some(5) };
        let pending = crate::license::Pending {
            license: "svl_next".into(),
            valid_from: until,
            valid_until: until.plus(DAY * 365),
            term_subject: "lic_2".into(),
        };
        let waiting = Row { pending: Some(pending), ..row(true) };
        // when
        let shown = banner(Variant::SelfHosted, &active, &waiting, admin(), until.minus(DAY * 2));
        // then
        assert_eq!(shown, None);
    }

    #[test]
    fn should_stay_silent_four_days_before_the_trial_ends() {
        let now = days_before_trial_end(4);
        let shown = banner(Variant::Cloud, &trial_state(false), &row(true), admin(), now);
        assert_eq!(shown, None);
    }

    #[test]
    fn should_prefer_the_ending_warning_over_the_start_notice() {
        let now = days_before_trial_end(3);
        let open = banner(Variant::Cloud, &trial_state(false), &row(false), admin(), now).unwrap();
        let closed = banner(Variant::Cloud, &trial_state(false), &row(true), admin(), now).unwrap();
        assert_eq!(open, closed);
        assert!(open.text.starts_with("Your trial ends in 3 days."));
    }

    #[test]
    fn should_warn_three_days_before_a_license_ends() {
        let until = at("2027-11-01T00:00:00Z");
        let active = State::Active { until, seats: Some(5) };
        let warned = banner(Variant::SelfHosted, &active, &row(true), admin(), until.minus(DAY * 3)).unwrap();
        let early = banner(Variant::SelfHosted, &active, &row(true), admin(), until.minus(DAY * 4));
        let cloud = banner(Variant::Cloud, &active, &row(true), admin(), until.minus(DAY * 3));
        assert_eq!(warned.text, "Your license expires in 3 days. Generate a new one at releases.sovrain.app.");
        assert_eq!((warned.link_text.as_str(), warned.urgent, warned.closes), ("Replace the license", true, Closes::UntilReload));
        assert_eq!(early, None);
        assert_eq!(cloud, None);
    }

    #[test]
    fn should_count_down_the_days_to_pay_for_admins_every_day() {
        // given
        let due = at("2027-11-03T00:00:00Z");
        let locks = due.plus(crate::license::GRACE);
        // when
        let texts: Vec<String> = (0..14u32)
            .map(|day| {
                let now = due.plus(DAY * day);
                let state = State::Grace { expired: due, locks, seats: None };
                banner(Variant::Cloud, &state, &row(true), admin(), now).unwrap().text
            })
            .collect();
        // then
        let expected: Vec<String> = (1..=14)
            .rev()
            .map(|days| format!("{} left to pay. Without it everyone loses access to the service.", counted(days)))
            .collect();
        assert_eq!(texts, expected);
        assert_eq!(texts[0], "14 days left to pay. Without it everyone loses access to the service.");
        assert_eq!(texts[13], "1 day left to pay. Without it everyone loses access to the service.");
    }

    #[test]
    fn should_count_down_the_grace_for_admins() {
        let now = at("2027-11-03T00:00:00Z");
        let hosted = banner(Variant::SelfHosted, &grace_state(9, now), &row(true), admin(), now).unwrap();
        let cloud = banner(Variant::Cloud, &grace_state(6, now), &row(true), admin(), now).unwrap();
        assert_eq!(hosted.text, "9 days left to pay for the new license and activate it. Without it everyone loses access to the service.");
        assert_eq!((hosted.link_text.as_str(), hosted.link_href.as_str()), ("Open License", "/admin/license"));
        assert_eq!(cloud.text, "6 days left to pay. Without it everyone loses access to the service.");
    }

    #[test]
    fn should_warn_every_user_when_five_days_are_left() {
        let now = at("2027-11-03T00:00:00Z");
        let hosted_admin = banner(Variant::SelfHosted, &grace_state(5, now), &row(true), admin(), now).unwrap();
        let cloud_admin = banner(Variant::Cloud, &grace_state(1, now), &row(true), admin(), now).unwrap();
        let hosted_member = banner(Variant::SelfHosted, &grace_state(5, now), &row(true), member(), now).unwrap();
        let cloud_member = banner(Variant::Cloud, &grace_state(2, now), &row(true), member(), now).unwrap();
        assert_eq!(hosted_admin.text, "5 days left to pay for the new license and activate it. Without it everyone loses access to the service.");
        assert_eq!(hosted_admin.link_href, "/admin/license");
        assert_eq!(cloud_admin.text, "1 day left to pay. Without it everyone loses access to the service.");
        assert_eq!(hosted_member.text, "5 days left before this service is locked. Ask your administrator to renew the license.");
        assert_eq!(cloud_member.text, "2 days left before this service is locked. Ask your administrator to complete the payment.");
        assert_eq!((hosted_member.link_href.as_str(), hosted_member.link_text.as_str()), ("", ""));
        assert_eq!((cloud_member.urgent, cloud_member.closes), (true, Closes::UntilReload));
    }

    #[test]
    fn should_not_tell_other_users_before_five_days_are_left() {
        let now = at("2027-11-03T00:00:00Z");
        let shown = banner(Variant::SelfHosted, &grace_state(6, now), &row(true), member(), now);
        assert_eq!(shown, None);
    }

    #[test]
    fn should_show_nothing_without_a_session() {
        let now = at("2027-11-03T00:00:00Z");
        let trial = banner(Variant::Cloud, &trial_state(false), &row(false), visitor(), days_before_trial_end(2));
        let grace = banner(Variant::Cloud, &grace_state(1, now), &row(true), visitor(), now);
        assert_eq!((trial, grace), (None, None));
    }

    #[test]
    fn should_show_nothing_when_all_is_well() {
        let now = at("2026-11-20T00:00:00Z");
        let until = now.plus(DAY * 200);
        let active = banner(Variant::SelfHosted, &State::Active { until, seats: Some(3) }, &row(true), admin(), now);
        let member_in_trial = banner(Variant::Cloud, &trial_state(false), &row(false), member(), now);
        let locked = State::Locked { reason: LockReason::Revoked };
        assert_eq!((active, member_in_trial, banner(Variant::Cloud, &locked, &row(true), admin(), now)), (None, None, None));
    }

    #[derive(askama::Template)]
    #[template(source = "{% import \"partials/banner.html\" as banner %}{{ banner::banner(bar = bar, csrf_token = csrf_token) }}", ext = "html")]
    struct Shown<'a> {
        bar: Banner,
        csrf_token: &'a str,
    }

    #[test]
    fn should_close_the_start_notice_in_the_browser_on_a_page_without_a_csrf_token() {
        // given
        let notice = banner(Variant::Cloud, &trial_state(false), &row(false), admin(), days_before_trial_end(29)).unwrap();
        // when
        let without = askama::Template::render(&Shown { bar: notice.clone(), csrf_token: "" }).unwrap();
        let with = askama::Template::render(&Shown { bar: notice, csrf_token: "token-1" }).unwrap();
        // then
        assert!(!without.contains("/admin/license/trial-notice/close"), "{without}");
        assert!(without.contains("data-banner-close"), "{without}");
        assert!(with.contains("/admin/license/trial-notice/close"), "{with}");
        assert!(with.contains("value=\"token-1\""), "{with}");
    }

    #[test]
    fn should_use_cloud_wording_in_cloud() {
        let now = days_before_trial_end(1);
        let cloud = banner(Variant::Cloud, &trial_state(false), &row(true), admin(), now).unwrap();
        let hosted = banner(Variant::SelfHosted, &trial_state(false), &row(true), admin(), now).unwrap();
        assert!(cloud.text.contains("billing details are added") && cloud.link_text == "Add billing details");
        assert!(hosted.text.contains("a license is activated") && hosted.link_text == "Activate a license");
    }
}
