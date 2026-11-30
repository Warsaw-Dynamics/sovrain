//! Rendering tests of the sign-in and home templates (the view structs live in auth.rs and home.rs).

use askama::Template;

use super::auth::*;
use super::home::*;
use super::page::{CurrentUser, EmailStatus, Page, Quote};

fn user(login: &str) -> CurrentUser {
    CurrentUser {
        id: 42,
        login: login.to_owned(),
        email: EmailStatus::None,
        timezone: "UTC".to_owned(),
        locale: "en".to_owned(),
    }
}

fn page(csrf_token: &str) -> Page {
    Page {
        csrf_token: csrf_token.to_owned(),
        quote: Quote::pick(0),
        ..Page::default()
    }
}

fn signed_in(login: &str) -> Page {
    Page {
        current_user: Some(user(login)),
        ..page("tok")
    }
}

fn login_page(page: Page) -> LoginPage {
    LoginPage {
        page,
        form: LoginForm::default(),
        errors: LoginErrors::default(),
        next: None,
        notice: None,
        reauth: false,
    }
}

fn tile(name: &str, slug: &str) -> AppTile {
    let app = TileApp {
        name: name.to_owned(),
        slug: slug.to_owned(),
        description: None,
        launcher_url: None,
    };
    AppTile::of(app, None)
}

fn hints() -> AccountHints {
    AccountHints {
        security: "2FA on · 8 codes".to_owned(),
        security_warn: false,
        sessions: 1,
        api_grants: 2,
        shared: None,
    }
}

fn home(apps: Vec<AppTile>) -> HomePage {
    HomePage {
        org_name: "acme".to_owned(),
        greeting: "Good evening".to_owned(),
        name: "Bob".to_owned(),
        previous_sign_in: None,
        nudge: SecurityNudge::None,
        apps,
        hints: hints(),
        admin: None,
    }
}

fn assert_has(html: &str, fragments: &[&str]) {
    for fragment in fragments {
        assert!(html.contains(fragment), "missing `{fragment}` in:\n{html}");
    }
}

fn assert_lacks(html: &str, fragments: &[&str]) {
    for fragment in fragments {
        assert!(!html.contains(fragment), "unexpected `{fragment}` in:\n{html}");
    }
}

// ------------------------------------------------------------ sign-in

#[test]
fn should_render_blank_login_page() {
    // given
    let view = login_page(page("tok"));

    // when
    let html = view.render().unwrap();

    // then
    assert_has(
        &html,
        &[
            "<title>Sovrain · Sign in</title>",
            r#"<body hx-headers:inherited="{&#34;X-CSRF-Token&#34;:&#34;tok&#34;}">"#,
            r#"<h1 class="login-title">Sign in</h1>"#,
            r#"<form id="login-form" class="form" method="post" action="/login""#,
            r#"hx-post="/login""#,
            r#"hx-target="this""#,
            r##"hx-status:4xx="target:#login-form-alert swap:innerHTML""##,
            r##"hx-status:5xx="target:#login-form-alert swap:innerHTML""##,
            r#"<input type="hidden" name="csrf" value="tok" />"#,
            r#"<div id="login-form-alert" class="form-alert-slot">"#,
            r#"value="" autocomplete="username" required />"#,
            r#"<input class="form-control" id="password" name="password" type="password""#,
            r#"<a href="/login/reset">Forgot your password?</a>"#,
            "<p>&ldquo;Identity is not a feature. It is the fabric the product is cut from.&rdquo;</p>",
        ],
    );
    assert_lacks(
        &html,
        &[r#"name="next""#, r#"name="reauth""#, r#"role="alert""#, "alert-info"],
    );
}

#[test]
fn should_render_login_page_with_errors_and_next() {
    // given
    let form = LoginForm {
        identifier: "al\"ice<".to_owned(),
        password: "secret-pw".to_owned(),
    };
    let view = LoginPage {
        form,
        errors: LoginErrors::invalid_credentials(),
        next: Some("/sso?x=1&y=2".to_owned()),
        ..login_page(page("tok"))
    };

    // when
    let html = view.render().unwrap();

    // then
    assert_has(
        &html,
        &[
            r#"<div class="alert alert-danger" role="alert">Invalid login or password.</div>"#,
            r#"<input type="hidden" name="next" value="/sso?x=1&#38;y=2" />"#,
            r#"value="al&#34;ice&#60;" autocomplete="username" required />"#,
        ],
    );
    assert_lacks(&html, &["secret-pw"]);
}

#[test]
fn should_word_field_errors_as_invalid_credentials() {
    // given
    let field_errors = LoginErrors {
        global: None,
        has_field_errors: true,
    };
    let own_message = LoginErrors {
        global: Some("Locked.".to_owned()),
        has_field_errors: true,
    };

    // then
    assert_eq!(field_errors.display(), Some("Invalid login or password."));
    assert_eq!(own_message.display(), Some("Locked."));
    assert_eq!(LoginErrors::default().display(), None);
}

#[test]
fn should_explain_reauth_instead_of_who_is_signed_in() {
    // given
    let view = LoginPage {
        reauth: true,
        ..login_page(signed_in("alice"))
    };

    // when
    let html = view.render().unwrap();

    // then
    assert_has(
        &html,
        &[
            r#"<div class="alert alert-info">Sign in again to confirm it's you.</div>"#,
            r#"<input type="hidden" name="reauth" value="1" />"#,
        ],
    );
    assert_lacks(&html, &["signed in as"]);
}

#[test]
fn should_tell_a_signed_in_user_who_they_are() {
    // given
    let view = login_page(signed_in("<b>"));

    // when
    let html = view.render().unwrap();

    // then
    assert_has(
        &html,
        &["You're signed in as &#60;b&#62;.", r#"<a href="/home">Go to home</a>."#],
    );
}

#[test]
fn should_show_the_notice_of_a_known_reason() {
    // given
    let reset = LoginPage {
        notice: SignInNotice::find("password-reset"),
        ..login_page(page("tok"))
    };
    let timeout = LoginPage {
        notice: SignInNotice::find("timeout"),
        ..login_page(page("tok"))
    };
    let unknown = LoginPage {
        notice: SignInNotice::find("bogus"),
        ..login_page(page("tok"))
    };

    // when
    let (reset, timeout, unknown) = (
        reset.render().unwrap(),
        timeout.render().unwrap(),
        unknown.render().unwrap(),
    );

    // then
    assert_has(
        &reset,
        &[r#"<div class="alert alert-success" role="alert">Password changed. Sign in with the new one.</div>"#],
    );
    assert_has(
        &timeout,
        &[r#"<div class="alert alert-danger" role="alert">That sign-in took too long. Please start again.</div>"#],
    );
    assert_lacks(&unknown, &[r#"role="alert""#]);
}

#[test]
fn should_know_every_sign_in_notice() {
    // then
    assert_eq!(
        SignInNotice::find("locked").map(|n| n.message()),
        Some("Too many codes were wrong. Please start again.")
    );
    assert_eq!(
        SignInNotice::find("two-step-reset").map(|n| n.alert_class()),
        Some("alert-success")
    );
    for notice in SignInNotice::ALL {
        assert_eq!(SignInNotice::find(notice.value()), Some(notice));
    }
}

#[test]
fn should_render_the_login_form_alone_for_htmx() {
    // given
    let view = LoginFormFragment {
        csrf_token: "tok".to_owned(),
        form: LoginForm {
            identifier: "alice".to_owned(),
            password: String::new(),
        },
        errors: LoginErrors {
            global: None,
            has_field_errors: true,
        },
        next: Some("/n".to_owned()),
        reauth: true,
    };

    // when
    let html = view.render().unwrap();

    // then
    assert!(html.trim_start().starts_with(r#"<form id="login-form""#), "{html}");
    assert!(html.trim_end().ends_with("</form>"), "{html}");
    assert_has(
        &html,
        &[
            r#"<input type="hidden" name="next" value="/n" />"#,
            r#"<input type="hidden" name="reauth" value="1" />"#,
            r#"<div class="alert alert-danger" role="alert">Invalid login or password.</div>"#,
            r#"value="alice" autocomplete="username" required />"#,
        ],
    );
}

#[test]
fn should_link_login_required_to_the_encoded_target() {
    // given
    let view = LoginRequired {
        page: page("tok"),
        next: "/admin/users?q=a b&x=é".to_owned(),
    };

    // when
    let html = view.render().unwrap();

    // then
    assert_has(
        &html,
        &[
            "<title>Sovrain · Sign-in required</title>",
            r#"<h1 class="login-title">Sign in required</h1>"#,
            r#"href="/login?next=%2Fadmin%2Fusers%3Fq%3Da+b%26x%3D%C3%A9">Sign in</a>"#,
            r#"<a href="/register">Create one</a>"#,
        ],
    );
}

#[test]
fn should_render_slug_prompt_with_error() {
    // given
    let view = LoginSlugPrompt {
        page: page("tok"),
        slug: "ac me".to_owned(),
        next: Some("/x".to_owned()),
        slug_error: Some("No organization found at that address.".to_owned()),
    };
    let first_visit = LoginSlugPrompt {
        page: page("tok"),
        slug: String::new(),
        next: None,
        slug_error: None,
    };

    // when
    let (html, first_visit) = (view.render().unwrap(), first_visit.render().unwrap());

    // then
    assert_has(
        &html,
        &[
            r#"<form class="form" method="post" action="/login">"#,
            r#"<input type="hidden" name="csrf" value="tok" />"#,
            r#"<input type="hidden" name="next" value="/x" />"#,
            r#"value="ac me" autocomplete="off" required autofocus />"#,
            r#"<span class="invalid-feedback d-block">No organization found at that address.</span>"#,
            r#"<a href="/register">Create an organization</a>"#,
        ],
    );
    assert_has(&first_visit, &[r#"value="" autocomplete="off" required autofocus />"#]);
    assert_lacks(&first_visit, &["invalid-feedback", r#"name="next""#]);
}

#[test]
fn should_render_nothing_for_htmx_noop() {
    assert_eq!(HtmxNoop.render().unwrap(), "");
}

// ------------------------------------------------------------ home

#[test]
fn should_render_landing_page_without_dev_sites() {
    // given a signed-in request: the landing page still shows the signed-out header
    let view = Home {
        page: signed_in("alice"),
        sites: Vec::new(),
    };

    // when
    let html = view.render().unwrap();

    // then
    assert_has(
        &html,
        &[
            "<title>Sovrain</title>",
            "<body>",
            r#"<h1 class="shell-title">One identity. Every org you belong to.</h1>"#,
            r#"<a class="btn btn-ghost btn-sm" href="/login">Sign in</a>"#,
            "delete a tenant, move a tenant &mdash; all file-system operations.",
        ],
    );
    assert_lacks(&html, &["Sites (dev)", "hx-headers", "account-menu-trigger"]);
}

#[test]
fn should_list_dev_sites() {
    // given
    let site = |slug: &str, url: &str| SiteLink {
        slug: slug.to_owned(),
        url: url.to_owned(),
    };
    let sites = vec![
        site("acme", "https://acme.example/?a=1&b=2"),
        site("e<vil", " JavaScript:alert(1)"),
    ];

    // when
    let html = Home {
        page: page("tok"),
        sites,
    }
    .render()
    .unwrap();

    // then
    assert_has(
        &html,
        &[
            r#"<li><a href="https://acme.example/?a=1&#38;b=2">acme</a></li>"#,
            r#"<li><a href="">e&#60;vil</a></li>"#,
            r#"onsubmit="return confirm('Delete ALL org databases?')">"#,
            r#"<input type="hidden" name="csrf" value="tok" />"#,
        ],
    );
}

#[test]
fn should_render_home_of_a_signed_in_user() {
    // given
    let crm = AppTile {
        app: TileApp {
            name: "Zoho CRM".to_owned(),
            slug: "zoho-crm".to_owned(),
            description: Some("Customer <relations>".to_owned()),
            launcher_url: Some("https://crm.example/start?a=1&b=2".to_owned()),
        },
        last_opened_at: Some("2026-10-07T10:00:00Z".to_owned()),
        ..tile("Zoho CRM", "zoho-crm")
    };
    let wiki = AppTile {
        shared: Some(SharedAccess {
            label: "or as Anna K.".to_owned(),
            chooser_href: Some("/apps/wiki/choose".to_owned()),
            only: false,
        }),
        ..tile("Wiki", "wiki")
    };
    let payroll = AppTile {
        shared: Some(SharedAccess {
            label: "or as Bob".to_owned(),
            chooser_href: None,
            only: true,
        }),
        ..tile("Payroll", "payroll")
    };
    let view = HomeAuthed {
        page: Page {
            current_theme: "dark".to_owned(),
            ..signed_in("alice")
        },
        home: HomePage {
            previous_sign_in: Some(PreviousSignIn {
                at: "2026-10-07T09:00:00Z".to_owned(),
                user_agent: "Firefox on Linux".to_owned(),
                ip: Some("10.0.0.1".to_owned()),
            }),
            nudge: SecurityNudge::NoBackupCodes,
            hints: AccountHints {
                security: "2FA on · no codes".to_owned(),
                security_warn: true,
                sessions: 3,
                api_grants: 1,
                shared: Some("2 with me".to_owned()),
            },
            admin: Some(AdminStats {
                users: 42,
                pending_invites: 3,
                apps: 6,
                backup_age: "9 d".to_owned(),
                backup_overdue: true,
            }),
            ..home(vec![crm, wiki, payroll])
        },
    };

    // when
    let html = view.render().unwrap();

    // then
    assert_has(
        &html,
        &[
            "<title>Sovrain · Home</title>",
            r#"<body hx-headers:inherited="{&#34;X-CSRF-Token&#34;:&#34;tok&#34;}">"#,
            r#"data-theme-set="dark" aria-pressed="true""#,
            r#"<span class="shell-eyebrow">acme</span>"#,
            r#"<h1 class="home-hero-title">Good evening,<br /><span class="home-hero-name">Bob.</span></h1>"#,
            r#"Previous sign-in <time datetime="2026-10-07T09:00:00Z">2026-10-07T09:00:00Z</time>"#,
            "&middot; Firefox on Linux",
            "&middot; 10.0.0.1",
            r#"<div class="alert alert-warning home-nudge" role="status">"#,
            "<span><strong>You haven&#39;t saved backup codes.</strong> Without them, losing your phone or key locks you out.</span>",
            r#"<a class="btn btn-sm btn-primary" href="/profile/security">Get backup codes</a>"#,
            r#"<span class="home-section-count" title="3 apps">3</span>"#,
            r#"<li class="home-apps-item" data-name="zoho crm customer &#60;relations&#62;">"#,
            r#"<a class="home-tile" href="https://crm.example/start?a=1&#38;b=2" target="_blank" rel="noopener" style="--tile-c: #0f766e">"#,
            r#"<span class="home-tile-mark" aria-hidden="true">ZC</span>"#,
            r#"<span class="home-tile-desc">Customer &#60;relations&#62;</span>"#,
            r#"opened <time datetime="2026-10-07T10:00:00Z" data-time="rel">2026-10-07T10:00:00Z</time>"#,
            r#"<li class="home-apps-item home-apps-item-shared" data-name="wiki ">"#,
            r#"<form method="post" action="/apps/wiki/launch" target="_blank">"#,
            "not opened yet",
            r#"<a class="home-tile-alt" href="/apps/wiki/choose" target="_blank" rel="noopener">or as Anna K.</a>"#,
            "shared with you",
            r#"<a class="home-shortcut home-shortcut-warn" href="/profile/security">"#,
            r#"<span class="home-shortcut-hint home-shortcut-hint-warn">2FA on · no codes</span>"#,
            r#"<span class="home-shortcut-hint">3 active</span>"#,
            r#"<span class="home-shortcut-hint">2 with me</span>"#,
            r#"<span class="home-shortcut-hint">1 token</span>"#,
            r#"<a class="btn btn-sm btn-secondary" href="/admin/users">Open admin &rarr;</a>"#,
            r#"<span class="home-admin-value">42</span>"#,
            r#"<span class="home-admin-value">9 d</span><span class="home-admin-label home-admin-label-warn">since last backup</span>"#,
            r#"<span class="home-signed-in-login">alice</span>"#,
            r#"<script defer src="/home-filter.js"></script>"#,
        ],
    );
    // no org bar and no filter box below the threshold; the shared-only tile has no chooser link
    assert_lacks(&html, &["org-bar", "data-filter", "or as Bob"]);
    assert_eq!(html.matches(r#"<details class="account-menu">"#).count(), 2);
}

#[test]
fn should_render_home_without_apps_or_admin() {
    // given
    let view = HomeAuthed {
        page: signed_in("bob"),
        home: home(Vec::new()),
    };

    // when
    let html = view.render().unwrap();

    // then
    assert_has(
        &html,
        &[
            r#"<span class="home-empty-title">No apps yet</span>"#,
            "Nothing has been shared with you in acme.",
            r#"<a class="home-shortcut " href="/profile/security">"#,
            r#"<span class="home-shortcut-hint ">2FA on · 8 codes</span>"#,
            r#"<span class="home-shortcut-hint">2 tokens</span>"#,
        ],
    );
    assert_lacks(
        &html,
        &[
            "home-nudge",
            "Previous sign-in",
            "Administration",
            "home-section-count",
            "Shared accounts",
            "data-apps",
        ],
    );
}

#[test]
fn should_offer_the_filter_above_eight_apps() {
    // given
    let tiles = |count: usize| {
        (0..count)
            .map(|i| tile(&format!("App {i}"), &format!("app-{i}")))
            .collect::<Vec<_>>()
    };

    // when
    let eight = HomeAuthed {
        page: signed_in("bob"),
        home: home(tiles(8)),
    }
    .render()
    .unwrap();
    let nine = HomeAuthed {
        page: signed_in("bob"),
        home: home(tiles(9)),
    }
    .render()
    .unwrap();
    let one = HomeAuthed {
        page: signed_in("bob"),
        home: home(tiles(1)),
    }
    .render()
    .unwrap();

    // then
    assert_lacks(&eight, &["data-filter"]);
    assert_has(
        &nine,
        &[
            r#"placeholder="Filter apps" aria-label="Filter apps" data-filter />"#,
            r#"title="9 apps">9</span>"#,
        ],
    );
    assert_has(&one, &[r#"title="1 app">1</span>"#]);
}

#[test]
fn should_render_an_empty_shell_for_home_without_a_user() {
    // when
    let html = HomeAuthed {
        page: page("tok"),
        home: home(Vec::new()),
    }
    .render()
    .unwrap();

    // then
    assert_lacks(&html, &[r#"<main class="home">"#]);
}

#[test]
fn should_build_two_character_monogram() {
    let cases = [
        ("Zoho CRM", "ZC"),
        ("Jira", "JI"),
        ("X", "X"),
        ("3D Viewer", "3V"),
        ("é-Learn", "É-"),
        ("  status   page ", "SP"),
        ("", ""),
    ];
    for (name, expected) in cases {
        assert_eq!(AppTile::monogram(name), expected, "name `{name}`");
    }
}

#[test]
fn should_derive_tile_mark_and_colour_from_the_application() {
    // when
    let tile = tile("Zoho CRM", "zoho-crm");

    // then
    assert_eq!((tile.monogram.as_str(), tile.colour_hex.as_str()), ("ZC", "0f766e"));
}

#[test]
fn should_open_the_launcher_url_only_when_it_is_not_blank() {
    // given
    let with_url = |url: Option<&str>| AppTile {
        app: TileApp {
            launcher_url: url.map(str::to_owned),
            ..tile("Wiki", "wiki").app
        },
        ..tile("Wiki", "wiki")
    };

    // then
    assert!(with_url(Some("https://wiki.example/")).opens_launcher_url());
    assert!(!with_url(Some(" ")).opens_launcher_url());
    assert!(!with_url(None).opens_launcher_url());
}

#[test]
fn should_tell_shared_tiles_apart() {
    // given
    let shared = |chooser_href: Option<&str>, only| AppTile {
        shared: Some(SharedAccess {
            label: "or as Bob".to_owned(),
            chooser_href: chooser_href.map(str::to_owned),
            only,
        }),
        ..tile("Wiki", "wiki")
    };

    // then
    assert!(shared(Some("/c"), false).has_shared_link());
    assert!(!shared(Some("/c"), false).is_shared_only());
    assert!(!shared(None, true).has_shared_link());
    assert!(shared(None, true).is_shared_only());
    assert!(!tile("Wiki", "wiki").has_shared_link());
    assert!(!tile("Wiki", "wiki").is_shared_only());
}

#[test]
fn should_word_the_shortcut_hint() {
    assert_eq!(AccountHints::shared_hint(2, 1), "2 with me, 1 by me");
    assert_eq!(AccountHints::shared_hint(0, 3), "3 by me");
    assert_eq!(AccountHints::shared_hint(2, 0), "2 with me");
    assert_eq!(AccountHints::shared_hint(0, 0), "nothing shared yet");
}

#[test]
fn should_word_the_security_hint() {
    assert_eq!(AccountHints::security_hint(SecurityNudge::TwoFactorOff, 0), "2FA off");
    assert_eq!(
        AccountHints::security_hint(SecurityNudge::NoBackupCodes, 0),
        "2FA on · no codes"
    );
    assert_eq!(
        AccountHints::security_hint(SecurityNudge::BackupCodesLow, 2),
        "2FA on · 2 codes"
    );
    assert_eq!(AccountHints::security_hint(SecurityNudge::None, 8), "2FA on · 8 codes");
}

#[test]
fn should_label_shared_access_by_name_or_count() {
    assert_eq!(SharedAccess::label_for(&["Anna K."]), "or as Anna K.");
    assert_eq!(
        SharedAccess::label_for(&["Anna K.", "carol"]),
        "or as one of 2 shared accounts"
    );
}

#[test]
fn should_age_the_last_backup() {
    assert_eq!(AdminStats::backup_age(None), ("never".to_owned(), true));
    assert_eq!(AdminStats::backup_age(Some(0)), ("today".to_owned(), false));
    assert_eq!(AdminStats::backup_age(Some(7)), ("7 d".to_owned(), false));
    assert_eq!(AdminStats::backup_age(Some(9)), ("9 d".to_owned(), true));
}

#[test]
fn should_greet_by_local_hour() {
    let cases = [
        (4, "Good evening"),
        (5, "Good morning"),
        (11, "Good morning"),
        (12, "Good afternoon"),
        (17, "Good afternoon"),
        (18, "Good evening"),
        (23, "Good evening"),
    ];
    for (hour, expected) in cases {
        assert_eq!(greeting_at(hour), expected, "hour {hour}");
    }
}

#[test]
fn should_raise_every_nudge_but_none() {
    assert!(!SecurityNudge::None.is_raised());
    assert!(SecurityNudge::TwoFactorOff.is_raised());
    assert_eq!(SecurityNudge::TwoFactorOff.action(), "Set up 2FA");
    assert_eq!(SecurityNudge::BackupCodesLow.title(), "Backup codes are running out.");
}
