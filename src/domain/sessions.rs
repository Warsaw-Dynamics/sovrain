//! Sign-in sessions as their owner and an administrator see them: listing a user's sessions with where they
//! were seen, ending one, the others or all of them, and telling the protocol cores (Java SessionsService,
//! SessionActivityDao, SessionMethods, shared/UserAgentLabeler). The `user_tokens` SESSION rows are written
//! by accounts.rs.
//!
//! Ending is two steps, as in Java: the rows go in a transaction (`end_*`, which answer the ended ids), then
//! [`announce_ended`] tells OIDC and SAML outside it. `terminate*` do both.

use std::sync::Arc;

use anyhow::Result;
use rusqlite::{Connection, Transaction, params};

use super::accounts::Amr;
use crate::tenancy::{Org, Ts, all, exec, scalar};

/// One observed (device, address) pair of a session, with display-ready relative times.
#[derive(Clone, Debug, PartialEq)]
pub struct DevicePair {
    pub device_label: String,
    pub ip_address: String,
    pub raw_user_agent: String,
    pub first_seen: String,
    pub last_active: String,
}

/// One session of the /profile/session page. `id` is the `user_tokens` row id the end actions take;
/// `pairs` is never empty and ordered most recent first.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionView {
    pub id: i64,
    pub current: bool,
    pub pairs: Vec<DevicePair>,
}

impl SessionView {
    pub fn primary(&self) -> &DevicePair {
        &self.pairs[0]
    }

    pub fn has_more(&self) -> bool {
        self.pairs.len() > 1
    }
}

/// The user's sessions: the current one first, then the rest in token-id order. A session with no recorded
/// activity yet still appears, as an unknown device.
pub fn list_sessions(
    db: &Connection,
    user_id: i64,
    current_session_token_id: i64,
    now: Ts,
) -> Result<Vec<SessionView>> {
    const SQL: &str = "SELECT t.id, a.ip_address, a.user_agent, a.first_seen_at, a.last_seen_at
        FROM user_tokens t
        LEFT JOIN session_activity a ON a.session_token_id = t.id
        WHERE t.user_id = ?1 AND t.context = 'SESSION'
        ORDER BY t.id, a.last_seen_at DESC";
    type Row = (i64, Option<String>, Option<String>, Option<Ts>, Option<Ts>);
    let mut views: Vec<SessionView> = Vec::new();
    for (id, ip, user_agent, first_seen, last_seen) in all::<Row>(db, SQL, [user_id])? {
        if views.last().is_none_or(|view| view.id != id) {
            views.push(SessionView {
                id,
                current: id == current_session_token_id,
                pairs: Vec::new(),
            });
        }
        let (Some(last_seen), Some(view)) = (last_seen, views.last_mut()) else {
            continue;
        };
        let user_agent = user_agent.unwrap_or_default();
        view.pairs.push(DevicePair {
            device_label: label_user_agent(&user_agent),
            ip_address: ip.unwrap_or_default(),
            raw_user_agent: user_agent,
            first_seen: first_seen.map_or("—".to_string(), |at| relative(now, at)),
            last_active: relative(now, last_seen),
        });
    }
    for view in views.iter_mut().filter(|view| view.pairs.is_empty()) {
        view.pairs.push(DevicePair {
            device_label: "Unknown device".into(),
            ip_address: "—".into(),
            raw_user_agent: String::new(),
            first_seen: "—".into(),
            last_active: "—".into(),
        });
    }
    views.sort_by_key(|view| !view.current);
    Ok(views)
}

fn relative(now: Ts, then: Ts) -> String {
    let seconds = now.epoch_second() - then.epoch_second();
    match seconds {
        s if s < 60 => "now".to_string(),
        s if s < 3600 => format!("{}m ago", s / 60),
        s if s < 86_400 => format!("{}h ago", s / 3600),
        s => format!("{}d ago", s / 86_400),
    }
}

/// Ends one session of the user (owner-scoped: another user's id ends nothing). True when a row went.
pub fn end_session(tx: &Transaction<'_>, user_id: i64, session_token_id: i64) -> Result<bool> {
    let removed = exec(
        tx,
        "DELETE FROM user_tokens WHERE id = ?1 AND user_id = ?2 AND context = 'SESSION'",
        [session_token_id, user_id],
    )?;
    Ok(removed > 0)
}

/// Ends every session of the user except the current one; answers the ended token ids.
pub fn end_other_sessions(tx: &Transaction<'_>, user_id: i64, current_session_token_id: i64) -> Result<Vec<i64>> {
    // Read the ids first: after the delete there is nothing left to name them by.
    let ended = all::<(i64,)>(
        tx,
        "SELECT id FROM user_tokens WHERE user_id = ?1 AND context = 'SESSION' AND id <> ?2",
        [user_id, current_session_token_id],
    )?;
    exec(
        tx,
        "DELETE FROM user_tokens WHERE user_id = ?1 AND context = 'SESSION' AND id <> ?2",
        [user_id, current_session_token_id],
    )?;
    Ok(ended.into_iter().map(|(id,)| id).collect())
}

/// Ends every session of the user, for an account that is being suspended or removed; answers the ended ids.
pub fn end_all_sessions_of(tx: &Transaction<'_>, user_id: i64) -> Result<Vec<i64>> {
    let ended = all::<(i64,)>(
        tx,
        "SELECT id FROM user_tokens WHERE user_id = ?1 AND context = 'SESSION'",
        [user_id],
    )?;
    exec(
        tx,
        "DELETE FROM user_tokens WHERE user_id = ?1 AND context = 'SESSION'",
        [user_id],
    )?;
    Ok(ended.into_iter().map(|(id,)| id).collect())
}

/// Tells the protocol cores which sessions ended. The sessions are already gone, so a listener that fails is
/// logged and must not turn a sign-out into an error; each is isolated from the other for the same reason.
pub async fn announce_ended(org: &Arc<Org>, user_id: i64, session_token_ids: &[i64]) {
    if session_token_ids.is_empty() {
        return;
    }
    let outcomes = [
        (
            "oidc",
            crate::oidc::sessions_ended(org, user_id, session_token_ids).await,
        ),
        (
            "saml",
            crate::saml::sessions_ended(org, user_id, session_token_ids).await,
        ),
    ];
    for (listener, outcome) in outcomes {
        if let Err(error) = outcome {
            tracing::warn!(
                "Session termination listener {listener} failed for user {user_id}; the sessions are still ended: {error:#}"
            );
        }
    }
}

/// [`end_session`] and the announcement.
pub async fn terminate(org: &Arc<Org>, user_id: i64, session_token_id: i64) -> Result<bool> {
    let removed = org.write(move |tx| end_session(tx, user_id, session_token_id)).await?;
    if removed {
        announce_ended(org, user_id, &[session_token_id]).await;
    }
    Ok(removed)
}

/// [`end_other_sessions`] and the announcement; answers how many ended.
pub async fn terminate_others(org: &Arc<Org>, user_id: i64, current_session_token_id: i64) -> Result<usize> {
    let ended = org
        .write(move |tx| end_other_sessions(tx, user_id, current_session_token_id))
        .await?;
    announce_ended(org, user_id, &ended).await;
    Ok(ended.len())
}

/// [`end_all_sessions_of`] and the announcement.
pub async fn terminate_all(org: &Arc<Org>, user_id: i64) -> Result<()> {
    let ended = org.write(move |tx| end_all_sessions_of(tx, user_id)).await?;
    announce_ended(org, user_id, &ended).await;
    Ok(())
}

/// The session that just added the account's first factor proved it, behind a sign-in from minutes ago, so it
/// now counts as signed in with both: an application asking for two-step sign-in must not ask again.
pub fn record_first_factor(tx: &Transaction<'_>, session_token_id: i64, amr: Amr) -> Result<()> {
    exec(
        tx,
        "UPDATE user_tokens SET amr = ?2 WHERE id = ?1 AND context = 'SESSION'",
        params![session_token_id, amr.value()],
    )?;
    Ok(())
}

/// The RFC 8176 methods a session was proved with; empty for a session from before methods were recorded.
pub fn methods_of(db: &Connection, session_token_id: i64) -> Result<Vec<String>> {
    let stored: Option<Option<String>> = scalar(
        db,
        "SELECT amr FROM user_tokens WHERE id = ?1 AND context = 'SESSION'",
        [session_token_id],
    )?;
    let stored = stored.flatten().unwrap_or_default();
    Ok(stored.split_whitespace().map(str::to_string).collect())
}

pub fn is_multi_factor(methods: &[String]) -> bool {
    methods.iter().any(|method| method == "mfa")
}

/// Whose session a token row is, and when it was issued; `None` when there is no such row.
pub fn owner_of(db: &Connection, session_token_id: i64) -> Result<Option<(i64, Ts)>> {
    crate::tenancy::one(
        db,
        "SELECT user_id, inserted_at FROM user_tokens WHERE id = ?1 AND context = 'SESSION'",
        [session_token_id],
    )
}

pub fn count_sessions(db: &Connection, user_id: i64) -> Result<i64> {
    crate::tenancy::value(
        db,
        "SELECT count(*) FROM user_tokens WHERE user_id = ?1 AND context = 'SESSION'",
        [user_id],
    )
}

// ---- User-Agent labels ------------------------------------------------------------------------------------------

/// (needle, family) in the order they are tried: the first needle the User-Agent contains names the browser.
/// The families are uap-core's, which Java's uap-java printed; the order puts every brand before the engines
/// it is built on (Edge and Opera carry "Chrome", every Chrome carries "Safari").
const BROWSERS: &[(&str, &str)] = &[
    ("EdgA/", "Edge Mobile"),
    ("EdgiOS/", "Edge Mobile"),
    ("Edg/", "Edge"),
    ("Edge/", "Edge"),
    ("OPR/", "Opera"),
    ("SamsungBrowser/", "Samsung Internet"),
    ("YaBrowser/", "Yandex Browser"),
    ("Vivaldi/", "Vivaldi"),
    ("FxiOS/", "Firefox iOS"),
    ("CriOS/", "Chrome Mobile iOS"),
    ("HeadlessChrome/", "HeadlessChrome"),
    ("Firefox/", "Firefox"),
    ("Chrome/", "Chrome"),
    ("Safari/", "Safari"),
    ("MSIE ", "IE"),
    ("Trident/", "IE"),
    ("curl/", "curl"),
    ("Wget/", "Wget"),
    ("python-requests/", "Python Requests"),
    ("okhttp/", "okhttp"),
    ("Go-http-client/", "Go-http-client"),
];

const SYSTEMS: &[(&str, &str)] = &[
    ("Windows Phone", "Windows Phone"),
    ("Windows", "Windows"),
    ("iPhone", "iOS"),
    ("iPad", "iOS"),
    ("iPod", "iOS"),
    ("Android", "Android"),
    ("CrOS", "Chrome OS"),
    ("Mac OS X", "Mac OS X"),
    ("Macintosh", "Mac OS X"),
    ("Ubuntu", "Ubuntu"),
    ("Fedora", "Fedora"),
    ("Linux", "Linux"),
    ("FreeBSD", "FreeBSD"),
    ("OpenBSD", "OpenBSD"),
];

/// A friendly label for a raw User-Agent: "Chrome on Mac OS X", the browser alone when the system is not
/// recognised, the raw string when the browser is not, "Unknown device" for a blank one. Display only.
pub fn label_user_agent(raw: &str) -> String {
    if raw.trim().is_empty() {
        return "Unknown device".to_string();
    }
    let family = |table: &[(&str, &'static str)]| {
        table
            .iter()
            .find(|(needle, _)| raw.contains(needle))
            .map(|(_, family)| *family)
    };
    let system = family(SYSTEMS);
    let mobile = raw.contains("Mobile");
    let browser = family(BROWSERS).map(|browser| match (browser, system) {
        ("Chrome", Some("Android")) if mobile => "Chrome Mobile",
        ("Firefox", Some("Android")) => "Firefox Mobile",
        ("Safari", Some("iOS")) => "Mobile Safari",
        ("Safari", Some("Android")) => "Android",
        (browser, _) => browser,
    });
    match (browser, system) {
        (Some(browser), Some(system)) => format!("{browser} on {system}"),
        (Some(browser), None) => browser.to_string(),
        (None, _) => raw.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::domain::accounts::{issue_session, record_activity};
    use crate::domain::testing::{self, now};

    const CHROME_MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";

    #[test]
    fn should_label_known_browser_and_os() {
        // given
        let agents = [
            CHROME_MAC,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:126.0) Gecko/20100101 Firefox/126.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
            "curl/8.5.0",
        ];
        // when
        let labels = agents.map(label_user_agent);
        // then
        assert_eq!(
            labels,
            [
                "Chrome on Mac OS X",
                "Firefox on Windows",
                "Edge on Windows",
                "Mobile Safari on iOS",
                "Chrome Mobile on Android",
                "Chrome on Linux",
                "Safari on Mac OS X",
                "curl"
            ]
        );
    }

    #[test]
    fn should_fall_back_to_raw_string_when_unparseable_and_say_unknown_for_blank() {
        // given
        let agents = ["x9x9x9-not-a-real-user-agent", "", "  "];
        // when
        let labels = agents.map(label_user_agent);
        // then
        assert_eq!(
            labels,
            ["x9x9x9-not-a-real-user-agent", "Unknown device", "Unknown device"]
        );
    }

    #[tokio::test]
    async fn should_list_the_current_session_first_with_its_devices_most_recent_first() {
        // given
        let t = testing::org().await;
        let owner = t.owner_id;
        let later = now().plus(Duration::from_secs(2 * 3600));
        // when
        let views = t
            .org
            .write(move |tx| {
                let cookies = [
                    issue_session(tx, owner, Amr::Password, now())?,
                    issue_session(tx, owner, Amr::PasswordAndOtp, now())?,
                ];
                let ids: Vec<i64> = cookies
                    .iter()
                    .map(|c| {
                        crate::domain::accounts::resolve_session(tx, c, now())
                            .unwrap()
                            .unwrap()
                            .session_token_id
                    })
                    .collect();
                record_activity(tx, ids[1], "10.0.0.1", CHROME_MAC, now())?;
                record_activity(tx, ids[1], "10.0.0.2", "", now().plus(Duration::from_secs(3600)))?;
                Ok((
                    ids.clone(),
                    list_sessions(tx, owner, ids[1], later)?,
                    methods_of(tx, ids[1])?,
                    methods_of(tx, ids[0])?,
                ))
            })
            .await
            .unwrap();
        // then
        let (ids, sessions, mfa, password) = views;
        assert_eq!(
            sessions.iter().map(|s| (s.id, s.current)).collect::<Vec<_>>(),
            [(ids[1], true), (ids[0], false)]
        );
        let pairs: Vec<_> = sessions[0]
            .pairs
            .iter()
            .map(|p| {
                (
                    p.device_label.as_str(),
                    p.ip_address.as_str(),
                    p.first_seen.as_str(),
                    p.last_active.as_str(),
                )
            })
            .collect();
        assert_eq!(
            pairs,
            [
                ("unknown", "10.0.0.2", "1h ago", "1h ago"),
                ("Chrome on Mac OS X", "10.0.0.1", "2h ago", "2h ago")
            ]
        );
        assert!(sessions[0].has_more() && !sessions[1].has_more());
        assert_eq!(
            (
                sessions[1].primary().device_label.as_str(),
                sessions[1].primary().ip_address.as_str()
            ),
            ("Unknown device", "—")
        );
        assert!(is_multi_factor(&mfa) && !is_multi_factor(&password));
        assert_eq!(password, ["pwd"]);
    }

    #[tokio::test]
    async fn should_end_one_session_only_for_its_owner_then_the_others_then_all() {
        // given
        let t = testing::org().await;
        let owner = t.owner_id;
        let (ids, ada) = t
            .org
            .write(move |tx| {
                let ada = testing::user(tx, "ada");
                for user in [owner, owner, owner, ada] {
                    issue_session(tx, user, Amr::Password, now())?;
                }
                let ids = all::<(i64,)>(
                    tx,
                    "SELECT id FROM user_tokens WHERE context = 'SESSION' AND user_id = ?1 ORDER BY id",
                    [owner],
                )?;
                Ok((ids.into_iter().map(|(id,)| id).collect::<Vec<_>>(), ada))
            })
            .await
            .unwrap();
        // when
        let foreign = terminate(&t.org, ada, ids[0]).await.unwrap();
        let own = terminate(&t.org, owner, ids[0]).await.unwrap();
        let others = terminate_others(&t.org, owner, ids[1]).await.unwrap();
        let left = t
            .org
            .read(move |db| Ok((count_sessions(db, owner)?, count_sessions(db, ada)?)))
            .await
            .unwrap();
        terminate_all(&t.org, owner).await.unwrap();
        let after_all = t
            .org
            .read(move |db| Ok((count_sessions(db, owner)?, count_sessions(db, ada)?)))
            .await
            .unwrap();
        // then
        assert_eq!((foreign, own, others), (false, true, 1));
        assert_eq!((left, after_all), ((1, 1), (0, 1)));
    }

    #[test]
    fn should_say_how_long_ago_in_the_largest_whole_unit() {
        // given
        let ages = [0, 59, 60, 3599, 3600, 86_399, 86_400, 10 * 86_400];
        // when
        let texts = ages.map(|age| relative(now().plus(Duration::from_secs(age)), now()));
        // then
        assert_eq!(
            texts,
            [
                "now", "now", "1m ago", "59m ago", "1h ago", "23h ago", "1d ago", "10d ago"
            ]
        );
    }
}
