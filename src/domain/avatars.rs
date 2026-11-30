//! Users' photos and the generated fallback (Java org/avatars: Avatars, UserPhotosDao, AvatarStyle). The URLs
//! change with the picture, so they can be cached for a year.

mod generated;
pub mod photo;

use anyhow::Result;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::{Connection, params};

use crate::crypto;
use crate::tenancy::{Ts, exec, one, scalar};

pub use generated::svg;

pub const PATH: &str = "/avatars/";

/// [`path`] in SQL, for lists: users as `u`, user_photos as `ph`.
macro_rules! path_sql {
    () => {
        "'/avatars/' || COALESCE(ph.id || '.jpg', u.external_id || '-' || COALESCE((SELECT style FROM avatar_settings WHERE id = 1), 'paper') || '.svg')"
    };
}
pub(crate) use path_sql;

/// The pattern of the avatar generated for a user without a photo; one per organization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvatarStyle {
    Mix,
    Topography,
    Fingerprint,
    Pixels,
    Kaleidoscope,
    Paper,
}

impl AvatarStyle {
    pub const DEFAULT: AvatarStyle = AvatarStyle::Paper;
    pub const ALL: [AvatarStyle; 6] = [
        AvatarStyle::Mix,
        AvatarStyle::Topography,
        AvatarStyle::Fingerprint,
        AvatarStyle::Pixels,
        AvatarStyle::Kaleidoscope,
        AvatarStyle::Paper,
    ];

    pub fn label(self) -> &'static str {
        match self {
            AvatarStyle::Mix => "Mix",
            AvatarStyle::Topography => "Topography",
            AvatarStyle::Fingerprint => "Fingerprint",
            AvatarStyle::Pixels => "Pixels",
            AvatarStyle::Kaleidoscope => "Kaleidoscope",
            AvatarStyle::Paper => "Paper",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            AvatarStyle::Mix => "mix",
            AvatarStyle::Topography => "topography",
            AvatarStyle::Fingerprint => "fingerprint",
            AvatarStyle::Pixels => "pixels",
            AvatarStyle::Kaleidoscope => "kaleidoscope",
            AvatarStyle::Paper => "paper",
        }
    }

    pub fn from_slug(slug: &str) -> Option<AvatarStyle> {
        AvatarStyle::ALL.into_iter().find(|style| style.slug() == slug)
    }

    pub fn preview(self) -> String {
        svg(&format!("preview-{}", self.slug()), self)
    }
}

/// `/avatars/<photo id>.jpg`, else `/avatars/<external id>-<style>.svg`; `None` for an unknown or removed user.
pub fn path(db: &Connection, user_id: i64) -> Result<Option<String>> {
    let source = one::<(String, Option<String>)>(
        db,
        "SELECT u.external_id, p.id FROM users u LEFT JOIN user_photos p ON p.user_id = u.id
         WHERE u.id = ?1 AND u.deleted_at IS NULL",
        [user_id],
    )?;
    let Some((external_id, photo_id)) = source else {
        return Ok(None);
    };
    Ok(Some(match photo_id {
        Some(photo_id) => format!("{PATH}{photo_id}.jpg"),
        None => format!("{PATH}{external_id}-{}.svg", style(db)?.slug()),
    }))
}

/// The stored JPEG of a user who is still there.
pub fn photo(db: &Connection, photo_id: &str) -> Result<Option<Vec<u8>>> {
    scalar(
        db,
        "SELECT p.jpeg FROM user_photos p JOIN users u ON u.id = p.user_id WHERE p.id = ?1 AND u.deleted_at IS NULL",
        [photo_id],
    )
}

/// Replaces the user's photo with an avatar made by [`photo::to_avatar`].
pub fn save_photo(db: &Connection, user_id: i64, jpeg: &[u8], now: Ts) -> Result<()> {
    exec(
        db,
        "INSERT INTO user_photos (user_id, id, jpeg, created_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (user_id) DO UPDATE SET id = excluded.id, jpeg = excluded.jpeg, created_at = excluded.created_at",
        params![user_id, new_photo_id(), jpeg, now],
    )?;
    Ok(())
}

pub fn remove_photo(db: &Connection, user_id: i64) -> Result<()> {
    exec(db, "DELETE FROM user_photos WHERE user_id = ?1", [user_id])?;
    Ok(())
}

pub fn style(db: &Connection) -> Result<AvatarStyle> {
    let slug: Option<String> = scalar(db, "SELECT style FROM avatar_settings WHERE id = 1", [])?;
    Ok(slug.as_deref().and_then(AvatarStyle::from_slug).unwrap_or(AvatarStyle::DEFAULT))
}

pub fn save_style(db: &Connection, style: AvatarStyle, now: Ts) -> Result<()> {
    exec(
        db,
        "INSERT INTO avatar_settings (id, style, updated_at) VALUES (1, ?1, ?2)
         ON CONFLICT (id) DO UPDATE SET style = excluded.style, updated_at = excluded.updated_at",
        params![style.slug(), now],
    )?;
    Ok(())
}

/// The first letters of a user's first and last name, else of the first and last word of their display name or
/// login; `None` for anyone who is not a user still there.
pub fn initials(db: &Connection, external_id: &str) -> Result<Option<String>> {
    let names = one::<(Option<String>, Option<String>, Option<String>, String)>(
        db,
        "SELECT p.first_name, p.last_name, p.display_name, u.login FROM users u
         LEFT JOIN user_profiles p ON p.user_id = u.id WHERE u.external_id = ?1 AND u.deleted_at IS NULL",
        [external_id],
    )?;
    let Some((first, last, display, login)) = names else {
        return Ok(None);
    };
    let first_letter = |name: &str| name.chars().find(|c| c.is_alphanumeric());
    let from_names = [first, last].into_iter().flatten().filter_map(|name| first_letter(&name)).collect::<String>();
    if !from_names.is_empty() {
        return Ok(Some(from_names.to_uppercase()));
    }
    let name = display.filter(|name| name.chars().any(char::is_alphanumeric)).unwrap_or(login);
    let name = name.split('@').next().unwrap_or_default();
    let words: Vec<&str> = name.split(|c: char| !c.is_alphanumeric()).filter(|word| !word.is_empty()).collect();
    let picked = match words.as_slice() {
        [] => Vec::new(),
        [only] => vec![*only],
        [first, .., last] => vec![*first, *last],
    };
    Ok(Some(picked.iter().filter_map(|word| first_letter(word)).collect::<String>().to_uppercase()))
}

/// The generated avatar with `initials` written over it.
pub fn with_initials(svg: &str, initials: &str) -> String {
    let text = format!(
        r##"<text x="32" y="32" text-anchor="middle" dominant-baseline="central" font-family="system-ui,-apple-system,'Segoe UI',sans-serif" font-size="24" font-weight="600" fill="#fff" stroke="rgba(0,0,0,.35)" stroke-width="2" paint-order="stroke">{initials}</text></svg>"##
    );
    svg.strip_suffix("</svg>").map_or_else(|| svg.to_string(), |open| format!("{open}{text}"))
}

/// 16 random bytes, base64url without padding: 22 characters of `[A-Za-z0-9_-]`.
pub fn is_photo_id(id: &str) -> bool {
    id.len() == 22 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn new_photo_id() -> String {
    URL_SAFE_NO_PAD.encode(crypto::random_bytes::<16>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::testing::{self, now};
    use crate::tenancy::value;

    #[tokio::test]
    async fn should_point_at_the_photo_then_at_the_generated_avatar_once_it_is_removed() {
        // given
        let acme = testing::org().await;
        let owner = acme.owner_id;
        let jpeg = photo::to_avatar(&photo::tests::png(10, 10)).unwrap();

        // when
        let (with_photo, without) = acme
            .org
            .write(move |tx| {
                save_photo(tx, owner, &jpeg, now())?;
                let with_photo = path(tx, owner)?.unwrap();
                remove_photo(tx, owner)?;
                save_style(tx, AvatarStyle::Pixels, now())?;
                Ok((with_photo, path(tx, owner)?.unwrap()))
            })
            .await
            .unwrap();

        // then
        let photo_id = with_photo.strip_prefix(PATH).and_then(|f| f.strip_suffix(".jpg")).unwrap();
        assert!(is_photo_id(photo_id), "{with_photo}");
        assert!(without.ends_with("-pixels.svg"), "{without}");
    }

    #[tokio::test]
    async fn should_build_the_same_path_in_sql_as_in_code() {
        // given
        let acme = testing::org().await;
        let owner = acme.owner_id;

        // when
        let (in_code, in_sql) = acme
            .org
            .read(move |db| {
                let sql = concat!("SELECT ", path_sql!(), " FROM users u LEFT JOIN user_photos ph ON ph.user_id = u.id WHERE u.id = ?1");
                Ok((path(db, owner)?.unwrap(), value::<String>(db, sql, [owner])?))
            })
            .await
            .unwrap();

        // then
        assert_eq!(in_code, in_sql);
        assert!(in_code.ends_with("-paper.svg"));
    }
}
