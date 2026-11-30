//! Branding as an administrator edits it: validating and saving the names, header colours and icons of
//! `org_branding`, reading an icon, resetting to the default (Java org/branding: BrandingService,
//! BrandingRules, BrandIcon, IconChange, OrgBrandingDao). The `Branding` record itself, its colours and the
//! page title live in web/page.rs, where the middleware chain reads them for every page.

use anyhow::Result;
use rusqlite::{Connection, Transaction, params};

use crate::tenancy::{Ts, exec, one};
use crate::web::page::{HexColor, Theme};

pub const MAX_ICON_BYTES: usize = 128 * 1024;
pub const PNG: &str = "image/png";
pub const SVG: &str = "image/svg+xml";
pub const MAX_APP_NAME: usize = 40;
pub const MAX_TITLE_PREFIX: usize = 40;
const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";

/// An org icon as stored: PNG or SVG, at most 128 KB.
#[derive(Clone, Debug, PartialEq)]
pub struct BrandIcon {
    pub bytes: Vec<u8>,
    pub content_type: String,
}

/// `PNG`, `SVG`, or `None` when the bytes are neither.
pub fn icon_content_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(PNG_MAGIC) {
        return Some(PNG);
    }
    is_svg(bytes).then_some(SVG)
}

/// An XML document without a DOCTYPE whose root element is `svg` (any prefix). No DOCTYPE at all rules out
/// XXE and entity expansion in one switch. The prolog is read by hand; the document is not parsed further.
fn is_svg(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    if text.contains("<!DOCTYPE") || text.contains("<!ENTITY") {
        return false;
    }
    let mut rest = text.trim_start_matches('\u{FEFF}').trim_start();
    // Skip the XML declaration, processing instructions and comments before the root element.
    while let Some((open, close)) = [("<?", "?>"), ("<!--", "-->")]
        .into_iter()
        .find(|(open, _)| rest.starts_with(open))
    {
        let Some(end) = rest[open.len()..].find(close) else {
            return false;
        };
        rest = rest[open.len() + end + close.len()..].trim_start();
    }
    let Some(root) = rest.strip_prefix('<') else {
        return false;
    };
    let name: &str = root
        .split(|c: char| c.is_whitespace() || c == '>' || c == '/')
        .next()
        .unwrap_or_default();
    let closed = text.trim_end().ends_with('>');
    name.rsplit(':').next() == Some("svg") && closed
}

/// Why the bytes cannot be an icon, or `None` when they can.
pub fn icon_problem(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return Some("Icon file is empty.".to_string());
    }
    if bytes.len() > MAX_ICON_BYTES {
        return Some(format!("Icon must be at most 128 KB, got {} KB.", bytes.len() / 1024));
    }
    if icon_content_type(bytes).is_none() {
        return Some("Icon must be a PNG or SVG image.".to_string());
    }
    None
}

fn control_character_problem(field: &str, value: &str) -> Option<String> {
    value
        .chars()
        .any(char::is_control)
        .then(|| format!("{field} must not contain control characters."))
}

/// Text-field limits, shared by the admin form and the backup validator.
pub fn app_name_problem(trimmed: &str) -> Option<String> {
    let length = trimmed.encode_utf16().count();
    if length == 0 || length > MAX_APP_NAME {
        return Some(format!("Application name must be 1–{MAX_APP_NAME} characters."));
    }
    control_character_problem("Application name", trimmed)
}

pub fn title_prefix_problem(trimmed: &str) -> Option<String> {
    if trimmed.encode_utf16().count() > MAX_TITLE_PREFIX {
        return Some(format!("Title prefix must be at most {MAX_TITLE_PREFIX} characters."));
    }
    control_character_problem("Title prefix", trimmed)
}

/// What an import may store as a colour: what the app reads back, so no normalising.
pub fn stored_colour_problem(value: &str) -> Option<String> {
    HexColor::new(value)
        .err()
        .map(|_| format!("Colour must be lower-case #rrggbb, got '{value}'."))
}

/// What a save does to one theme's icon. `Rejected` carries a problem found before the bytes were read
/// (an upload over the size limit, say).
#[derive(Clone, Debug, Default, PartialEq)]
pub enum IconChange {
    #[default]
    Keep,
    Remove,
    Replace(Vec<u8>),
    Rejected(String),
}

/// Branding as submitted: raw text, before trimming and validation.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BrandingForm {
    pub app_name: String,
    pub title_prefix: String,
    pub dark_header_bg: String,
    pub dark_header_fg: String,
    pub light_header_bg: String,
    pub light_header_fg: String,
    pub dark_icon: IconChange,
    pub light_icon: IconChange,
}

impl BrandingForm {
    fn of(&self, theme: Theme) -> (&str, &str, &IconChange) {
        match theme {
            Theme::Dark => (&self.dark_header_bg, &self.dark_header_fg, &self.dark_icon),
            Theme::Light => (&self.light_header_bg, &self.light_header_fg, &self.light_icon),
        }
    }
}

fn java_trim(text: &str) -> &str {
    text.trim_matches(|c: char| c <= ' ')
}

/// (form field, message) for everything wrong with the form, in the order of the form; empty when it can be
/// saved. Fields: `appName`, `titlePrefix`, `<theme>HeaderBg`, `<theme>HeaderFg`, `<theme>Icon`.
pub fn validate(form: &BrandingForm) -> Vec<(String, String)> {
    let mut errors = Vec::new();
    errors.extend(app_name_problem(java_trim(&form.app_name)).map(|p| ("appName".to_string(), p)));
    errors.extend(title_prefix_problem(java_trim(&form.title_prefix)).map(|p| ("titlePrefix".to_string(), p)));
    for theme in Theme::ALL {
        let (bg, fg, icon) = form.of(theme);
        for (field, colour) in [("HeaderBg", bg), ("HeaderFg", fg)] {
            if HexColor::parse(colour).is_err() {
                errors.push((
                    format!("{}{field}", theme.slug()),
                    format!("Colour must be #rrggbb, got '{colour}'."),
                ));
            }
        }
        let problem = match icon {
            IconChange::Replace(bytes) => icon_problem(bytes),
            IconChange::Rejected(problem) => Some(problem.clone()),
            IconChange::Keep | IconChange::Remove => None,
        };
        errors.extend(problem.map(|p| (format!("{}Icon", theme.slug()), p)));
    }
    errors
}

/// Validates and saves. `Err` carries [`validate`]'s findings and nothing was written. The texts are trimmed,
/// the colours lower-cased; a text save keeps the icons. `updated_at` versions the icon URLs.
pub fn save(tx: &Transaction<'_>, form: &BrandingForm, now: Ts) -> Result<Result<(), Vec<(String, String)>>> {
    const UPSERT: &str = "INSERT INTO org_branding (id, app_name, title_prefix, dark_header_bg, dark_header_fg,
            light_header_bg, light_header_fg, updated_at)
        VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)
        ON CONFLICT (id) DO UPDATE SET
            app_name = excluded.app_name, title_prefix = excluded.title_prefix,
            dark_header_bg = excluded.dark_header_bg, dark_header_fg = excluded.dark_header_fg,
            light_header_bg = excluded.light_header_bg, light_header_fg = excluded.light_header_fg,
            updated_at = excluded.updated_at";
    let errors = validate(form);
    if !errors.is_empty() {
        return Ok(Err(errors));
    }
    let colour = |input: &str| java_trim(input).to_lowercase();
    exec(
        tx,
        UPSERT,
        params![
            java_trim(&form.app_name),
            java_trim(&form.title_prefix),
            colour(&form.dark_header_bg),
            colour(&form.dark_header_fg),
            colour(&form.light_header_bg),
            colour(&form.light_header_fg),
            now.to_java_string()
        ],
    )?;
    for theme in Theme::ALL {
        let icon = match form.of(theme).2 {
            IconChange::Replace(bytes) => Some((bytes.as_slice(), icon_content_type(bytes))),
            IconChange::Remove => None,
            IconChange::Keep | IconChange::Rejected(_) => continue,
        };
        set_icon(tx, theme, icon)?;
    }
    Ok(Ok(()))
}

fn set_icon(db: &Connection, theme: Theme, icon: Option<(&[u8], Option<&str>)>) -> Result<()> {
    let sql = format!(
        "UPDATE org_branding SET {0}_icon = ?1, {0}_icon_type = ?2 WHERE id = 1",
        theme.slug()
    );
    let (bytes, content_type) = icon.unzip();
    exec(db, &sql, params![bytes, content_type.flatten()])?;
    Ok(())
}

/// The org's icon for the theme, when it uploaded one.
pub fn icon(db: &Connection, theme: Theme) -> Result<Option<BrandIcon>> {
    let sql = format!(
        "SELECT {0}_icon, {0}_icon_type FROM org_branding WHERE id = 1 AND {0}_icon IS NOT NULL",
        theme.slug()
    );
    let row = one::<(Vec<u8>, String)>(db, &sql, [])?;
    Ok(row.map(|(bytes, content_type)| BrandIcon { bytes, content_type }))
}

/// Back to the default branding: the row goes, icons included.
pub fn reset(db: &Connection) -> Result<()> {
    exec(db, "DELETE FROM org_branding", [])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::testing::{self, now};
    use crate::tenancy::value;

    const PNG_BYTES: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\0";
    const SVG_BYTES: &[u8] = b"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1 1\"/>";

    fn form() -> BrandingForm {
        BrandingForm {
            app_name: " Acme ".into(),
            title_prefix: "Acme ID".into(),
            dark_header_bg: " #0A0A0A ".into(),
            dark_header_fg: "#fafafa".into(),
            light_header_bg: "#ffffff".into(),
            light_header_fg: "#171717".into(),
            ..BrandingForm::default()
        }
    }

    #[test]
    fn should_detect_png_and_svg_and_reject_doctype_other_xml_and_other_formats() {
        // given
        let xxe = b"<?xml version=\"1.0\"?>\n<!DOCTYPE svg [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>\n<svg xmlns=\"http://www.w3.org/2000/svg\">&x;</svg>\n";
        let prolog = b"\xEF\xBB\xBF<?xml version=\"1.0\"?>\n<!-- logo -->\n<svg:svg xmlns:svg=\"http://www.w3.org/2000/svg\"></svg:svg>\n";
        // when
        let types = [
            icon_content_type(PNG_BYTES),
            icon_content_type(SVG_BYTES),
            icon_content_type(prolog),
            icon_content_type(xxe),
            icon_content_type(b"<html/>"),
            icon_content_type(b"<svg"),
            icon_content_type(b"<?xml <svg/>"),
        ];
        // then
        assert_eq!(types, [Some(PNG), Some(SVG), Some(SVG), None, None, None, None]);
        assert_eq!(
            icon_problem(b"GIF89a....").as_deref(),
            Some("Icon must be a PNG or SVG image.")
        );
        assert_eq!(icon_problem(b"").as_deref(), Some("Icon file is empty."));
        assert_eq!(
            icon_problem(&vec![0; MAX_ICON_BYTES + 1]).as_deref(),
            Some("Icon must be at most 128 KB, got 128 KB.")
        );
        assert_eq!(icon_problem(PNG_BYTES), None);
    }

    #[test]
    fn should_name_every_problem_of_a_form_by_its_field() {
        // given
        let bad = BrandingForm {
            app_name: "  ".into(),
            title_prefix: "x".repeat(41),
            dark_header_bg: "red".into(),
            light_header_fg: "#12345".into(),
            dark_icon: IconChange::Replace(b"GIF89a".to_vec()),
            light_icon: IconChange::Rejected("Icon must be at most 128 KB.".into()),
            ..form()
        };
        // when
        let (errors, fine) = (validate(&bad), validate(&form()));
        // then
        let fields: Vec<&str> = errors.iter().map(|(field, _)| field.as_str()).collect();
        assert_eq!(
            fields,
            [
                "appName",
                "titlePrefix",
                "darkHeaderBg",
                "darkIcon",
                "lightHeaderFg",
                "lightIcon"
            ]
        );
        assert_eq!(errors[0].1, "Application name must be 1–40 characters.");
        assert_eq!(errors[1].1, "Title prefix must be at most 40 characters.");
        assert_eq!(errors[2].1, "Colour must be #rrggbb, got 'red'.");
        assert!(fine.is_empty());
        assert_eq!(
            app_name_problem("a\u{7}b").as_deref(),
            Some("Application name must not contain control characters.")
        );
        assert_eq!(
            stored_colour_problem("#ABCDEF").as_deref(),
            Some("Colour must be lower-case #rrggbb, got '#ABCDEF'.")
        );
    }

    #[tokio::test]
    async fn should_save_trimmed_text_keep_icons_on_a_text_save_and_reset() {
        // given
        let t = testing::org().await;
        let with_icons = BrandingForm {
            dark_icon: IconChange::Replace(PNG_BYTES.to_vec()),
            light_icon: IconChange::Replace(SVG_BYTES.to_vec()),
            ..form()
        };
        let invalid = BrandingForm {
            app_name: String::new(),
            ..form()
        };
        // when
        let facts = t
            .org
            .write(move |tx| {
                let refused = save(tx, &invalid, now())?.is_err()
                    && value::<i64>(tx, "SELECT count(*) FROM org_branding", [])? == 0;
                save(tx, &with_icons, now())?.unwrap();
                save(
                    tx,
                    &BrandingForm {
                        light_icon: IconChange::Remove,
                        ..form()
                    },
                    now(),
                )?
                .unwrap();
                let row: (String, String, String) =
                    one(tx, "SELECT app_name, dark_header_bg, updated_at FROM org_branding", [])?.unwrap();
                let icons = (icon(tx, Theme::Dark)?, icon(tx, Theme::Light)?);
                reset(tx)?;
                Ok((refused, row, icons, icon(tx, Theme::Dark)?))
            })
            .await
            .unwrap();
        // then
        assert!(facts.0);
        assert_eq!(
            facts.1,
            (
                "Acme".to_string(),
                "#0a0a0a".to_string(),
                "2026-01-01T00:00:00Z".to_string()
            )
        );
        assert_eq!(
            facts.2,
            (
                Some(BrandIcon {
                    bytes: PNG_BYTES.to_vec(),
                    content_type: PNG.into()
                }),
                None
            )
        );
        assert_eq!(facts.3, None);
    }
}
