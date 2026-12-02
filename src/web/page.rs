//! Shared page context and display logic of the askama templates: branding and page chrome, the
//! signed-in user, the admin sidebar numbers, table sort and paging, avatar and error texts, and
//! the filters that reproduce JTE's attribute, link and script escaping. Pure data: no database,
//! no axum.

use std::fmt::{Display, Write as _};
use std::hash::{BuildHasher, RandomState};
use std::sync::LazyLock;

use askama::Template;

// ---------------------------------------------------------------- Java string semantics

/// Java's `Character.isWhitespace`: unlike `char::is_whitespace` it leaves out the no-break
/// spaces and NEL, and takes in U+001C..U+001F.
pub fn is_java_whitespace(c: char) -> bool {
    matches!(c, '\t'..='\r' | '\u{1c}'..=' ' | '\u{1680}' | '\u{2000}'..='\u{2006}'
        | '\u{2008}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{205f}' | '\u{3000}')
}

/// Java's `String.isBlank()`.
pub fn is_blank(s: &str) -> bool {
    s.chars().all(is_java_whitespace)
}

/// Java's `s.substring(0, units)`, which counts UTF-16 units. A cut through a surrogate pair
/// leaves half a character, which Java's UTF-8 writer prints as `?`.
pub fn utf16_prefix(s: &str, units: usize) -> String {
    let mut out = String::new();
    let mut used = 0;
    for c in s.chars() {
        if used + c.len_utf16() > units {
            if used < units {
                out.push('?');
            }
            break;
        }
        out.push(c);
        used += c.len_utf16();
    }
    out
}

/// Java's `String.hashCode()`: over UTF-16 units, wrapping in 32 bits.
fn java_hash(s: &str) -> i32 {
    s.encode_utf16()
        .fold(0i32, |h, unit| h.wrapping_mul(31).wrapping_add(i32::from(unit)))
}

/// Words as Java's `trim().split("\\s+")` cuts them (ASCII white space only).
fn java_words(s: &str) -> Vec<&str> {
    s.trim_matches(|c| c <= ' ')
        .split([' ', '\t', '\n', '\u{b}', '\u{c}', '\r'])
        .filter(|word| !word.is_empty())
        .collect()
}

// ---------------------------------------------------------------- branding

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Theme {
    Dark,
    Light,
}

impl Theme {
    /// In Java's `Theme.values()` order, which the templates print in.
    pub const ALL: [Theme; 2] = [Theme::Dark, Theme::Light];

    pub fn slug(&self) -> &'static str {
        match self {
            Theme::Dark => "dark",
            Theme::Light => "light",
        }
    }

    pub fn from_slug(slug: &str) -> Option<Theme> {
        Theme::ALL.into_iter().find(|theme| theme.slug() == slug)
    }

    /// The Sovrain mark drawn for the theme, e.g. `/sovrain-dark.svg`.
    pub fn app_icon_url(&self) -> String {
        format!("/sovrain-{}.svg", self.slug())
    }

    /// The Sovrain mark cut for 16 px, e.g. `/favicon-dark.svg`.
    pub fn app_favicon_url(&self) -> String {
        format!("/favicon-{}.svg", self.slug())
    }
}

/// A lower-case `#rrggbb` colour; the only kind of value the layouts write into inline CSS
/// unescaped, so there is no way to build one that is anything else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HexColor(String);

impl HexColor {
    pub fn new(value: &str) -> Result<HexColor, String> {
        let bytes = value.as_bytes();
        let is_hex =
            bytes.len() == 7 && bytes[0] == b'#' && bytes[1..].iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if is_hex {
            return Ok(HexColor(value.to_owned()));
        }
        Err(format!("Colour must be #rrggbb, got '{value}'"))
    }

    /// Like [`HexColor::new`] after trimming and lower-casing, for typed input.
    pub fn parse(input: &str) -> Result<HexColor, String> {
        HexColor::new(&input.trim_matches(|c| c <= ' ').to_lowercase())
    }

    pub fn value(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThemeBranding {
    pub header_bg: HexColor,
    pub header_fg: HexColor,
    pub has_icon: bool,
}

/// How an org presents itself; `version` changes on every save and versions icon URLs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Branding {
    pub app_name: String,
    pub title_prefix: String,
    pub dark: ThemeBranding,
    pub light: ThemeBranding,
    pub version: i64,
}

static DEFAULT_BRANDING: LazyLock<Branding> = LazyLock::new(|| {
    let theme = |bg: &str, fg: &str| ThemeBranding {
        header_bg: HexColor(bg.to_owned()),
        header_fg: HexColor(fg.to_owned()),
        has_icon: false,
    };
    Branding {
        app_name: "Sovrain".to_owned(),
        title_prefix: "Sovrain".to_owned(),
        dark: theme("#0a0a0a", "#fafafa"),
        light: theme("#ffffff", "#171717"),
        version: 0,
    }
});

/// Java's `Branding.DEFAULT`.
impl Default for Branding {
    fn default() -> Self {
        DEFAULT_BRANDING.clone()
    }
}

impl Branding {
    pub fn theme(&self, theme: &Theme) -> &ThemeBranding {
        match theme {
            Theme::Dark => &self.dark,
            Theme::Light => &self.light,
        }
    }

    pub fn is_default(&self) -> bool {
        *self == *DEFAULT_BRANDING
    }

    /// "Approval Path" → "AP", "acme" → "AC". Counts characters, so an emoji stays whole.
    pub fn initials(&self) -> String {
        let leading = |word: &str, count: usize| word.chars().take(count).collect::<String>();
        let letters = match java_words(&self.app_name)[..] {
            [] => String::new(),
            [only] => leading(only, 2),
            [first, second, ..] => leading(first, 1) + &leading(second, 1),
        };
        letters.to_uppercase()
    }
}

/// `"[QA] Acme · Users"`: environment prefix, then title prefix and page joined by a middle dot;
/// blank parts drop out.
pub fn compose_title(env_prefix: &str, title_prefix: &str, page: &str) -> String {
    let join = |parts: [&str; 2], separator: &str| {
        let kept: Vec<&str> = parts.into_iter().filter(|part| !is_blank(part)).collect();
        kept.join(separator)
    };
    let branded = join([title_prefix, page], " · ");
    join([env_prefix, &branded], " ")
}

/// What the layouts brand a page with: the org's branding and the deployment's tab-title prefix
/// (`IDP_PREFIX`, e.g. `[QA]`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PageChrome {
    pub branding: Branding,
    pub env_prefix: String,
    pub banner: Option<crate::web::banner::Banner>,
    pub signup_closed: bool,
    pub license_nav: bool,
    /// A self-hosted server: no custom domain, since the operator's proxy holds the certificates.
    pub selfhost: bool,
    /// Plausible proxy base, set only on the landing host's pages for visitors without a session.
    pub analytics_url: Option<String>,
}

impl PageChrome {
    pub fn title(&self, page: impl Display) -> String {
        compose_title(&self.env_prefix, &self.branding.title_prefix, &page.to_string())
    }

    pub fn icon_url(&self, theme: &Theme) -> String {
        format!("/branding/icon/{}?v={}", theme.slug(), self.branding.version)
    }

    /// The org's icon for the theme when it uploaded one, else the app icon.
    pub fn favicon_url(&self, theme: &Theme) -> String {
        if self.is_custom() && self.branding.theme(theme).has_icon {
            return self.icon_url(theme);
        }
        theme.app_favicon_url()
    }

    pub fn shows_app_icon(&self) -> bool {
        self.branding.is_default()
    }

    pub fn is_custom(&self) -> bool {
        !self.branding.is_default()
    }

    pub fn footer(&self) -> String {
        if self.branding.is_default() {
            return "Sovrain · self-hosted identity".to_owned();
        }
        format!("{} · powered by Sovrain", self.branding.app_name)
    }
}

// ---------------------------------------------------------------- current user

/// An email address in canonical (lower-case) and original form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Email {
    pub canonical: String,
    pub original: String,
}

/// Email attached to an account: absent, pending verification, or verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmailStatus {
    None,
    Unverified(Email),
    Verified(Email),
}

impl EmailStatus {
    /// The address regardless of verification state.
    pub fn address(&self) -> Option<&Email> {
        match self {
            EmailStatus::None => None,
            EmailStatus::Unverified(email) | EmailStatus::Verified(email) => Some(email),
        }
    }

    pub fn is_verified(&self) -> bool {
        matches!(self, EmailStatus::Verified(_))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrentUser {
    pub id: i64,
    pub login: String,
    pub email: EmailStatus,
    pub timezone: String,
    pub locale: String,
}

impl CurrentUser {
    pub fn has_verified_email(&self) -> bool {
        self.email.is_verified()
    }
}

/// The colour of an application tile, derived from its slug.
pub mod account_avatar {
    use super::java_hash;

    const PALETTE: [&str; 8] = [
        "059669", "b45309", "1d4ed8", "be123c", "7c3aed", "0f766e", "9333ea", "ea580c",
    ];

    /// Stable across the port: Java's `Math.floorMod(login.hashCode(), 8)` picks the entry.
    pub fn palette_hex(login: &str) -> &'static str {
        PALETTE[java_hash(login).rem_euclid(PALETTE.len() as i32) as usize]
    }
}

// ---------------------------------------------------------------- page context

/// One application in the admin sidebar; `protocol` is `SAML`, `OIDC` or `SCIM`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NavApp {
    pub id: i64,
    pub name: String,
    pub protocol: String,
}

impl NavApp {
    pub fn mark(&self) -> String {
        if self.name.is_empty() {
            return "?".to_owned();
        }
        utf16_prefix(&self.name, 1).to_uppercase()
    }
}

/// The admin sidebar's numbers; a count of -1 is not shown (htmx and JSON requests print no
/// sidebar and skip the queries).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminNav {
    pub user_count: i32,
    pub group_count: i32,
    pub attribute_count: i32,
    pub delegation_count: i32,
    pub apps: Vec<NavApp>,
    pub owner: bool,
}

impl Default for AdminNav {
    fn default() -> Self {
        AdminNav {
            user_count: -1,
            group_count: -1,
            attribute_count: -1,
            delegation_count: -1,
            apps: Vec::new(),
            owner: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quote {
    pub text: &'static str,
    pub author: &'static str,
}

const fn quote(text: &'static str, author: &'static str) -> Quote {
    Quote { text, author }
}

pub const QUOTES: [Quote; 12] = [
    quote(
        "Identity is not a feature. It is the fabric the product is cut from.",
        "README.md",
    ),
    quote(
        "Self-hosted means the keys live with you, not with someone you'll never meet.",
        "design notes",
    ),
    quote(
        "An identity provider is a contract between your team and every other system in the building.",
        "internal memo",
    ),
    quote(
        "OIDC, SAML, a single binary. The boring choice is usually the right one.",
        "ops handbook",
    ),
    quote(
        "Trust isn't configured once. It's renewed at every request.",
        "security review",
    ),
    quote("Every login is a small act of governance.", "design notes"),
    quote(
        "The best identity layer is the one nobody has to think about.",
        "post-mortem 014",
    ),
    quote(
        "Lock-in starts the day you stop owning your users' tokens.",
        "RFC draft",
    ),
    quote("Sessions expire. Trust shouldn't.", "tenets.md"),
    quote("MFA on day one. No exceptions, no excuses, no flags.", "tenets.md"),
    quote(
        "A directory is just a long-running promise about who exists.",
        "design notes",
    ),
    quote(
        "Run it on a laptop. Run it in a region. The shape doesn't change.",
        "deploy guide",
    ),
];

impl Quote {
    /// The quote at `index`, wrapping around the list.
    pub fn pick(index: usize) -> Quote {
        QUOTES[index % QUOTES.len()]
    }

    /// Some quote; which one is decoration, so the hasher's per-process random keys are enough.
    pub fn any() -> Quote {
        Quote::pick(RandomState::new().hash_one(0u8) as usize)
    }
}

/// What every full page gets besides its own data: the values Java's `@ModelAttribute` advices
/// put in the model, the page chrome and the sign-in panel's quote. Templates hand its parts to
/// the layouts one by one, as the JTE templates did.
#[derive(Clone, Debug)]
pub struct Page {
    /// Empty when the request has none.
    pub csrf_token: String,
    pub current_user: Option<CurrentUser>,
    /// The `idp_theme_marker` cookie: `light`, `dark` or `auto`.
    pub current_theme: String,
    /// The org slug in the admin org bar; set on admin pages only.
    pub org_name: Option<String>,
    pub chrome: PageChrome,
    pub nav: AdminNav,
    /// Whether the profile navigation offers "Shared accounts" (delegation is on for the org).
    pub shared_accounts_link: bool,
    /// Whether the profile navigation offers "Newsletter" (Trafly's newsletter is configured).
    pub newsletter_link: bool,
    pub quote: Quote,
}

/// An anonymous request to an unbranded org: what Java renders with an empty model.
impl Default for Page {
    fn default() -> Self {
        Page {
            csrf_token: String::new(),
            current_user: None,
            current_theme: "auto".to_owned(),
            org_name: None,
            chrome: PageChrome::default(),
            nav: AdminNav::default(),
            shared_accounts_link: true,
            newsletter_link: false,
            quote: Quote::any(),
        }
    }
}

impl Page {
    pub fn hx_headers(&self) -> Option<String> {
        hx_headers(&self.csrf_token)
    }
}

/// The `hx-headers:inherited` value that makes htmx send the CSRF token; none without a token.
pub fn hx_headers(csrf_token: &str) -> Option<String> {
    if csrf_token.is_empty() {
        return None;
    }
    // Not JSON-escaped, as in Java: tokens are base64url.
    Some(format!("{{\"X-CSRF-Token\":\"{csrf_token}\"}}"))
}

// ---------------------------------------------------------------- error pages

/// What the error page says for an HTTP status; a status without its own entry gets `Other`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorPageText {
    NotFound,
    Forbidden,
    TooManyRequests,
    Other,
}

impl ErrorPageText {
    pub fn of(status: Option<u16>) -> ErrorPageText {
        match status {
            Some(404) => ErrorPageText::NotFound,
            Some(403) => ErrorPageText::Forbidden,
            Some(429) => ErrorPageText::TooManyRequests,
            _ => ErrorPageText::Other,
        }
    }

    pub fn title(&self) -> &'static str {
        match self {
            ErrorPageText::NotFound => "Page not found",
            ErrorPageText::Forbidden => "Access denied",
            ErrorPageText::TooManyRequests => "Too many attempts",
            ErrorPageText::Other => "Something went wrong",
        }
    }

    pub fn detail(&self) -> &'static str {
        match self {
            ErrorPageText::NotFound => "The address may be mistyped, or the page no longer exists.",
            ErrorPageText::Forbidden => "The page may have expired. Reload it and try again.",
            ErrorPageText::TooManyRequests => "Wait a few minutes and try again.",
            ErrorPageText::Other => "Try again in a moment.",
        }
    }
}

#[derive(Template)]
#[template(path = "error.html")]
pub struct ErrorPage {
    pub status: Option<u16>,
    /// Replaces the status' own detail line unless blank.
    pub message: Option<String>,
    pub page: Page,
}

impl ErrorPage {
    fn text(&self) -> ErrorPageText {
        ErrorPageText::of(self.status)
    }

    fn detail(&self) -> &str {
        match &self.message {
            Some(message) if !is_blank(message) => message,
            _ => self.text().detail(),
        }
    }
}

/// The error as an alert, for an htmx request that swaps it into the page.
#[derive(Template)]
#[template(path = "error-alert.html")]
pub struct ErrorAlert {
    pub status: Option<u16>,
}

impl ErrorAlert {
    fn text(&self) -> ErrorPageText {
        ErrorPageText::of(self.status)
    }
}

// ---------------------------------------------------------------- tables

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortDir {
    Asc,
    Desc,
}

impl SortDir {
    pub fn flip(&self) -> SortDir {
        match self {
            SortDir::Asc => SortDir::Desc,
            SortDir::Desc => SortDir::Asc,
        }
    }

    pub fn as_param(&self) -> &'static str {
        match self {
            SortDir::Asc => "asc",
            SortDir::Desc => "desc",
        }
    }

    pub fn aria_sort(&self) -> &'static str {
        match self {
            SortDir::Asc => "ascending",
            SortDir::Desc => "descending",
        }
    }

    pub fn arrow(&self) -> &'static str {
        match self {
            SortDir::Asc => "↑",
            SortDir::Desc => "↓",
        }
    }

    pub fn parse(raw: Option<&str>, fallback: SortDir) -> SortDir {
        match raw.map(|s| s.trim().to_lowercase()).as_deref() {
            Some("asc") => SortDir::Asc,
            Some("desc") => SortDir::Desc,
            _ => fallback,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sort {
    key: String,
    dir: SortDir,
}

impl Sort {
    /// # Panics
    /// On a blank key: keys are column names written in code, never request input.
    pub fn new(key: &str, dir: SortDir) -> Sort {
        assert!(!is_blank(key), "sort key required, got '{key}'");
        Sort {
            key: key.to_owned(),
            dir,
        }
    }

    /// The sort a request asks for. An unknown or missing key yields the whole `fallback`: a
    /// stale `?sort=bogus&dir=asc` must give the documented default, not its key with that dir.
    pub fn of(raw_key: Option<&str>, raw_dir: Option<&str>, allowed_keys: &[&str], fallback: Sort) -> Sort {
        match raw_key {
            Some(key) if allowed_keys.contains(&key) => Sort::new(key, SortDir::parse(raw_dir, fallback.dir)),
            _ => fallback,
        }
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn dir(&self) -> SortDir {
        self.dir
    }

    pub fn is_active(&self, column_key: &str) -> bool {
        self.key == column_key
    }

    pub fn toggle_for(&self, column_key: &str) -> Sort {
        if self.is_active(column_key) {
            return Sort::new(column_key, self.dir.flip());
        }
        Sort::new(column_key, SortDir::Asc)
    }

    pub fn arrow_for(&self, column_key: &str) -> &'static str {
        if self.is_active(column_key) {
            return self.dir.arrow();
        }
        "↕"
    }

    pub fn aria_sort_for(&self, column_key: &str) -> Option<&'static str> {
        self.is_active(column_key).then(|| self.dir.aria_sort())
    }

    /// `sort=key&dir=asc`, as the pagination links carry it.
    pub fn query(&self) -> String {
        format!("sort={}&dir={}", self.key, self.dir.as_param())
    }
}

/// A pagination entry: a page number or the ellipsis standing for a run of hidden pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageLink {
    Number(i32),
    Ellipsis,
}

impl PageLink {
    pub fn number(&self) -> Option<i32> {
        match self {
            PageLink::Number(n) => Some(*n),
            PageLink::Ellipsis => None,
        }
    }
}

/// One page of a listing (Java's `web.table.Page`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TablePage {
    num: i32,
    size: i32,
    total: i64,
}

impl TablePage {
    /// Pages shown on each side of the current one.
    const AROUND: i32 = 2;

    /// # Panics
    /// On `num < 1`, `size < 1` or `total < 0`; request input goes through [`TablePage::of`].
    pub fn new(num: i32, size: i32, total: i64) -> TablePage {
        assert!(num >= 1, "page num must be >= 1, got {num}");
        assert!(size >= 1, "page size must be >= 1, got {size}");
        assert!(total >= 0, "total must be >= 0, got {total}");
        TablePage { num, size, total }
    }

    /// Clamps the requested page to `1..=total_pages`.
    pub fn of(raw_page: i32, size: i32, total: i64) -> TablePage {
        let last = TablePage::new(1, size, total).total_pages();
        TablePage::new(raw_page.clamp(1, last), size, total)
    }

    pub fn num(&self) -> i32 {
        self.num
    }

    pub fn size(&self) -> i32 {
        self.size
    }

    pub fn total(&self) -> i64 {
        self.total
    }

    pub fn total_pages(&self) -> i32 {
        if self.total == 0 {
            return 1;
        }
        ((self.total + i64::from(self.size) - 1) / i64::from(self.size)) as i32
    }

    pub fn has_prev(&self) -> bool {
        self.num > 1
    }

    pub fn has_next(&self) -> bool {
        self.num < self.total_pages()
    }

    pub fn first_row(&self) -> i64 {
        if self.total == 0 {
            return 0;
        }
        self.offset() + 1
    }

    pub fn last_row(&self) -> i64 {
        (i64::from(self.num) * i64::from(self.size)).min(self.total)
    }

    pub fn offset(&self) -> i64 {
        i64::from(self.num - 1) * i64::from(self.size)
    }

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// The pagination row: the first and last page, the pages around the current one, and an
    /// ellipsis for each gap of two or more pages (a gap of one shows that page, which takes
    /// the same room).
    pub fn links(&self) -> Vec<PageLink> {
        (1..=self.total_pages()).filter_map(|n| self.link(n)).collect()
    }

    fn link(&self, n: i32) -> Option<PageLink> {
        let last = self.total_pages();
        let lonely_gap = n == 2 && self.num - Self::AROUND == 3 || n == last - 1 && self.num + Self::AROUND == last - 2;
        if n == 1 || n == last || (n - self.num).abs() <= Self::AROUND || lonely_gap {
            return Some(PageLink::Number(n));
        }
        if n == self.num - Self::AROUND - 1 || n == self.num + Self::AROUND + 1 {
            return Some(PageLink::Ellipsis);
        }
        None
    }
}

// ---------------------------------------------------------------- JTE semantics

/// HTML boolean attributes as JTE 3.2 knows them: printed bare when true.
const BOOLEAN_ATTRIBUTES: [&str; 27] = [
    "allowfullscreen",
    "allowpaymentrequest",
    "async",
    "autofocus",
    "autoplay",
    "checked",
    "controls",
    "default",
    "defer",
    "disabled",
    "formnovalidate",
    "hidden",
    "inert",
    "ismap",
    "itemscope",
    "loop",
    "multiple",
    "muted",
    "nomodule",
    "novalidate",
    "open",
    "playsinline",
    "readonly",
    "required",
    "reversed",
    "selected",
    "truespeed",
];

fn push_escaped_attribute(out: &mut String, value: &str) {
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
}

/// A value JTE decides a whole attribute by ("smart attributes"): `None` and `false` drop the
/// attribute, `true` prints a boolean attribute bare and any other as `name="true"`.
pub trait AttrValue {
    fn push_attribute(&self, name: &str, out: &mut String);
}

impl AttrValue for bool {
    fn push_attribute(&self, name: &str, out: &mut String) {
        if !*self {
            return;
        }
        out.push(' ');
        out.push_str(name);
        if !BOOLEAN_ATTRIBUTES.contains(&name) {
            out.push_str("=\"true\"");
        }
    }
}

impl<T: Display> AttrValue for Option<T> {
    fn push_attribute(&self, name: &str, out: &mut String) {
        let Some(value) = self else {
            return;
        };
        let _ = write!(out, " {name}=\"");
        push_escaped_attribute(out, &value.to_string());
        out.push('"');
    }
}

impl<T: AttrValue + ?Sized> AttrValue for &T {
    fn push_attribute(&self, name: &str, out: &mut String) {
        (**self).push_attribute(name, out);
    }
}

fn starts_with_javascript(value: &str) -> bool {
    let lowered = value
        .trim_start_matches(is_java_whitespace)
        .chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c));
    "javascript:".chars().eq(lowered.take("javascript:".len()))
}

/// Java's `URLEncoder.encode(value, UTF_8)`: form encoding, a space becomes `+`.
pub(crate) fn url_encode_form(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'*' | b'_' => out.push(char::from(byte)),
            b' ' => out.push('+'),
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

/// Where a value lands inside a JavaScript string literal; JTE escapes the two differently.
#[derive(Clone, Copy, PartialEq, Eq)]
enum JsContext {
    /// A `<script>` block: quotes get a backslash, and so do `/` and `-`, so that `</script>`
    /// and `<!--` cannot end or open anything.
    Block,
    /// An `on…` attribute: quotes become `\xNN`, which also survives the attribute's own quoting.
    Attribute,
}

fn js_escape(value: &str, context: JsContext) -> String {
    let mut out = String::new();
    for c in value.chars() {
        match (c, context) {
            ('\'', JsContext::Attribute) => out.push_str("\\x27"),
            ('"', JsContext::Attribute) => out.push_str("\\x22"),
            ('`', JsContext::Attribute) => out.push_str("\\x60"),
            ('$', JsContext::Attribute) => out.push_str("\\x24"),
            ('\'' | '"' | '`' | '$' | '/' | '-', JsContext::Block) | ('\\', _) => out.extend(['\\', c]),
            ('\n', _) => out.push_str("\\n"),
            ('\t', _) => out.push_str("\\t"),
            ('\r', _) => out.push_str("\\r"),
            ('\u{c}', _) => out.push_str("\\f"),
            ('\u{8}', _) => out.push_str("\\b"),
            _ => out.push(c),
        }
    }
    out
}

/// Filters for what JTE did by context and askama's HTML escaper does not. A module that derives
/// templates needs `use crate::web::page::filters;` in scope.
pub mod filters {
    use std::fmt::Display;

    use askama::filters::Safe;

    use super::AttrValue;

    /// A whole attribute, leading space included, from a nullable or boolean value:
    /// `<a{{ selector|attr("hx-include") }}>`, `<details{{ is_open|attr("open") }}>`.
    #[askama::filter_fn]
    pub fn attr(value: impl AttrValue, _env: &dyn askama::Values, name: &str) -> askama::Result<Safe<String>> {
        let mut out = String::new();
        value.push_attribute(name, &mut out);
        Ok(Safe(out))
    }

    /// For a value in `<a href>`: empty when it starts with `javascript:`.
    #[askama::filter_fn]
    pub fn href(value: impl Display, _env: &dyn askama::Values) -> askama::Result<String> {
        let value = value.to_string();
        if super::starts_with_javascript(&value) {
            return Ok(String::new());
        }
        Ok(value)
    }

    /// For a value inside a JavaScript string literal in a `<script>` block.
    #[askama::filter_fn]
    pub fn js(value: impl Display, _env: &dyn askama::Values) -> askama::Result<Safe<String>> {
        Ok(Safe(super::js_escape(&value.to_string(), super::JsContext::Block)))
    }

    /// For a value inside a JavaScript string literal in an `on…` attribute.
    #[askama::filter_fn]
    pub fn js_attr(value: impl Display, _env: &dyn askama::Values) -> askama::Result<Safe<String>> {
        Ok(Safe(super::js_escape(&value.to_string(), super::JsContext::Attribute)))
    }

    /// Java's `URLEncoder.encode(value, UTF_8)`.
    #[askama::filter_fn]
    pub fn url_encode(value: impl Display, _env: &dyn askama::Values) -> askama::Result<String> {
        Ok(super::url_encode_form(&value.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn colours(bg: &str, fg: &str) -> ThemeBranding {
        ThemeBranding {
            header_bg: HexColor::new(bg).unwrap(),
            header_fg: HexColor::new(fg).unwrap(),
            has_icon: false,
        }
    }

    fn named(name: &str) -> Branding {
        Branding {
            app_name: name.to_owned(),
            title_prefix: name.to_owned(),
            version: 1,
            ..Branding::default()
        }
    }

    /// Acme has an icon for the light theme only.
    fn acme() -> Branding {
        let light = ThemeBranding {
            has_icon: true,
            ..Branding::default().light
        };
        Branding {
            light,
            version: 42,
            ..named("Acme")
        }
    }

    fn chrome(branding: Branding, env_prefix: &str) -> PageChrome {
        PageChrome {
            branding,
            env_prefix: env_prefix.to_owned(),
            ..PageChrome::default()
        }
    }

    fn alice() -> CurrentUser {
        CurrentUser {
            id: 42,
            login: "alice".to_owned(),
            email: EmailStatus::None,
            timezone: "Europe/Berlin".to_owned(),
            locale: "pl-PL".to_owned(),
        }
    }

    fn email(original: &str) -> Email {
        Email {
            canonical: original.to_lowercase(),
            original: original.to_owned(),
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

    // ------------------------------------------------------------ templates under test

    /// A page that hands the layout everything the request carries, as the profile pages do.
    #[derive(Template)]
    #[template(
        ext = "html",
        source = r#"{% import "layout.html" as layout %}
{% call layout::layout(title = title, csrf_token = page.csrf_token, current_user = page.current_user.as_ref(),
    current_theme = page.current_theme, org_name = page.org_name.as_deref()) %}<main>body {{ title }}</main>{% endcall %}"#
    )]
    struct FullLayout {
        page: Page,
        title: &'static str,
    }

    /// A page that names only its title, as `home.jte` does.
    #[derive(Template)]
    #[template(
        ext = "html",
        source = r#"{% import "layout.html" as layout %}{% call layout::layout(title = "") %}<main>body</main>{% endcall %}"#
    )]
    struct BareLayout {
        page: Page,
    }

    #[derive(Template)]
    #[template(
        ext = "html",
        source = r#"{% import "authLayout.html" as auth_layout %}{% call auth_layout::auth_layout(title = "Denied") %}<p>body</p>{% endcall %}"#
    )]
    struct BareAuthLayout {
        page: Page,
    }

    #[derive(Template)]
    #[template(
        ext = "html",
        source = r#"{% import "partials/admin-nav.html" as admin_nav %}
{{ admin_nav::admin_nav(active = active, apps = Some(nav.apps), current_app_id = current_app_id, user_count = nav.user_count,
    group_count = nav.group_count, attribute_count = nav.attribute_count, delegation_count = nav.delegation_count) }}"#
    )]
    struct AdminNavView {
        active: &'static str,
        nav: AdminNav,
        current_app_id: i64,
    }

    #[derive(Template)]
    #[template(
        ext = "html",
        source = r#"{% import "partials/admin-nav.html" as admin_nav %}{{ admin_nav::admin_nav(active = "users") }}"#
    )]
    struct AdminNavDefaults;

    struct Grant {
        external_id: &'static str,
        client_name: &'static str,
        owner_login: &'static str,
        scopes: Vec<&'static str>,
        approved_at: &'static str,
        last_used_at: Option<&'static str>,
        expires_at: &'static str,
        request_ip: &'static str,
        request_user_agent: &'static str,
        state_label: &'static str,
    }

    impl Grant {
        fn active(&self) -> bool {
            self.state_label == "Active"
        }

        fn state_label(&self) -> &str {
            self.state_label
        }
    }

    #[derive(Template)]
    #[template(
        ext = "html",
        source = r#"{% import "partials/api-grant-table.html" as api_grant_table %}
{{ api_grant_table::api_grant_table(grants = grants, csrf_token = "tok", base = "/admin/api-access", show_owner = show_owner) }}"#
    )]
    struct GrantTable {
        grants: Vec<Grant>,
        show_owner: bool,
    }

    struct Scope(&'static str);

    impl Scope {
        fn value(&self) -> &str {
            self.0
        }
    }

    struct ScopeUse {
        value: &'static str,
        used: bool,
    }

    struct Call {
        at: &'static str,
        method: &'static str,
        path_template: &'static str,
        scope: Scope,
        status: u16,
        ip: &'static str,
    }

    struct Usage {
        calls: Vec<Call>,
        scopes: Vec<ScopeUse>,
    }

    #[derive(Template)]
    #[template(path = "partials/api-grant-usage.html")]
    struct GrantUsage {
        usage: Usage,
    }

    #[derive(Template)]
    #[template(
        ext = "html",
        source = r#"{% import "partials/brand-head.html" as brand_head %}{% import "partials/brand-mark.html" as brand_mark %}
{{ brand_head::brand_head(chrome = chrome) }}{{ brand_mark::brand_mark(chrome = chrome) }}{{ brand_mark::brand_mark(chrome = chrome, modifier = "wordmark-lg") }}"#
    )]
    struct Brand {
        chrome: PageChrome,
    }

    #[derive(Template)]
    #[template(
        ext = "html",
        source = r#"{% import "partials/header-account.html" as header_account %}
{{ header_account::header_account(current_user = user, current_theme = theme, csrf_token = "tok") }}"#
    )]
    struct HeaderAccount {
        user: CurrentUser,
        theme: &'static str,
    }

    #[derive(Template)]
    #[template(
        ext = "html",
        source = r#"{% import "partials/help-tip.html" as help_tip %}{% import "partials/icon.html" as icon %}
{% import "partials/delegation-nav-count.html" as delegation_nav_count %}{% import "partials/key-kind-icon.html" as key_kind_icon %}
{{ help_tip::help_tip(id = "tip-slug", label = label, text = "Lower-case <letters>") }}
{{ icon::icon(name = "users") }}{{ icon::icon(name = icon_name, size = 14) }}{{ icon::icon(name = "no-such-icon") }}
{{ delegation_nav_count::delegation_nav_count(count = 4) }}
{{ key_kind_icon::key_kind_icon(kind = passkey, css_class = "kind-a") }}{{ key_kind_icon::key_kind_icon(kind = security_key, css_class = "kind-b") }}"#
    )]
    struct SmallPartials {
        label: &'static str,
        icon_name: &'static str,
        passkey: Kind,
        security_key: Kind,
    }

    struct Kind {
        passkey: bool,
    }

    impl Kind {
        fn is_passkey(&self) -> bool {
            self.passkey
        }
    }

    #[derive(Template)]
    #[template(
        ext = "html",
        source = r#"{% import "partials/profile-nav.html" as profile_nav %}
{{ profile_nav::profile_nav(active = active, shared_accounts_link = shared_accounts_link) }}|{{ profile_nav::profile_nav(active = "profile") }}"#
    )]
    struct ProfileNav {
        active: &'static str,
        shared_accounts_link: bool,
    }

    #[derive(Template)]
    #[template(
        ext = "html",
        source = r##"{% import "partials/table/data-table.html" as data_table %}{% import "partials/table/th-sort.html" as th_sort %}
{% let head %}{{ th_sort::th_sort(sort = sort, key = "sentAt", label = "Sent", url = "/profile/mail-log", region_id = "mail-log-region", form_selector = Some("#mail-log-form")) }}{{ th_sort::th_sort(sort = sort, key = "subject", label = "Subject", url = "/profile/mail-log", region_id = "mail-log-region") }}{% endlet %}
{% let body %}{% for row in rows %}<tr><td>{{ row }}</td></tr>{% endfor %}{% endlet %}
{{ data_table::data_table(head = head, body = body, sort = Some(sort), paging = Some(paging), region_id = Some("mail-log-region"),
    url = Some("/profile/mail-log"), form_selector = Some("#mail-log-form"), table_class = "table-mail-log", push_url = false, href_query = "tab=x&") }}
{% let head %}<th>Plain</th>{% endlet %}
{{ data_table::data_table(head = head, body = body) }}"##
    )]
    struct MailLog {
        sort: Sort,
        paging: TablePage,
        rows: Vec<&'static str>,
    }

    #[derive(Template)]
    #[template(
        ext = "html",
        source = r#"{% import "partials/table/footer.html" as footer %}{{ footer::footer(sort = sort, paging = paging, url = "/admin/users", region_id = "users-region") }}"#
    )]
    struct Footer {
        sort: Sort,
        paging: TablePage,
    }

    #[derive(Template)]
    #[template(
        ext = "html",
        source = r#"<p title="{{ value }}">{{ value }}</p><a href="{{ value|href }}">x</a><a{{ maybe|attr("data-x") }}{{ flag|attr("open") }}{{ flag|attr("data-on") }}>y</a>
<button onclick="go('{{ value|js_attr }}')">z</button><script>var v = '{{ value|js }}';</script><a href="/login?next={{ value|url_encode }}">n</a>"#
    )]
    struct Escaping {
        value: &'static str,
        maybe: Option<&'static str>,
        flag: bool,
    }

    fn footer_pages(num: i32, total: i64) -> Vec<String> {
        let paging = TablePage::new(num, 10, total);
        paging
            .links()
            .iter()
            .map(|link| link.number().map_or("…".to_owned(), |n| n.to_string()))
            .collect()
    }

    // ------------------------------------------------------------ layout

    #[test]
    fn should_render_layout_for_signed_in_admin() {
        // given
        let page = Page {
            csrf_token: "tok".to_owned(),
            current_user: Some(alice()),
            current_theme: "dark".to_owned(),
            org_name: Some("acme".to_owned()),
            ..Page::default()
        };

        // when
        let html = FullLayout { page, title: "Users" }.render().unwrap();

        // then
        assert_has(
            &html,
            &[
                "<!doctype html>",
                "<title>Sovrain · Users</title>",
                r#"<body hx-headers:inherited="{&#34;X-CSRF-Token&#34;:&#34;tok&#34;}">"#,
                r#"<div class="org-bar">"#,
                r#"<span class="org-bar-name">acme</span>"#,
                r#"<span class="badge">admin</span>"#,
                r#"<summary class="account-menu-trigger" aria-label="Account menu for alice">"#,
                r#"data-theme-set="dark" aria-pressed="true""#,
                r#"<input type="hidden" name="csrf" value="tok" />"#,
                "<main>body Users</main>",
                "<span>Sovrain · self-hosted identity</span>",
                r#"<dialog class="modal" id="confirm-modal">"#,
                r#"<link rel="icon" href="/favicon-dark.svg" media="(prefers-color-scheme: dark)" />"#,
            ],
        );
        assert_lacks(&html, &[r#"href="/register""#, "--brand-header-bg"]);
    }

    #[test]
    fn should_render_layout_for_anonymous_visitor() {
        // given
        let page = Page::default();

        // when
        let html = FullLayout { page, title: "" }.render().unwrap();

        // then
        assert_has(
            &html,
            &[
                "<title>Sovrain</title>",
                "<body>",
                r#"<a class="btn btn-ghost btn-sm" href="/login">Sign in</a>"#,
                r#"<a class="btn btn-primary btn-sm" href="/register">Get started</a>"#,
                r#"<a class="wordmark " href="/">"#,
            ],
        );
        assert_lacks(&html, &["hx-headers", "org-bar", "account-menu-trigger", "plausible"]);
    }

    #[test]
    fn should_load_analytics_through_the_proxy_when_the_chrome_carries_it() {
        // given
        let mut page = Page::default();
        page.chrome.analytics_url = Some("https://www.sovrain.app/p".to_owned());

        // when
        let html = FullLayout { page, title: "" }.render().unwrap();

        // then
        assert_has(
            &html,
            &[
                r#"<script async src="https://www.sovrain.app/p/s.js"></script>"#,
                r#"plausible.init({ endpoint: "https://www.sovrain.app/p/e" })"#,
            ],
        );
    }

    #[test]
    fn should_name_the_organization_without_the_admin_badge_when_nobody_is_signed_in() {
        // given the page after a backup import, which signs everyone out
        let page = Page {
            org_name: Some("acme".to_owned()),
            ..Page::default()
        };

        // when
        let html = FullLayout {
            page,
            title: "Backup imported",
        }
        .render()
        .unwrap();

        // then
        assert_has(
            &html,
            &[
                r#"<span class="org-bar-name">acme</span>"#,
                r#"href="/login">Sign in</a>"#,
            ],
        );
        assert_lacks(&html, &[r#"<span class="badge">admin</span>"#]);
    }

    #[test]
    fn should_show_plain_header_when_org_name_is_empty() {
        // given
        let page = Page {
            org_name: Some(String::new()),
            ..Page::default()
        };

        // when
        let html = FullLayout { page, title: "Users" }.render().unwrap();

        // then
        assert_lacks(&html, &["org-bar"]);
    }

    #[test]
    fn should_render_only_what_the_page_hands_to_the_layout() {
        // given a signed-in request, on a page that passes the layout nothing but its title
        let page = Page {
            csrf_token: "tok".to_owned(),
            current_user: Some(alice()),
            ..Page::default()
        };

        // when
        let html = BareLayout { page }.render().unwrap();

        // then
        assert_has(&html, &["<body>", r#"href="/login">Sign in</a>"#, "<main>body</main>"]);
        assert_lacks(&html, &["hx-headers", "account-menu-trigger"]);
    }

    #[test]
    fn should_brand_the_layout() {
        // given
        let page = Page {
            chrome: chrome(acme(), "[QA]"),
            ..Page::default()
        };

        // when
        let html = FullLayout { page, title: "Users" }.render().unwrap();

        // then
        assert_has(
            &html,
            &[
                "<title>[QA] Acme · Users</title>",
                r#"[data-bs-theme="dark"]"#,
                ":root:not([data-bs-theme])",
                "--brand-header-bg: #ffffff",
                "--brand-header-bg: #0a0a0a",
                r#"src="/branding/icon/light?v=42""#,
                r#"<span class="wordmark-initials brand-only-dark">AC</span>"#,
                r#"rel="icon" href="/branding/icon/light?v=42""#,
                r#"rel="icon" href="/favicon-dark.svg" media="(prefers-color-scheme: dark)""#,
                "Acme · powered by Sovrain",
            ],
        );
        assert_lacks(&html, &[r#"src="/sovrain-"#]);
    }

    #[test]
    fn should_render_auth_layout_with_quote_and_brand() {
        // given
        let page = Page {
            csrf_token: "tok".to_owned(),
            chrome: chrome(acme(), ""),
            quote: Quote::pick(8),
            ..Page::default()
        };

        // when
        let html = ErrorPage {
            status: None,
            message: None,
            page,
        }
        .render()
        .unwrap();

        // then
        assert_has(
            &html,
            &[
                "<title>Acme · Something went wrong</title>",
                r#"<body hx-headers:inherited="{&#34;X-CSRF-Token&#34;:&#34;tok&#34;}">"#,
                r#"<a class="wordmark wordmark-lg" href="/">"#,
                "<span>Acme</span>",
                "<p>&ldquo;Sessions expire. Trust shouldn&#39;t.&rdquo;</p>",
                r#"<span class="auth-split-quote-cite">&mdash; tenets.md</span>"#,
                r#"<script src="/webjars/idp-theme/2.0.0/bg-mix.js"></script>"#,
            ],
        );
    }

    #[test]
    fn should_leave_hx_headers_out_of_auth_layout_without_token() {
        // given a request with a token, on a page that does not hand it to the layout
        let page = Page {
            csrf_token: "tok".to_owned(),
            ..Page::default()
        };

        // when
        let html = BareAuthLayout { page }.render().unwrap();

        // then
        assert_has(&html, &["<title>Sovrain · Denied</title>", "<body>", "<p>body</p>"]);
        assert_lacks(&html, &["hx-headers"]);
    }

    #[test]
    fn should_drop_an_empty_title_prefix() {
        // given
        let branding = Branding {
            title_prefix: String::new(),
            ..acme()
        };
        let page = Page {
            chrome: chrome(branding, ""),
            ..Page::default()
        };

        // when
        let html = ErrorPage {
            status: None,
            message: None,
            page,
        }
        .render()
        .unwrap();

        // then
        assert_has(&html, &["<title>Something went wrong</title>"]);
    }

    // ------------------------------------------------------------ error pages

    #[test]
    fn should_render_error_page_per_status() {
        // given
        let render = |status| {
            ErrorPage {
                status,
                message: None,
                page: Page::default(),
            }
            .render()
            .unwrap()
        };

        // when
        let (not_found, forbidden, too_many, other) = (
            render(Some(404)),
            render(Some(403)),
            render(Some(429)),
            render(Some(500)),
        );

        // then
        assert_has(
            &not_found,
            &[
                r#"<h1 class="login-title">Page not found</h1>"#,
                r#"<p class="login-subtitle">The address may be mistyped, or the page no longer exists.</p>"#,
                r#"<a class="btn btn-primary w-100" href="javascript:history.back()">Go back</a>"#,
                r#"<a href="/login">Back to sign in</a>"#,
            ],
        );
        assert_has(
            &forbidden,
            &["Access denied", "The page may have expired. Reload it and try again."],
        );
        assert_has(&too_many, &["Too many attempts", "Wait a few minutes and try again."]);
        assert_has(
            &other,
            &[
                "<title>Sovrain · Something went wrong</title>",
                "Try again in a moment.",
            ],
        );
    }

    #[test]
    fn should_show_custom_message_and_home_link_on_error_page() {
        // given
        let page = Page {
            current_user: Some(alice()),
            ..Page::default()
        };
        let blank = ErrorPage {
            status: Some(404),
            message: Some("  ".to_owned()),
            page: Page::default(),
        };

        // when
        let html = ErrorPage {
            status: Some(403),
            message: Some("Slow <down>".to_owned()),
            page,
        }
        .render()
        .unwrap();
        let blank_html = blank.render().unwrap();

        // then
        assert_has(
            &html,
            &[
                r#"<p class="login-subtitle">Slow &#60;down&#62;</p>"#,
                r#"<a href="/home">Go to home</a>"#,
            ],
        );
        assert_lacks(&html, &["The page may have expired", "Back to sign in"]);
        assert_has(&blank_html, &["The address may be mistyped"]);
    }

    #[test]
    fn should_render_error_alert() {
        // when
        let not_found = ErrorAlert { status: Some(404) }.render().unwrap();
        let other = ErrorAlert { status: None }.render().unwrap();

        // then
        assert_eq!(
            not_found.trim(),
            r#"<div class="alert alert-danger" role="alert">Page not found. The address may be mistyped, or the page no longer exists.</div>"#
        );
        assert_has(&other, &["Something went wrong. Try again in a moment."]);
    }

    #[test]
    fn should_match_the_statuses_with_their_own_text() {
        // when
        let (not_found, forbidden, too_many) = (
            ErrorPageText::of(Some(404)),
            ErrorPageText::of(Some(403)),
            ErrorPageText::of(Some(429)),
        );

        // then
        assert_eq!(not_found, ErrorPageText::NotFound);
        assert_eq!(forbidden, ErrorPageText::Forbidden);
        assert_eq!(too_many.title(), "Too many attempts");
    }

    #[test]
    fn should_fall_back_to_other_for_any_other_or_missing_status() {
        // when
        let (server_error, missing, zero) = (
            ErrorPageText::of(Some(500)),
            ErrorPageText::of(None),
            ErrorPageText::of(Some(0)),
        );

        // then
        assert_eq!([server_error, missing, zero], [ErrorPageText::Other; 3]);
    }

    // ------------------------------------------------------------ partials

    #[test]
    fn should_render_admin_nav_with_counts_and_applications() {
        // given
        let app = |id, name: &str, protocol: &str| NavApp {
            id,
            name: name.to_owned(),
            protocol: protocol.to_owned(),
        };
        let apps = vec![
            app(1, "Zoho <CRM>", "SAML"),
            app(2, "", "OIDC"),
            app(3, "éclair", "SCIM"),
        ];
        let nav = AdminNav {
            user_count: 12,
            group_count: 0,
            attribute_count: 3,
            delegation_count: 5,
            apps,
            owner: false,
        };

        // when
        let html = AdminNavView {
            active: "applications",
            nav,
            current_app_id: 2,
        }
        .render()
        .unwrap();

        // then
        assert_has(
            &html,
            &[
                r#"<a class="admin-nav-link " href="/admin/users">"#,
                r#"<span class="admin-nav-count">12</span>"#,
                r#"<span class="admin-nav-count">0</span>"#,
                r#"<details class="admin-nav-group" open>"#,
                r#"<summary class="admin-nav-link is-open">"#,
                r#"<a class="admin-nav-app " href="/admin/applications/1">"#,
                r#"<span class="admin-nav-mark" aria-hidden="true">Z</span>"#,
                r#"<span class="admin-nav-label">Zoho &#60;CRM&#62;</span>"#,
                r#"<a class="admin-nav-app is-active" href="/admin/applications/2" aria-current="page">"#,
                r#"<span class="admin-nav-mark" aria-hidden="true">?</span>"#,
                r#"<span class="admin-nav-mark" aria-hidden="true">É</span>"#,
                r#"<span class="admin-nav-proto">SCIM</span>"#,
                r#"<span class="admin-nav-count" id="dlg-nav-count""#,
                r#"hx-get="/admin/delegations?region=nav" hx-trigger="delegations-changed from:body" hx-swap="outerHTML">5</span>"#,
                r#"width="12" height="12""#,
            ],
        );
    }

    #[test]
    fn should_fold_applications_outside_their_section() {
        // given
        let nav = AdminNav {
            apps: Vec::new(),
            ..AdminNav::default()
        };

        // when
        let html = AdminNavView {
            active: "backup",
            nav,
            current_app_id: -1,
        }
        .render()
        .unwrap();
        let in_section = AdminNavView {
            active: "applications",
            nav: AdminNav::default(),
            current_app_id: -1,
        }
        .render()
        .unwrap();

        // then
        assert_has(
            &html,
            &[
                r#"<details class="admin-nav-group">"#,
                r#"<summary class="admin-nav-link ">"#,
                r#"<a class="admin-nav-link is-active" href="/admin/backup">"#,
            ],
        );
        assert_lacks(&html, &["admin-nav-count"]);
        assert_has(&in_section, &[r#"<summary class="admin-nav-link is-active">"#]);
    }

    #[test]
    fn should_render_admin_nav_defaults_as_a_plain_applications_link() {
        // when
        let html = AdminNavDefaults.render().unwrap();

        // then
        assert_has(
            &html,
            &[
                r#"<a class="admin-nav-link is-active" href="/admin/users">"#,
                r#"<a class="admin-nav-link " href="/admin/applications">"#,
            ],
        );
        assert_lacks(&html, &["<details", "admin-nav-count"]);
    }

    fn grants() -> Vec<Grant> {
        let grant = |external_id, last_used_at, state_label| Grant {
            external_id,
            client_name: "sovrain <cli>",
            owner_login: "alice",
            scopes: vec!["users:read", "groups:write"],
            approved_at: "2026-10-01T10:00:00Z",
            last_used_at,
            expires_at: "2026-11-01T10:00:00Z",
            request_ip: "10.0.0.1",
            request_user_agent: "curl/8",
            state_label,
        };
        vec![
            grant("g1", None, "Active"),
            grant("g2", Some("2026-09-02T10:00:00Z"), "Revoked"),
        ]
    }

    #[test]
    fn should_render_api_grant_table() {
        // when
        let html = GrantTable {
            grants: grants(),
            show_owner: false,
        }
        .render()
        .unwrap();
        let with_owner = GrantTable {
            grants: grants(),
            show_owner: true,
        }
        .render()
        .unwrap();

        // then
        assert_has(
            &html,
            &[
                r#"<tr class="">"#,
                "<td>sovrain &#60;cli&#62;</td>",
                r#"<code class="code-inline">groups:write</code>"#,
                r#"<time datetime="2026-10-01T10:00:00Z" data-time="date">2026-10-01T10:00:00Z</time>"#,
                "never",
                r#"hx-get="/admin/api-access/g1/usage""#,
                r##"hx-target="#usage-g1" hx-swap="innerHTML">Last 24 h</button>"##,
                r#"<form method="post" action="/admin/api-access/g1/revoke">"#,
                r#"<tr class="api-grants-usage"><td colspan="7" id="usage-g1"></td></tr>"#,
                r#"<tr class="api-grants-row-ended">"#,
                r#"<time datetime="2026-09-02T10:00:00Z" data-time="rel">2026-09-02T10:00:00Z</time>"#,
                r#"<span class="text-muted">Revoked</span>"#,
            ],
        );
        assert_lacks(&html, &["Owner", "/g2/revoke"]);
        assert_has(&with_owner, &["<th>Owner</th>", "<td>alice</td>", r#"colspan="8""#]);
    }

    #[test]
    fn should_render_api_grant_usage() {
        // given
        let call = Call {
            at: "2026-10-07T10:00:00Z",
            method: "GET",
            path_template: "/api/v1/users/{id}",
            scope: Scope("users:read"),
            status: 200,
            ip: "10.0.0.1",
        };
        let scopes = vec![
            ScopeUse {
                value: "users:read",
                used: true,
            },
            ScopeUse {
                value: "apps:read",
                used: false,
            },
        ];

        // when
        let html = GrantUsage {
            usage: Usage {
                calls: vec![call],
                scopes,
            },
        }
        .render()
        .unwrap();
        let idle = GrantUsage {
            usage: Usage {
                calls: Vec::new(),
                scopes: Vec::new(),
            },
        }
        .render()
        .unwrap();

        // then
        assert_has(
            &html,
            &[
                r#"<code class="code-inline scope-used">users:read</code>"#,
                r#"<code class="code-inline scope-unused">apps:read</code>"#,
                r#"<td><time datetime="2026-10-07T10:00:00Z" data-time="rel">2026-10-07T10:00:00Z</time></td>"#,
                "<td><code>GET /api/v1/users/{id}</code></td>",
                "<td>users:read</td>",
                "<td>200</td>",
            ],
        );
        assert_has(
            &idle,
            &[r#"<p class="small text-muted">No calls in the last 24 hours.</p>"#],
        );
        assert_lacks(&idle, &["<table"]);
    }

    #[test]
    fn should_use_the_app_icon_for_default_branding() {
        // when
        let html = Brand {
            chrome: PageChrome::default(),
        }
        .render()
        .unwrap();

        // then
        assert_has(
            &html,
            &[
                r#"<img class="wordmark-icon brand-only-dark" src="/sovrain-dark.svg""#,
                r#"<img class="wordmark-icon brand-only-light" src="/sovrain-light.svg""#,
                "<span>Sovrain</span>",
                r#"rel="icon" href="/favicon-light.svg" media="(prefers-color-scheme: light)""#,
                r#"<a class="wordmark " href="/">"#,
                r#"<a class="wordmark wordmark-lg" href="/">"#,
            ],
        );
        assert_lacks(&html, &["/branding/icon/", "--brand-header-bg", "<style>"]);
    }

    #[test]
    fn should_show_the_icon_for_one_theme_and_initials_for_the_other() {
        // given
        let branding = Branding {
            app_name: "Approval <Path> Pro".to_owned(),
            dark: ThemeBranding {
                has_icon: true,
                ..colours("#112233", "#aabbcc")
            },
            light: colours("#445566", "#ddeeff"),
            version: 7,
            ..Branding::default()
        };

        // when
        let html = Brand {
            chrome: chrome(branding, ""),
        }
        .render()
        .unwrap();

        // then
        assert_has(
            &html,
            &[
                r#":root, [data-bs-theme="light"] { --brand-header-bg: #445566; --brand-header-fg: #ddeeff; }"#,
                r#"[data-bs-theme="dark"] { --brand-header-bg: #112233; --brand-header-fg: #aabbcc; }"#,
                ":root:not([data-bs-theme]) { --brand-header-bg: #112233; --brand-header-fg: #aabbcc; }",
                r#"<link rel="icon" href="/branding/icon/dark?v=7" media="(prefers-color-scheme: dark)" />"#,
                r#"<link rel="icon" href="/favicon-light.svg" media="(prefers-color-scheme: light)" />"#,
                r#"<img class="wordmark-icon brand-only-dark" src="/branding/icon/dark?v=7" alt="" />"#,
                r#"<span class="wordmark-initials brand-only-light">A&#60;</span>"#,
                "<span>Approval &#60;Path&#62; Pro</span>",
            ],
        );
    }

    #[test]
    fn should_render_header_account_menu() {
        // given
        let odd = CurrentUser {
            login: "<b>\"o'&".to_owned(),
            ..alice()
        };

        // when
        let html = HeaderAccount {
            user: alice(),
            theme: "light",
        }
        .render()
        .unwrap();
        let odd_html = HeaderAccount {
            user: odd,
            theme: "bogus",
        }
        .render()
        .unwrap();

        // then
        assert_has(
            &html,
            &[
                r#"<span class="avatar" aria-hidden="true"><img src="/avatars/me" alt="" /></span>"#,
                r#"<span class="account-menu-email">alice</span>"#,
                r#"data-theme-set="light" aria-pressed="true""#,
                r#"data-theme-set="dark" aria-pressed="false""#,
                r#"data-theme-set="auto" aria-pressed="false""#,
                r#"<a class="account-menu-item" href="/profile">Profile &amp; settings</a>"#,
                r#"<input type="hidden" name="csrf" value="tok" />"#,
            ],
        );
        assert_has(
            &odd_html,
            &[
                r#"aria-label="Account menu for &#60;b&#62;&#34;o&#39;&#38;""#,
            ],
        );
        assert_lacks(&odd_html, &[r#"aria-pressed="true""#]);
    }

    #[test]
    fn should_render_small_partials() {
        // given
        let view = SmallPartials {
            label: "About \"slug\"",
            icon_name: "log-out",
            passkey: Kind { passkey: true },
            security_key: Kind { passkey: false },
        };

        // when
        let html = view.render().unwrap();

        // then
        assert_has(
            &html,
            &[
                r#"<button class="help-tip-btn" type="button" aria-label="About &#34;slug&#34;" aria-describedby="tip-slug">"#,
                r#"<span class="help-tip-bubble" role="tooltip" id="tip-slug">Lower-case &#60;letters&#62;</span>"#,
                r#"<svg class="icon" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true" focusable="false"><path d="M11 14V13"#,
                r#"<svg class="icon" width="14" height="14" viewBox="0 0 14 14" fill="none" aria-hidden="true" focusable="false"><path d="M9.33333 4.08333"#,
                r#"hx-swap="outerHTML">4</span>"#,
                r#"<svg class="kind-a" viewBox="0 0 32 32" aria-hidden="true" focusable="false">"#,
                r#"<circle cx="12" cy="9" r="6" fill="currentColor"/>"#,
                r#"<svg class="kind-b" viewBox="0 0 32 32" aria-hidden="true" focusable="false">"#,
                r#"<rect x="1" y="7" width="20" height="18" rx="3" fill="currentColor"/>"#,
            ],
        );
        // the help icon, two named icons, two key kinds; an unknown name draws nothing
        assert_eq!(html.matches("<svg").count(), 5);
    }

    #[test]
    fn should_mark_the_active_profile_section() {
        // when
        let html = ProfileNav {
            active: "security",
            shared_accounts_link: true,
        }
        .render()
        .unwrap();
        let hidden = ProfileNav {
            active: "security",
            shared_accounts_link: false,
        }
        .render()
        .unwrap();
        let own = ProfileNav {
            active: "delegations",
            shared_accounts_link: false,
        }
        .render()
        .unwrap();

        // then
        assert_has(
            &html,
            &[
                r#"<a class="profile-nav-link" href="/profile/security" aria-current="page">Security</a>"#,
                r#"<a class="profile-nav-link" href="/profile">Profile</a>"#,
                r#"<a class="profile-nav-link" href="/profile/delegations">Shared accounts</a>"#,
            ],
        );
        let (first, defaults) = hidden.split_once('|').unwrap();
        assert_lacks(first, &["Shared accounts"]);
        assert_has(
            defaults,
            &["Shared accounts", r#"href="/profile" aria-current="page">Profile</a>"#],
        );
        assert_has(
            &own,
            &[r#"href="/profile/delegations" aria-current="page">Shared accounts</a>"#],
        );
    }

    #[test]
    fn should_render_data_table_with_sortable_head_and_footer() {
        // given
        let view = MailLog {
            sort: Sort::new("sentAt", SortDir::Desc),
            paging: TablePage::new(2, 25, 101),
            rows: vec!["a", "<b>"],
        };

        // when
        let html = view.render().unwrap();

        // then
        assert_has(
            &html,
            &[
                r#"<table class="table table-compact table-mail-log">"#,
                r#"<th aria-sort="descending">"#,
                r#"<a class="th-sort th-sort-active""#,
                r#"href="/profile/mail-log?sort=sentAt&dir=asc&page=1""#,
                r##"hx-target="#mail-log-region""##,
                r##"hx-include="#mail-log-form""##,
                r#"<span class="th-sort-arrow">↓</span>"#,
                "<th>\n",
                r#"<a class="th-sort ""#,
                r#"href="/profile/mail-log?sort=subject&dir=asc&page=1""#,
                r#"<span class="th-sort-arrow">↕</span>"#,
                "<tr><td>a</td></tr><tr><td>&#60;b&#62;</td></tr>",
                "Showing 26&ndash;50 of 101",
                r#"href="/profile/mail-log?tab=x&#38;sort=sentAt&#38;dir=desc&page=1""#,
                r#"hx-get="/profile/mail-log?sort=sentAt&#38;dir=desc&page=3""#,
                r#"hx-push-url="false""#,
                r#"aria-label="Previous">&lsaquo;</a>"#,
                r#"aria-current="page">2</a>"#,
                r#"<table class="table table-compact ">"#,
                "<tr><th>Plain</th></tr>",
            ],
        );
        // the second table names no sort, page, url and region, so it gets no footer
        assert_eq!(html.matches("table-footer-count").count(), 1);
    }

    #[test]
    fn should_render_footer_defaults_and_empty_count() {
        // given
        let sort = Sort::new("name", SortDir::Asc);

        // when
        let empty = Footer {
            sort: sort.clone(),
            paging: TablePage::new(1, 25, 0),
        }
        .render()
        .unwrap();
        let first = Footer {
            sort,
            paging: TablePage::new(1, 10, 95),
        }
        .render()
        .unwrap();

        // then
        assert_has(&empty, &["No results"]);
        assert_lacks(&empty, &["<nav", "Showing"]);
        assert_has(
            &first,
            &[
                "Showing 1&ndash;10 of 95",
                r#"href="/admin/users?sort=name&#38;dir=asc&page=2""#,
                r##"hx-target="#users-region" hx-swap="outerHTML""##,
                r#"hx-push-url="true""#,
                r#"aria-label="Next">&rsaquo;</a>"#,
                r#"<li><span class="page-link" aria-hidden="true">&hellip;</span></li>"#,
            ],
        );
        assert_lacks(&first, &["hx-include", r#"aria-label="Previous""#]);
    }

    #[test]
    fn should_window_the_pagination_links() {
        // then
        assert_eq!(footer_pages(1, 0), ["1"]);
        assert_eq!(footer_pages(1, 26), ["1", "2", "3"]);
        assert_eq!(footer_pages(1, 200), ["1", "2", "3", "…", "20"]);
        // a gap of one page shows the page instead of an ellipsis
        assert_eq!(footer_pages(4, 200), ["1", "2", "3", "4", "5", "6", "…", "20"]);
        assert_eq!(footer_pages(5, 200), ["1", "2", "3", "4", "5", "6", "7", "…", "20"]);
        assert_eq!(footer_pages(6, 200), ["1", "…", "4", "5", "6", "7", "8", "…", "20"]);
        assert_eq!(
            footer_pages(16, 200),
            ["1", "…", "14", "15", "16", "17", "18", "19", "20"]
        );
        assert_eq!(footer_pages(20, 200), ["1", "…", "18", "19", "20"]);
        assert_eq!(footer_pages(4, 70), ["1", "2", "3", "4", "5", "6", "7"]);
    }

    // ------------------------------------------------------------ escaping

    #[test]
    fn should_escape_text_and_attribute_values() {
        // given
        let view = Escaping {
            value: "<a href=\"x\" o='1'>&amp;",
            maybe: None,
            flag: false,
        };

        // when
        let html = view.render().unwrap();

        // then: other entity spellings than JTE's (&lt; &#34;), the same parsed DOM
        assert_has(
            &html,
            &[
                r#"<p title="&#60;a href=&#34;x&#34; o=&#39;1&#39;&#62;&#38;amp;">&#60;a href=&#34;x&#34; o=&#39;1&#39;&#62;&#38;amp;</p>"#,
                "<a>y</a>",
                "next=%3Ca+href%3D%22x%22+o%3D%271%27%3E%26amp%3B",
            ],
        );
    }

    #[test]
    fn should_escape_values_in_script_and_event_handlers_as_jte() {
        // given
        let view = Escaping {
            value: "<a o='1' \"q\">&amp; </script> ` $ / - \\ \n\ttab é",
            maybe: None,
            flag: false,
        };

        // when
        let html = view.render().unwrap();

        // then
        assert_has(
            &html,
            &[
                r#"<script>var v = '<a o=\'1\' \"q\">&amp; <\/script> \` \$ \/ \- \\ \n\ttab é';</script>"#,
                r#"onclick="go('<a o=\x271\x27 \x22q\x22>&amp; </script> \x60 \x24 / - \\ \n\ttab é')""#,
            ],
        );
    }

    #[test]
    fn should_omit_null_and_false_attributes() {
        // given
        let set = Escaping {
            value: "",
            maybe: Some("a\"<b>&'"),
            flag: true,
        };
        let unset = Escaping {
            value: "",
            maybe: None,
            flag: false,
        };

        // when
        let (set, unset) = (set.render().unwrap(), unset.render().unwrap());

        // then: a boolean attribute is bare, any other says "true"
        assert_has(
            &set,
            &[r#"<a data-x="a&#34;&lt;b>&amp;&#39;" open data-on="true">y</a>"#],
        );
        assert_has(&unset, &["<a>y</a>"]);
    }

    #[test]
    fn should_empty_a_javascript_link() {
        // given
        let render = |value| {
            Escaping {
                value,
                maybe: None,
                flag: false,
            }
            .render()
            .unwrap()
        };

        // when
        let (plain, upper, kelvin, path) = (
            render("javascript:alert(1)"),
            render(" \tJavaScript:x"),
            render("javascript:"),
            render("/java script:"),
        );

        // then
        assert_has(&plain, &[r#"<a href="">x</a>"#]);
        assert_has(&upper, &[r#"<a href="">x</a>"#]);
        assert_has(&kelvin, &[r#"<a href="">x</a>"#]);
        assert_has(&path, &[r#"<a href="/java script:">x</a>"#]);
    }

    #[test]
    fn should_encode_like_java_url_encoder() {
        // when
        let encoded = url_encode_form("/admin/users?q=a b&x=é/+~*'\"<>-_.!()");

        // then
        assert_eq!(
            encoded,
            "%2Fadmin%2Fusers%3Fq%3Da+b%26x%3D%C3%A9%2F%2B%7E*%27%22%3C%3E-_.%21%28%29"
        );
    }

    #[test]
    fn should_build_hx_headers_only_with_a_token() {
        // given
        let page = Page {
            csrf_token: "tok".to_owned(),
            ..Page::default()
        };

        // then
        assert_eq!(page.hx_headers().as_deref(), Some(r#"{"X-CSRF-Token":"tok"}"#));
        assert_eq!(Page::default().hx_headers(), None);
    }

    // ------------------------------------------------------------ avatar

    #[test]
    fn should_print_half_a_surrogate_pair_as_java_does() {
        // Java cuts by UTF-16 unit and its UTF-8 writer replaces the lone surrogate
        assert_eq!(utf16_prefix("😀x", 2), "😀");
        assert_eq!(utf16_prefix("a😀", 2), "a?");
    }

    #[test]
    fn should_pick_the_palette_entry_java_picks() {
        // given: login, String.hashCode(), AccountAvatar.paletteHex() as Java 26 computes them
        let vectors = [
            ("", 0, "059669"),
            ("alice", 92903040, "059669"),
            ("bob", 97717, "0f766e"),
            ("carol", 94431409, "b45309"),
            ("dave", 3076076, "7c3aed"),
            ("zoho-crm", 684538765, "0f766e"),
            ("Ünïcödé", 1055431381, "0f766e"),
            ("😀emoji", -1233692477, "be123c"),
            ("a-very-long-login-name@example.com", -860230414, "1d4ed8"),
            ("<b>\"o'&", 279681924, "7c3aed"),
        ];

        for (login, hash, hex) in vectors {
            // when
            let (actual_hash, actual_hex) = (java_hash(login), account_avatar::palette_hex(login));

            // then
            assert_eq!((actual_hash, actual_hex), (hash, hex), "login `{login}`");
        }
    }

    // ------------------------------------------------------------ title, chrome, branding

    #[test]
    fn should_put_the_prefix_before_the_page() {
        assert_eq!(compose_title("", "Acme", "Users"), "Acme · Users");
    }

    #[test]
    fn should_lead_with_the_environment_prefix() {
        assert_eq!(compose_title("[QA]", "Acme", "Users"), "[QA] Acme · Users");
    }

    #[test]
    fn should_drop_empty_parts() {
        assert_eq!(compose_title("", "", "Users"), "Users");
        assert_eq!(compose_title("", "Sovrain", ""), "Sovrain");
        assert_eq!(compose_title("[QA]", "", "Users"), "[QA] Users");
        assert_eq!(compose_title("[QA]", "", ""), "[QA]");
        assert_eq!(compose_title(" ", "\t", "Users"), "Users");
    }

    #[test]
    fn should_tell_blank_as_java_does() {
        assert!(is_blank(""));
        assert!(is_blank(" \t\n\u{1c}\u{2003}\u{3000}"));
        // no-break spaces are not white space to Java
        assert!(!is_blank("\u{a0}"));
        assert!(!is_blank("\u{202f}"));
        assert!(!is_blank(" x "));
    }

    #[test]
    fn should_render_default_chrome() {
        // given
        let chrome = PageChrome::default();

        // then
        assert_eq!(chrome.title("Create account"), "Sovrain · Create account");
        assert_eq!(chrome.footer(), "Sovrain · self-hosted identity");
        assert!(chrome.shows_app_icon());
        assert!(!chrome.is_custom());
        assert_eq!(chrome.favicon_url(&Theme::Light), "/favicon-light.svg");
    }

    #[test]
    fn should_render_custom_chrome() {
        // given
        let chrome = chrome(acme(), "[QA]");

        // then
        assert_eq!(chrome.title("Users"), "[QA] Acme · Users");
        assert_eq!(chrome.icon_url(&Theme::Light), "/branding/icon/light?v=42");
        assert_eq!(chrome.footer(), "Acme · powered by Sovrain");
        assert!(!chrome.shows_app_icon());
        assert!(chrome.is_custom());
    }

    #[test]
    fn should_fall_back_to_the_app_icon_for_a_theme_without_an_org_icon() {
        // given
        let chrome = chrome(acme(), "");

        // when
        let (light, dark) = (chrome.favicon_url(&Theme::Light), chrome.favicon_url(&Theme::Dark));

        // then
        assert_eq!(light, "/branding/icon/light?v=42");
        assert_eq!(dark, "/favicon-dark.svg");
        assert_eq!(Theme::Dark.app_icon_url(), "/sovrain-dark.svg");
    }

    #[test]
    fn should_take_initials_from_the_first_two_words() {
        assert_eq!(named("Approval Path Pro").initials(), "AP");
        assert_eq!(named("acme").initials(), "AC");
        assert_eq!(named("X").initials(), "X");
        assert_eq!(named("  two\t words ").initials(), "TW");
        assert_eq!(named("").initials(), "");
    }

    #[test]
    fn should_keep_an_emoji_whole_in_the_initials() {
        assert_eq!(named("🚀 Rocket").initials(), "🚀R");
        assert_eq!(named("🚀🌙").initials(), "🚀🌙");
    }

    #[test]
    fn should_know_the_default_branding() {
        assert!(Branding::default().is_default());
        assert!(!named("Acme").is_default());
        assert_eq!(Branding::default().app_name, "Sovrain");
        assert_eq!(Branding::default().theme(&Theme::Dark).header_bg.value(), "#0a0a0a");
    }

    #[test]
    fn should_resolve_themes_by_slug() {
        assert_eq!(Theme::from_slug("dark"), Some(Theme::Dark));
        assert_eq!(Theme::from_slug("LIGHT"), None);
        assert_eq!(Theme::Light.slug(), "light");
    }

    #[test]
    fn should_admit_only_lower_case_hex_colours() {
        assert_eq!(HexColor::new("#0a0b0c").unwrap().value(), "#0a0b0c");
        assert_eq!(HexColor::parse("  #AABBCC ").unwrap().value(), "#aabbcc");
        assert_eq!(
            HexColor::new("#AABBCC").unwrap_err(),
            "Colour must be #rrggbb, got '#AABBCC'"
        );
        assert!(HexColor::new("red").is_err());
        assert!(HexColor::new("#12345").is_err());
        assert!(HexColor::new("#1234567").is_err());
        assert!(HexColor::new("#12345;").is_err());
    }

    #[test]
    fn should_pick_quotes_within_the_list() {
        assert_eq!(Quote::pick(0).author, "README.md");
        assert_eq!(Quote::pick(QUOTES.len() + 8), QUOTES[8]);
        assert!(QUOTES.contains(&Quote::any()));
    }

    // ------------------------------------------------------------ current user

    #[test]
    fn should_tell_email_states_apart() {
        // given
        let none = CurrentUser {
            email: EmailStatus::None,
            ..alice()
        };
        let pending = CurrentUser {
            email: EmailStatus::Unverified(email("Bob@Example.com")),
            ..alice()
        };
        let verified = CurrentUser {
            email: EmailStatus::Verified(email("alice@example.com")),
            ..alice()
        };

        // then
        assert_eq!(none.email.address(), None);
        assert!(!none.has_verified_email());
        assert_eq!(pending.email.address(), Some(&email("Bob@Example.com")));
        assert_eq!(pending.email.address().unwrap().canonical, "bob@example.com");
        assert!(!pending.has_verified_email());
        assert_eq!(verified.email.address(), Some(&email("alice@example.com")));
        assert!(verified.has_verified_email());
    }

    // ------------------------------------------------------------ sort and paging

    #[test]
    #[should_panic(expected = "sort key required, got '  '")]
    fn should_reject_blank_sort_key() {
        Sort::new("  ", SortDir::Asc);
    }

    #[test]
    fn should_report_is_active_when_key_matches() {
        // given
        let sort = Sort::new("sentAt", SortDir::Desc);

        // then
        assert!(sort.is_active("sentAt"));
        assert!(!sort.is_active("subject"));
    }

    #[test]
    fn should_cycle_toggle_for_inactive_asc_desc_asc() {
        // given
        let sort = Sort::new("sentAt", SortDir::Desc);

        // when
        let first = sort.toggle_for("subject");
        let second = first.toggle_for("subject");
        let third = second.toggle_for("subject");

        // then
        assert_eq!(first, Sort::new("subject", SortDir::Asc));
        assert_eq!(second, Sort::new("subject", SortDir::Desc));
        assert_eq!(third, Sort::new("subject", SortDir::Asc));
    }

    #[test]
    fn should_render_arrow_and_aria_sort_for_the_active_column_only() {
        // given
        let sort = Sort::new("sentAt", SortDir::Desc);

        // then
        assert_eq!(sort.arrow_for("sentAt"), "↓");
        assert_eq!(sort.arrow_for("subject"), "↕");
        assert_eq!(Sort::new("sentAt", SortDir::Asc).arrow_for("sentAt"), "↑");
        assert_eq!(sort.aria_sort_for("sentAt"), Some("descending"));
        assert_eq!(
            Sort::new("sentAt", SortDir::Asc).aria_sort_for("sentAt"),
            Some("ascending")
        );
        assert_eq!(sort.aria_sort_for("subject"), None);
        assert_eq!(sort.query(), "sort=sentAt&dir=desc");
    }

    #[test]
    fn should_parse_sort_from_request_with_whole_fallback() {
        // given
        let keys = ["sentAt", "mailType", "subject"];
        let fallback = || Sort::new("sentAt", SortDir::Desc);

        // then: a bogus key must not yield "default key + caller-supplied dir"
        assert_eq!(Sort::of(Some("bogus"), Some("asc"), &keys, fallback()), fallback());
        assert_eq!(Sort::of(None, Some("asc"), &keys, fallback()), fallback());
        assert_eq!(
            Sort::of(Some("mailType"), Some("bogus"), &keys, fallback()),
            Sort::new("mailType", SortDir::Desc)
        );
        assert_eq!(
            Sort::of(Some("subject"), Some("asc"), &keys, fallback()),
            Sort::new("subject", SortDir::Asc)
        );
    }

    #[test]
    fn should_flip_and_print_sort_dir() {
        assert_eq!(SortDir::Asc.flip(), SortDir::Desc);
        assert_eq!(SortDir::Desc.flip(), SortDir::Asc);
        assert_eq!((SortDir::Asc.as_param(), SortDir::Desc.as_param()), ("asc", "desc"));
        assert_eq!(
            (SortDir::Asc.aria_sort(), SortDir::Desc.aria_sort()),
            ("ascending", "descending")
        );
        assert_eq!((SortDir::Asc.arrow(), SortDir::Desc.arrow()), ("↑", "↓"));
    }

    #[test]
    fn should_parse_sort_dir_ignoring_case_and_falling_back() {
        assert_eq!(SortDir::parse(Some("asc"), SortDir::Desc), SortDir::Asc);
        assert_eq!(SortDir::parse(Some(" ASC "), SortDir::Desc), SortDir::Asc);
        assert_eq!(SortDir::parse(Some("DESC"), SortDir::Asc), SortDir::Desc);
        assert_eq!(SortDir::parse(None, SortDir::Desc), SortDir::Desc);
        assert_eq!(SortDir::parse(Some("bogus"), SortDir::Desc), SortDir::Desc);
        assert_eq!(SortDir::parse(Some(""), SortDir::Asc), SortDir::Asc);
    }

    #[test]
    #[should_panic(expected = "page num must be >= 1, got 0")]
    fn should_reject_page_zero() {
        TablePage::new(0, 25, 100);
    }

    #[test]
    #[should_panic(expected = "page size must be >= 1, got 0")]
    fn should_reject_page_size_zero() {
        TablePage::new(1, 0, 100);
    }

    #[test]
    #[should_panic(expected = "total must be >= 0, got -1")]
    fn should_reject_negative_total() {
        TablePage::new(1, 25, -1);
    }

    #[test]
    fn should_compute_total_pages_as_ceil_division() {
        let total_pages = |total| TablePage::new(1, 25, total).total_pages();
        assert_eq!([0, 24, 25, 26, 100, 101].map(total_pages), [1, 1, 1, 2, 4, 5]);
    }

    #[test]
    fn should_report_has_prev_and_has_next() {
        // given
        let (first, middle, last) = (
            TablePage::new(1, 25, 100),
            TablePage::new(2, 25, 100),
            TablePage::new(4, 25, 100),
        );

        // then
        assert_eq!((first.has_prev(), first.has_next()), (false, true));
        assert_eq!((middle.has_prev(), middle.has_next()), (true, true));
        assert_eq!((last.has_prev(), last.has_next()), (true, false));
    }

    #[test]
    fn should_compute_rows_and_offset() {
        // given
        let rows = |num, total| {
            let page = TablePage::new(num, 25, total);
            (page.first_row(), page.last_row(), page.offset())
        };

        // then
        assert_eq!(rows(1, 100), (1, 25, 0));
        assert_eq!(rows(2, 100), (26, 50, 25));
        assert_eq!(rows(4, 100), (76, 100, 75));
        assert_eq!(rows(5, 101), (101, 101, 100));
        assert_eq!(rows(1, 0), (0, 0, 0));
        assert!(TablePage::new(1, 25, 0).is_empty());
    }

    #[test]
    fn should_clamp_the_requested_page() {
        assert_eq!(TablePage::of(999, 25, 100), TablePage::new(4, 25, 100));
        assert_eq!(TablePage::of(0, 25, 100), TablePage::new(1, 25, 100));
        assert_eq!(TablePage::of(-5, 25, 100), TablePage::new(1, 25, 100));
        assert_eq!(TablePage::of(1, 25, 0), TablePage::new(1, 25, 0));
        assert_eq!(TablePage::of(7, 25, 0), TablePage::new(1, 25, 0));
    }
}
