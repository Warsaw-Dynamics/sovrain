//! Bulk invitations: reading candidates out of pasted or uploaded text (plain lists, address lists such as
//! `Jan Kowalski <jan@x.pl>`, CSV/TSV with or without a header, vCards), the bounded de-duplicated list the
//! invite form keeps, and inviting it. Java org/accounts: InviteParser, InviteEntry, InviteEntries,
//! UsersAdminService.inviteBatch / markExisting / inviteAll.
//!
//! Every reader is one linear pass: uploads are attacker-sized, so nothing here backtracks.

use std::collections::HashSet;
use std::sync::Arc;

use anyhow::Result;
use rusqlite::Connection;

use super::accounts::{self, is_format};
use super::users::{self, Invited};
use super::{Refusal, refusal_of};
use crate::tenancy::{Org, Ts};

pub const MAX_ENTRIES: usize = 100;
pub const MAX_ENTRY_LENGTH: usize = 254;
const MAX_NAME_LENGTH: usize = 200;
pub const MAX_TEXT_LENGTH: usize = 1024 * 1024;
pub const MAX_LINE_LENGTH: usize = 64 * 1024;
const GOOGLE_SEPARATOR: &str = ":::";

// Shared mailboxes are not people, so their local part is not a name.
const ROLE_PARTS: &[&str] = &[
    "info",
    "biuro",
    "kontakt",
    "contact",
    "office",
    "admin",
    "administrator",
    "support",
    "pomoc",
    "help",
    "sales",
    "sprzedaz",
    "hr",
    "kadry",
    "team",
    "hello",
    "mail",
    "newsletter",
    "noreply",
    "no-reply",
    "donotreply",
    "do-not-reply",
    "it",
    "faktury",
    "billing",
    "invoice",
    "marketing",
    "postmaster",
    "webmaster",
    "recepcja",
    "sekretariat",
];
// Account suffixes such as "jan.kowalski.ext" that are not part of the name.
const SUFFIX_PARTS: &[&str] = &["ext", "external", "adm", "admin", "test", "old"];
const EMAIL_HEADERS: &[&str] = &[
    "email",
    "mail",
    "emailaddress",
    "email1value",
    "primaryemail",
    "workemail",
    "businessemail",
    "adresemail",
    "adresemailowy",
    "emailsłużbowy",
    "emailsluzbowy",
    "adresemailsłużbowy",
    "adresemailsluzbowy",
    "emailfirmowy",
];
const OTHER_EMAIL_HEADERS: &[&str] = &[
    "email2",
    "email3",
    "email2value",
    "email3value",
    "email2address",
    "email3address",
    "secondaryemail",
];
const NAME_HEADERS: &[&str] = &["name", "fullname", "displayname", "imięinazwisko", "imieinazwisko"];
const FIRST_HEADERS: &[&str] = &["firstname", "givenname", "imię", "imie"];
const LAST_HEADERS: &[&str] = &["lastname", "surname", "familyname", "nazwisko"];
const MAIL_LABELS: &[&str] = &["to", "cc", "bcc", "from", "do", "dw", "udw", "od"];

/// One candidate before it is classified: an email or login, and an optional full name.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub value: String,
    pub name: String,
}

fn row(value: impl Into<String>, name: impl Into<String>) -> Row {
    Row {
        value: value.into(),
        name: name.into(),
    }
}

// ---- characters -------------------------------------------------------------------------------------------------

/// Java's `\s`.
fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\u{000B}' | '\u{000C}' | '\r')
}

/// Whitespace, no-break and zero-width spaces: what pasted text carries at its edges.
fn is_edge(c: char) -> bool {
    (c.is_whitespace() && c != '\u{0085}') || matches!(c, '\u{001C}'..='\u{001F}') || is_format(c)
}

pub(crate) fn strip(text: &str) -> &str {
    text.trim_matches(is_edge)
}

fn is_name_char(c: char) -> bool {
    c.is_alphabetic() || matches!(c, '\'' | '’' | '-')
}

/// "Kowalski", "O'Brien", "Nowak-Kowalska": one capitalized word.
fn is_surname(word: &str) -> bool {
    let mut chars = word.chars();
    chars.next().is_some_and(char::is_uppercase) && chars.all(is_name_char)
}

/// Words of letters: "Jan", "Anna Maria", "Jan K." — a row number, a phone or an address is not one.
fn is_name_cell(cell: &str) -> bool {
    let cell = strip(cell);
    let word = |(index, word): (usize, &str)| {
        let mut chars = word.chars();
        chars.next().is_some_and(char::is_alphabetic) && chars.all(|c| is_name_char(c) || (index > 0 && c == '.'))
    };
    !cell.is_empty()
        && !cell.starts_with(is_space)
        && !cell.ends_with(is_space)
        && cell.split(is_space).filter(|w| !w.is_empty()).enumerate().all(word)
}

fn is_login_like(cell: &str) -> bool {
    (3..=32).contains(&cell.len())
        && cell
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        && cell.chars().any(|c| c.is_ascii_lowercase())
}

/// A bare address: one `@` with something on both sides and no list punctuation.
fn is_email_like(token: &str) -> bool {
    let clean = |part: &str| !part.is_empty() && !part.chars().any(|c| is_space(c) || "@<>,;\"".contains(c));
    token
        .split_once('@')
        .is_some_and(|(local, domain)| clean(local) && clean(domain))
}

// ---- names ------------------------------------------------------------------------------------------------------

/// Drops format and control characters, collapses whitespace runs, trims, and caps the result at 200
/// characters.
pub fn clean_name(name: &str) -> String {
    let mut cleaned = String::new();
    let mut in_space = false;
    for c in name
        .chars()
        .filter(|c| is_space(*c) || !(c.is_control() || is_format(*c)))
    {
        let space = is_space(c) || c.is_whitespace();
        if space && !in_space {
            cleaned.push(' ');
        }
        if !space {
            cleaned.push(c);
        }
        in_space = space;
    }
    let cleaned = strip(&cleaned);
    match cleaned.char_indices().nth(MAX_NAME_LENGTH) {
        Some((cut, _)) => strip(&cleaned[..cut]).to_string(),
        None => cleaned.to_string(),
    }
}

/// "jan.kowalski@x" becomes "Jan Kowalski" and "anna.nowak-kowalska@x" becomes "Anna Nowak-Kowalska";
/// single-token, non-alphabetic and shared-mailbox local parts give nothing.
pub fn guess_name(email: &str) -> String {
    let local = email.rsplit_once('@').map_or(email, |(local, _)| local).to_lowercase();
    let local = local.split('+').next().unwrap_or_default();
    // A hyphen separates the names only when nothing else does: "jan-kowalski" but "anna.nowak-kowalska".
    let dotted = local.contains(['.', '_']);
    let mut parts: Vec<&str> = match dotted {
        true => local.split(['.', '_']).collect(),
        false => local.split('-').collect(),
    };
    // Java's split keeps a leading empty piece and drops trailing ones; runs of separators count once.
    let leading_empty = parts.first().is_some_and(|part| part.is_empty()) && parts.len() > 1;
    parts.retain(|part| !part.is_empty());
    if leading_empty {
        return String::new();
    }
    if parts.len() > 2 && parts.last().is_some_and(|last| SUFFIX_PARTS.contains(last)) {
        parts.pop();
    }
    let is_name_word = |part: &&str| {
        part.split('-')
            .all(|piece| piece.chars().count() >= 2 && piece.chars().all(char::is_alphabetic))
    };
    if !(2..=4).contains(&parts.len())
        || ROLE_PARTS.contains(&local)
        || parts.iter().any(|part| ROLE_PARTS.contains(part))
        || !parts.iter().all(is_name_word)
    {
        return String::new();
    }
    let capitalized = |word: &&str| {
        let pieces: Vec<String> = word
            .split('-')
            .map(|piece| {
                let mut chars = piece.chars();
                chars
                    .next()
                    .map_or(String::new(), |first| first.to_uppercase().chain(chars).collect())
            })
            .collect();
        pieces.join("-")
    };
    parts.iter().map(capitalized).collect::<Vec<_>>().join(" ")
}

// ---- entry point ------------------------------------------------------------------------------------------------

pub fn is_too_large(text: &str) -> bool {
    if text.encode_utf16().count() > MAX_TEXT_LENGTH {
        return true;
    }
    let mut line = 0;
    for c in text.chars() {
        line = if matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}') {
            0
        } else {
            line + c.len_utf16()
        };
        if line > MAX_LINE_LENGTH {
            return true;
        }
    }
    false
}

/// Parses `text`; names come only from the text itself. Too large input gives no rows.
pub fn parse(text: &str) -> Vec<Row> {
    if is_too_large(text) {
        return Vec::new();
    }
    let body = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let raw = match body.to_uppercase().contains("BEGIN:VCARD") {
        true => vcards(body),
        false => tabular(body).unwrap_or_else(|| lists(body)),
    };
    raw.into_iter()
        .map(|r| row(strip(&r.value), clean_name(&r.name)))
        .filter(|r| !r.value.is_empty())
        .collect()
}

// ---- CSV / TSV --------------------------------------------------------------------------------------------------

type Record = Vec<String>;

/// Tab, then semicolon, then comma, by what the first line holds outside quotes.
fn delimiter(text: &str) -> char {
    let (mut tabs, mut semicolons, mut commas, mut quoted) = (0, 0, 0, false);
    for c in text.chars() {
        match c {
            '"' => quoted = !quoted,
            '\n' | '\r' if !quoted && tabs + semicolons + commas > 0 => break,
            '\t' if !quoted => tabs += 1,
            ';' if !quoted => semicolons += 1,
            ',' if !quoted => commas += 1,
            _ => {}
        }
    }
    match (tabs > 0, semicolons > 0) {
        (true, _) => '\t',
        (false, true) => ';',
        (false, false) => ',',
    }
}

/// RFC 4180: quoted cells may hold delimiters, line breaks and doubled quotes; blank records are dropped.
fn csv(text: &str, delimiter: char) -> Vec<Record> {
    let mut records = Vec::new();
    let (mut record, mut cell) = (Record::new(), String::new());
    // Whether the cell holds only strippable characters so far: a quote opens a quoted cell only then.
    let (mut quoted, mut blank) = (false, true);
    let mut end_record = |record: &mut Record, cell: &mut String| {
        record.push(std::mem::take(cell));
        let finished = std::mem::take(record);
        if finished.iter().any(|c| !strip(c).is_empty()) {
            records.push(finished);
        }
    };
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                cell.push('"');
                blank = false;
            }
            '"' if quoted => quoted = false,
            '"' if blank => {
                cell.clear();
                quoted = true;
            }
            c if !quoted && c == delimiter => {
                record.push(std::mem::take(&mut cell));
                blank = true;
            }
            '\n' | '\r' if !quoted => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                end_record(&mut record, &mut cell);
                blank = true;
            }
            c => {
                cell.push(c);
                blank = blank && is_edge(c);
            }
        }
    }
    end_record(&mut record, &mut cell);
    records
}

/// Undoes the apostrophe our CSV export puts before a cell starting with = + - @, as a spreadsheet would.
fn unneutralized(cell: String) -> String {
    let mut chars = cell.chars();
    match (chars.next(), chars.next()) {
        (Some('\''), Some(second)) if "=+-@\t\r".contains(second) => cell[1..].to_string(),
        _ => cell,
    }
}

fn normalize_header(cell: &str) -> String {
    cell.to_lowercase().chars().filter(|c| c.is_alphanumeric()).collect()
}

fn columns(header: &Record, names: &[&str]) -> Vec<usize> {
    (0..header.len())
        .filter(|i| names.contains(&normalize_header(&header[*i]).as_str()))
        .collect()
}

fn first_non_blank<'a>(record: &'a Record, columns: &[usize]) -> &'a str {
    columns
        .iter()
        .filter_map(|column| record.get(*column))
        .map(|cell| strip(cell))
        .find(|cell| !cell.is_empty())
        .unwrap_or_default()
}

/// Rows of a table with a header or with the same columns on every line; `None` when the text is neither.
fn tabular(text: &str) -> Option<Vec<Row>> {
    let delimiter = delimiter(text);
    let records: Vec<Record> = csv(text, delimiter)
        .into_iter()
        .map(|record| record.into_iter().map(unneutralized).collect())
        .collect();
    let (header, data) = records.split_first()?;
    let mut email_cols = columns(header, EMAIL_HEADERS);
    email_cols.extend(columns(header, OTHER_EMAIL_HEADERS));
    if is_header(header, &email_cols, data) {
        return Some(with_header(header, &email_cols, data));
    }
    without_header(&records, delimiter)
}

/// A first record naming an email column, with no address of its own, and an address in that column further
/// down; or a template's "Name,Email" with no rows yet. "jane.doe, mail" over "bob@x.io" is not a header.
fn is_header(header: &Record, email_cols: &[usize], data: &[Record]) -> bool {
    if email_cols.is_empty() || header.iter().any(|cell| cell.contains('@')) {
        return false;
    }
    if data.is_empty() {
        let known = |cell: &String| {
            let name = normalize_header(cell);
            [
                EMAIL_HEADERS,
                OTHER_EMAIL_HEADERS,
                NAME_HEADERS,
                FIRST_HEADERS,
                LAST_HEADERS,
            ]
            .iter()
            .any(|set| set.contains(&name.as_str()))
        };
        return header.len() > 1 && header.iter().all(known);
    }
    data.iter().any(|record| {
        email_cols
            .iter()
            .any(|col| record.get(*col).is_some_and(|cell| cell.contains('@')))
    })
}

fn with_header(header: &Record, email_cols: &[usize], data: &[Record]) -> Vec<Row> {
    let (name_cols, first_cols, last_cols) = (
        columns(header, NAME_HEADERS),
        columns(header, FIRST_HEADERS),
        columns(header, LAST_HEADERS),
    );
    let mut rows = Vec::new();
    for record in data {
        // Google Contacts puts several addresses in one cell as "a@x ::: b@x"; the first one is invited.
        let email = first_non_blank(record, email_cols);
        let email = strip(email.split(GOOGLE_SEPARATOR).next().unwrap_or_default());
        if email.is_empty() {
            continue;
        }
        let name = match first_non_blank(record, &name_cols) {
            "" => format!(
                "{} {}",
                first_non_blank(record, &first_cols),
                first_non_blank(record, &last_cols)
            ),
            name => name.to_string(),
        };
        rows.push(row(email, name));
    }
    rows
}

/// The only cell with an "@", when it looks like a bare address.
fn email_column(record: &Record) -> Option<usize> {
    let mut found = (0..record.len()).filter(|i| record[*i].contains('@'));
    let (first, second) = (found.next()?, found.next());
    (second.is_none() && is_email_like(strip(&record[first]))).then_some(first)
}

/// Records of the same width, each with one address, always in the same column, and no login beside it
/// ("ada@x.io, jane.doe" is two entries): at least two of them, or one row of cells copied from a sheet.
fn without_header(records: &[Record], delimiter: char) -> Option<Vec<Row>> {
    let width = records[0].len();
    let email_col = email_column(&records[0])?;
    let has_no_login = |record: &Record| {
        (0..record.len())
            .filter(|i| *i != email_col)
            .map(|i| strip(&record[i]))
            .all(|cell| !is_login_like(cell) || is_name_cell(cell))
    };
    let shaped = records.len() > 1 || delimiter == '\t';
    let consistent = shaped
        && width > 1
        && records
            .iter()
            .all(|record| record.len() == width && email_column(record) == Some(email_col) && has_no_login(record));
    if !consistent {
        return None;
    }
    // The name is the name-like cells before the email ("Jan,Kowalski,jan@x"), or the one after it when the
    // email comes first. A row number, a phone or a department is not part of the name.
    let name_of = |record: &Record| {
        let cells = if email_col > 0 {
            &record[..email_col]
        } else {
            &record[1..2.min(record.len())]
        };
        cells
            .iter()
            .filter(|cell| is_name_cell(cell))
            .map(|cell| strip(cell))
            .collect::<Vec<_>>()
            .join(" ")
    };
    Some(
        records
            .iter()
            .map(|record| row(record[email_col].clone(), name_of(record)))
            .collect(),
    )
}

// ---- plain and address lists ------------------------------------------------------------------------------------

fn lists(text: &str) -> Vec<Row> {
    let mut rows = Vec::new();
    for line in text.split(['\n', '\r', '\u{2028}', '\u{2029}']) {
        // A header line copied from a mail client: "To: Jan Kowalski <jan@x.pl>".
        let tokens = tokens(without_label(strip(line)));
        match contact(&tokens) {
            Some(contact) => rows.push(contact),
            None => rows.extend(line_rows(&tokens)),
        }
    }
    rows
}

fn without_label(line: &str) -> &str {
    let after_label = |label: &&str| {
        let head = line
            .get(..label.len())
            .filter(|head| head.eq_ignore_ascii_case(label))?;
        let rest = line[head.len()..].trim_start_matches(is_space).strip_prefix(':')?;
        Some(rest.trim_start_matches(is_space))
    };
    MAIL_LABELS.iter().find_map(after_label).unwrap_or(line)
}

/// Splits a line on comma, semicolon and tab, except inside double quotes or angle brackets.
fn tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let (mut quoted, mut angled) = (false, false);
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && quoted && chars.peek().is_some() {
            current.push(c);
            current.extend(chars.next());
            continue;
        }
        match c {
            '"' => quoted = !quoted,
            '<' if !quoted => angled = true,
            '>' if !quoted => angled = false,
            _ => {}
        }
        if !quoted && !angled && matches!(c, ',' | ';' | '\t') {
            tokens.push(std::mem::take(&mut current));
        } else {
            current.push(c);
        }
    }
    tokens.push(current);
    tokens
        .iter()
        .map(|token| strip(token).to_string())
        .filter(|token| !token.is_empty())
        .collect()
}

/// A line like "Jan Kowalski, jan@x.pl": one address, and only cells with spaces (never logins) beside it.
/// The name is the cells before the address, or the one after it when the address comes first.
fn contact(tokens: &[String]) -> Option<Row> {
    let mut emails = tokens.iter().enumerate().filter(|(_, token)| is_email_like(token));
    let (at, email) = emails.next()?;
    let others = tokens
        .iter()
        .filter(|token| token.contains(is_space) && !token.contains('@'))
        .count();
    if tokens.len() < 2 || emails.next().is_some() || others != tokens.len() - 1 {
        return None;
    }
    let names = if at > 0 { &tokens[..at] } else { &tokens[1..2] };
    Some(row(
        email.clone(),
        names.iter().map(|name| unquote(name)).collect::<Vec<_>>().join(" "),
    ))
}

/// A row per token, except that Outlook's unquoted "Nowak, Anna <anna@x.pl>" stays one address.
fn line_rows(tokens: &[String]) -> Vec<Row> {
    let mut rows = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        match tokens.get(i + 1).and_then(|next| surname_first(&tokens[i], next)) {
            Some(pair) => {
                rows.push(pair);
                i += 2;
            }
            None => {
                rows.extend(token(&tokens[i]));
                i += 1;
            }
        }
    }
    rows
}

/// "Nowak" then "Anna <anna@x.pl>" is anna@x.pl named "Nowak, Anna", as the quoted form would be. A lowercase
/// word before it is a login: "kowalski, Anna Nowak <anna@x.pl>".
fn surname_first(surname: &str, next: &str) -> Option<Row> {
    let inside = next.strip_suffix('>')?;
    let (name, address) = inside.rsplit_once('<')?;
    if address.contains('>') || !is_surname(surname) || !is_name_cell(name) {
        return None;
    }
    Some(row(strip(address), format!("{surname}, {}", strip(name))))
}

fn token(token: &str) -> Vec<Row> {
    let parts = angle_parts(token);
    if !parts.is_empty() {
        return parts;
    }
    if token.contains('@') && token.contains(is_space) {
        return addresses_with_names(token);
    }
    vec![row(token, "")]
}

/// "Jan <jan@x.pl>" or several such parts with nothing between them; empty when the token is not that.
fn angle_parts(token: &str) -> Vec<Row> {
    let mut rows = Vec::new();
    let mut rest = token;
    while !rest.is_empty() {
        let Some((name, after)) = rest.split_once('<').filter(|(name, _)| !name.contains('>')) else {
            return Vec::new();
        };
        let Some((address, tail)) = after.split_once('>').filter(|(address, _)| !address.contains('<')) else {
            return Vec::new();
        };
        rows.push(row(strip(address), unquote(name)));
        rest = tail;
    }
    rows
}

/// Words with "@" are addresses, the others name them: "Jan Kowalski jan@x.pl" and "jan@x.pl (Jan Kowalski)",
/// or several such pairs or bare addresses on one line. Names come before their address unless the line
/// starts with an address. A lowercase word is not a name, so "jan kowalski@x.pl" stays one invalid entry
/// rather than inviting kowalski@x.pl.
fn addresses_with_names(token: &str) -> Vec<Row> {
    let words: Vec<&str> = token.split(is_space).filter(|word| !word.is_empty()).collect();
    let is_capitalized = |word: &str| trim_brackets(word).chars().next().is_some_and(char::is_uppercase);
    if words.iter().any(|word| !word.contains('@') && !is_capitalized(word)) {
        return vec![row(token, "")];
    }
    let mut addresses = Vec::new();
    let mut names: Vec<Vec<&str>> = vec![Vec::new()];
    for word in words {
        if word.contains('@') {
            addresses.push(trim_brackets(word));
            names.push(Vec::new());
        } else if let Some(last) = names.last_mut() {
            last.push(word);
        }
    }
    let names_lead = !names[0].is_empty();
    if names_lead {
        let trailing = names.pop().unwrap_or_default();
        if let Some(last) = names.last_mut() {
            last.extend(trailing);
        }
    }
    let offset = usize::from(!names_lead);
    addresses
        .iter()
        .enumerate()
        .map(|(i, address)| {
            row(
                *address,
                unquote(unparen(&names.get(i + offset).map(|n| n.join(" ")).unwrap_or_default())),
            )
        })
        .collect()
}

/// "<jan@x.pl>," from an unclosed "Jan <jan@x.pl, anna@x.pl" becomes "jan@x.pl".
fn trim_brackets(word: &str) -> &str {
    word.trim_start_matches(|c| "(<\"',;".contains(c))
        .trim_end_matches(|c| ")>\"',;".contains(c))
}

/// "(Jan Kowalski)" becomes "Jan Kowalski", as in the "jan@x.pl (Jan Kowalski)" address form.
fn unparen(text: &str) -> &str {
    let s = strip(text);
    s.strip_prefix('(').and_then(|s| s.strip_suffix(')')).unwrap_or(s)
}

/// "\"Nowak, Anna\"" and "'Jan Kowalski'" lose their quotes.
fn unquote(text: &str) -> String {
    let s = strip(text);
    let inner = |quote: char| {
        s.strip_prefix(quote)
            .and_then(|s| s.strip_suffix(quote))
            .filter(|_| s.chars().count() >= 2)
    };
    if let Some(inner) = inner('"') {
        return inner.replace("\\\"", "\"").replace("\\\\", "\\");
    }
    inner('\'').unwrap_or(s).to_string()
}

// ---- vCard ------------------------------------------------------------------------------------------------------

fn vcards(text: &str) -> Vec<Row> {
    let mut rows = Vec::new();
    let (mut inside, mut fn_name, mut n_name, mut email) = (false, String::new(), String::new(), String::new());
    for line in unfold(text) {
        let Some((head, raw)) = line.split_once(':') else {
            continue;
        };
        let head = head.to_uppercase();
        // "ITEM1.EMAIL;TYPE=WORK" becomes "EMAIL".
        let property = head.split(';').next().unwrap_or_default();
        let property = property.rsplit('.').next().unwrap_or_default();
        let value = if head.contains("QUOTED-PRINTABLE") {
            decode_quoted_printable(raw, &head)
        } else {
            raw.to_string()
        };
        match property {
            "BEGIN" => {
                inside = value.eq_ignore_ascii_case("VCARD");
                (fn_name, n_name, email) = (String::new(), String::new(), String::new());
            }
            "END" => {
                if inside && !email.is_empty() {
                    let name = if strip(&fn_name).is_empty() { &n_name } else { &fn_name };
                    rows.push(row(&email, name));
                }
                inside = false;
            }
            "FN" if inside => fn_name = unescape(&value),
            "N" if inside => n_name = structured_name(&value),
            "EMAIL" if inside && email.is_empty() => email = strip(&value).to_string(),
            _ => {}
        }
    }
    rows
}

/// Joins folded lines (a continuation starts with a space or tab) and quoted-printable soft breaks (a line
/// ending in "=") onto the property they continue. A property stops growing past 64 KB. Its head is read
/// once, so a long property costs linear time.
fn unfold(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    // Whether the head (up to the colon) was read, and whether it says quoted-printable.
    let (mut head_read, mut quoted_printable) = (false, false);
    for line in text.split(['\n', '\r']) {
        let folded = line.starts_with([' ', '\t']) && !current.is_empty();
        let soft_break = quoted_printable && current.ends_with('=');
        let more = match (folded, soft_break) {
            (true, _) => &line[1..],
            (false, true) => {
                current.pop();
                line
            }
            (false, false) => {
                lines.push(std::mem::take(&mut current));
                (head_read, quoted_printable) = (false, false);
                line
            }
        };
        if current.len() <= MAX_LINE_LENGTH {
            current.push_str(more);
        }
        if !head_read && let Some(colon) = current.find(':') {
            head_read = true;
            quoted_printable = current[..colon].to_uppercase().contains("QUOTED-PRINTABLE");
        }
    }
    lines.push(current);
    lines
}

/// "=C5=81ukasz" becomes "Łukasz"; an "=" not followed by two hex digits is kept. UTF-8 unless the head's
/// CHARSET names Latin-1 or ASCII; any other charset is read as UTF-8.
fn decode_quoted_printable(value: &str, head: &str) -> String {
    let source = value.as_bytes();
    let mut bytes = Vec::with_capacity(source.len());
    let mut i = 0;
    while i < source.len() {
        let escape = (source[i] == b'=' && i + 2 < source.len())
            .then(|| {
                std::str::from_utf8(&source[i + 1..i + 3])
                    .ok()
                    .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            })
            .flatten();
        match escape {
            Some(byte) => {
                bytes.push(byte);
                i += 3;
            }
            None => {
                bytes.push(source[i]);
                i += 1;
            }
        }
    }
    let charset = head
        .split_once("CHARSET=")
        .map(|(_, rest)| rest.split(';').next().unwrap_or_default());
    match charset {
        Some("ISO-8859-1" | "LATIN1" | "US-ASCII") => bytes.into_iter().map(char::from).collect(),
        _ => String::from_utf8_lossy(&bytes).into_owned(),
    }
}

/// N is family;given;additional;prefix;suffix.
fn structured_name(value: &str) -> String {
    let mut parts = value.split(';');
    let (family, given, additional) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    unescape(&format!("{given} {additional} {family}"))
}

fn unescape(value: &str) -> String {
    value
        .replace("\\,", ",")
        .replace("\\;", ";")
        .replace("\\n", " ")
        .replace("\\N", " ")
        .replace("\\\\", "\\")
}

// ---- the invite list --------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Email,
    Login,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryStatus {
    Ready,
    Invalid,
    Exists,
}

/// One line of a bulk invite: what was typed, the optional full name, what it is, and whether it can be
/// invited (`reason` says why not).
#[derive(Clone, Debug, PartialEq)]
pub struct InviteEntry {
    pub value: String,
    pub name: String,
    pub kind: EntryKind,
    pub status: EntryStatus,
    pub reason: String,
}

impl InviteEntry {
    /// Classifies a trimmed, non-blank token; logins cannot contain "@", so "@" means email. An address with
    /// list punctuation is left over from a broken address list ("<jan@x.pl,") and refused, though the loose
    /// email shape would let it through.
    pub fn of(token: &str, name: &str) -> InviteEntry {
        let (value, kind, error) = match token.contains('@') {
            true if token.contains(|c| "<>,;\"()[]\\".contains(c)) => (
                token.to_string(),
                EntryKind::Email,
                Some("An email cannot contain < > ( ) [ ] , ; \" or \\."),
            ),
            true => (
                token.to_string(),
                EntryKind::Email,
                accounts::email_validation_error(token),
            ),
            false => {
                let login = accounts::normalize_login(token);
                let error = accounts::login_validation_error(&login);
                (login, EntryKind::Login, error)
            }
        };
        InviteEntry {
            value,
            name: name.to_string(),
            kind,
            status: if error.is_some() {
                EntryStatus::Invalid
            } else {
                EntryStatus::Ready
            },
            reason: error.unwrap_or_default().to_string(),
        }
    }

    /// The key two entries share when they invite the same person: emails and logins compare ignoring case.
    pub fn canonical(&self) -> String {
        self.value.to_lowercase()
    }

    pub fn is_ready(&self) -> bool {
        self.status == EntryStatus::Ready
    }

    fn into_existing(self) -> InviteEntry {
        InviteEntry {
            status: EntryStatus::Exists,
            reason: "Already a member.".to_string(),
            ..self
        }
    }
}

/// An ordered, de-duplicated, bounded bulk-invite list: at most 100 entries of at most 254 characters.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct InviteEntries {
    pub entries: Vec<InviteEntry>,
    /// How many tokens the last merge left out (over the cap or too long).
    pub not_added: usize,
}

impl InviteEntries {
    /// The API's entries: each is split on commas and line breaks only, with no names and no address lists.
    pub fn plain(entries: &[String]) -> InviteEntries {
        let rows = entries
            .iter()
            .flat_map(|entry| entry.split([',', '\r', '\n']))
            .map(|token| row(strip(token), ""))
            .filter(|r| !r.value.is_empty())
            .collect();
        collect(rows, 0)
    }

    /// Rebuilds the posted rows (`current` with the parallel `names`), then appends everything parsed from
    /// each text in `added`. Added emails left without a name get one guessed from the address; a posted row
    /// keeps the name the admin left, even an empty one.
    pub fn merge(current: &[String], names: &[String], added: &[String]) -> InviteEntries {
        let mut rows: Vec<Row> = current
            .iter()
            .enumerate()
            .flat_map(|(i, entry)| posted_rows(entry, names.get(i).map_or("", String::as_str)))
            .collect();
        let posted: HashSet<String> = rows.iter().map(|r| r.value.to_lowercase()).collect();
        // An added value is split the way a posted row would be on the next post, so the list shown is the
        // list invited: a CSV cell "jan@x.pl, jan.k@y.pl" shows as two rows rather than one invalid row.
        rows.extend(
            added
                .iter()
                .flat_map(|text| parse(text))
                .flat_map(|parsed| posted_rows(&parsed.value, &parsed.name)),
        );
        let oversized = current.iter().filter(|entry| is_too_large(entry)).count();
        let mut merged = collect(rows, oversized);
        for entry in &mut merged.entries {
            if entry.name.is_empty() && entry.kind == EntryKind::Email && !posted.contains(&entry.canonical()) {
                entry.name = guess_name(&entry.value);
            }
        }
        merged
    }

    /// Ready entries that will be invited by email; the rest get a link to hand over.
    pub fn email_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.is_ready() && e.kind == EntryKind::Email)
            .count()
    }

    pub fn without_problems(self) -> InviteEntries {
        InviteEntries {
            entries: self.entries.into_iter().filter(InviteEntry::is_ready).collect(),
            not_added: self.not_added,
        }
    }
}

/// Keeps the first 100 distinct rows; overlong rows and later distinct ones are only counted. A repeat fills
/// in the name its first occurrence lacks.
fn collect(rows: Vec<Row>, oversized: usize) -> InviteEntries {
    let mut entries: Vec<InviteEntry> = Vec::new();
    let mut index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut over_cap = HashSet::new();
    let mut too_long = 0;
    for r in rows {
        let key = r.value.to_lowercase();
        if r.value.encode_utf16().count() > MAX_ENTRY_LENGTH {
            too_long += 1;
        } else if let Some(first) = index.get(&key) {
            if entries[*first].name.is_empty() {
                entries[*first].name = r.name;
            }
        } else if entries.len() < MAX_ENTRIES {
            index.insert(key, entries.len());
            entries.push(InviteEntry::of(&r.value, &r.name));
        } else {
            over_cap.insert(key);
        }
    }
    InviteEntries {
        entries,
        not_added: oversized + too_long + over_cap.len(),
    }
}

/// One posted row; if it parses into several, the posted name goes to the first.
fn posted_rows(entry: &str, name: &str) -> Vec<Row> {
    let mut parsed = parse(entry);
    let posted = clean_name(name);
    if let Some(first) = parsed.first_mut().filter(|_| !posted.is_empty()) {
        first.name = posted;
    }
    parsed
}

// ---- inviting the list ------------------------------------------------------------------------------------------

pub fn mark_existing(db: &Connection, entries: InviteEntries) -> Result<InviteEntries> {
    let mut marked = Vec::with_capacity(entries.entries.len());
    for entry in entries.entries {
        let taken = entry.is_ready()
            && match entry.kind {
                EntryKind::Email => accounts::find_by_email_canonical(db, &entry.canonical())?.is_some(),
                EntryKind::Login => accounts::find_by_login(db, &entry.value)?.is_some(),
            };
        marked.push(if taken { entry.into_existing() } else { entry });
    }
    Ok(InviteEntries {
        entries: marked,
        not_added: entries.not_added,
    })
}

/// What happened to one entry of a bulk invite. The tokens are plaintext: `Emailed`'s is for the caller to
/// mail (template ORG_INVITE), `Created`'s is shown once to the admin.
#[derive(Clone, Debug, PartialEq)]
pub enum InviteOutcome {
    Emailed { entry: InviteEntry, invited: Invited },
    Created { entry: InviteEntry, invited: Invited },
    Failed { entry: InviteEntry, reason: String },
    Skipped(InviteEntry),
}

/// Invites ready entries one by one, each in its own transaction; others are skipped. Only "already exists"
/// is a per-entry result; anything else is an outage and propagates, and invites committed before it stay.
pub async fn invite_all(org: &Arc<Org>, entries: InviteEntries, now: Ts) -> Result<Vec<InviteOutcome>> {
    let mut outcomes = Vec::with_capacity(entries.entries.len());
    for entry in entries.entries {
        if !entry.is_ready() {
            outcomes.push(InviteOutcome::Skipped(entry));
            continue;
        }
        let (value, name, kind) = (entry.value.clone(), entry.name.clone(), entry.kind);
        let invited = org
            .write(move |tx| match kind {
                EntryKind::Email => users::invite(tx, &value, Some(&name), now),
                EntryKind::Login => users::create_with_login(tx, &value, Some(&name), now),
            })
            .await;
        outcomes.push(match (invited, kind) {
            (Ok(invited), EntryKind::Email) => InviteOutcome::Emailed { entry, invited },
            (Ok(invited), EntryKind::Login) => InviteOutcome::Created { entry, invited },
            (Err(error), _) if matches!(refusal_of(&error), Some(Refusal::Conflict(_))) => InviteOutcome::Failed {
                entry,
                reason: "Already a member (created meanwhile).".to_string(),
            },
            (Err(error), _) => return Err(error),
        });
    }
    Ok(outcomes)
}

#[derive(Clone, Debug, PartialEq)]
pub enum InviteBatchOutcome {
    Invited(Vec<InviteOutcome>),
    /// Some entries never made it into the list (too many, too long) or are already members; nothing was sent.
    Invalid(InviteEntries),
    /// The email budget would be exceeded; nothing was sent.
    LimitReached,
}

/// Checks the batch the way the invite form does, then invites it: nothing is sent when entries were left
/// out of the list or `reserve_mail` (the caller's mail budget, all or none) refuses the batch's emails.
pub async fn invite_batch(
    org: &Arc<Org>,
    entries: InviteEntries,
    reserve_mail: impl FnOnce(usize) -> bool,
    now: Ts,
) -> Result<InviteBatchOutcome> {
    let marked = org.read(move |db| mark_existing(db, entries)).await?;
    if marked.not_added > 0 {
        return Ok(InviteBatchOutcome::Invalid(marked));
    }
    if marked.email_count() > 0 && !reserve_mail(marked.email_count()) {
        return Ok(InviteBatchOutcome::LimitReached);
    }
    invite_all(org, marked, now).await.map(InviteBatchOutcome::Invited)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::testing::{self, now};

    fn rows(text: &str) -> Vec<(String, String)> {
        parse(text).into_iter().map(|r| (r.value, r.name)).collect()
    }

    fn expect(text: &str, expected: &[(&str, &str)]) {
        let expected: Vec<(String, String)> = expected.iter().map(|(v, n)| (v.to_string(), n.to_string())).collect();
        assert_eq!(rows(text), expected, "parsing {text:?}");
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn should_split_plain_lists_and_read_address_lists() {
        // given / when / then
        expect(
            "a@x.io, b@x.io; jane.doe\nbob\tc@x.io\n\n",
            &[
                ("a@x.io", ""),
                ("b@x.io", ""),
                ("jane.doe", ""),
                ("bob", ""),
                ("c@x.io", ""),
            ],
        );
        expect("Jan Kowalski <jan@x.pl>", &[("jan@x.pl", "Jan Kowalski")]);
        expect("<jan@x.pl>", &[("jan@x.pl", "")]);
        expect(
            "\"Nowak, Anna\" <anna@x.pl>, Jan <jan@x.pl>",
            &[("anna@x.pl", "Nowak, Anna"), ("jan@x.pl", "Jan")],
        );
        expect(
            "Jan Kowalski <jan@x.pl>; Anna Nowak <anna@x.pl>",
            &[("jan@x.pl", "Jan Kowalski"), ("anna@x.pl", "Anna Nowak")],
        );
        expect("Nowak, Anna <anna@x.pl>", &[("anna@x.pl", "Nowak, Anna")]);
        expect(
            "kowalski, Anna Nowak <anna@x.pl>",
            &[("kowalski", ""), ("anna@x.pl", "Anna Nowak")],
        );
        expect(
            "\"Jan \\\"Johnny\\\" Kowalski\" <jan@x.pl>",
            &[("jan@x.pl", "Jan \"Johnny\" Kowalski")],
        );
        expect("'Jan Kowalski' <jan@x.pl>", &[("jan@x.pl", "Jan Kowalski")]);
        expect("To: Jan Kowalski <jan@x.pl>", &[("jan@x.pl", "Jan Kowalski")]);
        expect("DW : anna@x.pl", &[("anna@x.pl", "")]);
        expect(
            "Jan <jan@x.pl> Anna <anna@x.pl>",
            &[("jan@x.pl", "Jan"), ("anna@x.pl", "Anna")],
        );
        expect("  \u{00A0}\u{200B} ", &[]);
    }

    #[test]
    fn should_read_names_beside_bare_addresses_but_never_take_a_login_for_a_name() {
        // given / when / then
        expect("Jan Kowalski jan@x.pl", &[("jan@x.pl", "Jan Kowalski")]);
        expect("jan@x.pl (Jan Kowalski)", &[("jan@x.pl", "Jan Kowalski")]);
        expect("jan@x.pl anna@x.pl", &[("jan@x.pl", ""), ("anna@x.pl", "")]);
        expect("jan kowalski@x.pl", &[("jan kowalski@x.pl", "")]);
        expect("Jan Kowalski, jan@x.pl", &[("jan@x.pl", "Jan Kowalski")]);
        expect("jan@x.pl, Jan Kowalski, Sales Team", &[("jan@x.pl", "Jan Kowalski")]);
        expect("ada@x.io, jane.doe", &[("ada@x.io", ""), ("jane.doe", "")]);
        expect(
            "ada@x.io, jane.doe\nbob@x.io, john.roe",
            &[("ada@x.io", ""), ("jane.doe", ""), ("bob@x.io", ""), ("john.roe", "")],
        );
        expect("Jan <jan@x.pl, anna@x.pl", &[("jan@x.pl", "Jan"), ("anna@x.pl", "")]);
        expect("Jan <jan@x.pl>, anna@x.pl", &[("jan@x.pl", "Jan"), ("anna@x.pl", "")]);
    }

    #[test]
    fn should_read_csv_and_tsv_with_headers() {
        // given / when / then
        expect(
            "Name,Email\nJan Kowalski,jan@x.pl\n,\nNo Mail,\n",
            &[("jan@x.pl", "Jan Kowalski")],
        );
        expect("Name,Email\n", &[]);
        expect(
            "E-MAIL;First Name;Last Name\njan@x.pl;Jan;Kowalski",
            &[("jan@x.pl", "Jan Kowalski")],
        );
        expect(
            "Full Name,First Name,Last Name,Email\nJ. Kowalski,Jan,Kowalski,jan@x.pl",
            &[("jan@x.pl", "J. Kowalski")],
        );
        expect(
            "Name,E-mail 1 - Value,E-mail 2 - Value\nJan,jan@x.pl ::: jan2@x.pl,\nAnna,,anna@x.pl\nOnly, ::: ,",
            &[("jan@x.pl", "Jan"), ("anna@x.pl", "Anna")],
        );
        expect(
            "Imię\tNazwisko\tAdres e-mail\nŁukasz\tŻak\tlukasz@x.pl",
            &[("lukasz@x.pl", "Łukasz Żak")],
        );
        expect(
            "\u{FEFF}name,email\n\"Kowalski, Jan \"\"JK\"\"\",\"jan@x.pl\"\n\"Multi\nLine\",anna@x.pl",
            &[("jan@x.pl", "Kowalski, Jan \"JK\""), ("anna@x.pl", "Multi Line")],
        );
        expect("email,name\n'=cmd@x.pl,'+Jan", &[("=cmd@x.pl", "+Jan")]);
        expect(
            "jane.doe, mail\nbob@x.io, john.roe",
            &[("jane.doe", ""), ("mail", ""), ("bob@x.io", ""), ("john.roe", "")],
        );
    }

    #[test]
    fn should_detect_the_email_column_by_content_without_a_header() {
        // given / when / then
        expect(
            "Jan,Kowalski,jan@x.pl\nAnna,Nowak,anna@x.pl",
            &[("jan@x.pl", "Jan Kowalski"), ("anna@x.pl", "Anna Nowak")],
        );
        expect(
            "1,Jan Kowalski,jan@x.pl,Sales\n2,Anna Nowak,anna@x.pl,HR",
            &[("jan@x.pl", "Jan Kowalski"), ("anna@x.pl", "Anna Nowak")],
        );
        expect(
            "jan@x.pl,Jan Kowalski,Sales\nanna@x.pl,Anna Nowak,HR",
            &[("jan@x.pl", "Jan Kowalski"), ("anna@x.pl", "Anna Nowak")],
        );
        expect(
            "+48 600 100 200;jan@x.pl\n+48 600 100 201;anna@x.pl",
            &[("jan@x.pl", ""), ("anna@x.pl", "")],
        );
        expect("Jan Kowalski\tjan@x.pl", &[("jan@x.pl", "Jan Kowalski")]);
    }

    #[test]
    fn should_read_vcards() {
        // given
        let cards = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Jan Kowalski\r\nN:Kowalski;Jan;;;\r\nitem1.EMAIL;TYPE=INTERNET:jan@x.pl\r\nEMAIL:second@x.pl\r\nEND:VCARD\r\n\
            BEGIN:VCARD\nN:Nowak;Anna;Maria\nEMAIL;TYPE=WORK:anna@\n x.pl\nEND:VCARD\n\
            BEGIN:VCARD\nFN:No Mail\nEND:VCARD\n\
            BEGIN:VCARD\nVERSION:2.1\nFN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:=C5=81ukasz =\n=C5=BBak\nEMAIL:lukasz@x.pl\nEND:VCARD\n\
            BEGIN:VCARD\nFN;CHARSET=x-JISAutoDetect;ENCODING=QUOTED-PRINTABLE:Zo=C3=AB = B\nEMAIL:zoe@x.pl\nEND:VCARD";
        // when / then
        expect(
            cards,
            &[
                ("jan@x.pl", "Jan Kowalski"),
                ("anna@x.pl", "Anna Maria Nowak"),
                ("lukasz@x.pl", "Łukasz Żak"),
                ("zoe@x.pl", "Zoë = B"),
            ],
        );
    }

    #[test]
    fn should_guess_names_only_from_separated_personal_local_parts() {
        // given
        let addresses = [
            "jan.kowalski@x.pl",
            "anna.nowak-kowalska@x.pl",
            "jan-kowalski@x.pl",
            "Jan_Maria.Kowalski+tag@x.pl",
            "jan.kowalski.ext@x.pl",
            "jan@x.pl",
            "j.kowalski@x.pl",
            "jan.kowalski2@x.pl",
            "biuro.warszawa@x.pl",
            "no-reply@x.pl",
            "a.b.c.d.e@x.pl",
        ];
        // when
        let names = addresses.map(guess_name);
        // then
        assert_eq!(
            names,
            [
                "Jan Kowalski",
                "Anna Nowak-Kowalska",
                "Jan Kowalski",
                "Jan Maria Kowalski",
                "Jan Kowalski",
                "",
                "",
                "",
                "",
                "",
                ""
            ]
        );
    }

    #[test]
    fn should_clean_names_and_bound_what_is_parsed() {
        // given
        let long = format!("{}😀tail", "é".repeat(199));
        let over_text = "a".repeat(10).repeat(MAX_TEXT_LENGTH / 10) + "\nb";
        let over_line = "a".repeat(MAX_LINE_LENGTH + 1);
        let quotes = "\"".repeat(MAX_LINE_LENGTH);
        // when
        let cleaned = [
            clean_name("  Jan \u{202E}\u{0007}\t\u{00A0} Kowalski\u{200B} "),
            clean_name("\u{0085}Anna\u{009F}"),
        ];
        let truncated = clean_name(&long);
        // then
        assert_eq!(cleaned, ["Jan Kowalski", "Anna"]);
        assert_eq!((truncated.chars().count(), truncated.ends_with('😀')), (200, true));
        assert!(is_too_large(&over_text) && is_too_large(&over_line) && !is_too_large(&"a\n".repeat(1000)));
        assert!(parse(&over_line).is_empty() && parse(&over_text).is_empty());
        assert!(parse(&quotes).len() <= 1 && parse(&format!("a@x.io{}", " ".repeat(60_000))).len() == 1);
    }

    #[test]
    fn should_classify_dedupe_and_cap_the_invite_list() {
        // given
        let many: Vec<String> = (0..105)
            .map(|i| format!("user{i}@x.io"))
            .chain(["USER0@x.io".to_string(), format!("{}@x.io", "a".repeat(250))])
            .collect();
        // when
        let plain = InviteEntries::plain(&strings(&[
            "Ada@X.io, JANE.Doe\n ada@x.io",
            "ab",
            "bad@",
            "<jan@x.pl>",
            "Jan <jan@x.pl>",
        ]));
        let capped = InviteEntries::plain(&many);
        // then
        let seen: Vec<_> = plain
            .entries
            .iter()
            .map(|e| (e.value.as_str(), e.kind, e.status, e.reason.as_str()))
            .collect();
        assert_eq!(
            seen,
            [
                ("Ada@X.io", EntryKind::Email, EntryStatus::Ready, ""),
                ("jane.doe", EntryKind::Login, EntryStatus::Ready, ""),
                (
                    "ab",
                    EntryKind::Login,
                    EntryStatus::Invalid,
                    "Login name must be 3-32 characters: lowercase letters, digits, dot, underscore, or hyphen."
                ),
                (
                    "bad@",
                    EntryKind::Email,
                    EntryStatus::Invalid,
                    "Not a valid email address."
                ),
                (
                    "<jan@x.pl>",
                    EntryKind::Email,
                    EntryStatus::Invalid,
                    "An email cannot contain < > ( ) [ ] , ; \" or \\."
                ),
                (
                    "Jan <jan@x.pl>",
                    EntryKind::Email,
                    EntryStatus::Invalid,
                    "An email cannot contain < > ( ) [ ] , ; \" or \\."
                ),
            ]
        );
        assert_eq!((plain.not_added, plain.email_count()), (0, 1));
        assert_eq!(plain.without_problems().entries.len(), 2);
        assert_eq!((capped.entries.len(), capped.not_added), (100, 6));
    }

    #[test]
    fn should_merge_posted_rows_with_added_text_keeping_posted_names_and_guessing_only_new_ones() {
        // given
        let current = strings(&["jan.kowalski@x.pl", "anna@x.pl", "Ewa <ewa@x.pl>, piotr.nowak@x.pl"]);
        let names = strings(&["", "Anna N.", "Ewa Posted"]);
        let added = strings(&[
            "Jan K <jan.kowalski@x.pl>\nmaria.zak@x.pl, newbie",
            "Name,Email\nTomasz,\"tom@x.pl, tom.b@y.pl\"",
        ]);
        let oversized = strings(&[&"x".repeat(MAX_LINE_LENGTH + 1)]);
        // when
        let merged = InviteEntries::merge(&current, &names, &added);
        let dropped = InviteEntries::merge(&oversized, &[], &oversized);
        // then
        let seen: Vec<_> = merged
            .entries
            .iter()
            .map(|e| (e.value.as_str(), e.name.as_str()))
            .collect();
        assert_eq!(
            seen,
            [
                ("jan.kowalski@x.pl", "Jan K"),
                ("anna@x.pl", "Anna N."),
                ("ewa@x.pl", "Ewa Posted"),
                ("piotr.nowak@x.pl", ""),
                ("maria.zak@x.pl", "Maria Zak"),
                ("newbie", ""),
                ("tom@x.pl", "Tomasz"),
                ("tom.b@y.pl", ""),
            ]
        );
        assert_eq!(merged.not_added, 0);
        assert_eq!((dropped.entries.len(), dropped.not_added), (0, 1));
    }

    #[tokio::test]
    async fn should_invite_a_batch_unless_entries_were_left_out_or_the_mail_budget_refuses() {
        // given
        let t = testing::org().await;
        let entries = || InviteEntries::plain(&strings(&["new@x.io", "newbie", "OWNER@example.com", "owner", "bad@"]));
        let mut left_out = entries();
        left_out.not_added = 1;
        // when
        let invalid = invite_batch(&t.org, left_out, |_| true, now()).await.unwrap();
        let limited = invite_batch(&t.org, entries(), |mails| mails > 1, now()).await.unwrap();
        let invited = invite_batch(&t.org, entries(), |mails| mails == 1, now())
            .await
            .unwrap();
        let again = invite_all(&t.org, InviteEntries::plain(&strings(&["new@x.io"])), now())
            .await
            .unwrap();
        // then
        let InviteBatchOutcome::Invalid(marked) = invalid else {
            panic!("expected Invalid, got {invalid:?}")
        };
        assert_eq!(
            marked.entries.iter().map(|e| e.status).collect::<Vec<_>>(),
            [
                EntryStatus::Ready,
                EntryStatus::Ready,
                EntryStatus::Exists,
                EntryStatus::Exists,
                EntryStatus::Invalid
            ]
        );
        assert_eq!(marked.entries[2].reason, "Already a member.");
        assert_eq!(limited, InviteBatchOutcome::LimitReached);
        let InviteBatchOutcome::Invited(outcomes) = invited else {
            panic!("expected Invited, got {invited:?}")
        };
        assert!(
            matches!(&outcomes[0], InviteOutcome::Emailed { entry, invited } if entry.value == "new@x.io" && invited.invite_token.len() == 44)
        );
        assert!(matches!(&outcomes[1], InviteOutcome::Created { entry, .. } if entry.value == "newbie"));
        assert!(
            outcomes[2..]
                .iter()
                .all(|outcome| matches!(outcome, InviteOutcome::Skipped(_)))
        );
        assert!(
            matches!(&again[0], InviteOutcome::Failed { reason, .. } if reason == "Already a member (created meanwhile).")
        );
    }
}
