//! Strict, namespace-aware XML reader, a writer, and Exclusive XML Canonicalization 1.0 (without comments).
//! Generic: nothing here knows SAML. Java: the JDK parser as configured by XmlSigner.buildSecureFactory, the
//! identity transformer of SamlXml.serialize, and the canonicalizer inside javax.xml.crypto.dsig.
//!
//! The reader refuses what an identity provider never needs and attackers use: a DOCTYPE (so no entity can be
//! declared), any entity reference other than the five predefined ones and character references, processing
//! instructions, an encoding other than UTF-8, nesting deeper than `MAX_DEPTH`, and elements, attributes or
//! namespace declarations in numbers no real document has. Comments are skipped. Reading costs time linear in
//! the document: unauthenticated callers send these.

use std::collections::{HashMap, HashSet};

pub const MAX_DEPTH: usize = 64;
/// Attributes and namespace declarations together, on one element.
pub const MAX_ATTRIBUTES: usize = 128;
/// Namespace declarations on one element.
pub const MAX_DECLARATIONS: usize = 64;
/// Elements in one document; the largest document read is SP metadata of 2 MiB.
pub const MAX_ELEMENTS: usize = 100_000;
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct XmlError(pub String);

fn refuse<T>(message: impl Into<String>) -> Result<T, XmlError> {
    Err(XmlError(message.into()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attr {
    pub prefix: String,
    pub local: String,
    /// Empty for an attribute without a prefix: those are in no namespace.
    pub ns: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    Element(Element),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Element {
    pub prefix: String,
    pub local: String,
    pub ns: String,
    pub attrs: Vec<Attr>,
    /// Namespace declarations written on this element, `("", uri)` for the default one.
    pub decls: Vec<(String, String)>,
    pub children: Vec<Node>,
}

impl Element {
    /// `Element::new("saml:Issuer", SAML_NS)`; a name without a prefix puts the element in the default namespace.
    pub fn new(qname: &str, ns: &str) -> Element {
        let (prefix, local) = qname.split_once(':').unwrap_or(("", qname));
        Element {
            prefix: prefix.to_string(),
            local: local.to_string(),
            ns: ns.to_string(),
            ..Element::default()
        }
    }

    /// Adds an attribute in no namespace.
    pub fn with_attr(mut self, name: &str, value: &str) -> Element {
        self.attrs.push(Attr {
            prefix: String::new(),
            local: name.to_string(),
            ns: String::new(),
            value: value.to_string(),
        });
        self
    }

    pub fn with_text(mut self, text: &str) -> Element {
        self.children.push(Node::Text(text.to_string()));
        self
    }

    pub fn with_child(mut self, child: Element) -> Element {
        self.children.push(Node::Element(child));
        self
    }

    pub fn is(&self, ns: &str, local: &str) -> bool {
        self.ns == ns && self.local == local
    }

    /// The value of the attribute in no namespace, as DOM `getAttribute`.
    pub fn attr(&self, local: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|a| a.ns.is_empty() && a.local == local)
            .map(|a| a.value.as_str())
    }

    pub fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|node| match node {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        })
    }

    /// Direct children with that name.
    pub fn children_named<'a>(&'a self, ns: &'a str, local: &'a str) -> impl Iterator<Item = &'a Element> {
        self.elements().filter(move |e| e.is(ns, local))
    }

    /// Descendants with that name in document order, as DOM `getElementsByTagNameNS` (the element itself is
    /// not one of them).
    pub fn descendants<'a>(&'a self, ns: &str, local: &str) -> Vec<&'a Element> {
        let mut found = Vec::new();
        self.collect(ns, local, &mut found);
        found
    }

    fn collect<'a>(&'a self, ns: &str, local: &str, found: &mut Vec<&'a Element>) {
        for child in self.elements() {
            if child.is(ns, local) {
                found.push(child);
            }
            child.collect(ns, local, found);
        }
    }

    /// DOM `getTextContent`: the text of the element and of everything below it.
    pub fn text(&self) -> String {
        let mut out = String::new();
        self.append_text(&mut out);
        out
    }

    fn append_text(&self, out: &mut String) {
        for node in &self.children {
            match node {
                Node::Text(t) => out.push_str(t),
                Node::Element(e) => e.append_text(out),
            }
        }
    }

    /// Serializes as the JDK identity transformer does for a parsed document: no XML declaration, namespace
    /// declarations first (those written on the element, plus any prefix in use that is not in scope), then
    /// the attributes ordered by name.
    pub fn to_xml(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, &mut Vec::new());
        out
    }

    /// `scope` is one stack for the whole walk: grown here, cut back before returning.
    fn write(&self, out: &mut String, scope: &mut Vec<(String, String)>) {
        let outer = scope.len();
        let mut decls = self.decls.clone();
        let used = std::iter::once((&self.prefix, &self.ns)).chain(
            self.attrs
                .iter()
                .filter(|a| !a.prefix.is_empty())
                .map(|a| (&a.prefix, &a.ns)),
        );
        for (prefix, ns) in used {
            let declared = decls.iter().any(|(p, _)| p == prefix);
            let needed = lookup(scope, prefix).unwrap_or("") != ns && prefix != "xml";
            if !declared && needed {
                decls.push((prefix.clone(), ns.clone()));
            }
        }
        decls.sort();
        let name = qname(&self.prefix, &self.local);
        out.push('<');
        out.push_str(&name);
        for (prefix, uri) in &decls {
            write_attr(out, &qname("xmlns", prefix), uri, ATTR_ESCAPES);
            scope.push((prefix.clone(), uri.clone()));
        }
        let mut attrs: Vec<_> = self.attrs.iter().map(|a| (qname(&a.prefix, &a.local), a)).collect();
        attrs.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, attr) in attrs {
            write_attr(out, &name, &attr.value, ATTR_ESCAPES);
        }
        if self.children.is_empty() {
            out.push_str("/>");
            scope.truncate(outer);
            return;
        }
        out.push('>');
        for node in &self.children {
            match node {
                Node::Text(t) => escape_into(out, t, TEXT_ESCAPES),
                Node::Element(e) => e.write(out, scope),
            }
        }
        out.push_str(&format!("</{name}>"));
        scope.truncate(outer);
    }
}

fn qname(prefix: &str, local: &str) -> String {
    match (prefix.is_empty(), local.is_empty()) {
        (true, _) => local.to_string(),
        (false, true) => prefix.to_string(),
        (false, false) => format!("{prefix}:{local}"),
    }
}

/// The innermost binding of a prefix.
fn lookup<'a>(scope: &'a [(String, String)], prefix: &str) -> Option<&'a str> {
    scope
        .iter()
        .rev()
        .find(|(p, _)| p == prefix)
        .map(|(_, uri)| uri.as_str())
}

type Escapes = &'static [(char, &'static str)];

/// What the JDK serializer escapes; a carriage return must be a reference or the next parser turns it into a
/// line feed.
const TEXT_ESCAPES: Escapes = &[('&', "&amp;"), ('<', "&lt;"), ('>', "&gt;"), ('\r', "&#13;")];
const ATTR_ESCAPES: Escapes = &[
    ('&', "&amp;"),
    ('<', "&lt;"),
    ('>', "&gt;"),
    ('"', "&quot;"),
    ('\t', "&#9;"),
    ('\n', "&#10;"),
    ('\r', "&#13;"),
];
/// Canonical XML 1.0 §2.3.
const C14N_TEXT_ESCAPES: Escapes = &[('&', "&amp;"), ('<', "&lt;"), ('>', "&gt;"), ('\r', "&#xD;")];
const C14N_ATTR_ESCAPES: Escapes = &[
    ('&', "&amp;"),
    ('<', "&lt;"),
    ('"', "&quot;"),
    ('\t', "&#x9;"),
    ('\n', "&#xA;"),
    ('\r', "&#xD;"),
];

fn escape_into(out: &mut String, value: &str, escapes: Escapes) {
    for c in value.chars() {
        match escapes.iter().find(|(raw, _)| *raw == c) {
            Some((_, escaped)) => out.push_str(escaped),
            None => out.push(c),
        }
    }
}

fn write_attr(out: &mut String, name: &str, value: &str, escapes: Escapes) {
    out.push_str(&format!(" {name}=\""));
    escape_into(out, value, escapes);
    out.push('"');
}

/// Escapes text for an XML document written by hand (the published metadata).
pub fn escape_text(value: &str) -> String {
    let mut out = String::new();
    escape_into(&mut out, value, TEXT_ESCAPES);
    out
}

/// Escapes an attribute value for an XML document written by hand.
pub fn escape_attr(value: &str) -> String {
    let mut out = String::new();
    escape_into(&mut out, value, ATTR_ESCAPES);
    out
}

// ---------------------------------------------------------------------------------------------------------
// Exclusive canonicalization
// ---------------------------------------------------------------------------------------------------------

/// How to canonicalize a subtree (https://www.w3.org/TR/xml-exc-c14n/).
#[derive(Default)]
pub struct C14n<'a> {
    /// The element left out with everything below it: the signature of the enveloped-signature transform.
    pub omit: Option<&'a Element>,
    /// InclusiveNamespaces PrefixList; `#default` names the default namespace.
    pub inclusive_prefixes: &'a [String],
    /// The namespaces in scope at the apex from its ancestors (`scope_of`); only inclusive prefixes read it.
    pub inherited: &'a [(String, String)],
}

impl C14n<'_> {
    pub fn canonicalize(&self, apex: &Element) -> Vec<u8> {
        let mut out = String::new();
        self.write(apex, &mut out, &mut Vec::new(), &mut self.inherited.to_vec());
        out.into_bytes()
    }

    /// `rendered` and `scope` are stacks for the whole walk: grown here, cut back before returning.
    fn write(
        &self,
        e: &Element,
        out: &mut String,
        rendered: &mut Vec<(String, String)>,
        scope: &mut Vec<(String, String)>,
    ) {
        let (outer_rendered, outer_scope) = (rendered.len(), scope.len());
        scope.extend(e.decls.iter().cloned());
        let mut decls = self.declarations(e, rendered, scope);
        decls.sort();
        let name = qname(&e.prefix, &e.local);
        out.push('<');
        out.push_str(&name);
        for (prefix, uri) in decls {
            write_attr(out, &qname("xmlns", &prefix), &uri, C14N_ATTR_ESCAPES);
            rendered.push((prefix, uri));
        }
        let mut attrs: Vec<&Attr> = e.attrs.iter().collect();
        attrs.sort_by(|a, b| (&a.ns, &a.local).cmp(&(&b.ns, &b.local)));
        for attr in attrs {
            write_attr(out, &qname(&attr.prefix, &attr.local), &attr.value, C14N_ATTR_ESCAPES);
        }
        out.push('>');
        for node in &e.children {
            match node {
                Node::Text(t) => escape_into(out, t, C14N_TEXT_ESCAPES),
                Node::Element(child) if self.omit.is_some_and(|o| std::ptr::eq(o, child)) => {}
                Node::Element(child) => self.write(child, out, rendered, scope),
            }
        }
        out.push_str(&format!("</{name}>"));
        rendered.truncate(outer_rendered);
        scope.truncate(outer_scope);
    }

    /// The declarations this element must carry: of the prefixes it visibly uses (its own and its
    /// attributes'), and of the inclusive prefixes in scope, unless an output ancestor already carries the
    /// same binding.
    fn declarations(
        &self,
        e: &Element,
        rendered: &[(String, String)],
        scope: &[(String, String)],
    ) -> Vec<(String, String)> {
        let mut wanted: Vec<(String, String)> = vec![(e.prefix.clone(), e.ns.clone())];
        wanted.extend(
            e.attrs
                .iter()
                .filter(|a| !a.prefix.is_empty())
                .map(|a| (a.prefix.clone(), a.ns.clone())),
        );
        for listed in self.inclusive_prefixes {
            let prefix = if listed == "#default" { "" } else { listed.as_str() };
            if let Some(uri) = lookup(scope, prefix) {
                wanted.push((prefix.to_string(), uri.to_string()));
            }
        }
        let mut decls: Vec<(String, String)> = Vec::new();
        for (prefix, uri) in wanted {
            let is_rendered = lookup(rendered, &prefix).unwrap_or("") == uri;
            let is_listed = decls.iter().any(|(p, _)| *p == prefix);
            if prefix != "xml" && !is_rendered && !is_listed {
                decls.push((prefix, uri));
            }
        }
        decls
    }
}

/// The namespace declarations in scope at `target` from its ancestors under `root`; None when `target` is not
/// in that tree. `target` is found by identity, not by value.
pub fn scope_of(root: &Element, target: &Element) -> Option<Vec<(String, String)>> {
    if std::ptr::eq(root, target) {
        return Some(Vec::new());
    }
    for child in root.elements() {
        if let Some(below) = scope_of(child, target) {
            let mut scope = root.decls.clone();
            scope.extend(below);
            return Some(scope);
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------------------------------------

/// Parses a whole document and returns its root element.
pub fn parse(xml: &str) -> Result<Element, XmlError> {
    let mut reader = Reader {
        src: xml.strip_prefix('\u{feff}').unwrap_or(xml),
        pos: 0,
        scope: Scope::default(),
        elements: 0,
    };
    reader.declaration()?;
    reader.misc()?;
    if !reader.rest().starts_with('<') {
        return refuse("XML document has no root element");
    }
    reader.scope.push("xml", XML_NS);
    let root = reader.element(1)?;
    reader.misc()?;
    if !reader.rest().is_empty() {
        return refuse(format!("Content after the root element at byte {}", reader.pos));
    }
    Ok(root)
}

struct Reader<'a> {
    src: &'a str,
    pos: usize,
    scope: Scope,
    elements: usize,
}

/// The namespace bindings in scope while reading: one stack for the whole document with an index by prefix, so
/// entering an element costs its own declarations and a lookup costs one probe, whatever is above.
#[derive(Default)]
struct Scope {
    bindings: Vec<(String, String)>,
    by_prefix: HashMap<String, Vec<usize>>,
}

impl Scope {
    fn push(&mut self, prefix: &str, uri: &str) {
        self.by_prefix
            .entry(prefix.to_string())
            .or_default()
            .push(self.bindings.len());
        self.bindings.push((prefix.to_string(), uri.to_string()));
    }

    /// Leaves an element: drops the bindings pushed since the stack was `len` long.
    fn truncate(&mut self, len: usize) {
        for (prefix, _) in self.bindings.drain(len..) {
            if let Some(positions) = self.by_prefix.get_mut(&prefix) {
                positions.pop();
            }
        }
    }

    /// The innermost binding of a prefix.
    fn lookup(&self, prefix: &str) -> Option<&str> {
        let innermost = *self.by_prefix.get(prefix)?.last()?;
        Some(self.bindings[innermost].1.as_str())
    }
}

struct RawAttr<'a> {
    name: &'a str,
    value: String,
}

impl<'a> Reader<'a> {
    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn eat(&mut self, token: &str) -> bool {
        let found = self.rest().starts_with(token);
        if found {
            self.pos += token.len();
        }
        found
    }

    fn expect(&mut self, token: &str) -> Result<(), XmlError> {
        if self.eat(token) {
            return Ok(());
        }
        refuse(format!("Expected '{token}' at byte {}", self.pos))
    }

    /// Consumes up to `end` and returns what came before it.
    fn until(&mut self, end: &str, what: &str) -> Result<&'a str, XmlError> {
        let Some(at) = self.rest().find(end) else {
            return refuse(format!("Unterminated {what} starting at byte {}", self.pos));
        };
        let found = &self.rest()[..at];
        self.pos += at + end.len();
        Ok(found)
    }

    fn skip_whitespace(&mut self) -> bool {
        let trimmed = self.rest().trim_start_matches([' ', '\t', '\r', '\n']);
        let skipped = self.rest().len() - trimmed.len();
        self.pos += skipped;
        skipped > 0
    }

    fn declaration(&mut self) -> Result<(), XmlError> {
        if !self.rest().starts_with("<?xml") {
            return Ok(());
        }
        let declaration = self.until("?>", "XML declaration")?.to_ascii_lowercase();
        let names_other_encoding =
            declaration.contains("encoding") && !declaration.contains("\"utf-8\"") && !declaration.contains("'utf-8'");
        if names_other_encoding {
            return refuse("XML encoding must be UTF-8");
        }
        Ok(())
    }

    /// Whitespace and comments between markup; a DOCTYPE or a processing instruction is refused.
    fn misc(&mut self) -> Result<(), XmlError> {
        loop {
            self.skip_whitespace();
            if self.rest().starts_with("<!--") {
                self.comment()?;
            } else if self.rest().starts_with("<!") {
                return refuse("DOCTYPE is not allowed");
            } else if self.rest().starts_with("<?") {
                return refuse("Processing instructions are not allowed");
            } else {
                return Ok(());
            }
        }
    }

    fn comment(&mut self) -> Result<(), XmlError> {
        self.expect("<!--")?;
        let body = self.until("-->", "comment")?;
        if body.contains("--") || body.ends_with('-') {
            return refuse("Comment contains '--'");
        }
        Ok(())
    }

    fn name(&mut self) -> Result<&'a str, XmlError> {
        let rest = self.rest();
        let end = rest.find(|c: char| !is_name_char(c)).unwrap_or(rest.len());
        let name = &rest[..end];
        let starts_well = name
            .chars()
            .next()
            .is_some_and(|c| is_name_char(c) && !c.is_ascii_digit() && c != '-' && c != '.');
        if !starts_well {
            return refuse(format!("Expected a name at byte {}", self.pos));
        }
        self.pos += end;
        Ok(name)
    }

    fn element(&mut self, depth: usize) -> Result<Element, XmlError> {
        if depth > MAX_DEPTH {
            return refuse(format!("Elements nested deeper than {MAX_DEPTH}"));
        }
        self.elements += 1;
        if self.elements > MAX_ELEMENTS {
            return refuse(format!("More than {MAX_ELEMENTS} elements"));
        }
        self.expect("<")?;
        let name = self.name()?;
        let (raw, is_empty) = self.attributes()?;
        let outer = self.scope.bindings.len();
        let mut element = resolve(name, raw, &mut self.scope)?;
        if !is_empty {
            self.content(&mut element, depth)?;
            self.end_tag(name)?;
        }
        self.scope.truncate(outer);
        Ok(element)
    }

    /// The rest of an end tag, after its `</`.
    fn end_tag(&mut self, name: &str) -> Result<(), XmlError> {
        if self.name()? != name {
            return refuse(format!("Closing tag does not match <{name}> at byte {}", self.pos));
        }
        self.skip_whitespace();
        self.expect(">")
    }

    /// The attributes of a start tag, and whether the tag closed itself.
    fn attributes(&mut self) -> Result<(Vec<RawAttr<'a>>, bool), XmlError> {
        let mut raw: Vec<RawAttr<'a>> = Vec::new();
        let mut seen: HashSet<&'a str> = HashSet::new();
        loop {
            let spaced = self.skip_whitespace();
            if self.eat("/>") {
                return Ok((raw, true));
            }
            if self.eat(">") {
                return Ok((raw, false));
            }
            if !spaced {
                return refuse(format!("Expected whitespace before an attribute at byte {}", self.pos));
            }
            let name = self.name()?;
            self.skip_whitespace();
            self.expect("=")?;
            self.skip_whitespace();
            let value = self.attribute_value()?;
            if !seen.insert(name) {
                return refuse(format!("Attribute {name} appears twice"));
            }
            if raw.len() == MAX_ATTRIBUTES {
                return refuse(format!(
                    "More than {MAX_ATTRIBUTES} attributes on one element at byte {}",
                    self.pos
                ));
            }
            raw.push(RawAttr { name, value });
        }
    }

    fn attribute_value(&mut self) -> Result<String, XmlError> {
        let quote = if self.eat("\"") {
            "\""
        } else if self.eat("'") {
            "'"
        } else {
            return refuse(format!("Expected a quoted attribute value at byte {}", self.pos));
        };
        let raw = self.until(quote, "attribute value")?;
        if raw.contains('<') {
            return refuse("'<' in an attribute value");
        }
        // XML 1.0 §3.3.3: literal white space becomes a space; a character reference stays what it names.
        let mut value = String::with_capacity(raw.len());
        append_normalized(raw, &mut value, &['\t', '\n', '\r'], ' ')?;
        Ok(value)
    }

    /// Child nodes up to and including the `</` of the end tag.
    fn content(&mut self, element: &mut Element, depth: usize) -> Result<(), XmlError> {
        let mut text = String::new();
        loop {
            let rest = self.rest();
            if rest.is_empty() {
                return refuse(format!("<{}> is never closed", element.local));
            }
            if rest.starts_with("<![CDATA[") {
                self.pos += "<![CDATA[".len();
                let data = self.until("]]>", "CDATA section")?;
                data.chars().try_for_each(require_char)?;
                text.push_str(&data.replace("\r\n", "\n").replace('\r', "\n"));
            } else if rest.starts_with("<!--") {
                self.comment()?;
            } else if rest.starts_with("<!") {
                return refuse("DOCTYPE is not allowed");
            } else if rest.starts_with("<?") {
                return refuse("Processing instructions are not allowed");
            } else if rest.starts_with('<') {
                if !text.is_empty() {
                    element.children.push(Node::Text(std::mem::take(&mut text)));
                }
                if self.eat("</") {
                    return Ok(());
                }
                let child = self.element(depth + 1)?;
                element.children.push(Node::Element(child));
            } else {
                self.text(&mut text)?;
            }
        }
    }

    /// Character data up to the next markup, line ends normalized (XML 1.0 §2.11).
    fn text(&mut self, out: &mut String) -> Result<(), XmlError> {
        let rest = self.rest();
        let end = rest.find('<').unwrap_or(rest.len());
        let chunk = &rest[..end];
        self.pos += end;
        if chunk.contains("]]>") {
            return refuse("']]>' in character data");
        }
        append_normalized(chunk, out, &['\r'], '\n')?;
        Ok(())
    }
}

/// XML 1.0 §2.11 and §3.3.3: literal whitespace is normalized, character references are not.
fn append_normalized(
    mut input: &str,
    out: &mut String,
    whitespace: &[char],
    replacement: char,
) -> Result<(), XmlError> {
    while let Some(c) = input.chars().next() {
        match c {
            '&' => input = reference(input, out)?,
            c if whitespace.contains(&c) => {
                out.push(replacement);
                input = input.strip_prefix("\r\n").unwrap_or(&input[1..]);
            }
            _ => {
                require_char(c)?;
                out.push(c);
                input = &input[c.len_utf8()..];
            }
        }
    }
    Ok(())
}

/// Expands the reference `input` starts with and returns what follows it. Only the predefined entities and
/// character references exist: without a DOCTYPE nothing else can be declared.
fn reference<'a>(input: &'a str, out: &mut String) -> Result<&'a str, XmlError> {
    let Some(end) = input.find(';') else {
        return refuse("Unterminated entity reference");
    };
    let name = &input[1..end];
    let c = match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        _ => character_reference(name)?,
    };
    out.push(c);
    Ok(&input[end + 1..])
}

fn character_reference(name: &str) -> Result<char, XmlError> {
    let code = match (name.strip_prefix("#x"), name.strip_prefix('#')) {
        (Some(hex), _) if is_digits(hex, 16) => u32::from_str_radix(hex, 16).ok(),
        (None, Some(decimal)) if is_digits(decimal, 10) => decimal.parse().ok(),
        _ => return refuse(format!("Entity reference &{name}; is not allowed")),
    };
    let c = code.and_then(char::from_u32);
    match c {
        Some(c) if is_xml_char(c) => Ok(c),
        _ => refuse(format!("Character reference &{name}; names no XML character")),
    }
}

fn is_digits(value: &str, radix: u32) -> bool {
    !value.is_empty() && value.len() <= 8 && value.chars().all(|c| c.is_digit(radix))
}

fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..)
}

fn require_char(c: char) -> Result<(), XmlError> {
    if is_xml_char(c) {
        return Ok(());
    }
    refuse(format!("Character U+{:04X} is not allowed in XML", c as u32))
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':') || !c.is_ascii()
}

fn split_qname(name: &str) -> Result<(&str, &str), XmlError> {
    let (prefix, local) = name.split_once(':').unwrap_or(("", name));
    let is_qname = !local.is_empty() && !local.contains(':') && (!name.contains(':') || !prefix.is_empty());
    if !is_qname {
        return refuse(format!("{name} is not a qualified name"));
    }
    Ok((prefix, local))
}

/// Namespaces in XML 1.0: binds the element's and the attributes' prefixes. The element's own declarations
/// are left on `scope` for its content; the caller cuts them off when the element ends.
fn resolve(name: &str, raw: Vec<RawAttr<'_>>, scope: &mut Scope) -> Result<Element, XmlError> {
    let mut decls = Vec::new();
    let mut plain = Vec::new();
    for attr in raw {
        let (prefix, local) = split_qname(attr.name)?;
        match (prefix, local) {
            ("", "xmlns") => decls.push((String::new(), attr.value)),
            ("xmlns", "xml" | "xmlns") => {
                return refuse(format!("Prefix {local} cannot be declared"));
            }
            ("xmlns", _) if attr.value.is_empty() => {
                return refuse(format!("Prefix {local} is bound to an empty namespace"));
            }
            ("xmlns", _) => decls.push((local.to_string(), attr.value)),
            _ => plain.push((prefix, local, attr.value)),
        }
    }
    if decls.len() > MAX_DECLARATIONS {
        return refuse(format!(
            "More than {MAX_DECLARATIONS} namespace declarations on <{name}>"
        ));
    }
    for (prefix, uri) in &decls {
        scope.push(prefix, uri);
    }
    let bound = |prefix: &str| -> Result<String, XmlError> {
        match scope.lookup(prefix) {
            Some(uri) => Ok(uri.to_string()),
            None if prefix.is_empty() => Ok(String::new()),
            None => refuse(format!("Namespace prefix {prefix} is not declared")),
        }
    };
    let (prefix, local) = split_qname(name)?;
    let mut attrs: Vec<Attr> = Vec::new();
    let mut seen: HashSet<(String, &str)> = HashSet::new();
    for (prefix, local, value) in plain {
        let ns = if prefix.is_empty() {
            String::new()
        } else {
            bound(prefix)?
        };
        if !seen.insert((ns.clone(), local)) {
            return refuse(format!("Attribute {local} appears twice"));
        }
        attrs.push(Attr {
            prefix: prefix.to_string(),
            local: local.to_string(),
            ns,
            value,
        });
    }
    Ok(Element {
        prefix: prefix.to_string(),
        local: local.to_string(),
        ns: bound(prefix)?,
        attrs,
        decls,
        children: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c14n(xml: &str) -> String {
        let root = parse(xml).unwrap();
        String::from_utf8(C14n::default().canonicalize(&root)).unwrap()
    }

    #[test]
    fn should_parse_elements_attributes_text_and_namespaces() {
        // given
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
            <!-- a comment -->
            <a:root xmlns:a="urn:a" xmlns="urn:d" id='1' a:kind="x&amp;y"><child>t&lt;1<![CDATA[<raw>]]>&#x41;&#66;</child><a:empty/></a:root>"#;
        // when
        let root = parse(xml).unwrap();
        // then
        assert!(root.is("urn:a", "root"));
        assert_eq!(root.attr("id"), Some("1"));
        assert_eq!(root.attr("kind"), None);
        assert_eq!(root.attrs[1].ns, "urn:a");
        assert_eq!(root.attrs[1].value, "x&y");
        let child = root.children_named("urn:d", "child").next().unwrap();
        assert_eq!(child.text(), "t<1<raw>AB");
        assert_eq!(root.descendants("urn:a", "empty").len(), 1);
    }

    #[test]
    fn should_refuse_doctype_entities_and_processing_instructions() {
        // given
        let documents = [
            r#"<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>"#,
            r#"<!DOCTYPE a SYSTEM "http://evil.test/a.dtd"><a/>"#,
            "<a>&x;</a>",
            "<a><!DOCTYPE b></a>",
            "<?pi x?><a/>",
            "<a><?pi x?></a>",
            r#"<?xml version="1.0" encoding="UTF-16"?><a/>"#,
        ];
        // when
        let accepted: Vec<_> = documents.iter().filter(|d| parse(d).is_ok()).collect();
        // then
        assert!(accepted.is_empty(), "accepted: {accepted:?}");
        assert_eq!(parse(documents[0]), Err(XmlError("DOCTYPE is not allowed".into())));
    }

    #[test]
    fn should_refuse_malformed_documents() {
        // given
        let documents = [
            "",
            "text",
            "<a>",
            "<a></b>",
            "<a/><b/>",
            "<a/>trailing",
            "<a x='1' x='2'/>",
            "<a xmlns:p='urn:p' xmlns:q='urn:p' p:x='1' q:x='2'/>",
            "<p:a/>",
            "<a p:x='1'/>",
            "<a x=1/>",
            "<a x='<'/>",
            "<a x='1'y='2'/>",
            "<a>]]></a>",
            "<a>&#0;</a>",
            "<a>&#xD800;</a>",
            "<a>\u{1}</a>",
            "<a:b:c xmlns:a='urn:a'/>",
            "<a xmlns:p=''/>",
            "<1a/>",
            "<a><!-- -- --></a>",
        ];
        // when
        let accepted: Vec<_> = documents.iter().filter(|d| parse(d).is_ok()).collect();
        // then
        assert!(accepted.is_empty(), "accepted: {accepted:?}");
    }

    #[test]
    fn should_refuse_the_quadratic_document_at_once_and_read_a_dense_one_in_linear_time() {
        // given: the review's document - one element with 5,000 prefix declarations and 15,000 children that
        // each made the reader copy and search all of them - and the densest relative the caps still allow
        let declarations = |count: usize| (0..count).map(|n| format!(" xmlns:p{n}=\"u\"")).collect::<String>();
        let children = "<p0:c/>".repeat(15_000);
        let letters = |n: usize| [n / 676, n / 26 % 26, n % 26].map(|d| (b'a' + d as u8) as char);
        let pathological = format!(
            "<r{}>{}</r>",
            (0..5_000)
                .map(|n| format!(" xmlns:{}=\"u\"", String::from_iter(letters(n))))
                .collect::<String>(),
            "<c/>".repeat(15_000)
        );
        let nested = format!(
            "{}{children}{}",
            (0..MAX_DEPTH - 1)
                .map(|level| format!(
                    "<r{}>",
                    declarations(MAX_DECLARATIONS).replace(":p", &format!(":p{level}x"))
                ))
                .collect::<String>()
                .replacen("p0x0=", "p0=", 1),
            "</r>".repeat(MAX_DEPTH - 1)
        );
        assert!(pathological.len() < 128 * 1024, "{}", pathological.len());
        // when
        let started = std::time::Instant::now();
        let refused = parse(&pathological);
        let refused_in = started.elapsed();
        let started = std::time::Instant::now();
        let dense = parse(&nested).unwrap();
        let dense_in = started.elapsed();
        // then
        assert!(
            refused
                .unwrap_err()
                .0
                .starts_with("More than 128 attributes on one element"),
        );
        assert!(refused_in.as_millis() < 100, "{refused_in:?}");
        assert_eq!(dense.descendants("u", "c").len(), 15_000);
        assert!(dense_in.as_millis() < 1_000, "{dense_in:?}");
    }

    #[test]
    fn should_cap_attributes_declarations_and_elements() {
        // given
        let attributes = |count: usize| (0..count).map(|n| format!(" a{n}=''")).collect::<String>();
        let declarations = |count: usize| (0..count).map(|n| format!(" xmlns:p{n}='u'")).collect::<String>();
        let siblings = |count: usize| format!("<r>{}</r>", "<c/>".repeat(count - 1));
        // when / then
        assert!(parse(&format!("<a{}/>", attributes(MAX_ATTRIBUTES))).is_ok());
        assert!(
            parse(&format!("<a{}/>", attributes(MAX_ATTRIBUTES + 1)))
                .unwrap_err()
                .0
                .starts_with("More than 128 attributes on one element")
        );
        assert!(parse(&format!("<a{}/>", declarations(MAX_DECLARATIONS))).is_ok());
        assert_eq!(
            parse(&format!("<a{}/>", declarations(MAX_DECLARATIONS + 1))),
            Err(XmlError("More than 64 namespace declarations on <a>".into()))
        );
        assert!(parse(&siblings(MAX_ELEMENTS)).is_ok());
        assert_eq!(
            parse(&siblings(MAX_ELEMENTS + 1)),
            Err(XmlError("More than 100000 elements".into()))
        );
    }

    #[test]
    fn should_end_a_prefix_binding_with_its_element() {
        // given: p is rebound inside and must read as the outer binding again after it, then be gone
        let xml = "<r><a xmlns:p='urn:1'><b xmlns:p='urn:2'><p:x/></b><p:y/></a><c/></r>";
        // when
        let root = parse(xml).unwrap();
        let leaked = parse("<r><a xmlns:p='urn:1'/><p:x/></r>");
        // then
        assert_eq!(root.descendants("urn:2", "x").len(), 1);
        assert_eq!(root.descendants("urn:1", "y").len(), 1);
        assert_eq!(leaked, Err(XmlError("Namespace prefix p is not declared".into())));
        assert_eq!(root.to_xml(), xml.replace('\'', "\""));
    }

    #[test]
    fn should_refuse_nesting_deeper_than_the_limit() {
        // given
        let nested = |depth: usize| format!("{}{}", "<a>".repeat(depth), "</a>".repeat(depth));
        // when
        let at_limit = parse(&nested(MAX_DEPTH));
        let over_limit = parse(&nested(MAX_DEPTH + 1));
        // then
        assert!(at_limit.is_ok());
        assert_eq!(over_limit, Err(XmlError("Elements nested deeper than 64".into())));
    }

    #[test]
    fn should_normalize_line_ends_and_attribute_white_space() {
        // given
        let xml = "<a x='1\t2\r\n3&#10;4'>l1\r\nl2\rl3&#13;</a>";
        // when
        let root = parse(xml).unwrap();
        // then
        assert_eq!(root.attr("x"), Some("1 2 3\n4"));
        assert_eq!(root.text(), "l1\nl2\nl3\r");
    }

    #[test]
    fn should_canonicalize_as_the_exclusive_c14n_specification_says() {
        // given: attribute order, empty element, escapes, superfluous declarations
        let xml = "<n1:a xmlns:n1='urn:1' xmlns:unused='urn:u' b='2' a='1' n1:c=\"3\"><e x='&quot;&#9;&#10;&#13;&lt;>'>&gt;&amp;&#13;</e><n1:f/></n1:a>";
        // when
        let canonical = c14n(xml);
        // then
        assert_eq!(
            canonical,
            "<n1:a xmlns:n1=\"urn:1\" a=\"1\" b=\"2\" n1:c=\"3\"><e x=\"&quot;&#x9;&#xA;&#xD;&lt;>\">&gt;&amp;&#xD;</e><n1:f></n1:f></n1:a>"
        );
    }

    #[test]
    fn should_declare_a_namespace_where_it_is_first_visibly_used() {
        // given: exc-c14n specification §2.2 example shape; xsi is used only by the attribute
        let xml = "<a xmlns='urn:d' xmlns:p='urn:p' xmlns:xsi='urn:xsi'><p:b><c xmlns='' xsi:t='p:x'/><d/></p:b></a>";
        // when
        let canonical = c14n(xml);
        // then
        assert_eq!(
            canonical,
            "<a xmlns=\"urn:d\"><p:b xmlns:p=\"urn:p\"><c xmlns=\"\" xmlns:xsi=\"urn:xsi\" xsi:t=\"p:x\"></c><d></d></p:b></a>"
        );
    }

    #[test]
    fn should_canonicalize_a_subtree_without_the_ancestors_unused_namespaces() {
        // given
        let root = parse("<r xmlns='urn:d' xmlns:p='urn:p' xmlns:q='urn:q'><p:a><b q:x='1'/></p:a></r>").unwrap();
        let apex = root.descendants("urn:p", "a")[0];
        // when
        let canonical = String::from_utf8(C14n::default().canonicalize(apex)).unwrap();
        // then
        assert_eq!(
            canonical,
            "<p:a xmlns:p=\"urn:p\"><b xmlns=\"urn:d\" xmlns:q=\"urn:q\" q:x=\"1\"></b></p:a>"
        );
    }

    #[test]
    fn should_keep_inclusive_prefixes_that_are_in_scope() {
        // given: xs is used only inside an attribute value, which exclusive c14n cannot see
        let root = parse("<r xmlns:xs='urn:xs' xmlns:xsi='urn:xsi' xmlns='urn:d'><a xsi:type='xs:string'><b/></a></r>")
            .unwrap();
        let apex = root.elements().next().unwrap();
        let inherited = scope_of(&root, apex).unwrap();
        let prefixes = ["xs".to_string(), "#default".to_string(), "absent".to_string()];
        // when
        let c14n = C14n {
            omit: None,
            inclusive_prefixes: &prefixes,
            inherited: &inherited,
        };
        let canonical = String::from_utf8(c14n.canonicalize(apex)).unwrap();
        // then
        assert_eq!(
            canonical,
            "<a xmlns=\"urn:d\" xmlns:xs=\"urn:xs\" xmlns:xsi=\"urn:xsi\" xsi:type=\"xs:string\"><b></b></a>"
        );
    }

    #[test]
    fn should_leave_out_the_omitted_element() {
        // given
        let root = parse("<a><b/><sig><b/></sig>t</a>").unwrap();
        let signature = root.descendants("", "sig")[0];
        // when
        let c14n = C14n {
            omit: Some(signature),
            ..C14n::default()
        };
        let canonical = String::from_utf8(c14n.canonicalize(&root)).unwrap();
        // then
        assert_eq!(canonical, "<a><b></b>t</a>");
    }

    #[test]
    fn should_serialize_with_declarations_first_and_attributes_by_name() {
        // given
        let built = Element::new("p:a", "urn:p")
            .with_attr("Z", "1")
            .with_attr("B", "a\"<&>\n")
            .with_child(Element::new("q:b", "urn:q").with_text("x\r<&>"))
            .with_child(Element::new("p:c", "urn:p"))
            .with_child(Element::new("d", "urn:d").with_child(Element::new("e", "urn:d")));
        // when
        let xml = built.to_xml();
        // then
        assert_eq!(
            xml,
            "<p:a xmlns:p=\"urn:p\" B=\"a&quot;&lt;&amp;&gt;&#10;\" Z=\"1\"><q:b xmlns:q=\"urn:q\">x&#13;&lt;&amp;&gt;</q:b><p:c/><d xmlns=\"urn:d\"><e/></d></p:a>"
        );
        assert_eq!(parse(&xml).unwrap().descendants("urn:d", "e").len(), 1);
    }

    #[test]
    fn should_survive_a_round_trip_through_the_writer() {
        // given
        let xml = "<a xmlns=\"urn:d\" xmlns:x=\"urn:x\" k=\"v\"><x:b>t&#13;\n</x:b><c xmlns=\"\"/></a>";
        // when
        let written = parse(xml).unwrap().to_xml();
        // then
        assert_eq!(written, xml);
        assert_eq!(c14n(&written), c14n(xml));
    }
}
