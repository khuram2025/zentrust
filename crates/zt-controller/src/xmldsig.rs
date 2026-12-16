//! A strict XML reader, exclusive canonicalization and XML signature
//! verification: just enough for SAML 2.0 responses (ADR 0012).
//!
//! The reader refuses everything SAML does not need and attackers like:
//! DTDs and entity declarations (so no external entities or entity
//! expansion), processing instructions and comments (comments inside
//! signed text are a known way to make two readers see different values).
//!
//! Verification accepts one shape only, the one every mainstream identity
//! provider produces: an enveloped signature that is a direct child of the
//! signed element, one `Reference` whose URI is `#` + that element's `ID`,
//! the transforms enveloped-signature then exclusive canonicalization, and
//! SHA-256 or stronger digests and signatures (RSA PKCS#1 v1.5 or ECDSA).
//! Keys come only from the configured certificates; any `KeyInfo` in the
//! message is ignored. Callers read values only from the element that was
//! verified (or its descendants), never by searching the whole document,
//! which is what defeats signature wrapping.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use std::collections::BTreeMap;
use thiserror::Error;

pub const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

/// Largest document accepted.
pub const MAX_LEN: usize = 256 * 1024;
const MAX_DEPTH: usize = 64;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("malformed XML: {0}")]
    Xml(String),
    #[error("signature refused: {0}")]
    Signature(String),
}

fn xml(m: impl Into<String>) -> Error {
    Error::Xml(m.into())
}

fn sig(m: impl Into<String>) -> Error {
    Error::Signature(m.into())
}

#[derive(Debug, Clone)]
pub struct Attr {
    pub prefix: String,
    pub local: String,
    /// Namespace URI; empty for unprefixed attributes.
    pub ns: String,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct Element {
    pub prefix: String,
    pub local: String,
    /// Namespace URI; empty when in no namespace.
    pub ns: String,
    pub attrs: Vec<Attr>,
    /// Namespace declarations on this element: prefix ("" for the
    /// default namespace) and URI.
    pub decls: Vec<(String, String)>,
    pub parent: Option<usize>,
    pub children: Vec<usize>,
}

#[derive(Debug, Clone)]
pub enum Node {
    Element(Element),
    Text(String),
}

/// A parsed document. Node 0 is the root element.
#[derive(Debug)]
pub struct Doc {
    nodes: Vec<Node>,
}

fn unescape(raw: &str, attr: bool) -> Result<String, Error> {
    // line ends first (XML 1.0 section 2.11), then attribute value
    // normalization for literal whitespace, then references
    let raw = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw.as_str();
    while let Some(i) = rest.find('&') {
        let lit = &rest[..i];
        if attr {
            out.extend(
                lit.chars()
                    .map(|c| if c == '\t' || c == '\n' { ' ' } else { c }),
            );
        } else {
            out.push_str(lit);
        }
        let end = rest[i..]
            .find(';')
            .ok_or_else(|| xml("unterminated reference"))?;
        let name = &rest[i + 1..i + end];
        let c = match name {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "apos" => '\'',
            "quot" => '"',
            _ => {
                let n = if let Some(h) = name.strip_prefix("#x") {
                    u32::from_str_radix(h, 16).ok()
                } else if let Some(d) = name.strip_prefix('#') {
                    d.parse().ok()
                } else {
                    return Err(xml(format!("unknown entity &{name};")));
                };
                n.and_then(char::from_u32)
                    .filter(|c| !matches!(*c as u32, 0..=8 | 0xB | 0xC | 0xE..=0x1F))
                    .ok_or_else(|| xml("bad character reference"))?
            }
        };
        out.push(c);
        rest = &rest[i + end + 1..];
    }
    if attr {
        out.extend(
            rest.chars()
                .map(|c| if c == '\t' || c == '\n' { ' ' } else { c }),
        );
    } else {
        out.push_str(rest);
    }
    Ok(out)
}

/// The namespace URI bound to prefix `p` for a new element with
/// declarations `decls` under `parent`.
fn resolve(
    nodes: &[Node],
    decls: &[(String, String)],
    parent: Option<usize>,
    p: &str,
) -> Option<String> {
    if p == "xml" {
        return Some(XML_NS.into());
    }
    if let Some((_, u)) = decls.iter().find(|(q, _)| q == p) {
        return Some(u.clone());
    }
    let mut at = parent;
    while let Some(i) = at {
        let Node::Element(a) = &nodes[i] else {
            break;
        };
        if let Some((_, u)) = a.decls.iter().find(|(q, _)| q == p) {
            return Some(u.clone());
        }
        at = a.parent;
    }
    None
}

impl Doc {
    pub fn parse(text: &str) -> Result<Doc, Error> {
        use xmlparser::{ElementEnd, Token, Tokenizer};
        if text.len() > MAX_LEN {
            return Err(xml("document too large"));
        }
        let mut nodes: Vec<Node> = Vec::new();
        let mut stack: Vec<usize> = Vec::new();
        let mut done = false;
        // pending element while its attributes are read
        let mut open: Option<Element> = None;
        for tok in Tokenizer::from(text) {
            let tok = tok.map_err(|e| xml(e.to_string()))?;
            match tok {
                Token::Declaration { .. } => {}
                Token::ProcessingInstruction { .. } => {
                    return Err(xml("processing instructions are not accepted"));
                }
                Token::Comment { .. } => return Err(xml("comments are not accepted")),
                Token::DtdStart { .. }
                | Token::EmptyDtd { .. }
                | Token::EntityDeclaration { .. }
                | Token::DtdEnd { .. } => return Err(xml("DTDs are not accepted")),
                Token::ElementStart { prefix, local, .. } => {
                    if done {
                        return Err(xml("more than one root element"));
                    }
                    if stack.len() >= MAX_DEPTH {
                        return Err(xml("nested too deeply"));
                    }
                    open = Some(Element {
                        prefix: prefix.as_str().into(),
                        local: local.as_str().into(),
                        ns: String::new(),
                        attrs: Vec::new(),
                        decls: Vec::new(),
                        parent: stack.last().copied(),
                        children: Vec::new(),
                    });
                }
                Token::Attribute {
                    prefix,
                    local,
                    value,
                    ..
                } => {
                    let e = open.as_mut().ok_or_else(|| xml("stray attribute"))?;
                    let v = unescape(value.as_str(), true)?;
                    let (p, l) = (prefix.as_str(), local.as_str());
                    if p == "xmlns" {
                        if l == "xml" || l == "xmlns" || v.is_empty() {
                            return Err(xml("bad namespace declaration"));
                        }
                        e.decls.push((l.into(), v));
                    } else if p.is_empty() && l == "xmlns" {
                        e.decls.push((String::new(), v));
                    } else {
                        if e.attrs.iter().any(|a| a.prefix == p && a.local == l) {
                            return Err(xml("duplicate attribute"));
                        }
                        e.attrs.push(Attr {
                            prefix: p.into(),
                            local: l.into(),
                            ns: String::new(),
                            value: v,
                        });
                    }
                    if e.decls.len() + e.attrs.len() > 64 {
                        return Err(xml("too many attributes"));
                    }
                }
                Token::ElementEnd { end, .. } => match end {
                    ElementEnd::Open | ElementEnd::Empty => {
                        let mut e = open.take().ok_or_else(|| xml("stray tag end"))?;
                        let mut seen = std::collections::BTreeSet::new();
                        if !e.decls.iter().all(|(p, _)| seen.insert(p.clone())) {
                            return Err(xml("duplicate namespace declaration"));
                        }
                        let id = nodes.len();
                        // resolve names against the declarations in scope
                        let lookup = |p: &str| resolve(&nodes, &e.decls, e.parent, p);
                        e.ns = match lookup(&e.prefix) {
                            Some(u) => u,
                            None if e.prefix.is_empty() => String::new(),
                            None => return Err(xml(format!("unbound prefix {}", e.prefix))),
                        };
                        let mut attrs = std::mem::take(&mut e.attrs);
                        for a in &mut attrs {
                            if !a.prefix.is_empty() {
                                a.ns = resolve(&nodes, &e.decls, e.parent, &a.prefix)
                                    .ok_or_else(|| xml(format!("unbound prefix {}", a.prefix)))?;
                            }
                        }
                        for (i, a) in attrs.iter().enumerate() {
                            if attrs[..i]
                                .iter()
                                .any(|b| b.ns == a.ns && b.local == a.local)
                            {
                                return Err(xml("duplicate attribute"));
                            }
                        }
                        e.attrs = attrs;
                        if let Some(&p) = stack.last()
                            && let Node::Element(pe) = &mut nodes[p]
                        {
                            pe.children.push(id);
                        }
                        nodes.push(Node::Element(e));
                        if matches!(end, ElementEnd::Open) {
                            stack.push(id);
                        } else if stack.is_empty() {
                            done = true;
                        }
                    }
                    ElementEnd::Close(prefix, local) => {
                        let id = stack.pop().ok_or_else(|| xml("unbalanced end tag"))?;
                        let Node::Element(e) = &nodes[id] else {
                            return Err(xml("unbalanced end tag"));
                        };
                        if e.prefix != prefix.as_str() || e.local != local.as_str() {
                            return Err(xml("mismatched end tag"));
                        }
                        if stack.is_empty() {
                            done = true;
                        }
                    }
                },
                Token::Text { text } | Token::Cdata { text, .. } => {
                    let cdata = matches!(tok, Token::Cdata { .. });
                    let Some(&p) = stack.last() else {
                        if text.as_str().trim().is_empty() && !cdata {
                            continue;
                        }
                        return Err(xml("text outside the root element"));
                    };
                    let t = if cdata {
                        text.as_str().replace("\r\n", "\n").replace('\r', "\n")
                    } else {
                        unescape(text.as_str(), false)?
                    };
                    let id = nodes.len();
                    // merge adjacent text (text next to CDATA) into one node
                    let last = match &nodes[p] {
                        Node::Element(pe) => pe.children.last().copied(),
                        Node::Text(_) => None,
                    };
                    if let Some(last) = last
                        && let Node::Text(prev) = &mut nodes[last]
                    {
                        prev.push_str(&t);
                        continue;
                    }
                    nodes.push(Node::Text(t));
                    if let Node::Element(pe) = &mut nodes[p] {
                        pe.children.push(id);
                    }
                }
            }
        }
        if !done || !stack.is_empty() {
            return Err(xml("unexpected end of document"));
        }
        Ok(Doc { nodes })
    }

    pub fn root(&self) -> usize {
        0
    }

    pub fn element(&self, id: usize) -> &Element {
        match &self.nodes[id] {
            Node::Element(e) => e,
            Node::Text(_) => unreachable!("not an element"),
        }
    }

    /// Whether `id` is the element `{ns}local`.
    pub fn is(&self, id: usize, ns: &str, local: &str) -> bool {
        matches!(&self.nodes[id], Node::Element(e) if e.ns == ns && e.local == local)
    }

    /// Unprefixed attribute value.
    pub fn attr(&self, id: usize, name: &str) -> Option<&str> {
        self.element(id)
            .attrs
            .iter()
            .find(|a| a.ns.is_empty() && a.local == name)
            .map(|a| a.value.as_str())
    }

    /// Child elements named `{ns}local`.
    pub fn children<'a>(
        &'a self,
        id: usize,
        ns: &'a str,
        local: &'a str,
    ) -> impl Iterator<Item = usize> + 'a {
        self.element(id)
            .children
            .iter()
            .copied()
            .filter(move |&c| self.is(c, ns, local))
    }

    /// The only child element named `{ns}local`; errors if there are none
    /// or several.
    pub fn only_child(&self, id: usize, ns: &str, local: &str) -> Result<usize, Error> {
        let mut it = self.children(id, ns, local);
        match (it.next(), it.next()) {
            (Some(c), None) => Ok(c),
            (None, _) => Err(xml(format!("no {local} element"))),
            _ => Err(xml(format!("more than one {local} element"))),
        }
    }

    /// All text inside `id`, concatenated.
    pub fn text(&self, id: usize) -> String {
        let mut out = String::new();
        self.text_into(id, &mut out);
        out
    }

    fn text_into(&self, id: usize, out: &mut String) {
        match &self.nodes[id] {
            Node::Text(t) => out.push_str(t),
            Node::Element(e) => {
                for &c in &e.children {
                    self.text_into(c, out);
                }
            }
        }
    }

    /// Every element in document order.
    pub fn elements(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.nodes.len()).filter(|&i| matches!(self.nodes[i], Node::Element(_)))
    }

    fn in_scope(&self, id: usize, prefix: &str) -> Option<&str> {
        if prefix == "xml" {
            return None;
        }
        let mut at = Some(id);
        while let Some(i) = at {
            let e = self.element(i);
            if let Some((_, u)) = e.decls.iter().find(|(p, _)| p == prefix) {
                return Some(u.as_str());
            }
            at = e.parent;
        }
        None
    }

    /// Exclusive XML canonicalization (without comments) of the subtree
    /// at `id`, leaving out the subtree at `exclude`. `inclusive` is the
    /// InclusiveNamespaces PrefixList (`#default` for the default
    /// namespace).
    pub fn exc_c14n(&self, id: usize, exclude: Option<usize>, inclusive: &[String]) -> String {
        let mut out = String::new();
        self.c14n_into(id, exclude, inclusive, &BTreeMap::new(), &mut out);
        out
    }

    fn c14n_into(
        &self,
        id: usize,
        exclude: Option<usize>,
        inclusive: &[String],
        rendered: &BTreeMap<String, String>,
        out: &mut String,
    ) {
        if Some(id) == exclude {
            return;
        }
        let e = match &self.nodes[id] {
            Node::Text(t) => {
                escape_text(t, out);
                return;
            }
            Node::Element(e) => e,
        };
        // namespaces visibly used here, plus the inclusive prefixes
        let mut want: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        want.insert(e.prefix.clone());
        for a in &e.attrs {
            if !a.prefix.is_empty() && a.prefix != "xml" {
                want.insert(a.prefix.clone());
            }
        }
        for p in inclusive {
            let p = if p == "#default" { "" } else { p.as_str() };
            if self.in_scope(id, p).is_some() {
                want.insert(p.to_string());
            }
        }
        let mut now = rendered.clone();
        let mut decls: Vec<(String, String)> = Vec::new();
        for p in want {
            if p == "xml" {
                continue;
            }
            let v = self.in_scope(id, &p).unwrap_or("").to_string();
            if p.is_empty() && v.is_empty() {
                // xmlns="" only to undo a default namespace an output
                // ancestor declared
                if now.get("").is_some_and(|d| !d.is_empty()) {
                    decls.push((p.clone(), v.clone()));
                    now.insert(p, v);
                }
                continue;
            }
            if now.get(&p) != Some(&v) {
                decls.push((p.clone(), v.clone()));
                now.insert(p, v);
            }
        }
        // BTreeSet order already puts "" first, then prefixes by name
        let qname = |p: &str, l: &str| {
            if p.is_empty() {
                l.to_string()
            } else {
                format!("{p}:{l}")
            }
        };
        out.push('<');
        out.push_str(&qname(&e.prefix, &e.local));
        for (p, v) in &decls {
            if p.is_empty() {
                out.push_str(" xmlns=\"");
            } else {
                out.push_str(" xmlns:");
                out.push_str(p);
                out.push_str("=\"");
            }
            escape_attr(v, out);
            out.push('"');
        }
        let mut attrs: Vec<&Attr> = e.attrs.iter().collect();
        attrs.sort_by(|a, b| (&a.ns, &a.local).cmp(&(&b.ns, &b.local)));
        for a in attrs {
            out.push(' ');
            out.push_str(&qname(&a.prefix, &a.local));
            out.push_str("=\"");
            escape_attr(&a.value, out);
            out.push('"');
        }
        out.push('>');
        for &c in &e.children {
            self.c14n_into(c, exclude, inclusive, &now, out);
        }
        out.push_str("</");
        out.push_str(&qname(&e.prefix, &e.local));
        out.push('>');
    }
}

fn escape_text(t: &str, out: &mut String) {
    for c in t.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

fn escape_attr(t: &str, out: &mut String) {
    for c in t.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

/// Escapes text for building XML.
pub fn escape(t: &str) -> String {
    let mut out = String::new();
    escape_attr(t, &mut out);
    out.replace('>', "&gt;")
}

/// A public key from a configured certificate.
#[derive(Debug, Clone)]
pub enum Key {
    Rsa(Vec<u8>),
    P256(Vec<u8>),
    P384(Vec<u8>),
}

/// Reads the keys of every certificate in `pem`.
pub fn keys_from_pem(pem: &str) -> Result<Vec<Key>, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;
    let mut keys = Vec::new();
    for der in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let der = der.map_err(|_| "the certificate PEM cannot be read".to_string())?;
        let (_, cert) = x509_parser::parse_x509_certificate(&der)
            .map_err(|_| "the certificate cannot be parsed".to_string())?;
        let spki = &cert.tbs_certificate.subject_pki;
        let alg = spki.algorithm.algorithm.to_id_string();
        let bits = spki.subject_public_key.data.to_vec();
        let key = match alg.as_str() {
            "1.2.840.113549.1.1.1" => Key::Rsa(bits),
            "1.2.840.10045.2.1" => {
                let curve = spki
                    .algorithm
                    .parameters
                    .as_ref()
                    .and_then(|p| p.as_oid().ok())
                    .map(|o| o.to_id_string());
                match curve.as_deref() {
                    Some("1.2.840.10045.3.1.7") => Key::P256(bits),
                    Some("1.3.132.0.34") => Key::P384(bits),
                    _ => return Err("only P-256 and P-384 EC keys are supported".into()),
                }
            }
            _ => return Err("the certificate must have an RSA or EC key".into()),
        };
        keys.push(key);
    }
    if keys.is_empty() {
        return Err("no certificate found in the PEM".into());
    }
    Ok(keys)
}

fn algorithm_for(uri: &str, key: &Key) -> Option<&'static dyn VerificationAlgorithm> {
    Some(match (uri, key) {
        ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", Key::Rsa(_)) => {
            &signature::RSA_PKCS1_2048_8192_SHA256
        }
        ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", Key::Rsa(_)) => {
            &signature::RSA_PKCS1_2048_8192_SHA384
        }
        ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", Key::Rsa(_)) => {
            &signature::RSA_PKCS1_2048_8192_SHA512
        }
        ("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", Key::P256(_)) => {
            &signature::ECDSA_P256_SHA256_FIXED
        }
        ("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384", Key::P384(_)) => {
            &signature::ECDSA_P384_SHA384_FIXED
        }
        _ => return None,
    })
}

fn digest_for(uri: &str) -> Option<&'static ring::digest::Algorithm> {
    Some(match uri {
        "http://www.w3.org/2001/04/xmlenc#sha256" => &ring::digest::SHA256,
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => &ring::digest::SHA384,
        "http://www.w3.org/2001/04/xmlenc#sha512" => &ring::digest::SHA512,
        _ => return None,
    })
}

fn b64(s: &str) -> Result<Vec<u8>, Error> {
    let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    STANDARD
        .decode(clean)
        .map_err(|_| sig("bad base64 in the signature"))
}

/// The PrefixList of an InclusiveNamespaces child of `id`, if any.
fn inclusive_prefixes(doc: &Doc, id: usize) -> Result<Vec<String>, Error> {
    let mut it = doc.children(id, EXC_C14N, "InclusiveNamespaces");
    let Some(n) = it.next() else {
        return Ok(Vec::new());
    };
    if it.next().is_some() {
        return Err(sig("more than one InclusiveNamespaces"));
    }
    Ok(doc
        .attr(n, "PrefixList")
        .unwrap_or("")
        .split_ascii_whitespace()
        .map(String::from)
        .collect())
}

/// The `ID` attribute of `id`, which must be unique in the document.
pub fn unique_id(doc: &Doc, id: usize) -> Result<&str, Error> {
    let v = doc
        .attr(id, "ID")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| sig("the signed element has no ID"))?;
    let clashes = doc
        .elements()
        .flat_map(|e| doc.element(e).attrs.iter())
        .filter(|a| {
            a.ns.is_empty() && matches!(a.local.as_str(), "ID" | "Id" | "id") && a.value == v
        })
        .count();
    if clashes != 1 {
        return Err(sig("the signed element's ID is not unique"));
    }
    Ok(v)
}

/// Whether `id` carries an enveloped signature (a `ds:Signature` child).
pub fn is_signed(doc: &Doc, id: usize) -> bool {
    doc.children(id, DSIG, "Signature").next().is_some()
}

/// Verifies the enveloped signature on element `id` against `keys`.
pub fn verify(doc: &Doc, id: usize, keys: &[Key]) -> Result<(), Error> {
    let sig_el = doc
        .only_child(id, DSIG, "Signature")
        .map_err(|_| sig("the element must carry exactly one signature"))?;
    let ref_id = unique_id(doc, id)?;
    let si = doc
        .only_child(sig_el, DSIG, "SignedInfo")
        .map_err(|e| sig(e.to_string()))?;
    let cm = doc
        .only_child(si, DSIG, "CanonicalizationMethod")
        .map_err(|e| sig(e.to_string()))?;
    if doc.attr(cm, "Algorithm") != Some(EXC_C14N) {
        return Err(sig("SignedInfo must use exclusive canonicalization"));
    }
    let si_prefixes = inclusive_prefixes(doc, cm)?;
    let sm = doc
        .only_child(si, DSIG, "SignatureMethod")
        .map_err(|e| sig(e.to_string()))?;
    let sig_alg = doc.attr(sm, "Algorithm").unwrap_or("");
    let reference = doc
        .only_child(si, DSIG, "Reference")
        .map_err(|_| sig("exactly one Reference is accepted"))?;
    if doc.attr(reference, "URI") != Some(&format!("#{ref_id}")) {
        return Err(sig("the Reference does not point at the signed element"));
    }
    let transforms = doc
        .only_child(reference, DSIG, "Transforms")
        .map_err(|e| sig(e.to_string()))?;
    let ts: Vec<usize> = doc.children(transforms, DSIG, "Transform").collect();
    if ts.len() != 2
        || doc
            .element(transforms)
            .children
            .iter()
            .any(|&c| matches!(&doc.nodes[c], Node::Element(_)) && !doc.is(c, DSIG, "Transform"))
        || doc.attr(ts[0], "Algorithm") != Some(ENVELOPED)
        || doc.attr(ts[1], "Algorithm") != Some(EXC_C14N)
    {
        return Err(sig(
            "the transforms must be enveloped-signature then exclusive canonicalization",
        ));
    }
    let ref_prefixes = inclusive_prefixes(doc, ts[1])?;
    let dm = doc
        .only_child(reference, DSIG, "DigestMethod")
        .map_err(|e| sig(e.to_string()))?;
    let digest_alg = digest_for(doc.attr(dm, "Algorithm").unwrap_or(""))
        .ok_or_else(|| sig("the digest must be SHA-256 or stronger"))?;
    let dv = doc
        .only_child(reference, DSIG, "DigestValue")
        .map_err(|e| sig(e.to_string()))?;
    let want = b64(&doc.text(dv))?;
    let canon = doc.exc_c14n(id, Some(sig_el), &ref_prefixes);
    let got = ring::digest::digest(digest_alg, canon.as_bytes());
    if got.as_ref() != want.as_slice() {
        return Err(sig("the signed content was changed"));
    }
    let sv = doc
        .only_child(sig_el, DSIG, "SignatureValue")
        .map_err(|e| sig(e.to_string()))?;
    let sig_bytes = b64(&doc.text(sv))?;
    let signed = doc.exc_c14n(si, None, &si_prefixes);
    let mut supported = false;
    for k in keys {
        let Some(alg) = algorithm_for(sig_alg, k) else {
            continue;
        };
        supported = true;
        let raw = match k {
            Key::Rsa(b) | Key::P256(b) | Key::P384(b) => b,
        };
        if UnparsedPublicKey::new(alg, raw)
            .verify(signed.as_bytes(), &sig_bytes)
            .is_ok()
        {
            return Ok(());
        }
    }
    if !supported {
        return Err(sig(format!(
            "signature algorithm {sig_alg} is not accepted with the configured certificate"
        )));
    }
    Err(sig(
        "the signature does not match the configured certificate",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_dtds_comments_and_unknown_entities() {
        for bad in [
            "<!DOCTYPE a [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><a>&x;</a>",
            "<!DOCTYPE a><a/>",
            "<a><!-- x --></a>",
            "<a><?pi x?></a>",
            "<a>&nbsp;</a>",
            "<a><b></a>",
            "<a/><b/>",
            "<p:a/>",
            "<a x='1' x='2'/>",
            "<a xmlns:p='u' xmlns:q='u' p:x='1' q:x='2'/>",
        ] {
            assert!(Doc::parse(bad).is_err(), "{bad}");
        }
    }

    // Examples from the Exclusive XML Canonicalization recommendation and
    // C14N (section 3.3 style), checked by hand.
    #[test]
    fn exclusive_canonical_form() {
        let doc = Doc::parse(
            "<n0:local xmlns:n0=\"foo:bar\" xmlns:n3=\"ftp://example.org\"><n1:elem2 xmlns:n1=\"http://example.net\" xml:lang=\"en\"><n3:stuff xmlns:n3=\"ftp://example.org\"/></n1:elem2></n0:local>",
        )
        .unwrap();
        let elem2 = doc.element(0).children[0];
        assert_eq!(
            doc.exc_c14n(elem2, None, &[]),
            "<n1:elem2 xmlns:n1=\"http://example.net\" xml:lang=\"en\"><n3:stuff xmlns:n3=\"ftp://example.org\"></n3:stuff></n1:elem2>"
        );
        // attributes sorted by namespace URI then name, decls by prefix,
        // empty elements expanded, text and attributes escaped
        let doc = Doc::parse(
            "<e xmlns=\"http://d\" xmlns:b=\"http://b\" xmlns:a=\"http://a\" b:y=\"1\" z=\"&lt;&quot;&#9;\" a:x=\"2\"> &amp; &gt; <![CDATA[<c>]]><f xmlns=\"\"/></e>",
        )
        .unwrap();
        assert_eq!(
            doc.exc_c14n(0, None, &[]),
            "<e xmlns=\"http://d\" xmlns:a=\"http://a\" xmlns:b=\"http://b\" z=\"&lt;&quot;&#x9;\" a:x=\"2\" b:y=\"1\"> &amp; &gt; &lt;c&gt;<f xmlns=\"\"></f></e>"
        );
        // unused declarations dropped unless listed as inclusive
        let doc = Doc::parse("<a xmlns:u=\"http://u\" xmlns:v=\"http://v\"><b/></a>").unwrap();
        assert_eq!(doc.exc_c14n(0, None, &[]), "<a><b></b></a>");
        assert_eq!(
            doc.exc_c14n(0, None, &["v".into()]),
            "<a xmlns:v=\"http://v\"><b></b></a>"
        );
        // line ends normalized; attribute whitespace normalized
        let doc = Doc::parse("<a x=\"1\r\n2&#10;\">l1\r\nl2\rl3</a>").unwrap();
        assert_eq!(
            doc.exc_c14n(0, None, &[]),
            "<a x=\"1 2&#xA;\">l1\nl2\nl3</a>"
        );
    }
}
