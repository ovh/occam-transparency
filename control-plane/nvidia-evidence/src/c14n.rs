//! Canonical XML 1.1 without comments, over the closed subset of XML that
//! NVIDIA's RIMs use (B300-22, route B).
//!
//! ## Not a port, a standard
//!
//! libnvat 2.0.0 hands a RIM's signature to xmlsec and libxml2
//! (attestation-sdk `11b2bfeb`, `nv-attestation-sdk-cpp/src/rim.cpp:204-250`),
//! C code this crate cannot link (`unsafe` stays in occam-nvml). There is no
//! NVIDIA code to port for the canonicalisation: this module writes the W3C
//! rules (Canonical XML Version 1.1, W3C Recommendation 2 May 2008, sections
//! 1 to 2.4 and 2.3's processing model) for the one profile a RIM uses, the
//! decision of 2026-10-15 on question 3 of lot B300-22. Every real RIM
//! committed under `tests/fixtures/nvidia/collateral-20261015/` is held to
//! the digest lxml (libxml2's C14N) computes for it
//! (`tests/fixtures/nvidia/local-route/real-rims.json`), and to its own
//! DigestValue when NVIDIA signed it.
//!
//! ## A closed subset: refuse rather than guess
//!
//! [`parse`] refuses what a RIM never carries and what would make a second
//! reading of the standard a second chance to misread it: a document type
//! declaration (roxmltree refuses one by default, and this module says so
//! before), a comment, a processing instruction, a CDATA section, an
//! attribute in the `xml:` namespace (C14N 1.0 and 1.1 differ only on those:
//! without them the two agree, which lets the vector script use lxml's 1.0),
//! more than [`MAX_NODES`] nodes or a nesting deeper than [`MAX_DEPTH`].
//!
//! ## What is read is what was signed
//!
//! The caller ([`crate::rim`]) never reads a value out of the tree it
//! canonicalised: it digests the canonical bytes, compares the digest with
//! the signed one, and reads the version and the reference values out of
//! those same bytes, parsed again. So a construct this module rendered in
//! a way libxml2 would not can only make a genuine RIM fail its digest
//! (fail closed), never make an unsigned value read as signed.

use roxmltree::{Document, Node, NodeId, ParsingOptions};

/// The C14N 1.1 algorithm's identifier, the only one a RIM's `SignedInfo`
/// may name.
pub const C14N11: &str = "http://www.w3.org/2006/12/xml-c14n11";

/// The `xml:` namespace.
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

/// The most nodes a RIM may hold: a driver RIM of 64 resources holds about
/// 300 (measured on the RIMs of 2026-10-15).
pub const MAX_NODES: u32 = 4096;

/// The deepest nesting: a RIM's is 5 (`SoftwareIdentity`, `Signature`,
/// `SignedInfo`, `Reference`, `Transforms`, `Transform`).
pub const MAX_DEPTH: usize = 16;

/// Why a document was not canonicalised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum C14nRefusal {
    /// The bytes are not well-formed XML, hold too many nodes, or are not
    /// UTF-8.
    #[error("the RIM is not well-formed XML")]
    Parse,
    /// A document type declaration.
    #[error("the RIM carries a document type declaration")]
    Dtd,
    /// A comment.
    #[error("the RIM carries a comment")]
    Comment,
    /// A processing instruction.
    #[error("the RIM carries a processing instruction")]
    ProcessingInstruction,
    /// A CDATA section.
    #[error("the RIM carries a CDATA section")]
    Cdata,
    /// An attribute in the `xml:` namespace.
    #[error("the RIM carries an xml: attribute")]
    XmlAttribute,
    /// A nesting deeper than [`MAX_DEPTH`].
    #[error("the RIM nests too deep")]
    TooDeep,
    /// A qualified name whose text is not the name the parser read.
    #[error("a name of the RIM cannot be read")]
    Name,
}

/// Parse `text` as a RIM may be written, refusing what [`canonicalize`] does
/// not render (see the module's documentation).
///
/// # Errors
///
/// The [`C14nRefusal`] of the first construct refused.
pub fn parse(text: &str) -> Result<Document<'_>, C14nRefusal> {
    if text.contains("<!DOCTYPE") {
        return Err(C14nRefusal::Dtd);
    }
    if text.contains("<![CDATA[") {
        return Err(C14nRefusal::Cdata);
    }
    let options = ParsingOptions { allow_dtd: false, nodes_limit: MAX_NODES, ..ParsingOptions::default() };
    let doc = Document::parse_with_options(text, options).map_err(|_| C14nRefusal::Parse)?;
    for node in doc.descendants() {
        if node.is_comment() {
            return Err(C14nRefusal::Comment);
        }
        if node.is_pi() {
            return Err(C14nRefusal::ProcessingInstruction);
        }
        if node.is_element() && node.attributes().any(|a| a.namespace() == Some(XML_NS)) {
            return Err(C14nRefusal::XmlAttribute);
        }
    }
    Ok(doc)
}

/// The canonical form of `apex` and its descendants, `omit` and its subtree
/// left out.
///
/// The omission is the enveloped-signature transform (W3C XML-Signature
/// section 6.6.4); the form is inclusive C14N's of a document subset: the apex carries
/// every namespace in scope, each descendant only those its parent does not
/// already carry with the same value.
///
/// The whole document's canonical form is `canonicalize(doc,
/// doc.root_element(), ..)`: nothing outside the document element is
/// rendered without comments and processing instructions, which [`parse`]
/// refused.
///
/// # Errors
///
/// [`C14nRefusal::TooDeep`], [`C14nRefusal::Name`].
pub fn canonicalize(doc: &Document<'_>, apex: Node<'_, '_>, omit: Option<NodeId>) -> Result<Vec<u8>, C14nRefusal> {
    let mut out = Vec::with_capacity(doc.input_text().len());
    element(&mut out, doc.input_text(), apex, &[], omit, 0)?;
    Ok(out)
}

/// The namespaces in scope of `node`: (prefix, URI), the default under
/// `None`; an undeclared default (`xmlns=""`) reads as no default.
fn in_scope<'a>(node: Node<'a, '_>) -> Vec<(Option<&'a str>, &'a str)> {
    node.namespaces()
        .filter(|ns| !(ns.name().is_none() && ns.uri().is_empty()))
        .map(|ns| (ns.name(), ns.uri()))
        .collect()
}

/// The qualified name written at `start` of `input` (just after a `<` or at
/// an attribute's name), held to the local name the parser read.
fn qname<'i>(input: &'i str, start: usize, local: &str) -> Result<&'i str, C14nRefusal> {
    let rest = input.get(start..).ok_or(C14nRefusal::Name)?;
    let end = rest
        .find(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>' || c == '=')
        .ok_or(C14nRefusal::Name)?;
    let name = &rest[..end];
    let written_local = name.rsplit(':').next().unwrap_or(name);
    if written_local != local || name.is_empty() {
        return Err(C14nRefusal::Name);
    }
    Ok(name)
}

/// Render one element: C14N section 2.3, "Element Nodes".
fn element<'a>(
    out: &mut Vec<u8>,
    input: &str,
    node: Node<'a, '_>,
    parent_scope: &[(Option<&'a str>, &'a str)],
    omit: Option<NodeId>,
    depth: usize,
) -> Result<(), C14nRefusal> {
    if depth > MAX_DEPTH {
        return Err(C14nRefusal::TooDeep);
    }
    let name = qname(input, node.range().start + 1, node.tag_name().name())?;
    let scope = in_scope(node);
    let parent_default = parent_scope.iter().find(|(p, _)| p.is_none()).map(|(_, u)| *u);
    let own_default = scope.iter().find(|(p, _)| p.is_none()).map(|(_, u)| *u);

    // Namespace declarations, the default first, then by prefix.
    let mut declared: Vec<(Option<&str>, &str)> = Vec::new();
    match (own_default, parent_default) {
        (Some(u), p) if p != Some(u) => declared.push((None, u)),
        (None, Some(_)) => declared.push((None, "")),
        _ => {}
    }
    let mut prefixed: Vec<(&str, &str)> = scope
        .iter()
        .filter_map(|&(p, u)| p.map(|p| (p, u)))
        .filter(|&(p, u)| !parent_scope.contains(&(Some(p), u)))
        .collect();
    prefixed.sort_unstable();
    declared.extend(prefixed.into_iter().map(|(p, u)| (Some(p), u)));

    // Attributes, by namespace URI then local name; an unqualified one's URI
    // is empty, so it comes first.
    let mut attributes: Vec<(&str, &str, &str, &str)> = Vec::new();
    for a in node.attributes() {
        let written = qname(input, a.range_qname().start, a.name())?;
        attributes.push((a.namespace().unwrap_or(""), a.name(), written, a.value()));
    }
    attributes.sort_unstable_by(|x, y| (x.0, x.1).cmp(&(y.0, y.1)));

    out.push(b'<');
    out.extend_from_slice(name.as_bytes());
    for (prefix, uri) in declared {
        match prefix {
            None => out.extend_from_slice(b" xmlns=\""),
            Some(p) => {
                out.extend_from_slice(b" xmlns:");
                out.extend_from_slice(p.as_bytes());
                out.extend_from_slice(b"=\"");
            }
        }
        escape_attribute(out, uri);
        out.push(b'"');
    }
    for (_, _, written, value) in attributes {
        out.push(b' ');
        out.extend_from_slice(written.as_bytes());
        out.extend_from_slice(b"=\"");
        escape_attribute(out, value);
        out.push(b'"');
    }
    out.push(b'>');
    for child in node.children() {
        if child.is_element() {
            if Some(child.id()) == omit {
                continue;
            }
            element(out, input, child, &scope, omit, depth + 1)?;
        } else if child.is_text() {
            escape_text(out, child.text().unwrap_or(""));
        }
    }
    out.extend_from_slice(b"</");
    out.extend_from_slice(name.as_bytes());
    out.push(b'>');
    Ok(())
}

/// C14N section 2.3, "Text Nodes": `&`, `<`, `>` and CR as references.
fn escape_text(out: &mut Vec<u8>, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.extend_from_slice(b"&amp;"),
            '<' => out.extend_from_slice(b"&lt;"),
            '>' => out.extend_from_slice(b"&gt;"),
            '\r' => out.extend_from_slice(b"&#xD;"),
            _ => {
                let mut buf = [0_u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
}

/// C14N section 2.3, "Attribute Nodes": `&`, `<`, `"`, TAB, LF and CR as
/// references.
fn escape_attribute(out: &mut Vec<u8>, value: &str) {
    for c in value.chars() {
        match c {
            '&' => out.extend_from_slice(b"&amp;"),
            '<' => out.extend_from_slice(b"&lt;"),
            '"' => out.extend_from_slice(b"&quot;"),
            '\t' => out.extend_from_slice(b"&#x9;"),
            '\n' => out.extend_from_slice(b"&#xA;"),
            '\r' => out.extend_from_slice(b"&#xD;"),
            _ => {
                let mut buf = [0_u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha384};

    fn c14n(text: &str) -> String {
        let doc = parse(text).expect("parses");
        String::from_utf8(canonicalize(&doc, doc.root_element(), None).expect("canonical")).expect("UTF-8")
    }

    #[test]
    fn the_w3c_rules_on_small_documents() {
        // Attributes sorted by namespace URI then local name, the unqualified
        // first; namespace declarations first, the default before the
        // prefixes; an empty element as a pair; a declaration its parent
        // already carries omitted; the escapes of text and attributes.
        assert_eq!(
            c14n(r#"<a xmlns:z="urn:z" xmlns="urn:d" z:k="1" b="2" a="&quot;x	y&#10;"><b xmlns="urn:d" xmlns:z="urn:z"/>&amp;&lt;&gt;</a>"#),
            r#"<a xmlns="urn:d" xmlns:z="urn:z" a="&quot;x y&#xA;" b="2" z:k="1"><b></b>&amp;&lt;&gt;</a>"#
        );
        // A default undeclared below a default is rendered as xmlns="".
        assert_eq!(c14n(r#"<a xmlns="urn:d"><b xmlns=""/></a>"#), r#"<a xmlns="urn:d"><b xmlns=""></b></a>"#);
        // A carriage return given as a reference is rendered as one.
        assert_eq!(c14n("<a>x&#13;y</a>"), "<a>x&#xD;y</a>");
        // The line ends of the input are normalised by the parser first.
        assert_eq!(c14n("<a>x\r\ny</a>"), "<a>x\ny</a>");
    }

    #[test]
    fn refused_inputs_are_refused_not_guessed() {
        assert_eq!(parse("<!DOCTYPE a><a/>").err(), Some(C14nRefusal::Dtd));
        assert_eq!(parse("<a><!-- c --></a>").err(), Some(C14nRefusal::Comment));
        assert_eq!(parse("<a><?pi x?></a>").err(), Some(C14nRefusal::ProcessingInstruction));
        assert_eq!(parse("<a><![CDATA[x]]></a>").err(), Some(C14nRefusal::Cdata));
        assert_eq!(parse(r#"<a xml:space="preserve"/>"#).err(), Some(C14nRefusal::XmlAttribute));
        assert_eq!(parse("<a>").err(), Some(C14nRefusal::Parse));
        let deep = format!("{}{}", "<a>".repeat(MAX_DEPTH + 2), "</a>".repeat(MAX_DEPTH + 2));
        let doc = parse(&deep).expect("well-formed");
        assert_eq!(canonicalize(&doc, doc.root_element(), None).err(), Some(C14nRefusal::TooDeep));
        // Positive controls: the same documents without the refused construct.
        assert!(parse("<a/>").is_ok());
        assert!(parse(r#"<a space="preserve"/>"#).is_ok());
    }

    #[test]
    fn a_subset_apex_carries_every_namespace_in_scope() {
        let text = r#"<r xmlns="urn:d" xmlns:p="urn:p"><m xmlns:q="urn:q"/><s xmlns:ds="urn:ds"><i a="1"/></s></r>"#;
        let doc = parse(text).expect("parses");
        let i = doc.descendants().find(|n| n.has_tag_name(("urn:d", "i"))).expect("i");
        let got = String::from_utf8(canonicalize(&doc, i, None).expect("canonical")).expect("UTF-8");
        // q is a sibling's, not in scope.
        assert_eq!(got, r#"<i xmlns="urn:d" xmlns:ds="urn:ds" xmlns:p="urn:p" a="1"></i>"#);
        let s = doc.descendants().find(|n| n.has_tag_name(("urn:d", "s"))).expect("s");
        let whole = String::from_utf8(canonicalize(&doc, doc.root_element(), Some(s.id())).expect("c")).expect("u");
        assert_eq!(whole, r#"<r xmlns="urn:d" xmlns:p="urn:p"><m xmlns:q="urn:q"></m></r>"#);
    }

    /// Every real RIM committed by the capture of 2026-10-15: SHA-384 of the
    /// document without its signature, canonicalised here, is the digest lxml
    /// computed (`tools/testdata/nvidia-local-route-vectors.py`), and the RIM's
    /// own DigestValue when NVIDIA's signature holds.
    #[test]
    fn the_canonical_digest_of_each_real_rim_is_the_one_lxml_computes() {
        let expected: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/nvidia/local-route/real-rims.json")).expect("JSON");
        let map = expected.as_object().expect("an object");
        assert_eq!(map.len(), 12, "the capture's 7 repository RIMs and 5 RIM service answers");
        let mut genuine = 0;
        for (rel, facts) in map {
            let xml = crate::vectors::real_rim_xml(rel);
            let doc = parse(&xml).unwrap_or_else(|e| panic!("{rel}: {e}"));
            let sig = doc
                .root_element()
                .children()
                .find(|n| n.has_tag_name((crate::rim::DS_NS, "Signature")))
                .expect("a signature");
            let canonical = canonicalize(&doc, doc.root_element(), Some(sig.id())).expect("canonical");
            let got = hex::encode(Sha384::digest(&canonical));
            assert_eq!(got, facts["canonical_sha384"].as_str().expect("hex"), "{rel}");
            if facts["digest_ok"].as_bool().expect("bool") {
                assert_eq!(got, facts["digest_value"].as_str().expect("hex"), "{rel}");
                genuine += 1;
            }
        }
        assert_eq!(genuine, 10, "the two RIMs altered after signing are the others");
    }
}
