//! Reading the XML cameras answer with. Elements are found by their local
//! name alone: cameras disagree about prefixes, and a read-only client
//! loses nothing by not caring which namespace a name came from.

use roxmltree::Node;

use crate::Error;

/// Largest document read. Answers here are a few kilobytes; a topic list
/// can run to a few hundred.
pub const MAX_DOCUMENT: usize = 4 * 1024 * 1024;

pub fn parse(text: &str) -> Result<roxmltree::Document<'_>, Error> {
    roxmltree::Document::parse(text).map_err(|error| Error::Protocol(format!("not XML: {error}")))
}

/// The first child element with this name.
pub fn child<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    node.children().find(|child| child.is_element() && child.tag_name().name() == name)
}

/// Every child element with this name.
pub fn children<'a, 'input: 'a>(node: Node<'a, 'input>, name: &'a str) -> impl Iterator<Item = Node<'a, 'input>> + 'a {
    node.children().filter(move |child| child.is_element() && child.tag_name().name() == name)
}

/// Follows child elements by name.
pub fn path<'a, 'input>(node: Node<'a, 'input>, names: &[&str]) -> Option<Node<'a, 'input>> {
    names.iter().try_fold(node, |node, name| child(node, name))
}

/// The text of the element reached by `names`, trimmed; `None` when it is
/// missing or empty.
pub fn text(node: Node<'_, '_>, names: &[&str]) -> Option<String> {
    let found = path(node, names)?.text()?.trim();
    (!found.is_empty()).then(|| found.to_owned())
}

pub fn number(node: Node<'_, '_>, names: &[&str]) -> Option<i64> {
    text(node, names)?.parse().ok()
}

/// The first element with this name anywhere in the document.
pub fn anywhere<'a, 'input>(document: &'a roxmltree::Document<'input>, name: &str) -> Option<Node<'a, 'input>> {
    document.descendants().find(|node| node.is_element() && node.tag_name().name() == name)
}

/// Text made safe to place inside an element or an attribute.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_elements_whatever_their_prefix() {
        let document = parse(r#"<a:Top xmlns:a="urn:a" xmlns:b="urn:b"><b:Mid><a:Leaf> 42 </a:Leaf><a:Empty/></b:Mid></a:Top>"#).unwrap();
        let top = document.root_element();
        assert_eq!(text(top, &["Mid", "Leaf"]).as_deref(), Some("42"));
        assert_eq!(number(top, &["Mid", "Leaf"]), Some(42));
        assert_eq!(text(top, &["Mid", "Empty"]), None);
        assert_eq!(text(top, &["Mid", "Missing"]), None);
        assert!(anywhere(&document, "Leaf").is_some());
        assert!(parse("<a><b></a>").is_err());
    }

    #[test]
    fn escapes_what_xml_reserves() {
        assert_eq!(escape(r#"a&b<c>"d'"#), "a&amp;b&lt;c&gt;&quot;d&apos;");
    }
}
