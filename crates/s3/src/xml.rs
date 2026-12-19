//! Bounded XML parsing and serialization for S3 REST-XML documents.

use crate::error::S3Error;

const MAX_XML_BYTES: usize = 16 * 1024 * 1024;
const MAX_XML_NODES: usize = 100_001;
pub(crate) const MAX_XML_DEPTH: usize = 32;

#[derive(Debug, Clone)]
pub(crate) struct XmlNode {
    pub(crate) name: String,
    pub(crate) text: String,
    pub(crate) children: Vec<XmlNode>,
}

pub(crate) fn parse(body: &[u8]) -> Result<XmlNode, S3Error> {
    // CompleteMultipartUpload supports 10,000 parts, each with an ETag and checksums.
    parse_with_limits(body, MAX_XML_BYTES, MAX_XML_NODES)
}

pub(crate) fn parse_with_limits(
    body: &[u8],
    max_bytes: usize,
    max_nodes: usize,
) -> Result<XmlNode, S3Error> {
    use quick_xml::events::Event;
    use quick_xml::Reader;

    if body.len() > max_bytes {
        return Err(S3Error::MalformedXML);
    }
    let mut nodes = 0;
    let mut reader = Reader::from_reader(body);
    // XML entities split text events; trimming each event corrupts spaces around &amp;.
    reader.config_mut().trim_text(false);
    let mut buffer = Vec::new();
    let mut stack: Vec<XmlNode> = Vec::new();
    let mut root = None;
    loop {
        let node = match reader.read_event_into(&mut buffer) {
            Ok(Event::Start(element)) => {
                nodes += 1;
                if stack.len() >= MAX_XML_DEPTH || nodes > max_nodes {
                    return Err(S3Error::MalformedXML);
                }
                for attribute in element.attributes() {
                    let attribute = attribute.map_err(|_| S3Error::MalformedXML)?;
                    if attribute.key.as_ref() != "xmlns"
                        && !attribute.key.as_ref().starts_with("xmlns:")
                    {
                        return Err(S3Error::MalformedXML);
                    }
                }
                stack.push(XmlNode {
                    name: element.local_name().as_ref().to_owned(),
                    text: String::new(),
                    children: Vec::new(),
                });
                None
            }
            Ok(Event::Empty(element)) => {
                nodes += 1;
                if nodes > max_nodes || stack.len() >= MAX_XML_DEPTH {
                    return Err(S3Error::MalformedXML);
                }
                for attribute in element.attributes() {
                    let attribute = attribute.map_err(|_| S3Error::MalformedXML)?;
                    if attribute.key.as_ref() != "xmlns"
                        && !attribute.key.as_ref().starts_with("xmlns:")
                    {
                        return Err(S3Error::MalformedXML);
                    }
                }
                Some(XmlNode {
                    name: element.local_name().as_ref().to_owned(),
                    text: String::new(),
                    children: Vec::new(),
                })
            }
            Ok(Event::Text(text)) => {
                let value = quick_xml::escape::unescape(text.as_ref())
                    .map_err(|_| S3Error::MalformedXML)?;
                if let Some(node) = stack.last_mut() {
                    node.text.push_str(&value);
                } else if !value.trim().is_empty() {
                    return Err(S3Error::MalformedXML);
                }
                None
            }
            Ok(Event::GeneralRef(reference)) => {
                let encoded = format!("&{};", reference.as_ref());
                let value =
                    quick_xml::escape::unescape(&encoded).map_err(|_| S3Error::MalformedXML)?;
                if let Some(node) = stack.last_mut() {
                    node.text.push_str(&value);
                } else {
                    return Err(S3Error::MalformedXML);
                }
                None
            }
            Ok(Event::End(element)) => {
                let mut node = stack.pop().ok_or(S3Error::MalformedXML)?;
                // Indentation belongs to container structure; leaf values retain exact text.
                if !node.children.is_empty() && node.text.trim().is_empty() {
                    node.text.clear();
                }
                if node.name != element.local_name().as_ref() {
                    return Err(S3Error::MalformedXML);
                }
                Some(node)
            }
            Ok(Event::Decl(_)) => None,
            Ok(Event::Eof) => break,
            Ok(_) | Err(_) => return Err(S3Error::MalformedXML),
        };
        if let Some(node) = node {
            if let Some(parent) = stack.last_mut() {
                parent.children.push(node);
            } else if root.replace(node).is_some() {
                return Err(S3Error::MalformedXML);
            }
        }
        buffer.clear();
    }
    if !stack.is_empty() {
        return Err(S3Error::MalformedXML);
    }
    root.ok_or(S3Error::MalformedXML)
}

/// Escape XML text content.
pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// `<name>escaped-text</name>`.
pub fn text_el(name: &str, text: &str) -> String {
    format!("<{name}>{}</{name}>", escape(text))
}

/// XML declaration prefix for S3 documents.
pub const DECL: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_special_chars() {
        assert_eq!(escape("a&b<c>\"d"), "a&amp;b&lt;c&gt;&quot;d");
    }

    #[test]
    fn text_el_wraps() {
        assert_eq!(text_el("Key", "a&b"), "<Key>a&amp;b</Key>");
    }
}
