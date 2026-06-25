//! Small XML helpers built on `quick-xml`.
//!
//! We only need a handful of read operations (find an element's text, read an
//! attribute), so this stays deliberately minimal rather than pulling in a full
//! DOM. Element matching is by *local* name, ignoring namespace prefixes, which
//! matches how the upstream Python code uses lxml with namespace maps.

use quick_xml::events::Event;
use quick_xml::Reader;

/// Return the trimmed text content of the first element whose local name equals
/// `local_name`, if any.
pub fn first_element_text(xml: &[u8], local_name: &str) -> Option<String> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut inside = false;
    let mut text = String::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                if local_eq(e.name().as_ref(), local_name) {
                    inside = true;
                    text.clear();
                }
            }
            Ok(Event::Text(e)) if inside => {
                if let Ok(t) = e.xml10_content() {
                    text.push_str(&t);
                }
            }
            Ok(Event::End(e)) if inside => {
                if local_eq(e.name().as_ref(), local_name) {
                    return Some(text.trim().to_string());
                }
            }
            Ok(Event::Eof) => return None,
            Err(_) => return None,
            _ => {}
        }
        buf.clear();
    }
}

/// Return the value of attribute `attr` on the first element whose local name
/// equals `local_name_wanted`.
pub fn first_element_attr(xml: &[u8], local_name_wanted: &str, attr: &str) -> Option<String> {
    let mut reader = Reader::from_reader(xml);
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e))
                if local_eq(e.name().as_ref(), local_name_wanted) =>
            {
                for a in e.attributes().flatten() {
                    if local_eq(local_name(a.key.as_ref()), attr) {
                        return a
                            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                            .ok()
                            .map(|v| v.into_owned());
                    }
                }
                return None;
            }
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
        buf.clear();
    }
}

/// The local part of a (possibly namespace-prefixed) qualified name.
pub fn local_name(qname: &[u8]) -> &[u8] {
    match qname.iter().rposition(|&b| b == b':') {
        Some(i) => &qname[i + 1..],
        None => qname,
    }
}

/// Compare a (possibly namespace-prefixed) qualified name against a local name.
pub fn local_eq(qname: &[u8], local: &str) -> bool {
    local_name(qname) == local.as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_namespaced_element_text() {
        let xml = br#"<adept:rights xmlns:adept="http://ns.adobe.com/adept">
            <adept:licenseToken>
              <adept:encryptedKey>QUJD</adept:encryptedKey>
            </adept:licenseToken>
        </adept:rights>"#;
        assert_eq!(
            first_element_text(xml, "encryptedKey"),
            Some("QUJD".to_string())
        );
    }

    #[test]
    fn returns_none_when_absent() {
        let xml = br#"<root><child>x</child></root>"#;
        assert_eq!(first_element_text(xml, "encryptedKey"), None);
    }
}
