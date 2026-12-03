//! Minimal Info.plist reader (XML only). reef itself also reads binary
//! `bplist00` plists (the `bplist00` string appears in its rodata); we detect
//! that and refuse, to keep this crate dependency-free.

use std::collections::BTreeMap;
use std::path::Path;

pub struct InfoPlist {
    pub map: BTreeMap<String, String>,
}

impl InfoPlist {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.map.get(key).map(|s| s.as_str())
    }
    pub fn dict(&self, key: &str) -> Vec<(String, String)> {
        // LSEnvironment etc. were flattened as "Key.SubKey" during parse
        let prefix = format!("{key}.");
        self.map
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(k, v)| (k[prefix.len()..].to_string(), v.clone()))
            .collect()
    }
}

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// Parse the top-level <dict> of an XML plist. Nested dicts are flattened as
/// "Outer.Inner" keys; arrays of strings are joined with "\n" under their key.
pub fn parse_xml_plist(text: &str) -> Result<InfoPlist, String> {
    if !text.contains("<plist") {
        return Err("not an XML plist".into());
    }
    let mut map = BTreeMap::new();
    let mut path: Vec<String> = Vec::new();
    let mut pending_key: Option<String> = None;
    let mut in_dict_stack: Vec<bool> = Vec::new();
    let mut i = 0usize;
    let bytes = text.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let end = match text[i..].find('>') {
                Some(e) => i + e,
                None => break,
            };
            let tag = &text[i + 1..end];
            let inner_end = tag.find('<'); // comment end marker "<!--" handled below
            let _ = inner_end;
            if tag.starts_with('?') {
                // XML declaration / PI: nothing to do
            } else if tag.starts_with("!--") {
                // comment: skip to -->
                if let Some(e) = text[end..].find("-->") {
                    i = end + e + 3;
                    continue;
                }
                break;
            } else if tag.starts_with('!') {
                // DOCTYPE etc.
            } else if tag.starts_with("key") {
                // <key>NAME</key>
                if let Some(name_end) = text[end + 1..].find("</key>") {
                    pending_key =
                        Some(xml_unescape(&text[end + 1..end + 1 + name_end]));
                }
            } else if tag.starts_with("dict") && !tag.starts_with("/dict") {
                in_dict_stack.push(true);
                // a dict value for pending_key: push its scope marker
                if let Some(k) = pending_key.take() {
                    path.push(k);
                } else if !in_dict_stack.is_empty() && path.last().is_some() {
                    // unnamed nested dict: keep walking
                }
            } else if tag.starts_with("/dict") {
                in_dict_stack.pop();
                path.pop();
            } else if tag.starts_with("array") && !tag.starts_with("/array") {
                // treat arrays as plain lists of strings
                if let Some(k) = pending_key.take() {
                    path.push(k);
                }
            } else if tag.starts_with("/array") {
                path.pop();
            } else if let Some(close) = tag.strip_prefix('/') {
                // any other closing tag: nothing to do
                let _ = close;
            } else if tag.starts_with("string") || tag.starts_with("string ") {
                if let Some(vend) = text[end + 1..].find("</string>") {
                    let v = xml_unescape(&text[end + 1..end + 1 + vend]);
                    if let Some(k) = pending_key.take() {
                        let full = if path.is_empty() {
                            k
                        } else {
                            format!("{}.{}", path.join("."), k)
                        };
                        // arrays: same key repeated -> join
                        map.entry(full)
                            .and_modify(|old: &mut String| {
                                old.push('\n');
                                old.push_str(&v);
                            })
                            .or_insert(v);
                    }
                }
            } else if tag.starts_with("integer") {
                if let Some(vend) = text[end + 1..].find("</integer>") {
                    let v = text[end + 1..end + 1 + vend].trim().to_string();
                    if let Some(k) = pending_key.take() {
                        let full = if path.is_empty() {
                            k
                        } else {
                            format!("{}.{}", path.join("."), k)
                        };
                        map.insert(full, v);
                    }
                }
            } else if tag.starts_with("true") {
                if let Some(k) = pending_key.take() {
                    let full = if path.is_empty() {
                        k
                    } else {
                        format!("{}.{}", path.join("."), k)
                    };
                    map.insert(full, "true".into());
                }
            } else if tag.starts_with("false") {
                if let Some(k) = pending_key.take() {
                    let full = if path.is_empty() {
                        k
                    } else {
                        format!("{}.{}", path.join("."), k)
                    };
                    map.insert(full, "false".into());
                }
            }
            i = end + 1;
        } else {
            i += 1;
        }
    }
    Ok(InfoPlist { map })
}

pub fn load(path: &Path) -> Result<InfoPlist, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if text.starts_with("bplist00") {
        return Err(format!(
            "{}: binary plist (bplist00) not supported by reef-rs; convert with plutil -convert xml1",
            path.display()
        ));
    }
    parse_xml_plist(&text)
}
