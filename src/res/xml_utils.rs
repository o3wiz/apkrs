use std::fs;
use std::path::Path;

use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};

use crate::error::{ApktoolError, Result};
use crate::meta::{SdkInfo, VersionInfo};
use crate::res::xml_serializer::XML_PROLOG;
use crate::util::io::create_parent_directories;

/// Lightweight XML DOM node used for safe, XXE-proof manifest & network_security_config patching.
#[derive(Debug, Clone)]
enum XmlNode {
    Element(XmlElement),
    Text(String),
    CData(String),
    Comment(String),
    PI(String),
}

#[derive(Debug, Clone)]
struct XmlElement {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<XmlNode>,
}

impl XmlElement {
    fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            attrs: Vec::new(),
            children: Vec::new(),
        }
    }

    fn get_attr(&self, key: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn set_attr(&mut self, key: &str, value: String) -> bool {
        for (k, v) in &mut self.attrs {
            if k == key {
                if v == &value {
                    return false;
                }
                *v = value;
                return true;
            }
        }
        self.attrs.push((key.to_string(), value));
        true
    }

    fn first_child_element_mut(&mut self, tag_name: &str) -> Option<&mut XmlElement> {
        for child in &mut self.children {
            if let XmlNode::Element(el) = child {
                if el.name == tag_name {
                    return Some(el);
                }
            }
        }
        None
    }

    fn child_elements(&self, tag_name: &str) -> impl Iterator<Item = &XmlElement> {
        self.children.iter().filter_map(move |c| match c {
            XmlNode::Element(el) if el.name == tag_name => Some(el),
            _ => None,
        })
    }
}

/// Parses an XML file into an `XmlElement` root, strictly rejecting `<!DOCTYPE ...>` (XXE protection,
/// matching `XmlUtils.FEATURE_DISALLOW_DOCTYPE_DECL`).
fn load_xml_document(path: &Path) -> Result<XmlElement> {
    let content = fs::read_to_string(path)?;
    parse_xml_document(&content)
}

fn parse_xml_document(xml: &str) -> Result<XmlElement> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().check_end_names = true;

    let mut stack: Vec<XmlElement> = Vec::new();
    let mut root: Option<XmlElement> = None;

    loop {
        match reader.read_event() {
            Ok(Event::DocType(_)) => {
                return Err(ApktoolError::Security(
                    "DOCTYPE is disallowed when the feature disallow-doctype-decl is set to true."
                        .to_string(),
                ));
            }
            Ok(Event::Decl(_)) => {}
            Ok(Event::Start(e)) => {
                let el = element_from_start(&e)?;
                stack.push(el);
            }
            Ok(Event::Empty(e)) => {
                let el = element_from_start(&e)?;
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(XmlNode::Element(el));
                } else {
                    root = Some(el);
                }
            }
            Ok(Event::End(_)) => {
                let el = stack
                    .pop()
                    .ok_or_else(|| ApktoolError::msg("Malformed XML: unexpected closing tag"))?;
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(XmlNode::Element(el));
                } else {
                    root = Some(el);
                }
            }
            Ok(Event::Text(e)) => {
                if let Some(parent) = stack.last_mut() {
                    let s = e
                        .decode()
                        .map_err(|err| ApktoolError::msg(format!("XML decode error: {err}")))?;
                    let unescaped = quick_xml::escape::unescape(&s)
                        .map_err(|err| ApktoolError::msg(format!("XML unescape error: {err}")))?;
                    parent.children.push(XmlNode::Text(unescaped.into_owned()));
                }
            }
            Ok(Event::GeneralRef(e)) => {
                if let Some(parent) = stack.last_mut() {
                    let raw = e
                        .decode()
                        .map_err(|err| ApktoolError::msg(format!("XML entity error: {err}")))?;
                    let resolved = match raw.as_ref() {
                        "amp" => "&".to_string(),
                        "lt" => "<".to_string(),
                        "gt" => ">".to_string(),
                        "quot" => "\"".to_string(),
                        "apos" => "'".to_string(),
                        other => {
                            if let Some(hex) = other.strip_prefix("#x").or_else(|| other.strip_prefix("#X")) {
                                u32::from_str_radix(hex, 16)
                                    .ok()
                                    .and_then(char::from_u32)
                                    .map(|c| c.to_string())
                                    .ok_or_else(|| {
                                        ApktoolError::msg(format!("Invalid char ref: &{other};"))
                                    })?
                            } else if let Some(dec) = other.strip_prefix('#') {
                                dec.parse::<u32>()
                                    .ok()
                                    .and_then(char::from_u32)
                                    .map(|c| c.to_string())
                                    .ok_or_else(|| {
                                        ApktoolError::msg(format!("Invalid char ref: &{other};"))
                                    })?
                            } else {
                                return Err(ApktoolError::Security(format!(
                                    "External or unknown XML entity reference: &{other};"
                                )));
                            }
                        }
                    };
                    parent.children.push(XmlNode::Text(resolved));
                }
            }
            Ok(Event::CData(e)) => {
                if let Some(parent) = stack.last_mut() {
                    let s = String::from_utf8_lossy(e.as_ref()).into_owned();
                    parent.children.push(XmlNode::CData(s));
                }
            }
            Ok(Event::Comment(e)) => {
                if let Some(parent) = stack.last_mut() {
                    let s = String::from_utf8_lossy(e.as_ref()).into_owned();
                    parent.children.push(XmlNode::Comment(s));
                }
            }
            Ok(Event::PI(e)) => {
                if let Some(parent) = stack.last_mut() {
                    let s = String::from_utf8_lossy(e.as_ref()).into_owned();
                    parent.children.push(XmlNode::PI(s));
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(ApktoolError::msg(format!("XML parse error: {e}"))),
        }
    }

    root.ok_or_else(|| ApktoolError::msg("Empty XML document"))
}

fn element_from_start(e: &BytesStart<'_>) -> Result<XmlElement> {
    let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
    let mut attrs = Vec::new();
    for a in e.attributes() {
        let a = a.map_err(|err| ApktoolError::msg(format!("XML attribute error: {err}")))?;
        let k = String::from_utf8_lossy(a.key.as_ref()).into_owned();
        let v = quick_xml::escape::unescape(&String::from_utf8_lossy(a.value.as_ref()))
            .map_err(|err| ApktoolError::msg(format!("XML attribute unescape error: {err}")))?
            .into_owned();
        attrs.push((k, v));
    }
    Ok(XmlElement {
        name,
        attrs,
        children: Vec::new(),
    })
}

fn save_xml_document(root: &XmlElement, path: &Path) -> Result<()> {
    let mut out = Vec::with_capacity(4096);
    out.extend_from_slice(XML_PROLOG.as_bytes());
    out.push(b'\n');
    let mut writer = Writer::new(&mut out);
    write_element(&mut writer, root)?;
    out.push(b'\n');
    fs::write(path, out)?;
    Ok(())
}

fn write_element(writer: &mut Writer<&mut Vec<u8>>, el: &XmlElement) -> Result<()> {
    let mut start = BytesStart::new(el.name.as_str());
    for (k, v) in &el.attrs {
        start.push_attribute((k.as_str(), v.as_str()));
    }
    if el.children.is_empty() {
        writer
            .write_event(Event::Empty(start))
            .map_err(|e| ApktoolError::msg(format!("XML write error: {e}")))?;
    } else {
        writer
            .write_event(Event::Start(start))
            .map_err(|e| ApktoolError::msg(format!("XML write error: {e}")))?;
        for child in &el.children {
            match child {
                XmlNode::Element(c) => write_element(writer, c)?,
                XmlNode::Text(t) => {
                    writer
                        .write_event(Event::Text(BytesText::new(t)))
                        .map_err(|e| ApktoolError::msg(format!("XML write error: {e}")))?;
                }
                XmlNode::CData(t) => {
                    writer
                        .write_event(Event::CData(quick_xml::events::BytesCData::new(t)))
                        .map_err(|e| ApktoolError::msg(format!("XML write error: {e}")))?;
                }
                XmlNode::Comment(t) => {
                    writer
                        .write_event(Event::Comment(BytesText::from_escaped(t)))
                        .map_err(|e| ApktoolError::msg(format!("XML write error: {e}")))?;
                }
                XmlNode::PI(t) => {
                    writer
                        .write_event(Event::PI(quick_xml::events::BytesPI::new(t)))
                        .map_err(|e| ApktoolError::msg(format!("XML write error: {e}")))?;
                }
            }
        }
        writer
            .write_event(Event::End(BytesEnd::new(el.name.as_str())))
            .map_err(|e| ApktoolError::msg(format!("XML write error: {e}")))?;
    }
    Ok(())
}

pub fn inject_uses_sdk_tag(file: &Path, sdk_info: &SdkInfo) -> Result<()> {
    let mut root = load_xml_document(file)?;
    let mut changed = false;

    let uses_sdk = if root.first_child_element_mut("uses-sdk").is_some() {
        root.first_child_element_mut("uses-sdk").unwrap()
    } else {
        root.children.insert(0, XmlNode::Text("\n    ".to_string()));
        root.children.insert(1, XmlNode::Element(XmlElement::new("uses-sdk")));
        changed = true;
        match &mut root.children[1] {
            XmlNode::Element(el) => el,
            _ => unreachable!(),
        }
    };

    if let Some(ref min_sdk) = sdk_info.min_sdk_version {
        if uses_sdk.set_attr("android:minSdkVersion", min_sdk.clone()) {
            changed = true;
        }
    }
    if let Some(ref target_sdk) = sdk_info.target_sdk_version {
        if uses_sdk.set_attr("android:targetSdkVersion", target_sdk.clone()) {
            changed = true;
        }
    }
    if let Some(ref max_sdk) = sdk_info.max_sdk_version {
        if uses_sdk.set_attr("android:maxSdkVersion", max_sdk.clone()) {
            changed = true;
        }
    }

    if changed {
        save_xml_document(&root, file)?;
    }
    Ok(())
}

pub fn inject_version_attributes(file: &Path, version_info: &VersionInfo) -> Result<()> {
    let mut root = load_xml_document(file)?;
    let mut changed = false;

    let vc = version_info.version_code_or_neg1();
    if vc >= 0 && root.set_attr("android:versionCode", vc.to_string()) {
        changed = true;
    }
    if let Some(ref vn) = version_info.version_name {
        if root.set_attr("android:versionName", vn.clone()) {
            changed = true;
        }
    }
    if changed {
        save_xml_document(&root, file)?;
    }
    Ok(())
}

pub fn inject_debuggable_attribute(file: &Path) -> Result<()> {
    let mut root = load_xml_document(file)?;
    let app = root
        .first_child_element_mut("application")
        .ok_or_else(|| ApktoolError::msg("Missing <application> element in AndroidManifest.xml"))?;
    if app.set_attr("android:debuggable", "true".to_string()) {
        save_xml_document(&root, file)?;
    }
    Ok(())
}

pub fn inject_network_security_config(file: &Path, apk_dir: &Path) -> Result<()> {
    let mut root = load_xml_document(file)?;
    let app = root
        .first_child_element_mut("application")
        .ok_or_else(|| ApktoolError::msg("Missing <application> element in AndroidManifest.xml"))?;
    if app.set_attr(
        "android:networkSecurityConfig",
        "@xml/network_security_config".to_string(),
    ) {
        save_xml_document(&root, file)?;
    }

    let net_sec_conf = apk_dir.join("res/xml/network_security_config.xml");
    create_parent_directories(&net_sec_conf)?;
    inject_network_security_config_xml(&net_sec_conf)?;
    Ok(())
}

fn inject_network_security_config_xml(file: &Path) -> Result<()> {
    let mut changed = false;
    let mut root = if file.exists() {
        let loaded = load_xml_document(file)?;
        if loaded.name != "network-security-config" {
            changed = true;
            XmlElement::new("network-security-config")
        } else {
            loaded
        }
    } else {
        changed = true;
        XmlElement::new("network-security-config")
    };

    if root.first_child_element_mut("base-config").is_none() {
        root.children
            .push(XmlNode::Element(XmlElement::new("base-config")));
        changed = true;
    }
    let base_config = root.first_child_element_mut("base-config").unwrap();

    if base_config.first_child_element_mut("trust-anchors").is_none() {
        base_config
            .children
            .push(XmlNode::Element(XmlElement::new("trust-anchors")));
        changed = true;
    }
    let trust_anchors = base_config.first_child_element_mut("trust-anchors").unwrap();

    let mut has_system = false;
    let mut has_user = false;
    for cert in trust_anchors.child_elements("certificates") {
        match cert.get_attr("src") {
            Some("system") => has_system = true,
            Some("user") => has_user = true,
            _ => {}
        }
    }

    if !has_system {
        let mut el = XmlElement::new("certificates");
        el.set_attr("src", "system".to_string());
        trust_anchors.children.push(XmlNode::Element(el));
        changed = true;
    }
    if !has_user {
        let mut el = XmlElement::new("certificates");
        el.set_attr("src", "user".to_string());
        trust_anchors.children.push(XmlNode::Element(el));
        changed = true;
    }

    if changed {
        save_xml_document(&root, file)?;
    }
    Ok(())
}

/// Replaces `@string/...` references in `/manifest/application/provider/@android:authorities`
/// and `/manifest/application/activity/intent-filter/data/@android:scheme`.
pub fn replace_references_in_attributes(file: &Path, apk_dir: &Path) -> Result<()> {
    let mut root = load_xml_document(file)?;
    if root.name != "manifest" {
        return Ok(());
    }
    let mut changed = false;

    for child in &mut root.children {
        let XmlNode::Element(app) = child else {
            continue;
        };
        if app.name != "application" {
            continue;
        }
        for app_child in &mut app.children {
            let XmlNode::Element(el) = app_child else {
                continue;
            };
            if el.name == "provider" {
                if let Some(val) = el.get_attr("android:authorities").map(|s| s.to_string()) {
                    if let Some(resolved) = pull_value_from_strings(apk_dir, &val)? {
                        if el.set_attr("android:authorities", resolved) {
                            changed = true;
                        }
                    }
                }
            } else if el.name == "activity" {
                for act_child in &mut el.children {
                    let XmlNode::Element(inf) = act_child else {
                        continue;
                    };
                    if inf.name != "intent-filter" {
                        continue;
                    }
                    for inf_child in &mut inf.children {
                        let XmlNode::Element(data_el) = inf_child else {
                            continue;
                        };
                        if data_el.name != "data" {
                            continue;
                        }
                        if let Some(val) = data_el.get_attr("android:scheme").map(|s| s.to_string())
                        {
                            if let Some(resolved) = pull_value_from_strings(apk_dir, &val)? {
                                if data_el.set_attr("android:scheme", resolved) {
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if changed {
        save_xml_document(&root, file)?;
    }
    Ok(())
}

pub fn pull_value_from_strings(apk_dir: &Path, key: &str) -> Result<Option<String>> {
    pull_value_from_xml(&apk_dir.join("res/values/strings.xml"), "string", key)
}

pub fn pull_value_from_integers(apk_dir: &Path, key: &str) -> Result<Option<String>> {
    pull_value_from_xml(&apk_dir.join("res/values/integers.xml"), "integer", key)
}

fn pull_value_from_xml(file: &Path, res_type: &str, key: &str) -> Result<Option<String>> {
    if !file.is_file() || key.is_empty() || !key.starts_with('@') {
        return Ok(None);
    }
    let Some(slash) = key[1..].find('/') else {
        return Ok(None);
    };
    let kind = &key[1..1 + slash];
    if kind != res_type {
        return Ok(None);
    }
    let name = &key[2 + slash..];

    let content = fs::read_to_string(file)?;
    // Reject DOCTYPE before parsing with roxmltree
    let root = parse_xml_document(&content)?;
    if root.name != "resources" {
        return Ok(None);
    }
    for el in root.child_elements(res_type) {
        if el.get_attr("name") == Some(name) {
            let mut text = String::new();
            collect_text_content(el, &mut text);
            return Ok(Some(text));
        }
    }
    Ok(None)
}

fn collect_text_content(el: &XmlElement, out: &mut String) {
    for child in &el.children {
        match child {
            XmlNode::Text(t) | XmlNode::CData(t) => out.push_str(t),
            XmlNode::Element(sub) => collect_text_content(sub, out),
            _ => {}
        }
    }
}
