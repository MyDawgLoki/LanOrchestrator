//! Roku External Control Protocol (ECP), HTTP on port 8060.
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use serde::Serialize;

use crate::http;
use crate::util::{xml_tag, xml_unescape};

pub const PORT: u16 = 8060;

#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct RokuInfo {
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub friendly_name: Option<String>,
    pub user_device_name: Option<String>,
    pub serial_number: Option<String>,
    pub vendor_name: Option<String>,
    pub software_version: Option<String>,
    pub is_tv: bool,
    pub is_stick: bool,
    pub power_mode: Option<String>,
    pub wifi_mac: Option<String>,
    pub ethernet_mac: Option<String>,
    pub udn: Option<String>,
}

impl RokuInfo {
    pub fn label(&self) -> String {
        let vendor = self.vendor_name.clone().unwrap_or_else(|| "Roku".into());
        let model = self.model_name.clone().or_else(|| self.friendly_name.clone()).unwrap_or_else(|| "Roku device".into());
        let base = if model.to_lowercase().contains(&vendor.to_lowercase()) { model } else { format!("{vendor} {model}") };
        let kind = if self.is_tv { " (Roku TV)" } else { "" };
        match &self.user_device_name {
            Some(u) if !u.is_empty() && !base.to_lowercase().contains(&u.to_lowercase()) => format!("{base}{kind} \"{u}\""),
            _ => format!("{base}{kind}"),
        }
    }
    pub fn device_type(&self) -> &'static str {
        if self.is_tv { "tv" } else { "media" }
    }
    pub fn model(&self) -> Option<String> {
        match (&self.model_name, &self.model_number) {
            (Some(n), Some(m)) => Some(format!("{n} ({m})")),
            (Some(n), None) => Some(n.clone()),
            (None, m) => m.clone(),
        }
    }
}

pub fn parse_device_info(xml: &str) -> RokuInfo {
    RokuInfo {
        model_name: xml_tag(xml, "model-name"),
        model_number: xml_tag(xml, "model-number"),
        friendly_name: xml_tag(xml, "friendly-device-name").or_else(|| xml_tag(xml, "friendly-model-name")),
        user_device_name: xml_tag(xml, "user-device-name"),
        serial_number: xml_tag(xml, "serial-number"),
        vendor_name: xml_tag(xml, "vendor-name"),
        software_version: xml_tag(xml, "software-version"),
        is_tv: xml_tag(xml, "is-tv").as_deref() == Some("true"),
        is_stick: xml_tag(xml, "is-stick").as_deref() == Some("true"),
        power_mode: xml_tag(xml, "power-mode"),
        wifi_mac: xml_tag(xml, "wifi-mac"),
        ethernet_mac: xml_tag(xml, "ethernet-mac"),
        udn: xml_tag(xml, "udn"),
    }
}

/// Read-only: quick TCP check on 8060, then GET /query/device-info.
pub fn probe(ip: &str, connect_timeout: Duration) -> Option<RokuInfo> {
    let addr: SocketAddr = format!("{ip}:{PORT}").parse().ok()?;
    TcpStream::connect_timeout(&addr, connect_timeout).ok()?;
    device_info(ip, Duration::from_millis(2000)).ok()
}

pub fn device_info(ip: &str, timeout: Duration) -> Result<RokuInfo, String> {
    let r = http::request("GET", ip, PORT, "/query/device-info", &[], None, timeout)?;
    if r.status != 200 {
        return Err(format!("Roku ECP device-info returned HTTP {}", r.status));
    }
    let xml = String::from_utf8_lossy(&r.body);
    if !xml.contains("<device-info") {
        return Err("not a Roku ECP response".into());
    }
    Ok(parse_device_info(&xml))
}

pub fn parse_active_app(xml: &str) -> Option<String> {
    let s = xml.find("<app")?;
    let gt = xml[s..].find('>')? + s + 1;
    let e = xml[gt..].find("</app>")? + gt;
    let v = xml_unescape(xml[gt..e].trim());
    if v.is_empty() { None } else { Some(v) }
}

pub fn active_app(ip: &str, timeout: Duration) -> Result<Option<String>, String> {
    let r = http::request("GET", ip, PORT, "/query/active-app", &[], None, timeout)?;
    if r.status != 200 {
        return Err(format!("Roku ECP active-app returned HTTP {}", r.status));
    }
    Ok(parse_active_app(&String::from_utf8_lossy(&r.body)))
}

#[derive(Debug, Clone, PartialEq)]
pub enum RokuAction {
    Keypress(String),
    Launch(String),
    PowerOn,
    PowerOff,
    PowerToggle,
}

impl RokuAction {
    pub fn parse(action: &str, value: Option<&str>) -> Result<Self, String> {
        let ok = |s: &str| !s.is_empty() && s.len() <= 40 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
        match action.to_ascii_lowercase().as_str() {
            "keypress" | "key" => {
                let k = value.ok_or("keypress needs a key name, e.g. Home, Play, VolumeUp")?;
                if !ok(k) {
                    return Err(format!("invalid Roku key name '{k}'"));
                }
                Ok(RokuAction::Keypress(k.to_string()))
            }
            "launch" => {
                let a = value.ok_or("launch needs a channel/app id, e.g. 12 (Netflix)")?;
                if !ok(a) {
                    return Err(format!("invalid Roku app id '{a}'"));
                }
                Ok(RokuAction::Launch(a.to_string()))
            }
            "power_on" | "on" => Ok(RokuAction::PowerOn),
            "power_off" | "off" => Ok(RokuAction::PowerOff),
            "power" | "power_toggle" => Ok(RokuAction::PowerToggle),
            _ => Err(format!("unknown Roku action '{action}' (keypress, launch, power_on, power_off, power)")),
        }
    }
    pub fn path(&self) -> String {
        match self {
            RokuAction::Keypress(k) => format!("/keypress/{k}"),
            RokuAction::Launch(a) => format!("/launch/{a}"),
            RokuAction::PowerOn => "/keypress/PowerOn".into(),
            RokuAction::PowerOff => "/keypress/PowerOff".into(),
            RokuAction::PowerToggle => "/keypress/Power".into(),
        }
    }
}

/// MUTATING: sends the ECP command. Only called via ops::control after policy + confirm.
pub fn perform(ip: &str, a: &RokuAction) -> Result<(), String> {
    let r = http::request("POST", ip, PORT, &a.path(), &[], Some(&[]), Duration::from_secs(3))?;
    if r.status == 200 || r.status == 202 || r.status == 204 {
        Ok(())
    } else {
        Err(format!("Roku returned HTTP {} for {} (is 'Control by mobile apps' enabled?)", r.status, a.path()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const TV: &str = r#"<?xml version="1.0" encoding="UTF-8" ?>
<device-info>
	<udn>29a80008-6c0a-10de-80c5-88B863A70d6f</udn>
	<serial-number>YN00AB123456</serial-number>
	<vendor-name>Hisense</vendor-name>
	<model-name>75R6E4</model-name>
	<model-number>G218X</model-number>
	<friendly-device-name>Living Room TV</friendly-device-name>
	<user-device-name>Living Room TV</user-device-name>
	<is-tv>true</is-tv>
	<is-stick>false</is-stick>
	<ethernet-mac>88:B8:63:A7:0d:6f</ethernet-mac>
	<power-mode>PowerOn</power-mode>
	<software-version>14.0.4</software-version>
</device-info>"#;
    const BAR: &str = r#"<device-info><vendor-name>Roku</vendor-name><model-name>Roku Streambar Pro</model-name><model-number>9101R2</model-number><friendly-model-name>Roku Streambar Pro</friendly-model-name><is-tv>false</is-tv><wifi-mac>BC:D7:D4:A7:67:67</wifi-mac><power-mode>DisplayOff</power-mode></device-info>"#;

    #[test]
    fn parses_tv_vs_streambar() {
        let tv = parse_device_info(TV);
        assert!(tv.is_tv);
        assert_eq!(tv.vendor_name.as_deref(), Some("Hisense"));
        assert_eq!(tv.serial_number.as_deref(), Some("YN00AB123456"));
        assert_eq!(tv.label(), "Hisense 75R6E4 (Roku TV) \"Living Room TV\"");
        assert_eq!(tv.device_type(), "tv");
        assert_eq!(tv.model().unwrap(), "75R6E4 (G218X)");
        let bar = parse_device_info(BAR);
        assert!(!bar.is_tv);
        assert_eq!(bar.label(), "Roku Streambar Pro");
        let named = RokuInfo { user_device_name: Some("Roku Streambar Pro".into()), ..bar.clone() };
        assert_eq!(named.label(), "Roku Streambar Pro");
        assert_eq!(bar.device_type(), "media");
        assert_eq!(bar.wifi_mac.as_deref(), Some("BC:D7:D4:A7:67:67"));
    }
    #[test]
    fn active_app_parse() {
        assert_eq!(parse_active_app(r#"<active-app><app id="12" type="appl" version="5.1">Netflix &amp; Co</app></active-app>"#).unwrap(), "Netflix & Co");
        assert_eq!(parse_active_app("<active-app><app>Roku</app></active-app>").unwrap(), "Roku");
        assert!(parse_active_app("<active-app></active-app>").is_none());
    }
    #[test]
    fn actions() {
        assert_eq!(RokuAction::parse("keypress", Some("Home")).unwrap().path(), "/keypress/Home");
        assert_eq!(RokuAction::parse("launch", Some("12")).unwrap().path(), "/launch/12");
        assert_eq!(RokuAction::parse("off", None).unwrap().path(), "/keypress/PowerOff");
        assert!(RokuAction::parse("keypress", Some("Home/../x")).is_err());
        assert!(RokuAction::parse("keypress", None).is_err());
        assert!(RokuAction::parse("reboot", None).is_err());
    }
}
