//! Govee LAN API (UDP). Scan: multicast 239.255.255.250:4001, replies to UDP 4002.
//! Control/status: unicast to device:4003, replies to UDP 4002. Requires "LAN Control" enabled in the Govee app.
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{json, Value};

pub const MULTICAST: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
pub const SCAN_PORT: u16 = 4001;
pub const LISTEN_PORT: u16 = 4002;
pub const CONTROL_PORT: u16 = 4003;

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct GoveeDevice {
    pub ip: String,
    pub device_id: String,
    pub sku: String,
    pub ble_version_hard: Option<String>,
    pub wifi_version_soft: Option<String>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct GoveeStatus {
    pub on: bool,
    pub brightness: u8,
    pub color: (u8, u8, u8),
    pub color_temp_k: u32,
}

pub fn scan_request() -> Value {
    json!({"msg":{"cmd":"scan","data":{"account_topic":"reserve"}}})
}

pub fn status_request() -> Value {
    json!({"msg":{"cmd":"devStatus","data":{}}})
}

pub fn parse_message(b: &[u8]) -> Option<(String, Value)> {
    let v: Value = serde_json::from_slice(b).ok()?;
    let msg = v.get("msg")?;
    Some((msg.get("cmd")?.as_str()?.to_string(), msg.get("data")?.clone()))
}

pub fn parse_scan(data: &Value) -> Option<GoveeDevice> {
    let s = |k: &str| data.get(k).and_then(|x| x.as_str()).map(String::from);
    Some(GoveeDevice {
        ip: s("ip")?,
        device_id: s("device")?,
        sku: s("sku")?,
        ble_version_hard: s("bleVersionHard"),
        wifi_version_soft: s("wifiVersionSoft"),
    })
}

pub fn parse_status(data: &Value) -> Option<GoveeStatus> {
    let c = |k: &str| data.get("color").and_then(|c| c.get(k)).and_then(|x| x.as_u64()).unwrap_or(0).min(255) as u8;
    Some(GoveeStatus {
        on: data.get("onOff")?.as_u64()? == 1,
        brightness: data.get("brightness").and_then(|b| b.as_u64()).unwrap_or(0).min(100) as u8,
        color: (c("r"), c("g"), c("b")),
        color_temp_k: data.get("colorTemInKelvin").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
    })
}

fn listener() -> Result<UdpSocket, String> {
    let s = UdpSocket::bind(("0.0.0.0", LISTEN_PORT))
        .map_err(|e| format!("Govee LAN: cannot listen on UDP {LISTEN_PORT} (another Govee tool may be using it): {e}"))?;
    s.set_read_timeout(Some(Duration::from_millis(200))).ok();
    Ok(s)
}

/// Read-only discovery.
pub fn scan(local: Ipv4Addr, wait: Duration) -> Result<Vec<GoveeDevice>, String> {
    let rx = listener()?;
    let tx = UdpSocket::bind((local, 0)).map_err(|e| format!("Govee LAN: {e}"))?;
    tx.set_multicast_ttl_v4(2).ok();
    let msg = scan_request().to_string();
    tx.send_to(msg.as_bytes(), (MULTICAST, SCAN_PORT)).map_err(|e| format!("Govee LAN: send scan: {e}"))?;
    let start = Instant::now();
    let mut resent = false;
    let mut out: Vec<GoveeDevice> = Vec::new();
    let mut buf = [0u8; 2048];
    while start.elapsed() < wait {
        if !resent && start.elapsed() > wait / 2 {
            let _ = tx.send_to(msg.as_bytes(), (MULTICAST, SCAN_PORT));
            resent = true;
        }
        if let Ok((n, _)) = rx.recv_from(&mut buf) {
            if let Some((cmd, data)) = parse_message(&buf[..n]) {
                if cmd == "scan" {
                    if let Some(d) = parse_scan(&data) {
                        if !out.iter().any(|o| o.device_id == d.device_id) {
                            out.push(d);
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Read-only status query.
pub fn dev_status(ip: &str, timeout: Duration) -> Result<GoveeStatus, String> {
    let target: Ipv4Addr = ip.parse().map_err(|_| format!("bad IP {ip}"))?;
    let rx = listener()?;
    let tx = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    tx.send_to(status_request().to_string().as_bytes(), (target, CONTROL_PORT)).map_err(|e| e.to_string())?;
    let start = Instant::now();
    let mut buf = [0u8; 2048];
    while start.elapsed() < timeout {
        if let Ok((n, src)) = rx.recv_from(&mut buf) {
            if src.ip() == IpAddr::V4(target) {
                if let Some((cmd, data)) = parse_message(&buf[..n]) {
                    if cmd == "devStatus" {
                        return parse_status(&data).ok_or_else(|| "malformed devStatus reply".into());
                    }
                }
            }
        }
    }
    Err(format!(
        "no devStatus reply from {ip} within {} ms (LAN Control off, or Windows Firewall blocking inbound UDP {LISTEN_PORT})",
        timeout.as_millis()
    ))
}

#[derive(Debug, Clone, PartialEq)]
pub enum GoveeAction {
    Turn(bool),
    Brightness(u8),
    Color(u8, u8, u8),
    ColorTemp(u32),
}

fn parse_color(s: &str) -> Result<(u8, u8, u8), String> {
    let t = s.trim().trim_start_matches('#');
    if t.len() == 6 && t.chars().all(|c| c.is_ascii_hexdigit()) {
        let p = |i: usize| u8::from_str_radix(&t[i..i + 2], 16).unwrap();
        return Ok((p(0), p(2), p(4)));
    }
    let parts: Vec<&str> = s.split(',').map(|x| x.trim()).collect();
    if parts.len() == 3 {
        let v: Result<Vec<u8>, _> = parts.iter().map(|p| p.parse::<u8>()).collect();
        if let Ok(v) = v {
            return Ok((v[0], v[1], v[2]));
        }
    }
    Err(format!("invalid color '{s}' (use #RRGGBB or r,g,b)"))
}

impl GoveeAction {
    pub fn parse(action: &str, value: Option<&str>) -> Result<Self, String> {
        match action.to_ascii_lowercase().as_str() {
            "on" | "turn_on" => Ok(GoveeAction::Turn(true)),
            "off" | "turn_off" => Ok(GoveeAction::Turn(false)),
            "turn" | "power" => match value.map(|v| v.to_ascii_lowercase()) {
                Some(v) if v == "on" || v == "1" || v == "true" => Ok(GoveeAction::Turn(true)),
                Some(v) if v == "off" || v == "0" || v == "false" => Ok(GoveeAction::Turn(false)),
                _ => Err("turn needs on/off".into()),
            },
            "brightness" => {
                let b: u8 = value.and_then(|v| v.trim().parse().ok()).ok_or("brightness needs 1-100")?;
                if !(1..=100).contains(&b) {
                    return Err("brightness must be 1-100".into());
                }
                Ok(GoveeAction::Brightness(b))
            }
            "color" | "colour" => {
                let (r, g, b) = parse_color(value.ok_or("color needs #RRGGBB or r,g,b")?)?;
                Ok(GoveeAction::Color(r, g, b))
            }
            "color_temp" | "colortemp" | "kelvin" => {
                let k: u32 = value.and_then(|v| v.trim().parse().ok()).ok_or("color_temp needs 2000-9000")?;
                if !(2000..=9000).contains(&k) {
                    return Err("color_temp must be 2000-9000 K".into());
                }
                Ok(GoveeAction::ColorTemp(k))
            }
            _ => Err(format!("unknown Govee action '{action}' (on, off, brightness, color, color_temp)")),
        }
    }
    pub fn to_message(&self) -> Value {
        match self {
            GoveeAction::Turn(on) => json!({"msg":{"cmd":"turn","data":{"value": if *on {1} else {0}}}}),
            GoveeAction::Brightness(b) => json!({"msg":{"cmd":"brightness","data":{"value": b}}}),
            GoveeAction::Color(r, g, b) => json!({"msg":{"cmd":"colorwc","data":{"color":{"r":r,"g":g,"b":b},"colorTemInKelvin":0}}}),
            GoveeAction::ColorTemp(k) => json!({"msg":{"cmd":"colorwc","data":{"color":{"r":0,"g":0,"b":0},"colorTemInKelvin":k}}}),
        }
    }
}

/// MUTATING: only called via ops::control after policy + confirm.
pub fn send(ip: &str, a: &GoveeAction) -> Result<(), String> {
    let target: Ipv4Addr = ip.parse().map_err(|_| format!("bad IP {ip}"))?;
    let tx = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    tx.send_to(a.to_message().to_string().as_bytes(), (target, CONTROL_PORT)).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scan_reply() {
        let b = br#"{"msg":{"cmd":"scan","data":{"ip":"192.0.2.153","device":"1F:80:C4:39:60:74:F4:A7","sku":"H615C","bleVersionHard":"3.01.01","bleVersionSoft":"1.03.01","wifiVersionHard":"1.00.10","wifiVersionSoft":"1.02.03"}}}"#;
        let (cmd, data) = parse_message(b).unwrap();
        assert_eq!(cmd, "scan");
        let d = parse_scan(&data).unwrap();
        assert_eq!(d.sku, "H615C");
        assert_eq!(d.ip, "192.0.2.153");
        assert_eq!(d.wifi_version_soft.as_deref(), Some("1.02.03"));
        assert!(parse_message(b"not json").is_none());
        assert!(parse_scan(&json!({"ip":"1.2.3.4"})).is_none());
    }
    #[test]
    fn status_reply() {
        let b = br#"{"msg":{"cmd":"devStatus","data":{"onOff":1,"brightness":42,"color":{"r":255,"g":120,"b":0},"colorTemInKelvin":0}}}"#;
        let (cmd, data) = parse_message(b).unwrap();
        assert_eq!(cmd, "devStatus");
        assert_eq!(parse_status(&data).unwrap(), GoveeStatus { on: true, brightness: 42, color: (255, 120, 0), color_temp_k: 0 });
    }
    #[test]
    fn actions() {
        assert_eq!(GoveeAction::parse("on", None).unwrap().to_message(), json!({"msg":{"cmd":"turn","data":{"value":1}}}));
        assert_eq!(GoveeAction::parse("turn", Some("off")).unwrap(), GoveeAction::Turn(false));
        assert_eq!(GoveeAction::parse("brightness", Some("50")).unwrap().to_message()["msg"]["data"]["value"], 50);
        assert_eq!(GoveeAction::parse("color", Some("#FF8800")).unwrap(), GoveeAction::Color(255, 136, 0));
        assert_eq!(GoveeAction::parse("color", Some("1, 2, 3")).unwrap(), GoveeAction::Color(1, 2, 3));
        assert!(GoveeAction::parse("brightness", Some("0")).is_err());
        assert!(GoveeAction::parse("brightness", Some("101")).is_err());
        assert!(GoveeAction::parse("color", Some("purple")).is_err());
        assert!(GoveeAction::parse("color_temp", Some("1000")).is_err());
        assert!(GoveeAction::parse("explode", None).is_err());
    }
}
