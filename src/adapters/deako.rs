//! Deako local API (read-only in lanorch).
//!
//! Deako switches advertise _deako._tcp over mDNS and accept newline-delimited JSON on TCP 23
//! (the protocol used by the open-source pydeako / Home Assistant integration). lanorch only
//! sends DEVICE_LIST (and PING) requests, which report names and current power/dim state.
//! A CONTROL message builder exists for dry-run plans only; lanorch never sends it.
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{json, Value};

pub const PORT: u16 = 23;

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct DeakoDevice {
    pub name: String,
    pub uuid: String,
    pub power: Option<bool>,
    pub dim: Option<u64>,
}

#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct DeakoProbe {
    pub ip: String,
    pub port_open: bool,
    pub responded: bool,
    pub expected_devices: Option<u64>,
    pub devices: Vec<DeakoDevice>,
    pub message_types: Vec<String>,
    pub error: Option<String>,
}

pub fn device_list_request(tid: &str) -> Value {
    json!({"transactionId": tid, "type": "DEVICE_LIST", "dst": "deako", "src": "lanorch"})
}

/// Dry-run only: the message a power/dim change would use. Never sent by lanorch.
pub fn control_request_preview(uuid: &str, power: bool, dim: Option<u8>) -> Value {
    json!({"transactionId": "preview", "type": "CONTROL", "dst": "deako", "src": "lanorch",
           "data": {"target": uuid, "state": {"power": power, "dim": dim}}})
}

/// Parse a byte stream of concatenated / newline-delimited JSON objects.
pub fn parse_stream(buf: &[u8]) -> Vec<Value> {
    let mut out = Vec::new();
    for v in serde_json::Deserializer::from_slice(buf).into_iter::<Value>() {
        match v {
            Ok(v) => out.push(v),
            Err(_) => break,
        }
    }
    out
}

pub fn parse_device(v: &Value) -> Option<DeakoDevice> {
    if v.get("type")?.as_str()? != "DEVICE_FOUND" {
        return None;
    }
    let d = v.get("data")?;
    let st = d.get("state");
    Some(DeakoDevice {
        name: d.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        uuid: d.get("uuid").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        power: st.and_then(|s| s.get("power")).and_then(|x| x.as_bool()),
        dim: st.and_then(|s| s.get("dim")).and_then(|x| x.as_u64()),
    })
}

/// Fold parsed messages into a probe result.
pub fn absorb(p: &mut DeakoProbe, msgs: &[Value]) {
    for m in msgs {
        p.responded = true;
        if let Some(t) = m.get("type").and_then(|t| t.as_str()) {
            if !p.message_types.iter().any(|x| x == t) {
                p.message_types.push(t.to_string());
            }
            if t == "DEVICE_LIST" {
                if let Some(n) = m.get("data").and_then(|d| d.get("number_of_devices")).and_then(|n| n.as_u64()) {
                    p.expected_devices = Some(n);
                }
            }
        }
        if let Some(d) = parse_device(m) {
            if !p.devices.iter().any(|x| x.uuid == d.uuid && !d.uuid.is_empty()) {
                p.devices.push(d);
            }
        }
    }
}

/// Read-only probe: TCP connect to port 23, send DEVICE_LIST, read replies.
pub fn probe(ip: &str, timeout: Duration) -> DeakoProbe {
    let mut p = DeakoProbe { ip: ip.to_string(), ..Default::default() };
    let addr: SocketAddr = match format!("{ip}:{PORT}").parse() {
        Ok(a) => a,
        Err(_) => {
            p.error = Some("bad IP".into());
            return p;
        }
    };
    let mut s = match TcpStream::connect_timeout(&addr, Duration::from_millis(600)) {
        Ok(s) => s,
        Err(e) => {
            p.error = Some(format!("TCP {PORT} not reachable: {e}"));
            return p;
        }
    };
    p.port_open = true;
    s.set_read_timeout(Some(Duration::from_millis(250))).ok();
    s.set_write_timeout(Some(Duration::from_secs(2))).ok();
    let tid = format!("lanorch-{}", crate::util::now_unix());
    let msg = format!("{}\r\n", device_list_request(&tid));
    if let Err(e) = s.write_all(msg.as_bytes()) {
        p.error = Some(format!("send failed: {e}"));
        return p;
    }
    let start = Instant::now();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while start.elapsed() < timeout {
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 256 * 1024 {
                    break;
                }
                let mut tmp = DeakoProbe::default();
                absorb(&mut tmp, &parse_stream(&buf));
                if let Some(n) = tmp.expected_devices {
                    if tmp.devices.len() as u64 >= n {
                        break;
                    }
                }
            }
            Err(_) => {}
        }
    }
    absorb(&mut p, &parse_stream(&buf));
    if !p.responded {
        p.error = Some(if buf.is_empty() {
            "port open but no reply to DEVICE_LIST".into()
        } else {
            format!("reply was not Deako JSON ({} bytes)", buf.len())
        });
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_shapes() {
        let r = device_list_request("t1");
        assert_eq!(r["type"], "DEVICE_LIST");
        assert_eq!(r["dst"], "deako");
        let c = control_request_preview("uuid-1", true, Some(50));
        assert_eq!(c["type"], "CONTROL");
        assert_eq!(c["data"]["state"]["dim"], 50);
    }

    #[test]
    fn parses_device_list_stream() {
        let stream = br#"{"transactionId":"t1","type":"DEVICE_LIST","dst":"lanorch","src":"deako","data":{"number_of_devices":2}}
{"transactionId":"t1","type":"DEVICE_FOUND","src":"deako","data":{"name":"Kitchen","uuid":"aaa","state":{"power":true,"dim":80}}}
{"transactionId":"t1","type":"DEVICE_FOUND","src":"deako","data":{"name":"Porch","uuid":"bbb","state":{"power":false}}}{"type":"EVENT","data":{"target":"aaa"}}
{"partial":"#;
        let msgs = parse_stream(stream);
        assert_eq!(msgs.len(), 4);
        let mut p = DeakoProbe::default();
        absorb(&mut p, &msgs);
        assert!(p.responded);
        assert_eq!(p.expected_devices, Some(2));
        assert_eq!(p.devices.len(), 2);
        assert_eq!(p.devices[0], DeakoDevice { name: "Kitchen".into(), uuid: "aaa".into(), power: Some(true), dim: Some(80) });
        assert_eq!(p.devices[1].dim, None);
        assert_eq!(p.message_types, vec!["DEVICE_LIST", "DEVICE_FOUND", "EVENT"]);
    }

    #[test]
    fn garbage_is_safe() {
        assert!(parse_stream(b"\xff\xfe telnet banner").is_empty());
        assert!(parse_device(&json!({"type":"EVENT"})).is_none());
    }
}
