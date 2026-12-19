//! Local HTTP API. Bound to 127.0.0.1 by default. With --bind 0.0.0.0 (opt-in, for the phone
//! drop box) other devices can reach only /health and the token-protected /api/drop/* endpoints;
//! the device/registry API stays loopback-only.
use std::net::{IpAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use crate::drop::DropStore;
use crate::http::{self, Request};
use crate::ops;
use crate::planner::{self, AskOptions};
use crate::watcher::{self, AlertLog};
use crate::policy::AccessPolicy;
use crate::registry::Registry;
use crate::scanner::ScanOptions;
use crate::util;

fn str_val(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "on".into() } else { "off".into() }),
        _ => None,
    }
}

pub fn route(req: &Request, reg_path: &Path) -> (u16, Value) {
    // Browser pages must not be able to drive the API (CSRF / DNS-rebinding defense).
    if req.header("origin").is_some() {
        return (403, json!({"error":"cross-origin requests are not allowed"}));
    }
    if req.method == "POST" && req.header("x-lanorch").is_none() {
        return (403, json!({"error":"POST requests must include the header 'X-Lanorch: 1'"}));
    }
    let body: Value = if req.body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => return (400, json!({"error": format!("bad JSON body: {e}")})),
        }
    };
    let segs: Vec<String> = req.path.trim_matches('/').split('/').filter(|s| !s.is_empty()).map(util::percent_decode).collect();
    let segs: Vec<&str> = segs.iter().map(|s| s.as_str()).collect();
    let s = |k: &str| body.get(k).and_then(str_val);
    let confirm = body.get("confirm").and_then(|c| c.as_bool()).unwrap_or(false);
    let load = || Registry::load(reg_path);
    let res: Result<Value, String> = match (req.method.as_str(), segs.as_slice()) {
        ("GET", ["health"]) => Ok(json!({"ok": true, "version": env!("CARGO_PKG_VERSION")})),
        ("GET", ["devices"]) => load().map(|r| json!({"devices": r.sorted()})),
        ("POST", ["scan"]) => load().and_then(|mut r| ops::scan_and_merge(&mut r, &ScanOptions::from_json(&body))),
        ("GET", ["devices", key]) => load().and_then(|r| r.get(key).map(|d| json!(d))),
        ("POST", ["devices", key, "label"]) => load().and_then(|mut r| {
            let l = s("label").ok_or("body needs {\"label\": \"...\"}")?;
            let d = r.set_label(key, &l)?;
            r.save()?;
            Ok(json!(d))
        }),
        ("POST", ["devices", key, "notes"]) => load().and_then(|mut r| {
            let d = r.set_notes(key, &s("notes").unwrap_or_default())?;
            r.save()?;
            Ok(json!(d))
        }),
        ("POST", ["devices", key, "policy"]) => load().and_then(|mut r| {
            let p = AccessPolicy::parse(&s("policy").ok_or("body needs {\"policy\": \"read_only|control|code_rw\"}")?)?;
            let d = r.set_policy(key, p)?;
            r.save()?;
            Ok(json!(d))
        }),
        ("GET", ["devices", key, "status"]) => load().and_then(|r| ops::device_status(&r, key)),
        ("POST", ["devices", key, "action"]) => load().and_then(|r| {
            let a = s("action").ok_or("body needs {\"action\": ...}")?;
            ops::control(&r, key, &a, s("value").as_deref(), confirm)
        }),
        ("POST", ["devices", key, "files", "list"]) => load().and_then(|r| ops::node_list(&r, key, &s("path").unwrap_or_default())),
        ("POST", ["devices", key, "files", "read"]) => load().and_then(|r| {
            let b = ops::node_read(&r, key, &s("path").unwrap_or_default())?;
            Ok(json!({"size": b.len(), "content_b64": util::b64_encode(&b)}))
        }),
        ("POST", ["devices", key, "files", "write"]) => load().and_then(|r| {
            let data = match (s("content"), s("content_b64")) {
                (_, Some(b)) => util::b64_decode(&b)?,
                (Some(t), None) => t.into_bytes(),
                _ => return Err("body needs content or content_b64".into()),
            };
            ops::node_write(&r, key, &s("path").unwrap_or_default(), &data, confirm)
        }),
        ("POST", ["api", "ask"]) => (|| {
            let text = s("text").ok_or("body needs {\"text\": \"...\"}")?;
            let mut o = AskOptions::default();
            o.execute = body.get("execute").and_then(|c| c.as_bool()).unwrap_or(false);
            o.confirm = confirm;
            o.use_llm = !body.get("no_llm").and_then(|c| c.as_bool()).unwrap_or(false);
            if let Some(m) = s("model") {
                o.model = Some(m);
            }
            planner::ask(reg_path, &text, &o)
        })(),
        ("GET", ["api", "alerts"]) => (|| {
            let log = AlertLog::load(reg_path.parent().unwrap_or(Path::new(".")))?;
            let limit = util::query_param(&req.query, "limit").and_then(|l| l.parse::<usize>().ok()).unwrap_or(50).clamp(1, watcher::MAX_EVENTS);
            let since = match util::query_param(&req.query, "since") {
                Some(s) => Some(watcher::parse_since(&s, util::now_unix())?),
                None => None,
            };
            let kind = util::query_param(&req.query, "kind");
            Ok(json!({"events": log.query(limit, since, kind.as_deref()), "total": log.events.len()}))
        })(),
        _ => return (404, json!({"error":"not found"})),
    };
    match res {
        Ok(v) => (200, v),
        Err(e) if e.starts_with("POLICY_DENIED") => (403, json!({"error": e, "code": "policy_denied"})),
        Err(e) if e.starts_with("no device") => (404, json!({"error": e})),
        Err(e) => (400, json!({"error": e})),
    }
}

pub enum Reply {
    Json(u16, Value),
    Bytes(u16, String, Vec<u8>, Option<String>),
}

fn drop_token(req: &Request) -> Option<&str> {
    req.header("authorization").and_then(|a| a.strip_prefix("Bearer ")).or_else(|| req.header("x-lanorch-token"))
}

/// Entry point for every request: origin check, drop box, then loopback-only device API.
pub fn route_any(req: &Request, reg_path: &Path, peer_loopback: bool) -> Reply {
    if req.header("origin").is_some() {
        return Reply::Json(403, json!({"error":"cross-origin requests are not allowed"}));
    }
    if req.path == "/api/drop" || req.path.starts_with("/api/drop/") {
        return drop_route(req, reg_path);
    }
    if !peer_loopback && req.path != "/health" {
        return Reply::Json(403, json!({"error":"only /health and the token-protected /api/drop endpoints are reachable from other devices"}));
    }
    let (st, v) = route(req, reg_path);
    Reply::Json(st, v)
}

fn drop_route(req: &Request, reg_path: &Path) -> Reply {
    let data_dir = reg_path.parent().unwrap_or(Path::new("."));
    let store = DropStore::new(data_dir);
    if store.load_token().is_none() {
        return Reply::Json(503, json!({"error":"the drop box is not set up; run: lanorch drop init"}));
    }
    if !store.check_token(drop_token(req)) {
        return Reply::Json(401, json!({"error":"missing or wrong drop token"}));
    }
    let rest = req.path.trim_start_matches("/api/drop");
    let segs: Vec<String> = rest.split('/').filter(|s| !s.is_empty()).map(util::percent_decode).collect();
    let segs: Vec<&str> = segs.iter().map(|s| s.as_str()).collect();
    let is_json = req.header("content-type").map(|c| c.to_ascii_lowercase().contains("application/json")).unwrap_or(false);
    let body_json = || -> Result<Value, String> { serde_json::from_slice(&req.body).map_err(|e| format!("bad JSON body: {e}")) };
    let res: Result<Reply, String> = match (req.method.as_str(), segs.as_slice()) {
        ("GET", ["clipboard"]) => {
            let c = store.get_clipboard();
            if util::query_param(&req.query, "format").as_deref() == Some("text") {
                Ok(Reply::Bytes(200, "text/plain; charset=utf-8".into(), c["text"].as_str().unwrap_or("").as_bytes().to_vec(), None))
            } else {
                Ok(Reply::Json(200, c))
            }
        }
        ("POST", ["clipboard"]) | ("PUT", ["clipboard"]) => (|| {
            let text = if is_json {
                body_json()?.get("text").and_then(|t| t.as_str()).ok_or("JSON body needs a text field")?.to_string()
            } else {
                String::from_utf8_lossy(&req.body).into_owned()
            };
            store.set_clipboard(&text, "http").map(|v| Reply::Json(200, v))
        })(),
        ("GET", ["files"]) => Ok(Reply::Json(200, store.list())),
        ("POST", ["files"]) | ("PUT", ["files"]) => (|| {
            let (name, data) = if is_json {
                let v = body_json()?;
                let name = v.get("name").and_then(|n| n.as_str()).ok_or("JSON body needs a name field")?.to_string();
                let data = match (v.get("content_b64").and_then(|c| c.as_str()), v.get("content").and_then(|c| c.as_str())) {
                    (Some(b), _) => util::b64_decode(b)?,
                    (None, Some(t)) => t.as_bytes().to_vec(),
                    _ => return Err("JSON body needs content or content_b64".to_string()),
                };
                (name, data)
            } else {
                let name = util::query_param(&req.query, "name")
                    .or_else(|| req.header("x-filename").map(String::from))
                    .unwrap_or_else(|| format!("drop-{}.bin", util::now_unix()));
                (name, req.body.clone())
            };
            store.put_file(&name, &data).map(|v| Reply::Json(200, v))
        })(),
        ("GET", ["files", name]) => store.read_file(name).map(|b| Reply::Bytes(200, "application/octet-stream".into(), b, Some(name.to_string()))),
        ("DELETE", ["files", name]) => store.delete_file(name).map(|v| Reply::Json(200, v)),
        _ => Ok(Reply::Json(404, json!({"error":"not found"}))),
    };
    match res {
        Ok(r) => r,
        Err(e) if e.starts_with("no dropped file") => Reply::Json(404, json!({"error": e})),
        Err(e) => Reply::Json(400, json!({"error": e})),
    }
}

pub fn serve(port: u16, reg_path: PathBuf, bind: &str) -> Result<(), String> {
    let ip: IpAddr = bind.parse().map_err(|_| format!("--bind must be an IP address, got '{bind}'"))?;
    if !ip.is_loopback() {
        let store = DropStore::new(reg_path.parent().unwrap_or(Path::new(".")));
        if store.load_token().is_none() {
            return Err("LAN mode needs a drop token first: run 'lanorch drop init'".into());
        }
        eprintln!("LAN mode: other devices can reach only /health and the token-protected /api/drop endpoints.");
        eprintln!("Windows Firewall may ask whether to allow lanorch.exe; allow Private networks only if you want phone access.");
    }
    let l = TcpListener::bind((ip, port)).map_err(|e| format!("bind {ip}:{port}: {e}"))?;
    eprintln!("lanorch API listening on http://{ip}:{port} (registry: {})", reg_path.display());
    let lock = Arc::new(Mutex::new(()));
    let reg_path = Arc::new(reg_path);
    for s in l.incoming() {
        let Ok(mut s) = s else { continue };
        let lock = lock.clone();
        let reg_path = reg_path.clone();
        std::thread::spawn(move || {
            s.set_read_timeout(Some(Duration::from_secs(15))).ok();
            let peer_loopback = s.peer_addr().map(|a| a.ip().is_loopback()).unwrap_or(false);
            let reply = match http::read_request(&mut s, 32 * 1024 * 1024) {
                Ok(req) => {
                    let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
                    route_any(&req, &reg_path, peer_loopback)
                }
                Err(e) => Reply::Json(400, json!({"error": e})),
            };
            match reply {
                Reply::Json(st, v) => http::write_json(&mut s, st, &v),
                Reply::Bytes(st, ct, b, name) => http::write_bytes(&mut s, st, &ct, &b, name.as_deref()),
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::obs;

    fn setup() -> PathBuf {
        let dir = util::temp_dir("server");
        let p = dir.join("devices.json");
        let mut r = Registry::new(&p);
        r.merge(vec![obs("B8:3A:9D:A7:52:62", "192.0.2.110"), obs("00:C5:26:A7:8D:4C", "192.0.2.216")], 1);
        r.save().unwrap();
        p
    }

    #[test]
    fn csrf_and_routes() {
        let p = setup();
        assert_eq!(route(&Request::new("GET", "/health", &[], ""), &p).0, 200);
        assert_eq!(route(&Request::new("POST", "/devices/192.0.2.216/label", &[], r#"{"label":"x"}"#), &p).0, 403);
        assert_eq!(route(&Request::new("GET", "/devices", &[("Origin", "http://evil.example")], ""), &p).0, 403);
        let (st, v) = route(&Request::new("POST", "/devices/192.0.2.216/label", &[("X-Lanorch", "1")], r#"{"label":"Printer"}"#), &p);
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["label"], "Printer");
        let (st, v) = route(&Request::new("GET", "/devices/00%3AC5%3A26%3AA7%3A8D%3A4C", &[], ""), &p);
        assert_eq!(st, 200);
        assert_eq!(v["label"], "Printer");
        assert_eq!(route(&Request::new("GET", "/devices/10.9.9.9", &[], ""), &p).0, 404);
        assert_eq!(route(&Request::new("GET", "/nope", &[], ""), &p).0, 404);
    }

    fn j(r: Reply) -> (u16, Value) {
        match r {
            Reply::Json(s, v) => (s, v),
            Reply::Bytes(s, _, b, _) => (s, json!({"bytes": String::from_utf8_lossy(&b)})),
        }
    }

    #[test]
    fn ask_and_alerts_endpoints() {
        let p = setup();
        let x = [("X-Lanorch", "1")];
        let (st, v) = route(&Request::new("POST", "/api/ask", &x, r#"{"text":"show devices","execute":true,"no_llm":true}"#), &p);
        assert_eq!(st, 200, "{v}");
        assert_eq!(v["plan"]["tool"], "list_devices");
        assert_eq!(v["executed"], true);
        // Alarm.com target refused even with confirm
        let (st, v) = route(&Request::new("POST", "/api/ask", &x, r#"{"text":"turn off 192.0.2.110","confirm":true,"no_llm":true}"#), &p);
        assert_eq!((st, v["code"].as_str()), (403, Some("policy_denied")), "{v}");
        // no X-Lanorch header -> refused
        assert_eq!(route(&Request::new("POST", "/api/ask", &[], r#"{"text":"show devices"}"#), &p).0, 403);
        let mut r = Request::new("GET", "/api/alerts", &[], "");
        r.query = "limit=5&since=2h".into();
        let (st, v) = route(&r, &p);
        assert_eq!((st, v["total"].as_u64()), (200, Some(0)));
        r.query = "since=yesterday".into();
        assert_eq!(route(&r, &p).0, 400);
        // LAN peers cannot reach ask/alerts
        assert_eq!(j(route_any(&Request::new("POST", "/api/ask", &x, r#"{"text":"show devices"}"#), &p, false)).0, 403);
    }

    #[test]
    fn drop_endpoints() {
        let p = setup();
        let store = DropStore::new(p.parent().unwrap());
        // not initialised yet
        assert_eq!(j(route_any(&Request::new("GET", "/api/drop/clipboard", &[], ""), &p, true)).0, 503);
        store.init_token().unwrap();
        let tok = store.load_token().unwrap();
        let auth = format!("Bearer {tok}");
        let a = [("Authorization", auth.as_str())];
        assert_eq!(j(route_any(&Request::new("GET", "/api/drop/clipboard", &[], ""), &p, false)).0, 401);
        assert_eq!(j(route_any(&Request::new("GET", "/api/drop/clipboard", &[("Authorization", "Bearer nope")], ""), &p, false)).0, 401);
        let (st, _) = j(route_any(&Request::new("POST", "/api/drop/clipboard", &[a[0], ("Content-Type", "application/json")], r#"{"text":"from phone"}"#), &p, false));
        assert_eq!(st, 200);
        let (_, v) = j(route_any(&Request::new("GET", "/api/drop/clipboard", &[("X-Lanorch-Token", tok.as_str())], ""), &p, false));
        assert_eq!(v["text"], "from phone");
        let mut r = Request::new("GET", "/api/drop/clipboard", &a, "");
        r.query = "format=text".into();
        assert_eq!(j(route_any(&r, &p, false)).1["bytes"], "from phone");
        // raw file upload with ?name=
        let mut up = Request::new("POST", "/api/drop/files", &[a[0], ("Content-Type", "image/jpeg")], "JPEGDATA");
        up.query = "name=IMG%200001.jpg".into();
        let (st, v) = j(route_any(&up, &p, false));
        assert_eq!((st, v["name"].as_str().unwrap()), (200, "IMG 0001.jpg"));
        let (st, v) = j(route_any(&Request::new("GET", "/api/drop/files/IMG%200001.jpg", &a, ""), &p, false));
        assert_eq!((st, v["bytes"].as_str().unwrap()), (200, "JPEGDATA"));
        assert_eq!(j(route_any(&Request::new("GET", "/api/drop/files", &a, ""), &p, false)).1["count"], 1);
        // escapes
        for bad in ["/api/drop/files/..%2Fdevices.json", "/api/drop/files/..%5Cdevices.json", "/api/drop/files/drop.token"] {
            let st = j(route_any(&Request::new("GET", bad, &a, ""), &p, false)).0;
            assert!(st == 400 || st == 404, "{bad} -> {st}");
        }
        let mut esc = Request::new("POST", "/api/drop/files", &a, "x");
        esc.query = "name=..%2F..%2Fevil.txt".into();
        assert_eq!(j(route_any(&esc, &p, false)).0, 400);
        // LAN peers cannot reach the device API, even with the drop token
        assert_eq!(j(route_any(&Request::new("GET", "/devices", &a, ""), &p, false)).0, 403);
        assert_eq!(j(route_any(&Request::new("POST", "/devices/192.0.2.110/action", &[a[0], ("X-Lanorch", "1")], r#"{"action":"off","confirm":true}"#), &p, false)).0, 403);
        assert_eq!(j(route_any(&Request::new("GET", "/health", &[], ""), &p, false)).0, 200);
        assert_eq!(j(route_any(&Request::new("DELETE", "/api/drop/files/IMG%200001.jpg", &a, ""), &p, false)).0, 200);
        assert_eq!(j(route_any(&Request::new("GET", "/api/drop/files", &[a[0], ("Origin", "http://evil")], ""), &p, false)).0, 403);
    }

    #[test]
    fn alarm_policy_enforced_over_http() {
        let p = setup();
        let h = [("X-Lanorch", "1")];
        for (path, body) in [
            ("/devices/192.0.2.110/action", r#"{"action":"power_off","confirm":true}"#),
            ("/devices/192.0.2.110/policy", r#"{"policy":"code_rw"}"#),
            ("/devices/192.0.2.110/files/write", r#"{"path":"a.txt","content":"x","confirm":true}"#),
            ("/devices/192.0.2.110/files/read", r#"{"path":"a.txt"}"#),
        ] {
            let (st, v) = route(&Request::new("POST", path, &h, body), &p);
            assert_eq!(st, 403, "{path} {v}");
            assert_eq!(v["code"], "policy_denied");
        }
    }
}
