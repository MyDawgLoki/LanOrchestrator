//! Paired-node file/code adapter.
//!
//! A general-purpose computer on the LAN opts in by running `lanorch agent` with a shared
//! root folder and a shared bearer token. The controller pairs with it (lanorch node pair) and can
//! then list/read/write files under that root only when the device's access_policy is code_rw.
//! There is no exploitation or bypass path here: a node is reachable only if its owner runs the
//! agent, every request needs the token, paths are confined to the root, and the agent can be
//! started --read-only for defense in depth. IoT/security devices never run an agent; Alarm.com
//! devices are additionally refused by policy before any request is made.
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

use crate::registry::NodePairing;
use crate::{http, util};

pub const DEFAULT_PORT: u16 = 7879;
pub const MAX_FILE: usize = 8 * 1024 * 1024;

fn is_reserved_windows_name(p: &str) -> bool {
    let stem = p.split('.').next().unwrap_or("").to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT")) && stem.len() == 4 && stem.as_bytes()[3].is_ascii_digit())
}

/// Validate a client-supplied relative path. Rejects absolute paths, drive letters, UNC,
/// alternate data streams, '..', NUL, reserved Windows device names, trailing dots/spaces.
pub fn validate_rel(rel: &str) -> Result<PathBuf, String> {
    let r = rel;
    if r.contains('\0') {
        return Err("path contains NUL".into());
    }
    if r.contains(':') {
        return Err("drive letters, ':' and alternate data streams are not allowed".into());
    }
    if r.starts_with('/') || r.starts_with('\\') || r.starts_with('~') {
        return Err("absolute paths are not allowed; use a path relative to the node's shared root".into());
    }
    let mut out = PathBuf::new();
    for part in r.split(|c| c == '/' || c == '\\') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err("'..' is not allowed".into());
        }
        if is_reserved_windows_name(part) {
            return Err(format!("reserved device name '{part}' is not allowed"));
        }
        if part.ends_with('.') || part.ends_with(' ') {
            return Err(format!("path component '{part}' ends with a dot or space"));
        }
        out.push(part);
    }
    Ok(out)
}

pub fn resolve_existing(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let root_c = root.canonicalize().map_err(|e| format!("shared root: {e}"))?;
    let p = root_c.join(validate_rel(rel)?);
    let pc = p.canonicalize().map_err(|e| format!("{rel}: {e}"))?;
    if !pc.starts_with(&root_c) {
        return Err("path escapes the shared root".into());
    }
    Ok(pc)
}

/// Resolve a write target, creating missing parent folders one level at a time and checking
/// every existing level stays inside the root (blocks symlink/junction escapes).
pub fn resolve_for_write(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let root_c = root.canonicalize().map_err(|e| format!("shared root: {e}"))?;
    let relp = validate_rel(rel)?;
    let comps: Vec<_> = relp.components().map(|c| c.as_os_str().to_owned()).collect();
    if comps.is_empty() {
        return Err("a file path is required".into());
    }
    let mut cur = root_c.clone();
    for c in &comps[..comps.len() - 1] {
        cur.push(c);
        if cur.exists() {
            let cc = cur.canonicalize().map_err(|e| e.to_string())?;
            if !cc.starts_with(&root_c) {
                return Err("path escapes the shared root".into());
            }
            if !cc.is_dir() {
                return Err(format!("{} is not a directory", cc.display()));
            }
            cur = cc;
        } else {
            std::fs::create_dir(&cur).map_err(|e| format!("mkdir {}: {e}", cur.display()))?;
        }
    }
    let target = cur.join(&comps[comps.len() - 1]);
    if target.exists() || std::fs::symlink_metadata(&target).is_ok() {
        let tc = target.canonicalize().map_err(|e| e.to_string())?;
        if !tc.starts_with(&root_c) {
            return Err("path escapes the shared root".into());
        }
        if tc.is_dir() {
            return Err("target is a directory".into());
        }
    }
    Ok(target)
}

fn list_dir(p: &Path) -> Result<Vec<Value>, String> {
    if !p.is_dir() {
        return Err("not a directory".into());
    }
    let mut v = Vec::new();
    for e in std::fs::read_dir(p).map_err(|e| e.to_string())?.flatten().take(2000) {
        let md = e.metadata().ok();
        v.push(json!({
            "name": e.file_name().to_string_lossy(),
            "is_dir": md.as_ref().map(|m| m.is_dir()).unwrap_or(false),
            "size": md.as_ref().map(|m| m.len()).unwrap_or(0),
        }));
    }
    v.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Ok(v)
}

pub struct AgentConfig {
    pub root: PathBuf,
    pub token: String,
    pub bind: String,
    pub read_only: bool,
}

/// Handle one authenticated agent request (pure function over the filesystem; unit tested).
pub fn handle_agent(root: &Path, token: &str, read_only: bool, req: &http::Request) -> (u16, Value) {
    let given = req.header("authorization").and_then(|a| a.strip_prefix("Bearer ")).unwrap_or("");
    if token.len() < 16 || !util::constant_time_eq(given.as_bytes(), token.as_bytes()) {
        return (401, json!({"error":"unauthorized"}));
    }
    let body: Value = if req.body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => return (400, json!({"error": format!("bad JSON: {e}")})),
        }
    };
    let path = body.get("path").and_then(|p| p.as_str()).unwrap_or("");
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/v1/health") => (200, json!({"ok":true,"agent":"lanorch","version":env!("CARGO_PKG_VERSION"),"read_only":read_only})),
        ("POST", "/v1/list") => match resolve_existing(root, path).and_then(|p| list_dir(&p)) {
            Ok(v) => (200, json!({"path":path,"entries":v})),
            Err(e) => (400, json!({"error":e})),
        },
        ("POST", "/v1/read") => {
            if path.trim().is_empty() {
                return (400, json!({"error":"path is required"}));
            }
            let p = match resolve_existing(root, path) {
                Ok(p) => p,
                Err(e) => return (400, json!({"error":e})),
            };
            if p.is_dir() {
                return (400, json!({"error":"path is a directory; use list"}));
            }
            match std::fs::metadata(&p) {
                Ok(m) if m.len() as usize > MAX_FILE => return (413, json!({"error":"file larger than 8 MB"})),
                Err(e) => return (400, json!({"error":e.to_string()})),
                _ => {}
            }
            match std::fs::read(&p) {
                Ok(b) => (200, json!({"path":path,"size":b.len(),"content_b64":util::b64_encode(&b)})),
                Err(e) => (400, json!({"error":e.to_string()})),
            }
        }
        ("POST", "/v1/write") => {
            if read_only {
                return (403, json!({"error":"this node agent was started with --read-only"}));
            }
            let data = match body.get("content_b64").and_then(|c| c.as_str()) {
                Some(c) => match util::b64_decode(c) {
                    Ok(d) => d,
                    Err(e) => return (400, json!({"error":e})),
                },
                None => return (400, json!({"error":"content_b64 is required"})),
            };
            if data.len() > MAX_FILE {
                return (413, json!({"error":"file larger than 8 MB"}));
            }
            let target = match resolve_for_write(root, path) {
                Ok(t) => t,
                Err(e) => return (400, json!({"error":e})),
            };
            let tmp = target.with_file_name(format!(".{}.lanorch-tmp", target.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default()));
            if let Err(e) = std::fs::write(&tmp, &data).and_then(|_| std::fs::rename(&tmp, &target)) {
                let _ = std::fs::remove_file(&tmp);
                return (400, json!({"error":e.to_string()}));
            }
            (200, json!({"path":path,"bytes":data.len()}))
        }
        _ => (404, json!({"error":"not found"})),
    }
}

/// Run the node agent (blocking). Only started explicitly by the node's owner.
pub fn run_agent(cfg: AgentConfig) -> Result<(), String> {
    let root = cfg.root.canonicalize().map_err(|e| format!("shared root {}: {e}", cfg.root.display()))?;
    if cfg.token.len() < 16 {
        return Err("token must be at least 16 characters (use: lanorch gen-token <file>)".into());
    }
    let l = TcpListener::bind(&cfg.bind).map_err(|e| format!("bind {}: {e}", cfg.bind))?;
    eprintln!("lanorch agent serving {} on {} (read_only={})", root.display(), cfg.bind, cfg.read_only);
    let token = std::sync::Arc::new(cfg.token);
    let root = std::sync::Arc::new(root);
    for s in l.incoming() {
        let Ok(mut s) = s else { continue };
        let token = token.clone();
        let root = root.clone();
        let ro = cfg.read_only;
        std::thread::spawn(move || {
            s.set_read_timeout(Some(Duration::from_secs(20))).ok();
            let (st, v) = match http::read_request(&mut s, MAX_FILE * 2) {
                Ok(req) => handle_agent(&root, &token, ro, &req),
                Err(e) => (400, json!({"error":e})),
            };
            http::write_json(&mut s, st, &v);
        });
    }
    Ok(())
}

pub struct NodeClient {
    host: String,
    port: u16,
    token: String,
}

impl NodeClient {
    pub fn from_pairing(p: &NodePairing) -> Result<Self, String> {
        let (host, port, _) = http::parse_url(&p.url)?;
        let token = std::fs::read_to_string(&p.token_file)
            .map_err(|e| format!("cannot read token file {}: {e}", p.token_file))?
            .trim()
            .to_string();
        if token.len() < 16 {
            return Err("token file is empty or too short".into());
        }
        Ok(NodeClient { host, port, token })
    }

    fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
        let b = body.map(|v| v.to_string().into_bytes());
        let r = http::request(
            method,
            &self.host,
            self.port,
            path,
            &[("Authorization", format!("Bearer {}", self.token)), ("Content-Type", "application/json".into())],
            b.as_deref(),
            Duration::from_secs(20),
        )?;
        let v: Value = serde_json::from_slice(&r.body).unwrap_or_else(|_| json!({}));
        if r.status != 200 {
            return Err(format!("node returned HTTP {}: {}", r.status, v.get("error").and_then(|e| e.as_str()).unwrap_or("")));
        }
        Ok(v)
    }

    pub fn health(&self) -> Result<Value, String> {
        self.call("GET", "/v1/health", None)
    }
    pub fn list(&self, path: &str) -> Result<Value, String> {
        validate_rel(path)?;
        self.call("POST", "/v1/list", Some(json!({ "path": path })))
    }
    pub fn read(&self, path: &str) -> Result<Vec<u8>, String> {
        validate_rel(path)?;
        let v = self.call("POST", "/v1/read", Some(json!({ "path": path })))?;
        util::b64_decode(v.get("content_b64").and_then(|c| c.as_str()).unwrap_or(""))
    }
    pub fn write(&self, path: &str, data: &[u8]) -> Result<Value, String> {
        validate_rel(path)?;
        if data.len() > MAX_FILE {
            return Err("file larger than 8 MB".into());
        }
        self.call("POST", "/v1/write", Some(json!({ "path": path, "content_b64": util::b64_encode(data) })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn req(method: &str, path: &str, body: Value, token: &str) -> http::Request {
        let auth = format!("Bearer {token}");
        http::Request::new(method, path, &[("Authorization", auth.as_str())], &body.to_string())
    }

    #[test]
    fn path_validation() {
        for bad in ["../x", "a/../../b", "/etc/passwd", "\\\\server\\share", "C:\\Windows", "c:x", "file.txt:stream", "CON", "sub/nul.txt", "COM1", "x.", "x ", "~/.ssh"] {
            assert!(validate_rel(bad).is_err(), "{bad} should be rejected");
        }
        assert_eq!(validate_rel("src/main.rs").unwrap(), PathBuf::from("src").join("main.rs"));
        assert_eq!(validate_rel("a\\b\\c.txt").unwrap(), PathBuf::from("a").join("b").join("c.txt"));
        assert_eq!(validate_rel("./a//b").unwrap(), PathBuf::from("a").join("b"));
        assert_eq!(validate_rel("").unwrap(), PathBuf::new());
        assert!(validate_rel("console.log").is_ok());
    }

    #[test]
    fn agent_auth_and_roundtrip() {
        let root = util::temp_dir("agent");
        // wrong token / no token
        assert_eq!(handle_agent(&root, TOKEN, false, &req("GET", "/v1/health", json!({}), "nope")).0, 401);
        let r = http::Request::new("GET", "/v1/health", &[], "");
        assert_eq!(handle_agent(&root, TOKEN, false, &r).0, 401);
        // short configured token never authenticates
        assert_eq!(handle_agent(&root, "short", false, &req("GET", "/v1/health", json!({}), "short")).0, 401);
        assert_eq!(handle_agent(&root, TOKEN, false, &req("GET", "/v1/health", json!({}), TOKEN)).0, 200);
        // write + read + list
        let (st, v) = handle_agent(&root, TOKEN, false, &req("POST", "/v1/write", json!({"path":"proj/src/hello.rs","content_b64":util::b64_encode(b"fn main(){}")}), TOKEN));
        assert_eq!(st, 200, "{v}");
        let (st, v) = handle_agent(&root, TOKEN, false, &req("POST", "/v1/read", json!({"path":"proj/src/hello.rs"}), TOKEN));
        assert_eq!(st, 200);
        assert_eq!(util::b64_decode(v["content_b64"].as_str().unwrap()).unwrap(), b"fn main(){}");
        let (st, v) = handle_agent(&root, TOKEN, false, &req("POST", "/v1/list", json!({"path":"proj/src"}), TOKEN));
        assert_eq!(st, 200);
        assert_eq!(v["entries"][0]["name"], "hello.rs");
        // traversal attempts
        for bad in ["../outside.txt", "/tmp/x", "C:/x.txt", "proj/../../x"] {
            let (st, _) = handle_agent(&root, TOKEN, false, &req("POST", "/v1/write", json!({"path":bad,"content_b64":"eA=="}), TOKEN));
            assert_eq!(st, 400, "{bad}");
            let (st, _) = handle_agent(&root, TOKEN, false, &req("POST", "/v1/read", json!({"path":bad}), TOKEN));
            assert_eq!(st, 400, "{bad}");
        }
        assert!(!root.parent().unwrap().join("outside.txt").exists());
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn read_only_agent_rejects_writes() {
        let root = util::temp_dir("agent-ro");
        std::fs::write(root.join("keep.txt"), "original").unwrap();
        let (st, _) = handle_agent(&root, TOKEN, true, &req("POST", "/v1/write", json!({"path":"keep.txt","content_b64":util::b64_encode(b"changed")}), TOKEN));
        assert_eq!(st, 403);
        assert_eq!(std::fs::read_to_string(root.join("keep.txt")).unwrap(), "original");
        let (st, _) = handle_agent(&root, TOKEN, true, &req("POST", "/v1/read", json!({"path":"keep.txt"}), TOKEN));
        assert_eq!(st, 200);
        std::fs::remove_dir_all(root).ok();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_blocked() {
        let root = util::temp_dir("agent-link");
        let outside = util::temp_dir("agent-outside");
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        assert!(resolve_for_write(&root, "link/evil.txt").is_err());
        assert!(resolve_existing(&root, "link").is_err());
        assert!(!outside.join("evil.txt").exists());
        std::fs::remove_dir_all(root).ok();
        std::fs::remove_dir_all(outside).ok();
    }
}
