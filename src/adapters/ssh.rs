//! SSH/SFTP transport for paired code_rw nodes. Drives the system OpenSSH client (sftp) in
//! batch mode: no password prompts (BatchMode=yes, key auth only), strict host key checking by
//! default, every remote path confined to the configured root and validated so it cannot inject
//! sftp batch syntax, globs or option flags. Policy (code_rw, Alarm.com lock) is enforced by ops
//! before any process is spawned.
//!
//! Note: sftp cannot resolve remote symlinks before use, so for hard confinement configure the
//! node's sshd with "ForceCommand internal-sftp -d <root>" / ChrootDirectory for this user.
use std::io::Write;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::adapters::node::{validate_rel, MAX_FILE};
use crate::util;

fn default_port() -> u16 {
    22
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SshTarget {
    pub host: String,
    pub user: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// Absolute remote directory all paths are confined to (e.g. /home/user/code or D:/Code).
    pub root: String,
    #[serde(default)]
    pub identity_file: Option<String>,
    /// Use StrictHostKeyChecking=accept-new instead of yes (first connection only).
    #[serde(default)]
    pub accept_new_host_key: bool,
}

const UNSAFE: &[char] = &['"', '\'', '\u{60}', '*', '?', '[', ']', '\\', '$', '%', ';', '|', '&', '<', '>', '{', '}', '#', '!'];

fn check_chars(s: &str, what: &str) -> Result<(), String> {
    if let Some(c) = s.chars().find(|c| c.is_control() || UNSAFE.contains(c)) {
        return Err(format!("{what} contains a character that is not allowed over SFTP: {c:?}"));
    }
    Ok(())
}

pub fn validate_host(h: &str) -> Result<(), String> {
    if h.is_empty() || h.len() > 253 || h.starts_with('-') || !h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':')) {
        return Err(format!("invalid SSH host '{h}'"));
    }
    Ok(())
}

pub fn validate_user(u: &str) -> Result<(), String> {
    if u.is_empty() || u.len() > 64 || u.starts_with('-') || !u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
        return Err(format!("invalid SSH user '{u}'"));
    }
    Ok(())
}

/// Normalize and validate the remote root: absolute (/x or C:/x), no '..', at least one folder deep.
pub fn validate_root(r: &str) -> Result<String, String> {
    let r = r.trim().replace('\\', "/");
    check_chars(&r, "root")?;
    let b = r.as_bytes();
    let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/';
    let drive_slash = b.len() >= 4 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':' && b[3] == b'/';
    if !(r.starts_with('/') || drive) {
        return Err("SSH root must be an absolute path such as /home/me/code or D:/Code".into());
    }
    let parts: Vec<&str> = r.split('/').filter(|p| !p.is_empty()).collect();
    if parts.iter().any(|p| *p == "." || *p == "..") {
        return Err("SSH root must not contain '.' or '..'".into());
    }
    let min = if drive || drive_slash { 2 } else { 1 };
    if parts.len() < min {
        return Err("SSH root must be a specific folder, not the filesystem or drive root".into());
    }
    let joined = parts.join("/");
    Ok(if drive { joined } else { format!("/{joined}") })
}

/// root + validated relative path, forward slashes.
pub fn remote_path(root: &str, rel: &str) -> Result<String, String> {
    let relp = validate_rel(rel)?;
    let parts: Vec<String> = relp.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
    for p in &parts {
        check_chars(p, "path")?;
    }
    Ok(if parts.is_empty() { root.to_string() } else { format!("{root}/{}", parts.join("/")) })
}

fn check_local(p: &str) -> Result<(), String> {
    if p.contains('"') || p.chars().any(|c| c.is_control()) {
        return Err("unsafe local temp path".into());
    }
    Ok(())
}

impl SshTarget {
    pub fn validate(&self) -> Result<(), String> {
        validate_host(&self.host)?;
        validate_user(&self.user)?;
        if self.port == 0 {
            return Err("SSH port must be 1-65535".into());
        }
        if validate_root(&self.root)? != self.root {
            return Err("SSH root is not normalized; re-pair the node".into());
        }
        if let Some(i) = &self.identity_file {
            if i.is_empty() || i.starts_with('-') || i.chars().any(|c| c.is_control()) {
                return Err("invalid identity file path".into());
            }
        }
        Ok(())
    }

    pub fn destination(&self) -> String {
        if self.host.contains(':') { format!("{}@[{}]", self.user, self.host) } else { format!("{}@{}", self.user, self.host) }
    }

    /// Arguments for "sftp" (batch from stdin).
    pub fn sftp_args(&self) -> Vec<String> {
        let mut a: Vec<String> = vec!["-b".into(), "-".into(), "-q".into()];
        for (k, v) in [
            ("BatchMode", "yes".to_string()),
            ("ConnectTimeout", "8".to_string()),
            ("StrictHostKeyChecking", if self.accept_new_host_key { "accept-new".into() } else { "yes".into() }),
            ("LogLevel", "ERROR".to_string()),
        ] {
            a.push("-o".into());
            a.push(format!("{k}={v}"));
        }
        if let Some(i) = &self.identity_file {
            a.extend(["-i".to_string(), i.clone(), "-o".into(), "IdentitiesOnly=yes".into()]);
        }
        a.extend(["-P".to_string(), self.port.to_string(), "--".into(), self.destination()]);
        a
    }

    pub fn batch_health(&self) -> String {
        format!("cd \"{}\"\npwd\n", self.root)
    }
    pub fn batch_list(&self, rel: &str) -> Result<String, String> {
        Ok(format!("ls -la \"{}\"\n", remote_path(&self.root, rel)?))
    }
    pub fn batch_get(&self, rel: &str, local: &str) -> Result<String, String> {
        check_local(local)?;
        let rp = remote_path(&self.root, rel)?;
        if rp == self.root {
            return Err("a file path is required".into());
        }
        Ok(format!("get \"{rp}\" \"{local}\"\n"))
    }
    pub fn batch_put(&self, rel: &str, local: &str) -> Result<String, String> {
        check_local(local)?;
        let rp = remote_path(&self.root, rel)?;
        if rp == self.root {
            return Err("a file path is required".into());
        }
        let tail = &rp[self.root.len() + 1..];
        let parts: Vec<&str> = tail.split('/').collect();
        let mut s = String::new();
        let mut cur = self.root.clone();
        for p in &parts[..parts.len() - 1] {
            cur = format!("{cur}/{p}");
            s.push_str(&format!("-mkdir \"{cur}\"\n"));
        }
        s.push_str(&format!("put \"{local}\" \"{rp}\"\n"));
        Ok(s)
    }

    fn run(&self, batch: &str) -> Result<String, String> {
        self.validate()?;
        let mut c = Command::new("sftp");
        c.args(self.sftp_args()).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x0800_0000);
        }
        let mut child = c.spawn().map_err(|e| format!("cannot start sftp (is OpenSSH client installed?): {e}"))?;
        if let Some(mut si) = child.stdin.take() {
            si.write_all(batch.as_bytes()).map_err(|e| e.to_string())?;
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("sftp to {} failed: {}", self.destination(), if err.is_empty() { format!("exit status {}", out.status) } else { err }));
        }
        Ok(stdout)
    }

    pub fn health(&self) -> Result<Value, String> {
        let out = self.run(&self.batch_health())?;
        let pwd = out.lines().find_map(|l| l.strip_prefix("Remote working directory: ")).unwrap_or("").to_string();
        Ok(json!({"ok": true, "transport": "ssh", "destination": self.destination(), "pwd": pwd}))
    }

    pub fn list(&self, rel: &str) -> Result<Value, String> {
        let out = self.run(&self.batch_list(rel)?)?;
        Ok(json!({"path": rel, "entries": parse_ls(&out)}))
    }

    fn temp_local() -> Result<(std::path::PathBuf, String), String> {
        let p = std::env::temp_dir().join(format!("lanorch-sftp-{}", util::hex(&util::random_bytes(8)?)));
        let s = p.to_string_lossy().replace('\\', "/");
        check_local(&s)?;
        Ok((p, s))
    }

    pub fn read(&self, rel: &str) -> Result<Vec<u8>, String> {
        let (p, s) = Self::temp_local()?;
        let r = self.batch_get(rel, &s).and_then(|b| self.run(&b)).and_then(|_| std::fs::read(&p).map_err(|e| e.to_string()));
        let _ = std::fs::remove_file(&p);
        let data = r?;
        if data.len() > MAX_FILE {
            return Err("file larger than 8 MB".into());
        }
        Ok(data)
    }

    pub fn write(&self, rel: &str, data: &[u8]) -> Result<Value, String> {
        if data.len() > MAX_FILE {
            return Err("file larger than 8 MB".into());
        }
        self.batch_put(rel, "x")?;
        let (p, s) = Self::temp_local()?;
        std::fs::write(&p, data).map_err(|e| e.to_string())?;
        let r = self.batch_put(rel, &s).and_then(|b| self.run(&b));
        let _ = std::fs::remove_file(&p);
        r?;
        Ok(json!({"path": rel, "bytes": data.len(), "transport": "ssh"}))
    }
}

/// Parse "ls -la" lines from sftp into entries.
pub fn parse_ls(out: &str) -> Vec<Value> {
    let mut v = Vec::new();
    for line in out.lines() {
        let l = line.trim_end();
        if l.starts_with("sftp>") || l.len() < 10 {
            continue;
        }
        let first = l.as_bytes()[0];
        if !matches!(first, b'-' | b'd' | b'l') {
            continue;
        }
        let mut rest = l;
        let mut fields = Vec::new();
        for _ in 0..8 {
            let t = rest.trim_start();
            let end = t.find(char::is_whitespace).unwrap_or(t.len());
            fields.push(&t[..end]);
            rest = &t[end..];
        }
        let name = rest.trim_start().to_string();
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        v.push(json!({"name": name, "is_dir": first == b'd', "size": fields.get(4).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0)}));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> SshTarget {
        SshTarget { host: "192.0.2.50".into(), user: "user".into(), port: 22, root: "/home/user/code".into(), identity_file: None, accept_new_host_key: false }
    }

    #[test]
    fn roots() {
        assert_eq!(validate_root("/home/user/code/").unwrap(), "/home/user/code");
        assert_eq!(validate_root("D:\\Code\\Projects").unwrap(), "D:/Code/Projects");
        assert_eq!(validate_root("/D:/Code").unwrap(), "/D:/Code");
        for bad in ["", "relative/dir", "/", "C:/", "/D:/", "/home/../etc", "/home/\"x", "/home/*", "/tmp/$HOME", "/a\nb"] {
            assert!(validate_root(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn hosts_and_users() {
        assert!(validate_host("192.0.2.50").is_ok());
        assert!(validate_host("workstationpc.home.local").is_ok());
        assert!(validate_host("fe80::1").is_ok());
        for bad in ["", "-oProxyCommand=calc", "host name", "a;b", "h/x"] {
            assert!(validate_host(bad).is_err(), "{bad}");
        }
        assert!(validate_user("user.r").is_ok());
        for bad in ["", "-l", "root;id", "a b", "me@host"] {
            assert!(validate_user(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn remote_paths_are_confined() {
        assert_eq!(remote_path("/home/user/code", "src/main.rs").unwrap(), "/home/user/code/src/main.rs");
        assert_eq!(remote_path("/home/user/code", "").unwrap(), "/home/user/code");
        for bad in ["../x", "/etc/passwd", "C:/x", "a/../../b", "x\"y", "*.rs", "a\nb", "$(id)", "a;b"] {
            assert!(remote_path("/home/user/code", bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn sftp_command_shapes() {
        let mut t = target();
        let a = t.sftp_args();
        assert_eq!(&a[..3], &["-b", "-", "-q"]);
        assert!(a.contains(&"BatchMode=yes".to_string()));
        assert!(a.contains(&"StrictHostKeyChecking=yes".to_string()));
        assert_eq!(a[a.len() - 2], "--");
        assert_eq!(a.last().unwrap(), "user@192.0.2.50");
        t.identity_file = Some("C:/Users/user/.ssh/id_ed25519".into());
        t.accept_new_host_key = true;
        t.port = 2222;
        let a = t.sftp_args();
        assert!(a.windows(2).any(|w| w[0] == "-i" && w[1] == "C:/Users/user/.ssh/id_ed25519"));
        assert!(a.windows(2).any(|w| w[0] == "-P" && w[1] == "2222"));
        assert!(a.contains(&"StrictHostKeyChecking=accept-new".to_string()));
        assert!(t.validate().is_ok());
        t.identity_file = Some("-oProxyCommand=x".into());
        assert!(t.validate().is_err());
    }

    #[test]
    fn batches() {
        let t = target();
        assert_eq!(t.batch_health(), "cd \"/home/user/code\"\npwd\n");
        assert_eq!(t.batch_list("src").unwrap(), "ls -la \"/home/user/code/src\"\n");
        assert_eq!(t.batch_get("src/a.rs", "C:/Temp/x").unwrap(), "get \"/home/user/code/src/a.rs\" \"C:/Temp/x\"\n");
        assert_eq!(
            t.batch_put("src/bin/a.rs", "C:/Temp/x").unwrap(),
            "-mkdir \"/home/user/code/src\"\n-mkdir \"/home/user/code/src/bin\"\nput \"C:/Temp/x\" \"/home/user/code/src/bin/a.rs\"\n"
        );
        assert!(t.batch_get("", "C:/Temp/x").is_err());
        assert!(t.batch_put("../evil", "C:/Temp/x").is_err());
        assert!(t.batch_put("ok.txt", "C:/Temp/\"x").is_err());
    }

    #[test]
    fn ls_parsing() {
        let out = "sftp> ls -la \"/home/user/code\"\ndrwxr-xr-x    3 user    user        4096 Dec 17 12:00 .\ndrwxr-xr-x    9 user    user        4096 Dec 17 11:00 ..\n-rw-r--r--    1 user    user         123 Dec 17 12:01 my file.rs\ndrwxr-xr-x    2 user    user        4096 Dec 17 12:02 src\n";
        let v = parse_ls(out);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0]["name"], "my file.rs");
        assert_eq!(v[0]["size"], 123);
        assert_eq!(v[1]["is_dir"], true);
    }
}
