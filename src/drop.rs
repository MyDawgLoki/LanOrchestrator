//! PC <-> phone clipboard and file drop box, stored under <data-dir>/drop/.
//! Access over HTTP needs the drop token (Authorization: Bearer <token> or X-Lanorch-Token).
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::util;

pub const MAX_CLIPBOARD: usize = 1024 * 1024;
pub const MAX_FILE: usize = 25 * 1024 * 1024;
pub const MAX_FILES: usize = 500;
pub const MAX_TOTAL: u64 = 1024 * 1024 * 1024;

pub struct DropStore {
    pub root: PathBuf,
}

/// Validate a dropped file name: plain name only (no folders), no traversal or device names.
pub fn sanitize_name(name: &str) -> Result<String, String> {
    let n = name.trim();
    if n.is_empty() || n.len() > 128 {
        return Err("file name must be 1-128 characters".into());
    }
    if n.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')) {
        return Err(format!("file name '{n}' contains characters that are not allowed"));
    }
    if n.starts_with('.') {
        return Err("file names may not start with '.'".into());
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err("file names may not end with a dot or space".into());
    }
    let stem = n.split('.').next().unwrap_or("").to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") || ((stem.starts_with("COM") || stem.starts_with("LPT")) && stem.len() == 4 && stem.as_bytes()[3].is_ascii_digit()) {
        return Err(format!("'{n}' is a reserved device name"));
    }
    Ok(n.to_string())
}

impl DropStore {
    pub fn new(data_dir: &Path) -> Self {
        DropStore { root: data_dir.join("drop") }
    }
    fn files_dir(&self) -> PathBuf {
        self.root.join("files")
    }
    pub fn token_path(&self) -> PathBuf {
        self.root.join("drop.token")
    }

    /// Create the token if missing. Returns (path, created).
    pub fn init_token(&self) -> Result<(PathBuf, bool), String> {
        std::fs::create_dir_all(self.files_dir()).map_err(|e| e.to_string())?;
        let p = self.token_path();
        if p.exists() {
            return Ok((p, false));
        }
        std::fs::write(&p, util::hex(&util::random_bytes(32)?)).map_err(|e| e.to_string())?;
        Ok((p, true))
    }

    pub fn load_token(&self) -> Option<String> {
        let t = std::fs::read_to_string(self.token_path()).ok()?.trim().to_string();
        if t.len() >= 16 { Some(t) } else { None }
    }

    pub fn check_token(&self, given: Option<&str>) -> bool {
        match (self.load_token(), given) {
            (Some(t), Some(g)) => util::constant_time_eq(t.as_bytes(), g.trim().as_bytes()),
            _ => false,
        }
    }

    pub fn set_clipboard(&self, text: &str, source: &str) -> Result<Value, String> {
        if text.len() > MAX_CLIPBOARD {
            return Err("clipboard text is larger than 1 MB".into());
        }
        std::fs::create_dir_all(&self.root).map_err(|e| e.to_string())?;
        let v = json!({"text": text, "updated_at": util::iso_utc(util::now_unix()), "source": source, "chars": text.chars().count()});
        let p = self.root.join("clipboard.json");
        let tmp = self.root.join("clipboard.json.tmp");
        std::fs::write(&tmp, v.to_string()).and_then(|_| std::fs::rename(&tmp, &p)).map_err(|e| e.to_string())?;
        Ok(json!({"ok": true, "chars": text.chars().count(), "updated_at": v["updated_at"]}))
    }

    pub fn get_clipboard(&self) -> Value {
        std::fs::read_to_string(self.root.join("clipboard.json"))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_else(|| json!({"text": "", "updated_at": null, "source": null, "chars": 0}))
    }

    fn entries(&self) -> Vec<(String, u64, u64)> {
        let mut v = Vec::new();
        if let Ok(rd) = std::fs::read_dir(self.files_dir()) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with('.') {
                    continue;
                }
                if let Ok(m) = e.metadata() {
                    if m.is_file() {
                        let mt = m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
                        v.push((name, m.len(), mt));
                    }
                }
            }
        }
        v.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
        v
    }

    pub fn list(&self) -> Value {
        let e = self.entries();
        json!({"files": e.iter().map(|(n, s, m)| json!({"name": n, "size": s, "modified": util::iso_utc(*m)})).collect::<Vec<_>>(),
               "count": e.len(), "total_bytes": e.iter().map(|x| x.1).sum::<u64>()})
    }

    fn path_for(&self, name: &str) -> Result<PathBuf, String> {
        let n = sanitize_name(name)?;
        let dir = self.files_dir();
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let dir_c = dir.canonicalize().map_err(|e| e.to_string())?;
        let p = dir_c.join(&n);
        if p.parent() != Some(dir_c.as_path()) {
            return Err("path escapes the drop folder".into());
        }
        Ok(p)
    }

    /// Store a file; an existing name gets " (1)", " (2)", ... appended. Returns the stored name.
    pub fn put_file(&self, name: &str, data: &[u8]) -> Result<Value, String> {
        if data.len() > MAX_FILE {
            return Err("file is larger than 25 MB".into());
        }
        let e = self.entries();
        if e.len() >= MAX_FILES {
            return Err(format!("drop folder already holds {MAX_FILES} files; remove some first"));
        }
        if e.iter().map(|x| x.1).sum::<u64>() + data.len() as u64 > MAX_TOTAL {
            return Err("drop folder is over its 1 GB limit; remove some files first".into());
        }
        let n = sanitize_name(name)?;
        let mut p = self.path_for(&n)?;
        let (stem, ext) = match n.rsplit_once('.') {
            Some((s, x)) if !s.is_empty() => (s.to_string(), format!(".{x}")),
            _ => (n.clone(), String::new()),
        };
        let mut i = 1;
        while p.exists() {
            p = self.path_for(&format!("{stem} ({i}){ext}"))?;
            i += 1;
            if i > 999 {
                return Err("too many files with that name".into());
            }
        }
        let stored = p.file_name().unwrap().to_string_lossy().to_string();
        let tmp = p.with_file_name(format!(".{stored}.part"));
        std::fs::write(&tmp, data).and_then(|_| std::fs::rename(&tmp, &p)).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            e.to_string()
        })?;
        Ok(json!({"ok": true, "name": stored, "bytes": data.len()}))
    }

    pub fn read_file(&self, name: &str) -> Result<Vec<u8>, String> {
        let p = self.path_for(name)?;
        let m = std::fs::symlink_metadata(&p).map_err(|_| format!("no dropped file named '{name}'"))?;
        if !m.is_file() {
            return Err(format!("'{name}' is not a regular file"));
        }
        std::fs::read(&p).map_err(|e| e.to_string())
    }

    pub fn delete_file(&self, name: &str) -> Result<Value, String> {
        let p = self.path_for(name)?;
        if !p.is_file() {
            return Err(format!("no dropped file named '{name}'"));
        }
        std::fs::remove_file(&p).map_err(|e| e.to_string())?;
        Ok(json!({"ok": true, "deleted": name}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(sanitize_name("IMG_0001.HEIC").unwrap(), "IMG_0001.HEIC");
        assert!(sanitize_name("my notes (2).txt").is_ok());
        for bad in ["", "../x", "a/b", "a\\b", "C:x", ".env", ".hidden", "x.", "x ", "CON", "nul.txt", "COM3.log", "a*b", "a\nb"] {
            assert!(sanitize_name(bad).is_err(), "{bad:?}");
        }
        assert!(sanitize_name(&"a".repeat(129)).is_err());
    }

    #[test]
    fn token_and_clipboard() {
        let dir = util::temp_dir("drop-tok");
        let d = DropStore::new(&dir);
        assert!(!d.check_token(Some("anything")));
        let (p, created) = d.init_token().unwrap();
        assert!(created && p.exists());
        assert!(!d.init_token().unwrap().1, "token must not be regenerated");
        let t = d.load_token().unwrap();
        assert!(d.check_token(Some(&t)));
        assert!(!d.check_token(Some("wrong")));
        assert!(!d.check_token(None));
        assert_eq!(d.get_clipboard()["text"], "");
        d.set_clipboard("hello from iPhone \u{2713}", "test").unwrap();
        assert_eq!(d.get_clipboard()["text"], "hello from iPhone \u{2713}");
        assert!(d.set_clipboard(&"x".repeat(MAX_CLIPBOARD + 1), "t").is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn files() {
        let dir = util::temp_dir("drop-files");
        let d = DropStore::new(&dir);
        assert_eq!(d.put_file("a.txt", b"one").unwrap()["name"], "a.txt");
        assert_eq!(d.put_file("a.txt", b"two").unwrap()["name"], "a (1).txt");
        assert_eq!(d.put_file("README", b"r").unwrap()["name"], "README");
        assert_eq!(d.read_file("a (1).txt").unwrap(), b"two");
        assert_eq!(d.list()["count"], 3);
        for bad in ["../devices.json", "..\\x", "/etc/passwd", "C:\\Windows\\win.ini", "drop.token"] {
            assert!(d.read_file(bad).is_err(), "{bad}");
        }
        d.init_token().unwrap();
        assert!(d.read_file("drop.token").is_err());
        assert!(d.put_file("../escape.txt", b"x").is_err());
        assert!(!dir.join("escape.txt").exists());
        assert!(d.put_file("big.bin", &vec![0u8; MAX_FILE + 1]).is_err());
        d.delete_file("a.txt").unwrap();
        assert!(d.read_file("a.txt").is_err());
        std::fs::remove_dir_all(dir).ok();
    }
}
