//! Read-only LAN watcher: scan, diff against the previous registry snapshot, append alert events.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::http;
use crate::ops;
use crate::policy;
use crate::registry::Registry;
use crate::scanner::ScanOptions;
use crate::util;

/// Ring-buffer size of alerts.json.
pub const MAX_EVENTS: usize = 500;
pub const KINDS: &[&str] = &["new_device", "ip_changed", "came_online", "went_offline", "randomized_mac_seen", "security_device_seen"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct Event {
    pub id: u64,
    pub ts: u64,
    pub time: String,
    pub kind: String,
    pub severity: String,
    pub mac: String,
    pub ip: Option<String>,
    pub prev_ip: Option<String>,
    pub name: String,
    pub detail: String,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct AlertFile {
    version: u32,
    next_id: u64,
    events: Vec<Event>,
}

pub struct AlertLog {
    pub path: PathBuf,
    pub next_id: u64,
    pub events: Vec<Event>,
}

impl AlertLog {
    pub fn path_in(data_dir: &Path) -> PathBuf {
        data_dir.join("alerts.json")
    }
    pub fn load(data_dir: &Path) -> Result<Self, String> {
        let path = Self::path_in(data_dir);
        let f: AlertFile = if path.exists() {
            let t = std::fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            serde_json::from_str(t.trim_start_matches('\u{feff}')).map_err(|e| format!("{} is not valid alert JSON: {e}", path.display()))?
        } else {
            AlertFile::default()
        };
        let next_id = f.next_id.max(f.events.iter().map(|e| e.id + 1).max().unwrap_or(1)).max(1);
        Ok(AlertLog { path, next_id, events: f.events })
    }
    pub fn save(&self) -> Result<(), String> {
        let f = AlertFile { version: 1, next_id: self.next_id, events: self.events.clone() };
        let txt = serde_json::to_string_pretty(&f).map_err(|e| e.to_string())?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, txt).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("cannot replace {}: {e}", self.path.display()))
    }
    /// Append events (assigning ids) and trim to MAX_EVENTS.
    pub fn append(&mut self, evs: &mut Vec<Event>) {
        for e in evs.iter_mut() {
            e.id = self.next_id;
            self.next_id += 1;
            self.events.push(e.clone());
        }
        if self.events.len() > MAX_EVENTS {
            let cut = self.events.len() - MAX_EVENTS;
            self.events.drain(..cut);
        }
    }
    /// Newest-last list filtered by since (unix secs) and kind, limited to the newest N.
    pub fn query(&self, limit: usize, since: Option<u64>, kind: Option<&str>) -> Vec<Event> {
        let v: Vec<Event> = self
            .events
            .iter()
            .filter(|e| since.map(|s| e.ts >= s).unwrap_or(true))
            .filter(|e| kind.map(|k| e.kind == k).unwrap_or(true))
            .cloned()
            .collect();
        let skip = v.len().saturating_sub(limit);
        v.into_iter().skip(skip).collect()
    }
    pub fn clear(&mut self) -> usize {
        let n = self.events.len();
        self.events.clear();
        n
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Snap {
    pub ip: Option<String>,
    pub online: bool,
}

pub fn snapshot(reg: &Registry) -> HashMap<String, Snap> {
    reg.devices.iter().map(|(m, d)| (m.clone(), Snap { ip: d.ip.clone(), online: d.online })).collect()
}

/// Pure diff between the previous snapshot and the registry after a scan.
pub fn diff(prev: &HashMap<String, Snap>, reg: &Registry, now: u64) -> Vec<Event> {
    let mut out = Vec::new();
    let ev = |kind: &str, sev: &str, d: &crate::registry::Device, prev_ip: Option<String>, detail: String| Event {
        id: 0,
        ts: now,
        time: util::iso_utc(now),
        kind: kind.into(),
        severity: sev.into(),
        mac: d.mac.clone(),
        ip: d.ip.clone(),
        prev_ip,
        name: d.display_name(),
        detail,
    };
    for d in reg.sorted() {
        let locked = policy::is_alarm_locked(d) || d.policy_locked;
        let mut appeared = false;
        match prev.get(&d.mac) {
            None => {
                if d.online {
                    appeared = true;
                    out.push(ev("new_device", "warn", d, None, format!("first time seen ({})", d.vendor.clone().unwrap_or_else(|| "unknown vendor".into()))));
                }
            }
            Some(p) => {
                if d.online && !p.online {
                    appeared = true;
                    out.push(ev("came_online", "info", d, p.ip.clone(), "back on the network".into()));
                }
                if !d.online && p.online {
                    out.push(ev("went_offline", "info", d, p.ip.clone(), "not seen in this scan".into()));
                }
                if let (Some(a), Some(b)) = (&p.ip, &d.ip) {
                    if a != b && d.online {
                        out.push(ev("ip_changed", "notice", d, Some(a.clone()), format!("{a} -> {b}")));
                    }
                }
            }
        }
        if appeared && d.randomized_mac {
            out.push(ev("randomized_mac_seen", "notice", d, None, "private/randomized MAC (phone, watch or tablet privacy address)".into()));
        }
        if appeared && locked {
            out.push(ev("security_device_seen", "notice", d, None, "Alarm.com/Qolsys security device (hard-locked read_only)".into()));
        }
    }
    out
}

pub fn is_loopback_host(h: &str) -> bool {
    let h = h.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost") || h.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false)
}

/// Validate a webhook URL: plain http, loopback only unless allow_remote.
pub fn check_webhook(url: &str, allow_remote: bool) -> Result<(String, u16, String), String> {
    let (h, p, path) = http::parse_url(url)?;
    if !allow_remote && !is_loopback_host(&h) {
        return Err(format!("webhook host '{h}' is not loopback; use http://127.0.0.1:<port>/... or pass --allow-remote-webhook"));
    }
    Ok((h, p, path))
}

fn post_webhook(url: &str, allow_remote: bool, evs: &[Event]) -> Result<u16, String> {
    let (h, p, path) = check_webhook(url, allow_remote)?;
    let body = serde_json::to_vec(&json!({"source": "lanorch", "events": evs})).map_err(|e| e.to_string())?;
    let r = http::request("POST", &h, p, &path, &[("Content-Type", "application/json".to_string())], Some(&body), Duration::from_secs(5))?;
    Ok(r.status)
}

pub struct WatchOptions {
    pub scan: ScanOptions,
    pub webhook: Option<String>,
    pub allow_remote_webhook: bool,
}

/// One read-only watch round: scan, diff, append to alerts.json, optional webhook.
pub fn watch_once(reg_path: &Path, o: &WatchOptions) -> Result<Value, String> {
    if let Some(w) = &o.webhook {
        check_webhook(w, o.allow_remote_webhook)?;
    }
    let data_dir = reg_path.parent().unwrap_or(Path::new(".")).to_path_buf();
    let mut reg = Registry::load(reg_path)?;
    let prev = snapshot(&reg);
    let first_run = prev.is_empty();
    let summary = ops::scan_and_merge(&mut reg, &o.scan)?;
    let now = util::now_unix();
    let mut evs = diff(&prev, &reg, now);
    let mut log = AlertLog::load(&data_dir)?;
    log.append(&mut evs);
    log.save()?;
    let mut out = json!({
        "scanned_at": util::iso_utc(now),
        "found": summary["found"],
        "duration_ms": summary["duration_ms"],
        "first_run": first_run,
        "events": evs,
        "alerts_file": log.path.display().to_string(),
        "alerts_total": log.events.len(),
    });
    if let (Some(w), false) = (&o.webhook, evs.is_empty()) {
        out["webhook"] = match post_webhook(w, o.allow_remote_webhook, &evs) {
            Ok(st) => json!({"status": st}),
            Err(e) => json!({"error": e}),
        };
    }
    Ok(out)
}

/// Parse --since: relative (90s, 30m, 2h, 7d), unix seconds, or ISO date/time in UTC.
pub fn parse_since(s: &str, now: u64) -> Result<u64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty --since".into());
    }
    if s.chars().all(|c| c.is_ascii_digit()) {
        return s.parse().map_err(|_| "bad --since".into());
    }
    let (num, unit) = s.split_at(s.len() - 1);
    if let (Ok(n), Some(mult)) = (num.parse::<u64>(), match unit { "s" => Some(1), "m" => Some(60), "h" => Some(3600), "d" => Some(86400), _ => None }) {
        return Ok(now.saturating_sub(n * mult));
    }
    util::parse_iso_utc(s).ok_or_else(|| format!("cannot parse --since '{s}' (use 30m, 2h, 7d, unix seconds or 2026-12-17T18:00:00Z)"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::obs;

    fn reg_with(list: &[(&str, &str)], now: u64) -> Registry {
        let mut r = Registry::new(Path::new("unused.json"));
        r.merge(list.iter().map(|(m, i)| obs(m, i)).collect(), now);
        r
    }

    #[test]
    fn diff_events() {
        let mut r = reg_with(&[("BC:D7:D4:A7:67:67", "192.0.2.126"), ("88:B8:63:A7:0D:6F", "192.0.2.213")], 1);
        let prev = snapshot(&r);
        // next scan: Roku moved, Hisense gone, new randomized phone, Alarm.com panel appears
        r.merge(vec![obs("BC:D7:D4:A7:67:67", "192.0.2.127"), obs("4E:8D:B6:A7:52:6F", "192.0.2.117"), obs("B8:3A:9D:A7:52:62", "192.0.2.110")], 2);
        let ev = diff(&prev, &r, 2);
        let kinds: Vec<(&str, &str)> = ev.iter().map(|e| (e.kind.as_str(), e.mac.as_str())).collect();
        assert!(kinds.contains(&("ip_changed", "BC:D7:D4:A7:67:67")), "{kinds:?}");
        assert!(kinds.contains(&("went_offline", "88:B8:63:A7:0D:6F")), "{kinds:?}");
        assert!(kinds.contains(&("new_device", "4E:8D:B6:A7:52:6F")));
        assert!(kinds.contains(&("randomized_mac_seen", "4E:8D:B6:A7:52:6F")));
        assert!(kinds.contains(&("new_device", "B8:3A:9D:A7:52:62")));
        assert!(kinds.contains(&("security_device_seen", "B8:3A:9D:A7:52:62")));
        let ipc = ev.iter().find(|e| e.kind == "ip_changed").unwrap();
        assert_eq!(ipc.prev_ip.as_deref(), Some("192.0.2.126"));
        // Hisense comes back
        let prev2 = snapshot(&r);
        r.merge(vec![obs("BC:D7:D4:A7:67:67", "192.0.2.127"), obs("88:B8:63:A7:0D:6F", "192.0.2.213"), obs("4E:8D:B6:A7:52:6F", "192.0.2.117"), obs("B8:3A:9D:A7:52:62", "192.0.2.110")], 3);
        let ev2 = diff(&prev2, &r, 3);
        assert_eq!(ev2.len(), 1, "{ev2:?}");
        assert_eq!(ev2[0].kind, "came_online");
        // nothing changed: no events
        let prev3 = snapshot(&r);
        r.merge(vec![obs("BC:D7:D4:A7:67:67", "192.0.2.127"), obs("88:B8:63:A7:0D:6F", "192.0.2.213"), obs("4E:8D:B6:A7:52:6F", "192.0.2.117"), obs("B8:3A:9D:A7:52:62", "192.0.2.110")], 4);
        assert!(diff(&prev3, &r, 4).is_empty());
    }

    #[test]
    fn ring_buffer_and_query() {
        let dir = util::temp_dir("alerts");
        let mut log = AlertLog::load(&dir).unwrap();
        let mut evs: Vec<Event> = (0..520u64).map(|i| Event { ts: 1000 + i, kind: if i % 2 == 0 { "came_online".into() } else { "went_offline".into() }, ..Default::default() }).collect();
        log.append(&mut evs);
        assert_eq!(log.events.len(), MAX_EVENTS);
        assert_eq!(log.events[0].id, 21);
        log.save().unwrap();
        let log = AlertLog::load(&dir).unwrap();
        assert_eq!(log.next_id, 521);
        assert_eq!(log.query(5, None, None).len(), 5);
        assert_eq!(log.query(5, None, None).last().unwrap().id, 520);
        assert!(log.query(1000, Some(1510), Some("came_online")).iter().all(|e| e.ts >= 1510 && e.kind == "came_online"));
        let mut log = log;
        assert_eq!(log.clear(), MAX_EVENTS);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn since_and_webhook_rules() {
        assert_eq!(parse_since("2h", 10_000).unwrap(), 10_000 - 7200);
        assert_eq!(parse_since("1797508800", 0).unwrap(), 1_797_508_800);
        assert_eq!(parse_since("2026-12-17", 0).unwrap(), 1_797_465_600);
        assert_eq!(parse_since("2026-12-17T12:00:00Z", 0).unwrap(), 1_797_508_800);
        assert!(parse_since("yesterday", 0).is_err());
        assert!(check_webhook("http://127.0.0.1:9000/hook", false).is_ok());
        assert!(check_webhook("http://localhost/hook", false).is_ok());
        assert!(check_webhook("http://192.0.2.50:9000/hook", false).is_err());
        assert!(check_webhook("http://192.0.2.50:9000/hook", true).is_ok());
        assert!(check_webhook("https://example.com/hook", true).is_err());
    }
}
