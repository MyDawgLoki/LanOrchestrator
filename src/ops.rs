//! Operations shared by the CLI, HTTP API and MCP server. Every mutating path checks the
//! device access policy first and is a dry run unless confirm=true.
use std::time::Duration;

use serde_json::{json, Value};

use crate::adapters::deako;
use crate::adapters::govee::{self, GoveeAction};
use crate::adapters::ssh::SshTarget;
use crate::drop::DropStore;
use crate::registry::NodeTransport;
use crate::adapters::node::NodeClient;
use crate::adapters::roku::{self, RokuAction};
use crate::policy::{self, Operation};
use crate::registry::{Device, Registry};
use crate::scanner::{self, ScanOptions};
use crate::util;

pub fn summarize(reg: &Registry, macs: &[String]) -> Value {
    let mut devices: Vec<&Device> = macs.iter().filter_map(|m| reg.devices.get(m)).collect();
    devices.sort_by_key(|d| d.ip.as_deref().and_then(|i| i.parse::<std::net::Ipv4Addr>().ok()).map(u32::from).unwrap_or(u32::MAX));
    let labeled = devices.iter().filter(|d| d.label.is_some()).count();
    let identified = devices.iter().filter(|d| d.label.is_some() || (d.identity_source != "unknown" && !d.identity_source.is_empty())).count();
    let unlabeled: Vec<String> = devices
        .iter()
        .filter(|d| d.label.is_none())
        .map(|d| format!("{} {} ({}, via {})", d.ip.clone().unwrap_or_default(), d.mac, d.display_name(), d.identity_source))
        .collect();
    let locked: Vec<String> = devices.iter().filter(|d| d.policy_locked).map(|d| format!("{} {}", d.ip.clone().unwrap_or_default(), d.mac)).collect();
    json!({
        "found": devices.len(),
        "identified": identified,
        "labeled": labeled,
        "unlabeled": unlabeled,
        "alarm_locked_read_only": locked,
        "devices": devices,
    })
}

pub fn scan_and_merge(reg: &mut Registry, opts: &ScanOptions) -> Result<Value, String> {
    let r = scanner::scan(opts)?;
    let now = util::now_unix();
    let macs: Vec<String> = r.observations.iter().map(|o| o.mac.clone()).collect();
    reg.merge(r.observations, now);
    reg.save()?;
    let mut v = summarize(reg, &macs);
    v["subnet"] = json!(r.subnet);
    v["local_ip"] = json!(r.local_ip);
    v["scanned_at"] = json!(util::iso_utc(now));
    v["duration_ms"] = json!(r.duration_ms as u64);
    v["roku_found"] = json!(r.roku_found);
    v["govee_found"] = json!(r.govee_found);
    v["ssdp_responders"] = json!(r.ssdp_responders);
    v["mdns_responders"] = json!(r.mdns_responders);
    v["deako_probes"] = json!(r.deako);
    v["warnings"] = json!(r.warnings);
    Ok(v)
}

pub fn device_status(reg: &Registry, key: &str) -> Result<Value, String> {
    let d = reg.get(key)?;
    policy::check(d, Operation::Read)?;
    let mut out = json!({ "device": d });
    let Some(ip) = d.ip.clone() else { return Ok(out) };
    if d.has_cap("roku-ecp") {
        out["roku"] = match roku::device_info(&ip, Duration::from_secs(2)) {
            Ok(i) => json!({"info": i, "active_app": roku::active_app(&ip, Duration::from_secs(2)).ok().flatten()}),
            Err(e) => json!({"error": e}),
        };
    }
    if d.has_cap("govee-lan") {
        out["govee"] = match govee::dev_status(&ip, Duration::from_secs(2)) {
            Ok(s) => json!(s),
            Err(e) => json!({"error": e}),
        };
    }
    if d.has_cap("deako-local") || d.has_cap("deako-mdns") || d.display_name().to_lowercase().contains("deako") {
        out["deako"] = json!(deako::probe(&ip, Duration::from_millis(2500)));
    }
    if d.node.is_some() {
        out["node"] = node_conn(d).and_then(|c| c.health()).unwrap_or_else(|e| json!({"error": e}));
    }
    if let Ok(ipv4) = ip.parse() {
        out["reachable_ping"] = json!(scanner::ping(ipv4, 800));
    }
    Ok(out)
}

pub fn control(reg: &Registry, key: &str, action: &str, value: Option<&str>, confirm: bool) -> Result<Value, String> {
    let d = reg.get(key)?;
    policy::check(d, Operation::Control)?;
    let ip = d.ip.clone().ok_or("device has no known IP; run a scan")?;
    let base = json!({"device": d.display_name(), "mac": d.mac, "ip": ip});
    if d.has_cap("roku-ecp") {
        let a = RokuAction::parse(action, value)?;
        let mut v = base;
        v["adapter"] = json!("roku-ecp");
        v["request"] = json!(format!("POST http://{ip}:8060{}", a.path()));
        if !confirm {
            v["dry_run"] = json!(true);
            v["hint"] = json!("nothing was sent; re-run with confirm=true (CLI: --confirm) to execute");
            return Ok(v);
        }
        roku::perform(&ip, &a)?;
        v["ok"] = json!(true);
        return Ok(v);
    }
    if d.has_cap("govee-lan") {
        let a = GoveeAction::parse(action, value)?;
        let mut v = base;
        v["adapter"] = json!("govee-lan");
        v["request"] = json!({"udp": format!("{ip}:4003"), "message": a.to_message()});
        if !confirm {
            v["dry_run"] = json!(true);
            v["hint"] = json!("nothing was sent; re-run with confirm=true (CLI: --confirm) to execute");
            return Ok(v);
        }
        govee::send(&ip, &a)?;
        v["ok"] = json!(true);
        return Ok(v);
    }
    if d.has_cap("deako-local") {
        let power = match action.to_ascii_lowercase().as_str() {
            "on" => true,
            "off" => false,
            _ => return Err("Deako preview actions: on, off".into()),
        };
        let mut v = base;
        v["adapter"] = json!("deako-local");
        v["dry_run"] = json!(true);
        v["request"] = json!({"tcp": format!("{ip}:{}", deako::PORT), "message": deako::control_request_preview("<switch uuid>", power, None)});
        v["note"] = json!("Deako control is read-only in lanorch; nothing was sent (confirm is ignored)");
        return Ok(v);
    }
    Err(format!("{} has no control adapter yet (capabilities: {:?})", d.display_name(), d.capabilities))
}

enum Conn {
    Agent(NodeClient),
    Ssh(SshTarget),
}

impl Conn {
    fn health(&self) -> Result<Value, String> {
        match self {
            Conn::Agent(c) => c.health(),
            Conn::Ssh(t) => t.health(),
        }
    }
    fn list(&self, p: &str) -> Result<Value, String> {
        match self {
            Conn::Agent(c) => c.list(p),
            Conn::Ssh(t) => t.list(p),
        }
    }
    fn read(&self, p: &str) -> Result<Vec<u8>, String> {
        match self {
            Conn::Agent(c) => c.read(p),
            Conn::Ssh(t) => t.read(p),
        }
    }
    fn write(&self, p: &str, d: &[u8]) -> Result<Value, String> {
        match self {
            Conn::Agent(c) => c.write(p, d),
            Conn::Ssh(t) => t.write(p, d),
        }
    }
}

/// Connection for a paired node. Callers must run policy::check first.
fn node_conn(d: &Device) -> Result<Conn, String> {
    let p = d.node.as_ref().ok_or("device is not a paired node")?;
    match p.transport {
        NodeTransport::Agent => Ok(Conn::Agent(NodeClient::from_pairing(p)?)),
        NodeTransport::Ssh => {
            let t = p.ssh.clone().ok_or("SSH pairing has no target; re-pair the node")?;
            t.validate()?;
            Ok(Conn::Ssh(t))
        }
    }
}

/// Send a dropped file to a paired code_rw node (policy checked before the file is read).
pub fn drop_send(reg: &Registry, store: &DropStore, name: &str, key: &str, path: &str, confirm: bool) -> Result<Value, String> {
    let d = reg.get(key)?;
    policy::check(d, Operation::CodeWrite)?;
    let data = store.read_file(name)?;
    node_write(reg, key, path, &data, confirm)
}

/// Read-only Deako DEVICE_LIST probes. With no keys, probes every device that looks like Deako.
/// Devices that answer get the "deako-local" capability (caller saves the registry).
pub fn deako_probe(reg: &mut Registry, keys: &[String]) -> Result<Value, String> {
    let targets: Vec<(String, String, String)> = if keys.is_empty() {
        reg.sorted()
            .into_iter()
            .filter(|d| {
                d.display_name().to_lowercase().contains("deako")
                    || d.hostname.as_deref().map(|h| h.to_lowercase().contains("deako")).unwrap_or(false)
                    || d.services.iter().any(|s| s.starts_with("_deako."))
            })
            .filter_map(|d| d.ip.clone().map(|ip| (d.mac.clone(), d.display_name(), ip)))
            .collect()
    } else {
        keys.iter()
            .map(|k| reg.get(k).and_then(|d| Ok((d.mac.clone(), d.display_name(), d.ip.clone().ok_or("device has no known IP")?))))
            .collect::<Result<_, String>>()?
    };
    let res = util::par_map(&targets, 8, |(_, _, ip)| deako::probe(ip, Duration::from_millis(3000)));
    let mut out = Vec::new();
    for ((mac, name, _), p) in targets.iter().zip(res) {
        if p.responded {
            if let Some(d) = reg.devices.get_mut(mac) {
                if !d.has_cap("deako-local") {
                    d.capabilities.push("deako-local".into());
                }
            }
        }
        out.push(json!({"mac": mac, "name": name, "result": p}));
    }
    Ok(json!({"probes": out}))
}

pub fn node_list(reg: &Registry, key: &str, path: &str) -> Result<Value, String> {
    let d = reg.get(key)?;
    policy::check(d, Operation::CodeRead)?;
    node_conn(d)?.list(path)
}

pub fn node_read(reg: &Registry, key: &str, path: &str) -> Result<Vec<u8>, String> {
    let d = reg.get(key)?;
    policy::check(d, Operation::CodeRead)?;
    node_conn(d)?.read(path)
}

pub fn node_write(reg: &Registry, key: &str, path: &str, data: &[u8], confirm: bool) -> Result<Value, String> {
    let d = reg.get(key)?;
    policy::check(d, Operation::CodeWrite)?;
    crate::adapters::node::validate_rel(path)?;
    if !confirm {
        return Ok(json!({"dry_run": true, "device": d.display_name(), "mac": d.mac, "path": path, "bytes": data.len(),
            "hint": "nothing was written; re-run with confirm=true (CLI: --confirm) to write"}));
    }
    node_conn(d)?.write(path, data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::AccessPolicy;
    use crate::registry::obs;
    use std::path::Path;

    fn reg() -> Registry {
        let mut r = Registry::new(Path::new("unused.json"));
        let mut roku = obs("BC:D7:D4:A7:67:67", "192.0.2.126");
        roku.capabilities.push("roku-ecp".into());
        let mut gov = obs("60:74:F4:A7:B0:BF", "192.0.2.153");
        gov.capabilities.push("govee-lan".into());
        let mut alarm_roku = obs("B8:3A:9D:A7:52:62", "192.0.2.110");
        alarm_roku.capabilities.push("roku-ecp".into()); // even with a control capability it must stay locked
        r.merge(vec![roku, gov, alarm_roku, obs("04:7C:16:A7:60:CA", "192.0.2.107")], 1);
        r
    }

    #[test]
    fn alarm_rejects_control_and_code() {
        let mut r = reg();
        let e = control(&r, "192.0.2.110", "power_off", None, true).unwrap_err();
        assert!(e.starts_with("POLICY_DENIED"), "{e}");
        let e = control(&r, "192.0.2.110", "keypress", Some("Home"), false).unwrap_err();
        assert!(e.starts_with("POLICY_DENIED"));
        // force-pair attempt by editing the struct directly; ops must still refuse
        let m = r.resolve("192.0.2.110").unwrap();
        let d = r.devices.get_mut(&m).unwrap();
        d.access_policy = AccessPolicy::CodeRw;
        d.node = Some(crate::registry::NodePairing { url: "http://192.0.2.110:7879".into(), token_file: "nope".into(), paired_at: 0, ..Default::default() });
        assert!(node_write(&r, "192.0.2.110", "x.txt", b"x", true).unwrap_err().starts_with("POLICY_DENIED"));
        assert!(node_write(&r, "192.0.2.110", "x.txt", b"x", false).unwrap_err().starts_with("POLICY_DENIED"));
        assert!(node_read(&r, "192.0.2.110", "x.txt").unwrap_err().starts_with("POLICY_DENIED"));
        assert!(node_list(&r, "192.0.2.110", "").unwrap_err().starts_with("POLICY_DENIED"));
        // and a reload/apply re-locks it
        r.apply_policies();
        let d = r.get("192.0.2.110").unwrap();
        assert_eq!(d.access_policy, AccessPolicy::ReadOnly);
        assert!(d.node.is_none());
    }

    #[test]
    fn dry_run_by_default_no_network() {
        let r = reg();
        let v = control(&r, "192.0.2.126", "keypress", Some("Home"), false).unwrap();
        assert_eq!(v["dry_run"], true);
        assert_eq!(v["request"], "POST http://192.0.2.126:8060/keypress/Home");
        let v = control(&r, "192.0.2.153", "brightness", Some("40"), false).unwrap();
        assert_eq!(v["dry_run"], true);
        assert_eq!(v["request"]["message"]["msg"]["cmd"], "brightness");
        assert!(control(&r, "192.0.2.153", "brightness", Some("400"), false).is_err());
    }

    #[test]
    fn ssh_and_drop_rejected_for_alarm_and_read_only() {
        use crate::adapters::ssh::SshTarget;
        let mut r = reg();
        let dir = util::temp_dir("ops-drop");
        let store = DropStore::new(&dir);
        store.put_file("notes.txt", b"hi").unwrap();
        // Alarm.com: forcing an SSH pairing into the struct still cannot be used
        let m = r.resolve("192.0.2.110").unwrap();
        {
            let d = r.devices.get_mut(&m).unwrap();
            d.access_policy = AccessPolicy::CodeRw;
            d.node = Some(crate::registry::NodePairing {
                transport: NodeTransport::Ssh,
                ssh: Some(SshTarget { host: "192.0.2.110".into(), user: "x".into(), port: 22, root: "/srv/x".into(), identity_file: None, accept_new_host_key: true }),
                ..Default::default()
            });
        }
        for e in [
            node_list(&r, "192.0.2.110", "").unwrap_err(),
            node_read(&r, "192.0.2.110", "a").unwrap_err(),
            node_write(&r, "192.0.2.110", "a", b"x", true).unwrap_err(),
            drop_send(&r, &store, "notes.txt", "192.0.2.110", "notes.txt", true).unwrap_err(),
            control(&r, "192.0.2.110", "off", None, false).unwrap_err(),
        ] {
            assert!(e.starts_with("POLICY_DENIED"), "{e}");
        }
        // A read_only computer paired over SSH: every code operation refused before sftp runs
        let t = SshTarget { host: String::new(), user: "user".into(), port: 22, root: "/home/user/code".into(), identity_file: None, accept_new_host_key: false };
        r.pair_ssh("WorkstationPC", t, 1).unwrap();
        assert!(node_read(&r, "WorkstationPC", "a.rs").unwrap_err().starts_with("POLICY_DENIED"));
        assert!(drop_send(&r, &store, "notes.txt", "WorkstationPC", "notes.txt", false).unwrap_err().starts_with("POLICY_DENIED"));
        // once code_rw is explicitly enabled, a write without confirm is a dry run (no sftp spawned)
        r.set_policy("WorkstationPC", AccessPolicy::CodeRw).unwrap();
        let v = drop_send(&r, &store, "notes.txt", "WorkstationPC", "inbox/notes.txt", false).unwrap();
        assert_eq!(v["dry_run"], true);
        assert!(node_write(&r, "WorkstationPC", "../x", b"x", false).is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn deako_control_is_preview_only() {
        let mut r = reg();
        let mut o = obs("B0:B2:1C:A7:83:28", "192.0.2.122");
        o.capabilities.push("deako-local".into());
        o.device_type = Some("switch".into());
        r.merge(vec![o], 2);
        let v = control(&r, "192.0.2.122", "off", None, true).unwrap();
        assert_eq!(v["dry_run"], true);
        assert_eq!(v["request"]["message"]["type"], "CONTROL");
        assert!(control(&r, "192.0.2.122", "dim", Some("5"), true).is_err());
    }

    #[test]
    fn computer_needs_explicit_code_rw() {
        let mut r = reg();
        assert!(control(&r, "WorkstationPC", "on", None, false).unwrap_err().starts_with("POLICY_DENIED"));
        assert!(node_write(&r, "WorkstationPC", "a.txt", b"x", false).unwrap_err().starts_with("POLICY_DENIED"));
        r.pair_node("WorkstationPC", "http://192.0.2.107:7879", "missing.token", 1).unwrap();
        assert!(node_write(&r, "WorkstationPC", "a.txt", b"x", false).unwrap_err().contains("code_rw"));
        r.set_policy("WorkstationPC", AccessPolicy::CodeRw).unwrap();
        let v = node_write(&r, "WorkstationPC", "src/a.txt", b"x", false).unwrap();
        assert_eq!(v["dry_run"], true);
        assert!(node_write(&r, "WorkstationPC", "../a.txt", b"x", false).is_err());
    }
}
