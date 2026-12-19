//! Persistent device registry (devices.json), keyed by normalized MAC address so labels and
//! policies survive DHCP IP changes.
use std::collections::{BTreeMap, HashSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::mac;
use crate::policy::{self, AccessPolicy, Operation};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum NodeTransport {
    /// lanorch agent over HTTP with a shared bearer token
    #[default]
    Agent,
    /// system OpenSSH sftp (key auth, batch mode)
    Ssh,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct NodePairing {
    #[serde(default)]
    pub transport: NodeTransport,
    /// Base URL of the paired lanorch agent, e.g. http://192.0.2.50:7879 (agent transport)
    #[serde(default)]
    pub url: String,
    /// Path to a local file holding the shared token (the token itself is never stored here).
    #[serde(default)]
    pub token_file: String,
    /// SSH target (ssh transport)
    #[serde(default)]
    pub ssh: Option<crate::adapters::ssh::SshTarget>,
    #[serde(default)]
    pub paired_at: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Device {
    pub mac: String,
    pub ip: Option<String>,
    pub online: bool,
    pub first_seen: u64,
    pub last_seen: u64,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    /// User label (highest priority identity).
    pub label: Option<String>,
    /// Best automatic identity from probes / DNS / OUI.
    pub auto_label: Option<String>,
    pub model: Option<String>,
    /// Which signal the displayed identity came from: custom, self, roku-ecp, govee-lan, ssdp, dns, netbios, oui, unknown.
    pub identity_source: String,
    /// Best automatic signal regardless of any custom label.
    pub detected_by: String,
    pub device_type: Option<String>,
    pub randomized_mac: bool,
    pub capabilities: Vec<String>,
    pub tags: Vec<String>,
    pub notes: Option<String>,
    pub access_policy: AccessPolicy,
    /// True when the device is hard-locked read_only (Alarm.com / security).
    pub policy_locked: bool,
    /// True when the user set access_policy explicitly (otherwise defaults are recomputed).
    pub policy_explicit: bool,
    pub node: Option<NodePairing>,
    pub is_self: bool,
    /// mDNS / DNS-SD service types seen for this device.
    pub services: Vec<String>,
}

impl Device {
    pub fn display_name(&self) -> String {
        self.label
            .clone()
            .or_else(|| self.auto_label.clone())
            .or_else(|| self.vendor.clone())
            .or_else(|| self.hostname.clone())
            .unwrap_or_else(|| "Unknown device".into())
    }
    pub fn has_cap(&self, c: &str) -> bool {
        self.capabilities.iter().any(|x| x == c)
    }
}

/// One device as seen by a scan.
#[derive(Serialize, Clone, Debug, Default)]
pub struct Observation {
    pub mac: String,
    pub ip: String,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub auto_label: Option<String>,
    pub model: Option<String>,
    pub source: String,
    pub device_type: Option<String>,
    pub capabilities: Vec<String>,
    pub tags: Vec<String>,
    pub is_self: bool,
    pub services: Vec<String>,
}

#[derive(Serialize, Deserialize, Default)]
struct FileFormat {
    version: u32,
    devices: Vec<Device>,
}

/// Example seed labels (by MAC); replace with your own devices. Applied only when a device
/// is first added and has no label; user labels always win.
const SEEDS: &[(&str, &str)] = &[
    ("B8:94:70:A7:C2:4E", "Example router"),
    ("34:60:F9:A7:A6:EB", "Example switch"),
    ("04:7C:16:A7:60:CA", "WorkstationPC"),
    ("B8:3A:9D:A7:52:62", "Alarm.com device 1"),
    ("B8:3A:9D:A7:55:24", "Alarm.com device 2"),
    ("B8:3A:9D:A7:52:C8", "Alarm.com device 3"),
    ("B8:3A:9D:A7:FE:49", "Alarm.com device 4"),
    ("4E:8D:B6:A7:52:6F", "iPhone"),
    ("B0:B2:1C:A7:83:28", "Deako switch 1"),
    ("A8:96:09:A7:DE:F4", "Deako switch 5"),
    ("A0:A3:B3:A7:8F:10", "Deako switch 2"),
    ("B0:B2:1C:A7:7F:A0", "Deako switch 3"),
    ("08:B6:1F:A7:D1:88", "Deako switch 4"),
    ("BC:D7:D4:A7:67:67", "Example Roku streamer"),
    ("60:74:F4:A7:B0:BF", "Example LED strip"),
    ("CC:6A:10:A7:F4:0F", "Example garage opener"),
    ("88:B8:63:A7:0D:6F", "Example Roku TV"),
    ("68:F7:D8:A7:42:1A", "Guest device"),
    ("1E:29:13:A7:2A:9E", "Apple Watch"),
    ("80:B5:4E:A7:6D:74", "Example air purifier"),
];

/// Device types for seeded devices that no automatic signal classifies.
const SEED_TYPES: &[(&str, &str)] = &[("60:74:F4:A7:B0:BF", "light")];

pub fn seed_type(mac: &str) -> Option<&'static str> {
    SEED_TYPES.iter().find(|(m, _)| *m == mac).map(|(_, t)| *t)
}

pub fn seed_label(mac: &str) -> Option<&'static str> {
    SEEDS.iter().find(|(m, _)| *m == mac).map(|(_, l)| *l)
}

pub struct Registry {
    pub path: PathBuf,
    pub devices: BTreeMap<String, Device>,
}

impl Registry {
    pub fn new(path: &Path) -> Self {
        Registry { path: path.to_path_buf(), devices: BTreeMap::new() }
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let mut r = Registry::new(path);
        if path.exists() {
            let txt = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            if !txt.trim().is_empty() {
                let f: FileFormat = serde_json::from_str(&txt).map_err(|e| format!("cannot parse {}: {e}", path.display()))?;
                for mut d in f.devices {
                    if let Some(m) = mac::normalize(&d.mac) {
                        d.mac = m.clone();
                        r.devices.insert(m, d);
                    }
                }
            }
        }
        r.apply_policies();
        Ok(r)
    }

    pub fn save(&self) -> Result<(), String> {
        if let Some(p) = self.path.parent() {
            if !p.as_os_str().is_empty() {
                std::fs::create_dir_all(p).map_err(|e| format!("cannot create {}: {e}", p.display()))?;
            }
        }
        let f = FileFormat { version: 1, devices: self.devices.values().cloned().collect() };
        let txt = serde_json::to_string_pretty(&f).map_err(|e| e.to_string())?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, txt).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("cannot replace {}: {e}", self.path.display()))
    }

    /// Resolve a MAC, IP, label or hostname to the registry key (MAC).
    pub fn resolve(&self, key: &str) -> Result<String, String> {
        let key = key.trim();
        if let Some(m) = mac::normalize(key) {
            return if self.devices.contains_key(&m) { Ok(m) } else { Err(format!("no device with MAC {m} (run 'lanorch scan' first)")) };
        }
        if key.parse::<Ipv4Addr>().is_ok() {
            let mut c: Vec<&Device> = self.devices.values().filter(|d| d.ip.as_deref() == Some(key)).collect();
            c.sort_by_key(|d| (!d.online, std::cmp::Reverse(d.last_seen)));
            return c.first().map(|d| d.mac.clone()).ok_or_else(|| format!("no device with IP {key} (run 'lanorch scan' first)"));
        }
        let kl = key.to_lowercase();
        let m: Vec<&Device> = self
            .devices
            .values()
            .filter(|d| {
                d.display_name().to_lowercase() == kl
                    || d.hostname.as_deref().map(|h| h.to_lowercase() == kl || h.to_lowercase().split('.').next() == Some(kl.as_str())).unwrap_or(false)
            })
            .collect();
        match m.len() {
            1 => Ok(m[0].mac.clone()),
            0 => Err(format!("no device matching '{key}' (use a MAC, IP, label or hostname)")),
            n => Err(format!("'{key}' matches {n} devices; use the MAC address instead")),
        }
    }

    pub fn get(&self, key: &str) -> Result<&Device, String> {
        let m = self.resolve(key)?;
        Ok(&self.devices[&m])
    }

    /// Merge scan observations. Existing labels/policies/notes are kept; IP and metadata refreshed.
    pub fn merge(&mut self, obs: Vec<Observation>, now: u64) {
        let mut seen = HashSet::new();
        for o in obs {
            let Some(m) = mac::normalize(&o.mac) else { continue };
            let d = self.devices.entry(m.clone()).or_insert_with(|| {
                let seed = seed_label(&m);
                Device {
                    mac: m.clone(),
                    first_seen: now,
                    label: seed.map(|s| s.to_string()),
                    notes: seed.map(|_| "label seeded from the example device list".to_string()),
                    ..Default::default()
                }
            });
            d.ip = Some(o.ip);
            d.last_seen = now;
            d.online = true;
            d.randomized_mac = mac::is_randomized(&m);
            d.is_self = o.is_self;
            if o.hostname.is_some() {
                d.hostname = o.hostname;
            }
            if o.vendor.is_some() {
                d.vendor = o.vendor;
            }
            if o.auto_label.is_some() {
                d.auto_label = o.auto_label;
            }
            if o.model.is_some() {
                d.model = o.model;
            }
            if o.device_type.is_some() {
                d.device_type = o.device_type;
            }
            if d.device_type.is_none() {
                d.device_type = seed_type(&m).map(String::from);
            }
            if !o.services.is_empty() {
                d.services = o.services;
            }
            for c in o.capabilities {
                if !d.capabilities.contains(&c) {
                    d.capabilities.push(c);
                }
            }
            for t in o.tags {
                if !d.tags.iter().any(|x| x.eq_ignore_ascii_case(&t)) {
                    d.tags.push(t);
                }
            }
            d.detected_by = o.source.clone();
            d.identity_source = if d.label.is_some() { "custom".into() } else { o.source };
            seen.insert(m);
        }
        for (m, d) in self.devices.iter_mut() {
            if !seen.contains(m) {
                d.online = false;
            }
        }
        self.apply_policies();
    }

    /// Re-apply the Alarm.com hard lock and default policies. Called on load and after every scan,
    /// so a hand-edited devices.json cannot unlock a security device.
    pub fn apply_policies(&mut self) {
        for d in self.devices.values_mut() {
            let locked = policy::is_alarm_locked(d);
            d.policy_locked = locked;
            if locked {
                d.access_policy = AccessPolicy::ReadOnly;
                d.policy_explicit = false;
                d.node = None;
                if !d.tags.iter().any(|t| t.eq_ignore_ascii_case("alarm.com")) {
                    d.tags.push("alarm.com".into());
                }
            } else if !d.policy_explicit {
                d.access_policy = policy::default_policy(d);
            }
        }
    }

    /// Set or clear (empty string) the user label. This only changes lanorch's local registry,
    /// never the device itself, so it is allowed for every device including locked ones.
    pub fn set_label(&mut self, key: &str, label: &str) -> Result<Device, String> {
        let m = self.resolve(key)?;
        let d = self.devices.get_mut(&m).unwrap();
        let l = label.trim();
        if l.is_empty() {
            d.label = None;
            d.identity_source = if d.detected_by.is_empty() { "unknown".into() } else { d.detected_by.clone() };
        } else {
            d.label = Some(l.to_string());
            d.identity_source = "custom".into();
        }
        Ok(d.clone())
    }

    pub fn set_notes(&mut self, key: &str, notes: &str) -> Result<Device, String> {
        let m = self.resolve(key)?;
        let d = self.devices.get_mut(&m).unwrap();
        d.notes = if notes.trim().is_empty() { None } else { Some(notes.trim().to_string()) };
        Ok(d.clone())
    }

    pub fn set_policy(&mut self, key: &str, p: AccessPolicy) -> Result<Device, String> {
        let m = self.resolve(key)?;
        let d = self.devices.get_mut(&m).unwrap();
        policy::check_policy_change(d, p)?;
        d.access_policy = p;
        d.policy_explicit = true;
        Ok(d.clone())
    }

    pub fn pair_node(&mut self, key: &str, url: &str, token_file: &str, now: u64) -> Result<Device, String> {
        let m = self.resolve(key)?;
        let d = self.devices.get_mut(&m).unwrap();
        policy::check(d, Operation::Pair)?;
        crate::http::parse_url(url)?;
        if token_file.trim().is_empty() {
            return Err("a --token-file is required".into());
        }
        d.node = Some(NodePairing {
            transport: NodeTransport::Agent,
            url: url.trim_end_matches('/').to_string(),
            token_file: token_file.to_string(),
            ssh: None,
            paired_at: now,
        });
        d.capabilities.retain(|c| c != "ssh-node");
        if !d.has_cap("lanorch-node") {
            d.capabilities.push("lanorch-node".into());
        }
        Ok(d.clone())
    }

    /// Pair a computer over SSH/SFTP. The host defaults to the device's current IP.
    pub fn pair_ssh(&mut self, key: &str, mut t: crate::adapters::ssh::SshTarget, now: u64) -> Result<Device, String> {
        let m = self.resolve(key)?;
        let d = self.devices.get_mut(&m).unwrap();
        policy::check(d, Operation::Pair)?;
        if t.host.trim().is_empty() {
            t.host = d.ip.clone().ok_or("device has no known IP; pass --ssh-host")?;
        }
        t.root = crate::adapters::ssh::validate_root(&t.root)?;
        t.validate()?;
        d.node = Some(NodePairing { transport: NodeTransport::Ssh, ssh: Some(t), paired_at: now, ..Default::default() });
        d.capabilities.retain(|c| c != "lanorch-node");
        if !d.has_cap("ssh-node") {
            d.capabilities.push("ssh-node".into());
        }
        Ok(d.clone())
    }

    pub fn unpair_node(&mut self, key: &str) -> Result<Device, String> {
        let m = self.resolve(key)?;
        let d = self.devices.get_mut(&m).unwrap();
        d.node = None;
        d.capabilities.retain(|c| c != "lanorch-node" && c != "ssh-node");
        if d.access_policy == AccessPolicy::CodeRw {
            d.access_policy = AccessPolicy::ReadOnly;
        }
        Ok(d.clone())
    }

    /// Devices sorted by IP (numeric), unknown IPs last.
    pub fn sorted(&self) -> Vec<&Device> {
        let mut v: Vec<&Device> = self.devices.values().collect();
        v.sort_by_key(|d| d.ip.as_deref().and_then(|i| i.parse::<Ipv4Addr>().ok()).map(u32::from).unwrap_or(u32::MAX));
        v
    }
}

#[cfg(test)]
pub fn obs(mac: &str, ip: &str) -> Observation {
    Observation { mac: mac.into(), ip: ip.into(), source: "oui".into(), ..Default::default() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persist_and_reload() {
        let dir = crate::util::temp_dir("reg");
        let p = dir.join("devices.json");
        let mut r = Registry::new(&p);
        r.merge(vec![obs("BC-D7-D4-A7-67-67", "192.0.2.126"), obs("00:C5:26:A7:8D:4C", "192.0.2.216")], 100);
        r.set_label("192.0.2.216", "Mystery box").unwrap();
        r.save().unwrap();
        let r2 = Registry::load(&p).unwrap();
        assert_eq!(r2.devices.len(), 2);
        let d = r2.get("00:C5:26:A7:8d:4c").unwrap();
        assert_eq!(d.label.as_deref(), Some("Mystery box"));
        assert_eq!(d.identity_source, "custom");
        // seeded label for a known MAC
        assert_eq!(r2.get("BC:D7:D4:A7:67:67").unwrap().label.as_deref(), Some("Example Roku streamer"));
        let mut r3 = Registry::new(&p);
        r3.merge(vec![obs("60:74:F4:A7:B0:BF", "192.0.2.153")], 1);
        let g = r3.get("192.0.2.153").unwrap();
        assert_eq!(g.device_type.as_deref(), Some("light"));
        assert_eq!(g.access_policy, AccessPolicy::Control);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn ip_change_keeps_label_by_mac() {
        let mut r = Registry::new(Path::new("unused.json"));
        r.merge(vec![obs("00:C5:26:A7:8D:4C", "192.0.2.216")], 100);
        r.set_label("00:C5:26:A7:8D:4C", "Office printer").unwrap();
        r.set_notes("Office printer", "upstairs").unwrap();
        // DHCP hands it a new address; another device takes the old one
        r.merge(vec![obs("00:C5:26:A7:8D:4C", "192.0.2.240"), obs("00:11:22:33:44:55", "192.0.2.216")], 200);
        let d = r.get("Office printer").unwrap();
        assert_eq!(d.ip.as_deref(), Some("192.0.2.240"));
        assert_eq!(d.first_seen, 100);
        assert_eq!(d.last_seen, 200);
        assert_eq!(d.notes.as_deref(), Some("upstairs"));
        assert_eq!(r.resolve("192.0.2.216").unwrap(), "00:11:22:33:44:55");
        // offline marking
        r.merge(vec![obs("00:11:22:33:44:55", "192.0.2.216")], 300);
        assert!(!r.get("Office printer").unwrap().online);
    }

    #[test]
    fn alarm_auto_locked_on_discovery_and_reload() {
        let dir = crate::util::temp_dir("lock");
        let p = dir.join("devices.json");
        let mut r = Registry::new(&p);
        let mut o = obs("00:AA:BB:CC:DD:EE", "192.0.2.50");
        o.hostname = Some("ADC-00AABB.home.local".into());
        r.merge(vec![obs("B8:3A:9D:A7:52:62", "192.0.2.110"), obs("3C:31:78:A7:4A:11", "192.0.2.184"), o], 1);
        for d in r.devices.values() {
            assert!(d.policy_locked, "{}", d.mac);
            assert_eq!(d.access_policy, AccessPolicy::ReadOnly);
            assert!(d.tags.iter().any(|t| t == "alarm.com"));
        }
        assert!(r.set_policy("192.0.2.110", AccessPolicy::Control).unwrap_err().contains("POLICY_DENIED"));
        assert!(r.pair_node("192.0.2.110", "http://192.0.2.110:7879", "t", 1).is_err());
        // labels are local metadata and stay allowed
        assert!(r.set_label("192.0.2.110", "Alarm keypad").is_ok());
        r.save().unwrap();
        // hand-edit the JSON to try to unlock it
        let txt = std::fs::read_to_string(&p).unwrap().replace("\"read_only\"", "\"code_rw\"").replace("\"policy_locked\": true", "\"policy_locked\": false");
        std::fs::write(&p, txt).unwrap();
        let r2 = Registry::load(&p).unwrap();
        for d in r2.devices.values() {
            assert_eq!(d.access_policy, AccessPolicy::ReadOnly, "{}", d.mac);
            assert!(d.policy_locked);
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn explicit_policy_and_pairing() {
        let mut r = Registry::new(Path::new("unused.json"));
        r.merge(vec![obs("04:7C:16:A7:60:CA", "192.0.2.107")], 1);
        assert_eq!(r.get("WorkstationPC").unwrap().access_policy, AccessPolicy::ReadOnly);
        r.pair_node("WorkstationPC", "http://192.0.2.107:7879/", "C:/lanorch/node.token", 5).unwrap();
        r.set_policy("WorkstationPC", AccessPolicy::CodeRw).unwrap();
        r.apply_policies();
        let d = r.get("WorkstationPC").unwrap();
        assert_eq!(d.access_policy, AccessPolicy::CodeRw);
        assert_eq!(d.node.as_ref().unwrap().url, "http://192.0.2.107:7879");
        r.unpair_node("WorkstationPC").unwrap();
        assert_eq!(r.get("WorkstationPC").unwrap().access_policy, AccessPolicy::ReadOnly);
    }

    #[test]
    fn ssh_pairing_rules() {
        use crate::adapters::ssh::SshTarget;
        let t = |root: &str| SshTarget { host: String::new(), user: "user".into(), port: 22, root: root.into(), identity_file: None, accept_new_host_key: false };
        let mut r = Registry::new(Path::new("unused.json"));
        let mut sw = obs("B0:B2:1C:A7:83:28", "192.0.2.122");
        sw.device_type = Some("switch".into());
        r.merge(vec![obs("04:7C:16:A7:60:CA", "192.0.2.107"), obs("B8:3A:9D:A7:52:62", "192.0.2.110"), obs("3C:31:78:A7:4A:11", "192.0.2.184"), sw], 1);
        // Alarm.com / Qolsys and IoT devices can never be paired over SSH
        for k in ["192.0.2.110", "192.0.2.184", "192.0.2.122"] {
            assert!(r.pair_ssh(k, t("/home/user/code"), 1).unwrap_err().starts_with("POLICY_DENIED"), "{k}");
            assert!(r.get(k).unwrap().node.is_none());
        }
        // bad roots rejected
        assert!(r.pair_ssh("WorkstationPC", t("relative"), 1).is_err());
        assert!(r.pair_ssh("WorkstationPC", t("C:/"), 1).is_err());
        let d = r.pair_ssh("WorkstationPC", t("D:\\Code\\"), 1).unwrap();
        let n = d.node.unwrap();
        assert_eq!(n.transport, NodeTransport::Ssh);
        let s = n.ssh.unwrap();
        assert_eq!(s.host, "192.0.2.107");
        assert_eq!(s.root, "D:/Code");
        assert!(d.capabilities.contains(&"ssh-node".to_string()));
        // pairing alone does not grant code_rw
        assert_eq!(d.access_policy, AccessPolicy::ReadOnly);
        // old devices.json without a transport field still loads as agent
        let old: NodePairing = serde_json::from_str(r#"{"url":"http://x:7879","token_file":"t","paired_at":3}"#).unwrap();
        assert_eq!(old.transport, NodeTransport::Agent);
    }

    #[test]
    fn resolve_errors() {
        let mut r = Registry::new(Path::new("unused.json"));
        r.merge(vec![obs("00:C5:26:A7:8D:4C", "192.0.2.216")], 1);
        assert!(r.resolve("AA:AA:AA:AA:AA:AA").is_err());
        assert!(r.resolve("10.0.0.1").is_err());
        assert!(r.resolve("nothing").is_err());
    }
}
