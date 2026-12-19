//! Access policies. Every write/control/code operation goes through check().
//!
//! * read_only  - discovery and status reads only (default for unknown devices; forced for Alarm.com)
//! * control    - adapter control actions (power, keypress, brightness, ...) - default for known smart devices
//! * code_rw    - read/write files on a *paired* lanorch node agent; must be enabled explicitly per device
//!
//! Alarm.com / security devices (hostname ADC-*, OUI B8:3A:9D Alarm.com, OUI 3C:31:78 Qolsys panels,
//! or tag "alarm.com") are hard-locked read_only: the lock is re-applied on every registry load and
//! every scan, policy changes are refused, and all non-read operations are rejected.
use serde::{Deserialize, Serialize};

use crate::registry::Device;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum AccessPolicy {
    #[default]
    ReadOnly,
    Control,
    CodeRw,
}

impl AccessPolicy {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "read_only" | "readonly" | "ro" => Ok(AccessPolicy::ReadOnly),
            "control" => Ok(AccessPolicy::Control),
            "code_rw" | "rw" => Ok(AccessPolicy::CodeRw),
            _ => Err(format!("unknown access policy '{s}' (use read_only, control, or code_rw)")),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            AccessPolicy::ReadOnly => "read_only",
            AccessPolicy::Control => "control",
            AccessPolicy::CodeRw => "code_rw",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Read,
    Control,
    CodeRead,
    CodeWrite,
    Pair,
}

impl Operation {
    pub fn as_str(&self) -> &'static str {
        match self {
            Operation::Read => "read",
            Operation::Control => "control",
            Operation::CodeRead => "code_read",
            Operation::CodeWrite => "code_write",
            Operation::Pair => "pair_node",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PolicyError(pub String);

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<PolicyError> for String {
    fn from(e: PolicyError) -> String {
        e.0
    }
}

/// OUIs of security/alarm hardware that is always locked: Alarm.com modules and Qolsys IQ panels.
pub const ALARM_OUIS: &[&str] = &["B83A9D", "3C3178"];

const SMART_TYPES: &[&str] = &["tv", "media", "light", "switch", "garage", "appliance", "smart-home", "speaker", "iot"];

/// Device types that are never paired as code nodes (agent or SSH): IoT, security and network gear.
const NON_NODE_TYPES: &[&str] = &[
    "tv", "media", "light", "switch", "garage", "appliance", "smart-home", "speaker", "iot", "security", "router", "network", "phone",
    "watch", "tablet", "printer", "vr", "console", "mobile?",
];

pub fn is_alarm_locked(d: &Device) -> bool {
    if d.tags.iter().any(|t| t.eq_ignore_ascii_case("alarm.com")) {
        return true;
    }
    if let Some(h) = &d.hostname {
        let hl = h.to_ascii_lowercase();
        if hl.starts_with("adc-") || hl.contains("qolsys") || hl.contains("alarm.com") {
            return true;
        }
    }
    if let Some(p) = crate::mac::oui_prefix(&d.mac) {
        if ALARM_OUIS.contains(&p.as_str()) {
            return true;
        }
    }
    if let Some(v) = &d.vendor {
        let v = v.to_ascii_lowercase();
        if v.contains("alarm.com") || v.contains("qolsys") {
            return true;
        }
    }
    false
}

pub fn default_policy(d: &Device) -> AccessPolicy {
    if is_alarm_locked(d) {
        return AccessPolicy::ReadOnly;
    }
    let smart_cap = d.capabilities.iter().any(|c| c == "roku-ecp" || c == "govee-lan");
    let smart_type = d.device_type.as_deref().map(|t| SMART_TYPES.contains(&t)).unwrap_or(false);
    if smart_cap || smart_type { AccessPolicy::Control } else { AccessPolicy::ReadOnly }
}

fn required(op: Operation) -> &'static str {
    match op {
        Operation::Read => "read_only",
        Operation::Control => "control",
        _ => "code_rw",
    }
}

pub fn check(d: &Device, op: Operation) -> Result<(), PolicyError> {
    if op == Operation::Read {
        return Ok(());
    }
    let name = d.display_name();
    if is_alarm_locked(d) {
        return Err(PolicyError(format!(
            "POLICY_DENIED: {name} ({}) is an Alarm.com/security device and is hard-locked read_only; '{}' is not permitted",
            d.mac,
            op.as_str()
        )));
    }
    if op == Operation::Pair {
        if let Some(t) = d.device_type.as_deref() {
            if NON_NODE_TYPES.contains(&t) {
                return Err(PolicyError(format!(
                    "POLICY_DENIED: {name} ({}) is a '{t}' device; node pairing (agent or SSH) is only for general-purpose computers you own",
                    d.mac
                )));
            }
        }
        return Ok(());
    }
    let ok = match op {
        Operation::Read | Operation::Pair => true,
        Operation::Control => matches!(d.access_policy, AccessPolicy::Control | AccessPolicy::CodeRw),
        Operation::CodeRead | Operation::CodeWrite => d.access_policy == AccessPolicy::CodeRw,
    };
    if !ok {
        return Err(PolicyError(format!(
            "POLICY_DENIED: {name} ({}) has access_policy '{}'; '{}' requires '{}' (change with: lanorch policy {} {})",
            d.mac,
            d.access_policy.as_str(),
            op.as_str(),
            required(op),
            d.mac,
            required(op)
        )));
    }
    if matches!(op, Operation::CodeRead | Operation::CodeWrite) && d.node.is_none() {
        return Err(PolicyError(format!(
            "POLICY_DENIED: {name} ({}) is not a paired lanorch node; pair it first: lanorch node pair {} --url http://<ip>:7879 --token-file <file>",
            d.mac, d.mac
        )));
    }
    Ok(())
}

pub fn check_policy_change(d: &Device, new: AccessPolicy) -> Result<(), PolicyError> {
    if is_alarm_locked(d) && new != AccessPolicy::ReadOnly {
        return Err(PolicyError(format!(
            "POLICY_DENIED: {} ({}) is an Alarm.com/security device; its access_policy is locked to read_only",
            d.display_name(),
            d.mac
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{Device, NodePairing};

    fn dev(mac: &str) -> Device {
        Device { mac: mac.into(), ..Default::default() }
    }
    fn paired(mut d: Device) -> Device {
        d.node = Some(NodePairing { url: "http://192.0.2.10:7879".into(), token_file: "x".into(), paired_at: 0, ..Default::default() });
        d
    }

    #[test]
    fn alarm_detection_signals() {
        assert!(is_alarm_locked(&dev("B8:3A:9D:A7:52:62")));
        assert!(is_alarm_locked(&dev("3C:31:78:A7:4A:11")));
        let mut d = dev("00:11:22:33:44:55");
        assert!(!is_alarm_locked(&d));
        d.hostname = Some("ADC-1234ABCD.home.local".into());
        assert!(is_alarm_locked(&d));
        let mut d = dev("00:11:22:33:44:55");
        d.tags.push("Alarm.com".into());
        assert!(is_alarm_locked(&d));
        let mut d = dev("00:11:22:33:44:55");
        d.vendor = Some("Alarm.com".into());
        assert!(is_alarm_locked(&d));
    }

    #[test]
    fn alarm_devices_reject_every_write() {
        // Even if someone hand-edits the policy to code_rw and pairs it, everything but read is refused.
        let mut d = paired(dev("B8:3A:9D:A7:52:62"));
        for p in [AccessPolicy::ReadOnly, AccessPolicy::Control, AccessPolicy::CodeRw] {
            d.access_policy = p;
            assert!(check(&d, Operation::Read).is_ok());
            for op in [Operation::Control, Operation::CodeRead, Operation::CodeWrite, Operation::Pair] {
                let e = check(&d, op).unwrap_err();
                assert!(e.0.starts_with("POLICY_DENIED") && e.0.contains("hard-locked read_only"), "{e}");
            }
        }
        assert!(check_policy_change(&d, AccessPolicy::Control).is_err());
        assert!(check_policy_change(&d, AccessPolicy::CodeRw).is_err());
        assert!(check_policy_change(&d, AccessPolicy::ReadOnly).is_ok());
        assert_eq!(default_policy(&d), AccessPolicy::ReadOnly);
    }

    #[test]
    fn defaults() {
        let mut roku = dev("BC:D7:D4:A7:67:67");
        roku.capabilities.push("roku-ecp".into());
        assert_eq!(default_policy(&roku), AccessPolicy::Control);
        let mut sw = dev("B0:B2:1C:A7:83:28");
        sw.device_type = Some("switch".into());
        assert_eq!(default_policy(&sw), AccessPolicy::Control);
        let mut pc = dev("04:7C:16:A7:60:CA");
        pc.device_type = Some("computer".into());
        assert_eq!(default_policy(&pc), AccessPolicy::ReadOnly);
        assert_eq!(default_policy(&dev("00:C5:26:A7:8D:4C")), AccessPolicy::ReadOnly);
    }

    #[test]
    fn policy_levels() {
        let mut d = dev("04:7C:16:A7:60:CA");
        assert!(check(&d, Operation::Control).is_err());
        assert!(check(&d, Operation::Pair).is_ok());
        let mut light = dev("60:74:F4:A7:B0:BF");
        light.device_type = Some("light".into());
        assert!(check(&light, Operation::Pair).unwrap_err().0.contains("general-purpose computers"));
        d.access_policy = AccessPolicy::Control;
        assert!(check(&d, Operation::Control).is_ok());
        assert!(check(&d, Operation::CodeWrite).is_err());
        d.access_policy = AccessPolicy::CodeRw;
        // code_rw but not paired
        assert!(check(&d, Operation::CodeWrite).unwrap_err().0.contains("not a paired"));
        let d = paired(d);
        assert!(check(&d, Operation::CodeRead).is_ok());
        assert!(check(&d, Operation::CodeWrite).is_ok());
        assert!(check(&d, Operation::Control).is_ok());
    }

    #[test]
    fn parse_policy() {
        assert_eq!(AccessPolicy::parse("code-rw").unwrap(), AccessPolicy::CodeRw);
        assert_eq!(AccessPolicy::parse("READ_ONLY").unwrap(), AccessPolicy::ReadOnly);
        assert!(AccessPolicy::parse("root").is_err());
    }
}
