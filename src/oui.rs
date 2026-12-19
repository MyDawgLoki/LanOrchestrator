//! Embedded OUI vendor table (curated from the IEEE registry via Wireshark's manuf file,
//! filtered to vendors common on home networks) plus vendor -> device-type hints.
use std::sync::OnceLock;

static DATA: &str = include_str!("oui_data.tsv");
static TABLE: OnceLock<Vec<(&'static str, &'static str)>> = OnceLock::new();

fn table() -> &'static [(&'static str, &'static str)] {
    TABLE.get_or_init(|| {
        let mut v: Vec<(&'static str, &'static str)> = DATA.lines().filter_map(|l| l.split_once('\t')).collect();
        v.sort_by(|a, b| a.0.cmp(b.0));
        v
    })
}

#[allow(dead_code)]
pub fn table_len() -> usize {
    table().len()
}

/// Vendor for a MAC. Randomized (locally administered) MACs have no vendor.
pub fn lookup(mac: &str) -> Option<&'static str> {
    if crate::mac::is_randomized(mac) {
        return None;
    }
    let p = crate::mac::oui_prefix(mac)?;
    let t = table();
    t.binary_search_by(|e| e.0.cmp(p.as_str())).ok().map(|i| t[i].1)
}

#[derive(Debug, Clone, PartialEq)]
pub struct VendorHint {
    pub label: &'static str,
    pub device_type: &'static str,
    pub tags: &'static [&'static str],
}

pub fn vendor_hint(vendor: &str) -> Option<VendorHint> {
    let v = vendor.to_ascii_lowercase();
    let rules: &[(&str, &str, &str, &[&str])] = &[
        ("alarm.com", "Alarm.com device", "security", &["alarm.com"]),
        ("qolsys", "Qolsys security panel (Alarm.com)", "security", &["alarm.com"]),
        ("roku", "Roku device", "media", &[]),
        ("hisense", "Hisense TV", "tv", &[]),
        ("intellirocks", "Govee light", "light", &[]),
        ("chamberlain", "Chamberlain/MyQ garage opener", "garage", &[]),
        ("espressif", "Espressif Wi-Fi IoT device", "iot", &[]),
        ("fn-link", "FN-LINK Wi-Fi module (IoT)", "iot", &[]),
        ("tp-link", "TP-Link network device", "network", &[]),
        ("calix", "Calix gateway/router", "router", &[]),
        ("amazon", "Amazon device (Echo/Fire TV/Ring)", "smart-home", &[]),
        ("apple", "Apple device", "apple", &[]),
        ("micro-star", "MSI computer", "computer", &[]),
        ("microsoft", "Microsoft device (Surface/Xbox)", "computer", &[]),
        ("vesync", "VeSync/Levoit appliance", "appliance", &[]),
        ("etekcity", "VeSync/Levoit appliance", "appliance", &[]),
        ("google", "Google/Nest device", "smart-home", &[]),
        ("sonos", "Sonos speaker", "speaker", &[]),
        ("meta platforms", "Meta Quest", "vr", &[]),
        ("oculus", "Meta Quest", "vr", &[]),
        ("ubiquiti", "Ubiquiti network device", "network", &[]),
        ("microchip", "Microchip Wi-Fi module (IoT)", "iot", &[]),
        ("samsung", "Samsung device", "device", &[]),
        ("intel corp", "Intel network adapter (PC)", "computer", &[]),
        ("realtek", "Realtek network adapter", "computer", &[]),
        ("nintendo", "Nintendo console", "console", &[]),
        ("sony", "Sony device", "device", &[]),
        ("raspberry", "Raspberry Pi", "computer", &[]),
    ];
    for (k, l, t, tags) in rules {
        if v.contains(k) {
            return Some(VendorHint { label: l, device_type: t, tags });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn home_vendors() {
        assert!(table_len() > 1000);
        assert_eq!(lookup("B8:3A:9D:A7:52:62"), Some("Alarm.com"));
        assert!(lookup("BC-D7-D4-A7-67-67").unwrap().contains("Roku"));
        assert!(lookup("88:B8:63:A7:0D:6F").unwrap().contains("Hisense"));
        assert!(lookup("34:60:F9:A7:A6:EB").unwrap().contains("TP-Link"));
        assert!(lookup("CC:6A:10:A7:F4:0F").unwrap().contains("Chamberlain"));
        assert!(lookup("A8:96:09:A7:DE:F4").unwrap().contains("FN-LINK"));
        assert!(lookup("B0:B2:1C:A7:83:28").unwrap().contains("Espressif"));
        assert!(lookup("3C:31:78:A7:4A:11").unwrap().contains("Qolsys"));
    }
    #[test]
    fn randomized_has_no_vendor() {
        assert_eq!(lookup("4E:8D:B6:A7:52:6F"), None);
    }
    #[test]
    fn hints() {
        let h = vendor_hint("Alarm.com").unwrap();
        assert_eq!(h.tags, &["alarm.com"]);
        assert_eq!(vendor_hint("Qolsys Inc.").unwrap().device_type, "security");
        assert_eq!(vendor_hint("Roku, Inc").unwrap().device_type, "media");
        assert_eq!(vendor_hint("Shenzhen Intellirocks Tech").unwrap().label, "Govee light");
        assert!(vendor_hint("Acme Widgets").is_none());
    }
}
