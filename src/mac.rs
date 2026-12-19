//! MAC address normalization and classification.

/// Normalize to uppercase AA:BB:CC:DD:EE:FF. Accepts ':' '-' separated, Cisco dotted, or bare hex.
pub fn normalize(s: &str) -> Option<String> {
    let up = s.trim().to_ascii_uppercase();
    if up.is_empty() {
        return None;
    }
    let hex: String = if up.contains(':') || up.contains('-') {
        let parts: Vec<&str> = up.split(|c| c == ':' || c == '-').collect();
        if parts.len() != 6 || parts.iter().any(|p| p.is_empty() || p.len() > 2) {
            return None;
        }
        parts.iter().map(|p| format!("{p:0>2}")).collect()
    } else if up.contains('.') {
        let parts: Vec<&str> = up.split('.').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.len() != 4) {
            return None;
        }
        parts.concat()
    } else {
        up.clone()
    };
    if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(hex.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(":"))
}

fn first_octet(mac: &str) -> Option<u8> {
    let m = normalize(mac)?;
    u8::from_str_radix(&m[0..2], 16).ok()
}

/// Locally administered unicast MAC (bit 1 of the first octet set). Phones/watches use these
/// for private Wi-Fi addresses, so the MAC can rotate.
pub fn is_randomized(mac: &str) -> bool {
    first_octet(mac).map(|b| b & 0x02 != 0 && b & 0x01 == 0).unwrap_or(false)
}

/// Group/multicast (includes broadcast FF:FF:...).
pub fn is_multicast(mac: &str) -> bool {
    first_octet(mac).map(|b| b & 0x01 != 0).unwrap_or(false)
}

/// Six-hex-digit OUI prefix, e.g. "B83A9D".
pub fn oui_prefix(mac: &str) -> Option<String> {
    normalize(mac).map(|m| m[0..8].replace(':', ""))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalizes_formats() {
        assert_eq!(normalize("B8-94-70-A7-c2-4e").unwrap(), "B8:94:70:A7:C2:4E");
        assert_eq!(normalize("B8:94:70:A7:c2:4e").unwrap(), "B8:94:70:A7:C2:4E");
        assert_eq!(normalize("B894.70A7.C24E").unwrap(), "B8:94:70:A7:C2:4E");
        assert_eq!(normalize("B89470A7c24e").unwrap(), "B8:94:70:A7:C2:4E");
        assert_eq!(normalize("0:1:2:a:b:c").unwrap(), "00:01:02:0A:0B:0C");
    }
    #[test]
    fn rejects_bad() {
        for s in ["", "zz:zz:zz:zz:zz:zz", "B8:94:70:A7:C2", "B8:94:70:A7:C2:4E:11", "192.0.2.1", "B8:94:70:A7:C2:4EE"] {
            assert!(normalize(s).is_none(), "{s}");
        }
    }
    #[test]
    fn randomized_detection() {
        assert!(is_randomized("4E:8D:B6:A7:52:6F")); // iPhone private address
        assert!(is_randomized("1E-29-13-A7-2a-9e")); // Apple Watch private address
        assert!(is_randomized("52:E7:90:A7:71:66"));
        assert!(is_randomized("02:00:00:00:00:01"));
        assert!(!is_randomized("BC:D7:D4:A7:67:67")); // Roku, globally unique
        assert!(!is_randomized("B8:3A:9D:A7:52:62"));
        assert!(!is_randomized("03:00:00:00:00:00")); // multicast, not a device
        assert!(is_multicast("FF:FF:FF:FF:FF:FF"));
        assert!(is_multicast("01:00:5E:7F:FF:FA"));
        assert!(!is_multicast("88:B8:63:A7:0D:6F"));
    }
    #[test]
    fn prefix() {
        assert_eq!(oui_prefix("B8-3A-9D-A7-52-62").unwrap(), "B83A9D");
    }
}
