//! Read-only mDNS / DNS-SD discovery.
//!
//! Uses "legacy unicast" one-shot queries (RFC 6762 section 6.7): queries are sent from an
//! ephemeral port, so responders answer by unicast straight back to that port. Nothing binds
//! UDP 5353 and no multicast group is joined, so no listening socket is opened (no Windows
//! Firewall prompt). Two modes:
//!   * browse(): one multicast query for common service types, answers collected for a few seconds
//!   * query_host(): unicast query to <ip>:5353 for its reverse name and service list
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::scanner::read_name;

pub const MDNS_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const PORT: u16 = 5353;
pub const SERVICES_META: &str = "_services._dns-sd._udp.local";

/// Service types browsed by multicast (in addition to the DNS-SD meta query).
pub const SERVICE_TYPES: &[&str] = &[
    "_deako._tcp.local",
    "_amzn-wplay._tcp.local",
    "_amzn-alexa._tcp.local",
    "_googlecast._tcp.local",
    "_airplay._tcp.local",
    "_raop._tcp.local",
    "_companion-link._tcp.local",
    "_hap._tcp.local",
    "_hap._udp.local",
    "_matter._tcp.local",
    "_matterc._udp.local",
    "_spotify-connect._tcp.local",
    "_ipp._tcp.local",
    "_printer._tcp.local",
    "_http._tcp.local",
    "_esphomelib._tcp.local",
    "_device-info._tcp.local",
    "_smb._tcp.local",
    "_workstation._tcp.local",
    "_sleep-proxy._udp.local",
    "_meshcop._udp.local",
    "_myq._tcp.local",
];

#[derive(Debug, Clone, PartialEq)]
pub enum RData {
    Ptr(String),
    Srv { port: u16, target: String },
    Txt(Vec<String>),
    A(Ipv4Addr),
    Other,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub data: RData,
}

pub fn encode_name(name: &str, out: &mut Vec<u8>) {
    for l in name.trim_end_matches('.').split('.') {
        if l.is_empty() {
            continue;
        }
        let b = &l.as_bytes()[..l.len().min(63)];
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.push(0);
}

pub fn build_query(id: u16, questions: &[(&str, u16)], unicast_response: bool) -> Vec<u8> {
    let n = questions.len() as u16;
    let mut q = vec![(id >> 8) as u8, id as u8, 0, 0, (n >> 8) as u8, n as u8, 0, 0, 0, 0, 0, 0];
    let class: u16 = if unicast_response { 0x8001 } else { 1 };
    for (name, t) in questions {
        encode_name(name, &mut q);
        q.extend_from_slice(&t.to_be_bytes());
        q.extend_from_slice(&class.to_be_bytes());
    }
    q
}

fn u16be(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

/// Parse every resource record (answer, authority, additional) of a DNS response.
pub fn parse_records(b: &[u8]) -> Option<Vec<Record>> {
    if b.len() < 12 || b[2] & 0x80 == 0 {
        return None;
    }
    let qd = u16be(b, 4);
    let total = u16be(b, 6) as usize + u16be(b, 8) as usize + u16be(b, 10) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        let (_, e) = read_name(b, pos)?;
        pos = e + 4;
    }
    let mut out = Vec::new();
    for _ in 0..total {
        let Some((name, e)) = read_name(b, pos) else { break };
        pos = e;
        if pos + 10 > b.len() {
            break;
        }
        let t = u16be(b, pos);
        let rdlen = u16be(b, pos + 8) as usize;
        let rd = pos + 10;
        if rd + rdlen > b.len() {
            break;
        }
        let data = match t {
            12 => read_name(b, rd).map(|(n, _)| RData::Ptr(n)).unwrap_or(RData::Other),
            33 if rdlen >= 6 => RData::Srv { port: u16be(b, rd + 4), target: read_name(b, rd + 6).map(|x| x.0).unwrap_or_default() },
            16 => {
                let mut v = Vec::new();
                let mut i = rd;
                while i < rd + rdlen {
                    let l = b[i] as usize;
                    i += 1;
                    if i + l > rd + rdlen {
                        break;
                    }
                    if l > 0 {
                        v.push(String::from_utf8_lossy(&b[i..i + l]).into_owned());
                    }
                    i += l;
                }
                RData::Txt(v)
            }
            1 if rdlen == 4 => RData::A(Ipv4Addr::new(b[rd], b[rd + 1], b[rd + 2], b[rd + 3])),
            _ => RData::Other,
        };
        out.push(Record { name, rtype: t, data });
        pos = rd + rdlen;
    }
    Some(out)
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct MdnsInfo {
    pub hostname: Option<String>,
    pub services: Vec<String>,
    pub instances: Vec<String>,
    pub txt: Vec<String>,
}

fn push_unique(v: &mut Vec<String>, s: String, cap: usize) {
    if !s.is_empty() && !v.contains(&s) && v.len() < cap {
        v.push(s);
    }
}

fn is_service_type(name: &str) -> bool {
    let n = name.trim_end_matches('.');
    (n.ends_with("._tcp.local") || n.ends_with("._udp.local")) && n.split('.').next().map(|l| l.starts_with('_')).unwrap_or(false)
}

/// "Kitchen._googlecast._tcp.local" -> ("Kitchen", "_googlecast._tcp.local")
pub fn split_instance(name: &str) -> Option<(String, String)> {
    let n = name.trim_end_matches('.');
    for proto in ["._tcp.local", "._udp.local"] {
        if let Some(head) = n.strip_suffix(proto) {
            let (inst, svc) = head.rsplit_once("._")?;
            return Some((inst.replace("\\032", " ").replace("\\ ", " "), format!("_{svc}{proto}")));
        }
    }
    None
}

/// Fold records received from src into the per-IP info map.
pub fn absorb(info: &mut MdnsInfo, src: Ipv4Addr, recs: &[Record]) {
    for r in recs {
        match &r.data {
            RData::Ptr(target) if r.name.trim_end_matches('.') == SERVICES_META => push_unique(&mut info.services, target.trim_end_matches('.').to_string(), 40),
            RData::Ptr(target) if r.name.ends_with(".in-addr.arpa") => {
                if info.hostname.is_none() {
                    info.hostname = Some(target.trim_end_matches('.').to_string());
                }
            }
            RData::Ptr(target) if is_service_type(&r.name) => {
                push_unique(&mut info.services, r.name.trim_end_matches('.').to_string(), 40);
                if let Some((inst, _)) = split_instance(target) {
                    push_unique(&mut info.instances, inst, 20);
                }
            }
            RData::Srv { target, .. } => {
                if info.hostname.is_none() && !target.is_empty() {
                    info.hostname = Some(target.trim_end_matches('.').to_string());
                }
                if let Some((inst, svc)) = split_instance(&r.name) {
                    push_unique(&mut info.instances, inst, 20);
                    push_unique(&mut info.services, svc, 40);
                }
            }
            RData::Txt(v) => {
                for t in v {
                    if t.len() <= 120 {
                        push_unique(&mut info.txt, t.clone(), 40);
                    }
                }
            }
            RData::A(ip) if *ip == src => {
                if info.hostname.is_none() {
                    info.hostname = Some(r.name.trim_end_matches('.').to_string());
                }
            }
            _ => {}
        }
    }
}

pub fn reverse_name(ip: Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
}

fn collect(s: &UdpSocket, from: Option<Ipv4Addr>, wait: Duration, map: &mut HashMap<Ipv4Addr, MdnsInfo>) {
    let start = Instant::now();
    let mut buf = vec![0u8; 9000];
    while start.elapsed() < wait {
        if let Ok((n, src)) = s.recv_from(&mut buf) {
            let IpAddr::V4(ip) = src.ip() else { continue };
            if src.port() != PORT || from.map(|f| f != ip).unwrap_or(false) {
                continue;
            }
            if let Some(recs) = parse_records(&buf[..n]) {
                absorb(map.entry(ip).or_default(), ip, &recs);
            }
        }
    }
}

/// Unicast query to one host. Returns None if it does not speak mDNS.
pub fn query_host(ip: Ipv4Addr, timeout: Duration) -> Option<MdnsInfo> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.set_read_timeout(Some(Duration::from_millis(150))).ok();
    let rev = reverse_name(ip);
    let q = build_query(0x6d64, &[(rev.as_str(), 12), (SERVICES_META, 12)], false);
    s.send_to(&q, (ip, PORT)).ok()?;
    let mut map = HashMap::new();
    collect(&s, Some(ip), timeout, &mut map);
    let mut info = map.remove(&ip)?;
    // Second round: ask for instances of each advertised type.
    let types: Vec<String> = info.services.iter().filter(|t| is_service_type(t)).take(12).cloned().collect();
    if !types.is_empty() {
        let qs: Vec<(&str, u16)> = types.iter().map(|t| (t.as_str(), 12u16)).collect();
        let _ = s.send_to(&build_query(0x6d65, &qs, false), (ip, PORT));
        let mut m2 = HashMap::new();
        collect(&s, Some(ip), timeout, &mut m2);
        if let Some(i2) = m2.remove(&ip) {
            for x in i2.services {
                push_unique(&mut info.services, x, 40);
            }
            for x in i2.instances {
                push_unique(&mut info.instances, x, 20);
            }
            for x in i2.txt {
                push_unique(&mut info.txt, x, 40);
            }
            if info.hostname.is_none() {
                info.hostname = i2.hostname;
            }
        }
    }
    Some(info)
}

/// One-shot multicast browse from an ephemeral port (answers come back by unicast).
pub fn browse(local: Ipv4Addr, wait: Duration) -> HashMap<Ipv4Addr, MdnsInfo> {
    let mut map = HashMap::new();
    let Ok(s) = UdpSocket::bind((local, 0)) else { return map };
    s.set_multicast_ttl_v4(255).ok();
    s.set_read_timeout(Some(Duration::from_millis(200))).ok();
    let mut all: Vec<(&str, u16)> = vec![(SERVICES_META, 12)];
    all.extend(SERVICE_TYPES.iter().map(|t| (*t, 12u16)));
    for chunk in all.chunks(12) {
        let _ = s.send_to(&build_query(0x6d66, chunk, true), (MDNS_ADDR, PORT));
    }
    collect(&s, None, wait, &mut map);
    map
}

fn txt_val<'a>(info: &'a MdnsInfo, key: &str) -> Option<&'a str> {
    info.txt.iter().find_map(|t| t.strip_prefix(key).and_then(|r| r.strip_prefix('='))).filter(|v| !v.is_empty())
}

fn looks_like_id(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    if s.chars().all(|c| c.is_ascii_digit()) || s.len() < 3 || l.starts_with("local-integration") || l == "spotifyconnect" {
        return true; // generic instance names carry no identity
    }
    let hexish = s.chars().filter(|c| c.is_ascii_hexdigit() || *c == '-').count();
    s.len() >= 12 && hexish * 10 >= s.len() * 9
}

/// Identity hint from mDNS: (label, device_type).
pub fn hint(info: &MdnsInfo) -> Option<(String, &'static str)> {
    let has = |p: &str| info.services.iter().any(|s| s.starts_with(p));
    let name = txt_val(info, "fn").map(String::from).or_else(|| info.instances.iter().find(|i| !looks_like_id(i)).cloned());
    let model = txt_val(info, "md").or_else(|| txt_val(info, "model")).or_else(|| txt_val(info, "am"));
    let with = |kind: &str| -> String {
        let mut s = match &name {
            Some(n) if !n.to_lowercase().contains(&kind.split(' ').next().unwrap_or(kind).to_lowercase()) => format!("{n} ({kind})"),
            Some(n) => n.clone(),
            None => kind.to_string(),
        };
        if let Some(m) = model {
            if !s.contains(m) {
                s = format!("{s} [{m}]");
            }
        }
        s
    };
    let rules: &[(&str, &str, &'static str)] = &[
        ("_deako.", "Deako smart switch", "switch"),
        ("_frameo.", "Frameo digital photo frame", "display"),
        ("_amzn-wplay.", "Amazon Fire TV", "media"),
        ("_amzn-alexa.", "Amazon Echo", "smart-home"),
        ("_googlecast.", "Google Cast device", "media"),
        ("_airplay.", "AirPlay device", "media"),
        ("_raop.", "AirPlay speaker", "speaker"),
        ("_hap.", "HomeKit accessory", "smart-home"),
        ("_matter", "Matter device", "smart-home"),
        ("_myq.", "MyQ garage opener", "garage"),
        ("_spotify-connect.", "Spotify Connect speaker", "speaker"),
        ("_ipp.", "Printer", "printer"),
        ("_printer.", "Printer", "printer"),
        ("_esphomelib.", "ESPHome device", "iot"),
        ("_companion-link.", "Apple device", "apple"),
        ("_smb.", "Computer (file sharing)", "computer"),
        ("_workstation.", "Computer", "computer"),
    ];
    for (p, kind, t) in rules {
        if has(p) {
            return Some((with(kind), t));
        }
    }
    name.map(|n| (n, "device"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rr(out: &mut Vec<u8>, name: &str, t: u16, rdata: &[u8]) {
        encode_name(name, out);
        out.extend_from_slice(&t.to_be_bytes());
        out.extend_from_slice(&[0x80, 0x01, 0, 0, 0x11, 0x94]);
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }

    fn response(records: &[(&str, u16, Vec<u8>)]) -> Vec<u8> {
        let mut b = vec![0, 0, 0x84, 0, 0, 0, 0, records.len() as u8, 0, 0, 0, 0];
        for (n, t, d) in records {
            rr(&mut b, n, *t, d);
        }
        b
    }

    fn name_bytes(n: &str) -> Vec<u8> {
        let mut v = Vec::new();
        encode_name(n, &mut v);
        v
    }

    #[test]
    fn query_layout() {
        let q = build_query(7, &[(SERVICES_META, 12)], true);
        assert_eq!(&q[..6], &[0, 7, 0, 0, 0, 1]);
        let (n, e) = read_name(&q, 12).unwrap();
        assert_eq!(n, SERVICES_META);
        assert_eq!(&q[e..], &[0, 12, 0x80, 0x01]);
        assert_eq!(reverse_name("192.0.2.146".parse().unwrap()), "146.2.0.192.in-addr.arpa");
    }

    #[test]
    fn parses_and_absorbs_records() {
        let src: Ipv4Addr = "192.0.2.179".parse().unwrap();
        let mut srv = vec![0, 0, 0, 0, 0x1f, 0x90];
        srv.extend(name_bytes("Fire-TV-1234.local"));
        let mut txt: Vec<u8> = Vec::new();
        for t in ["fn=Living Room", "md=AFTMM2"] {
            txt.push(t.len() as u8);
            txt.extend_from_slice(t.as_bytes());
        }
        let b = response(&[
            (SERVICES_META, 12, name_bytes("_amzn-wplay._tcp.local")),
            ("_amzn-wplay._tcp.local", 12, name_bytes("Living Room._amzn-wplay._tcp.local")),
            ("Living Room._amzn-wplay._tcp.local", 33, srv),
            ("Living Room._amzn-wplay._tcp.local", 16, txt),
            ("Fire-TV-1234.local", 1, vec![192, 168, 1, 179]),
            ("179.1.168.192.in-addr.arpa", 12, name_bytes("Fire-TV-1234.local")),
        ]);
        let recs = parse_records(&b).unwrap();
        assert_eq!(recs.len(), 6);
        assert_eq!(recs[2].data, RData::Srv { port: 8080, target: "Fire-TV-1234.local".into() });
        let mut info = MdnsInfo::default();
        absorb(&mut info, src, &recs);
        assert_eq!(info.hostname.as_deref(), Some("Fire-TV-1234.local"));
        assert_eq!(info.services, vec!["_amzn-wplay._tcp.local"]);
        assert_eq!(info.instances, vec!["Living Room"]);
        assert!(info.txt.contains(&"md=AFTMM2".to_string()));
        let (label, t) = hint(&info).unwrap();
        assert_eq!(t, "media");
        assert_eq!(label, "Living Room (Amazon Fire TV) [AFTMM2]");
        // queries (QR bit clear) are not parsed as responses
        assert!(parse_records(&build_query(1, &[(SERVICES_META, 12)], false)).is_none());
    }

    #[test]
    fn instance_split_and_hints() {
        assert_eq!(split_instance("Kitchen._googlecast._tcp.local").unwrap(), ("Kitchen".into(), "_googlecast._tcp.local".into()));
        assert!(split_instance("host.local").is_none());
        let info = MdnsInfo { services: vec!["_deako._tcp.local".into()], instances: vec!["Deako switch 1".into()], ..Default::default() };
        assert_eq!(hint(&info).unwrap(), ("Deako switch 1".into(), "switch"));
        let id_only = MdnsInfo { services: vec!["_hap._tcp.local".into()], instances: vec!["a1b2c3d4e5f6a7b8".into()], ..Default::default() };
        assert_eq!(hint(&id_only).unwrap().0, "HomeKit accessory");
        assert!(hint(&MdnsInfo::default()).is_none());
    }

    #[test]
    fn truncated_packets_are_safe() {
        let b = response(&[(SERVICES_META, 12, name_bytes("_deako._tcp.local"))]);
        for cut in 0..b.len() {
            let _ = parse_records(&b[..cut]);
        }
    }
}
