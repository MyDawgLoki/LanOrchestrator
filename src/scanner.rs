//! LAN discovery: ping sweep + ARP/neighbor table, reverse DNS (PTR), NetBIOS names, SSDP/UPnP,
//! Roku ECP and Govee LAN probes, OUI vendors, and hostname heuristics. All network activity
//! here is read-only (queries only).
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::process::Command;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;

use crate::adapters::{deako, govee, roku};
use crate::mdns::{self, MdnsInfo};
use crate::registry::Observation;
use crate::{mac, oui, util};

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub subnet: Option<String>,
    pub ping: bool,
    pub govee: bool,
    pub ssdp: bool,
    pub roku: bool,
    pub dns: bool,
    pub netbios: bool,
    pub mdns: bool,
    pub deako: bool,
    pub timeout_ms: u64,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions { subnet: None, ping: true, govee: true, ssdp: true, roku: true, dns: true, netbios: true, mdns: true, deako: true, timeout_ms: 500 }
    }
}

impl ScanOptions {
    pub fn from_json(v: &Value) -> Self {
        let mut o = ScanOptions::default();
        let b = |k: &str, d: bool| v.get(k).and_then(|x| x.as_bool()).unwrap_or(d);
        o.subnet = v.get("subnet").and_then(|s| s.as_str()).map(String::from);
        o.ping = b("ping", true);
        o.govee = b("govee", true);
        o.ssdp = b("ssdp", true);
        o.roku = b("roku", true);
        o.dns = b("dns", true);
        o.netbios = b("netbios", true);
        o.mdns = b("mdns", true);
        o.deako = b("deako", true);
        if let Some(t) = v.get("timeout_ms").and_then(|t| t.as_u64()) {
            o.timeout_ms = t.clamp(100, 5000);
        }
        o
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Subnet {
    pub network: Ipv4Addr,
    pub prefix: u8,
}

impl Subnet {
    pub fn parse(s: &str) -> Result<Self, String> {
        let (ip, p) = s.split_once('/').ok_or_else(|| format!("subnet must look like 192.0.2.0/24, got '{s}'"))?;
        let ip: Ipv4Addr = ip.trim().parse().map_err(|_| format!("bad subnet address '{ip}'"))?;
        let prefix: u8 = p.trim().parse().map_err(|_| format!("bad prefix '{p}'"))?;
        if !(22..=30).contains(&prefix) {
            return Err("prefix must be between /22 and /30 (at most 1022 hosts)".into());
        }
        let mask = u32::MAX << (32 - prefix);
        Ok(Subnet { network: Ipv4Addr::from(u32::from(ip) & mask), prefix })
    }
    pub fn mask(&self) -> u32 {
        u32::MAX << (32 - self.prefix)
    }
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == u32::from(self.network)
    }
    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        let n = u32::from(self.network);
        let size = 1u32 << (32 - self.prefix);
        (1..size - 1).map(|i| Ipv4Addr::from(n + i)).collect()
    }
    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network) | !self.mask())
    }
}

impl std::fmt::Display for Subnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// Local IPv4 used for the default route (no packets are sent by connect() on UDP).
pub fn local_ipv4() -> Option<Ipv4Addr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("8.8.8.8:80").ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(v) => Some(v),
        _ => None,
    }
}

fn cmd(prog: &str, args: &[&str]) -> Command {
    let mut c = Command::new(prog);
    c.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    c
}

fn cmd_output(prog: &str, args: &[&str]) -> Option<String> {
    cmd(prog, args).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// One ICMP echo via the system ping binary (no admin rights needed).
pub fn ping(ip: Ipv4Addr, timeout_ms: u64) -> bool {
    let ips = ip.to_string();
    let t = timeout_ms.to_string();
    let secs = ((timeout_ms + 999) / 1000).max(1).to_string();
    let args: Vec<&str> = if cfg!(windows) { vec!["-n", "1", "-w", &t, &ips] } else { vec!["-c", "1", "-W", &secs, &ips] };
    match cmd("ping", &args).output() {
        Ok(o) => o.status.success() && String::from_utf8_lossy(&o.stdout).to_ascii_lowercase().contains("ttl="),
        Err(_) => false,
    }
}

/// Tiny UDP datagram to the discard port of every host so the OS resolves ARP for it.
fn poke(hosts: &[Ipv4Addr], local: Ipv4Addr) {
    if let Ok(s) = UdpSocket::bind((local, 0)) {
        for h in hosts {
            let _ = s.send_to(b"lanorch", (*h, 9));
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Neighbor {
    pub ip: Ipv4Addr,
    pub mac: String,
}

fn valid_neighbor_mac(m: &str) -> bool {
    !mac::is_multicast(m) && m != "00:00:00:00:00:00"
}

/// Parse Windows "arp -a" output.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_arp_windows(text: &str) -> Vec<Neighbor> {
    let mut v = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 2 {
            if let (Ok(ip), Some(m)) = (f[0].parse::<Ipv4Addr>(), mac::normalize(f[1])) {
                if valid_neighbor_mac(&m) {
                    v.push(Neighbor { ip, mac: m });
                }
            }
        }
    }
    v
}

/// Parse Linux /proc/net/arp.
#[cfg_attr(windows, allow(dead_code))]
pub fn parse_proc_net_arp(text: &str) -> Vec<Neighbor> {
    let mut v = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 4 && f[2] != "0x0" {
            if let (Ok(ip), Some(m)) = (f[0].parse::<Ipv4Addr>(), mac::normalize(f[3])) {
                if valid_neighbor_mac(&m) {
                    v.push(Neighbor { ip, mac: m });
                }
            }
        }
    }
    v
}

pub fn read_neighbors() -> Vec<Neighbor> {
    #[cfg(windows)]
    {
        cmd_output("arp", &["-a"]).map(|t| parse_arp_windows(&t)).unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        std::fs::read_to_string("/proc/net/arp").map(|t| parse_proc_net_arp(&t)).unwrap_or_default()
    }
}

/// Find this machine's MAC for the given IP from "ipconfig /all" output.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_ipconfig_self_mac(text: &str, ip: &str) -> Option<String> {
    let mut cur: Option<String> = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            cur = None;
            continue;
        }
        let l = line.trim();
        if l.starts_with("Physical Address") {
            cur = l.split_once(':').and_then(|(_, v)| mac::normalize(v.trim()));
        } else if l.starts_with("IPv4 Address") {
            if let Some((_, v)) = l.split_once(':') {
                let v = v.trim();
                let v = v.split('(').next().unwrap_or(v).trim();
                if v == ip {
                    return cur.clone();
                }
            }
        }
    }
    None
}

pub fn self_mac(local: Ipv4Addr) -> Option<String> {
    #[cfg(windows)]
    {
        cmd_output("ipconfig", &["/all"]).and_then(|t| parse_ipconfig_self_mac(&t, &local.to_string()))
    }
    #[cfg(not(windows))]
    {
        let out = cmd_output("ip", &["-o", "-4", "addr", "show"])?;
        let ip = local.to_string();
        for line in out.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 4 && f[3].split('/').next() == Some(ip.as_str()) {
                let a = std::fs::read_to_string(format!("/sys/class/net/{}/address", f[1])).ok()?;
                return mac::normalize(a.trim());
            }
        }
        None
    }
}

// ---------- DNS PTR ----------

pub fn build_ptr_query(id: u16, ip: Ipv4Addr) -> Vec<u8> {
    let o = ip.octets();
    let mut q = vec![(id >> 8) as u8, id as u8, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in [o[3].to_string(), o[2].to_string(), o[1].to_string(), o[0].to_string(), "in-addr".into(), "arpa".into()] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0, 12, 0, 1]);
    q
}

/// Read a (possibly compressed) DNS name; returns the name and the offset after it.
pub fn read_name(b: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end = 0;
    let mut hops = 0;
    loop {
        let len = *b.get(pos)? as usize;
        if len == 0 {
            if !jumped {
                end = pos + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            let p = ((len & 0x3F) << 8) | *b.get(pos + 1)? as usize;
            if !jumped {
                end = pos + 2;
            }
            jumped = true;
            pos = p;
            hops += 1;
            if hops > 16 {
                return None;
            }
            continue;
        }
        let s = b.get(pos + 1..pos + 1 + len)?;
        labels.push(String::from_utf8_lossy(s).into_owned());
        pos += 1 + len;
    }
    Some((labels.join("."), end))
}

pub fn parse_ptr_response(b: &[u8], id: u16) -> Option<String> {
    if b.len() < 12 || u16::from_be_bytes([b[0], b[1]]) != id || b[3] & 0x0F != 0 {
        return None;
    }
    let qd = u16::from_be_bytes([b[4], b[5]]);
    let an = u16::from_be_bytes([b[6], b[7]]);
    let mut pos = 12;
    for _ in 0..qd {
        let (_, e) = read_name(b, pos)?;
        pos = e + 4;
    }
    for _ in 0..an {
        let (_, e) = read_name(b, pos)?;
        pos = e;
        let t = u16::from_be_bytes([*b.get(pos)?, *b.get(pos + 1)?]);
        let rdlen = u16::from_be_bytes([*b.get(pos + 8)?, *b.get(pos + 9)?]) as usize;
        let rd = pos + 10;
        if t == 12 {
            let (name, _) = read_name(b, rd)?;
            let n = name.trim_end_matches('.').to_string();
            return if n.is_empty() { None } else { Some(n) };
        }
        pos = rd + rdlen;
    }
    None
}

pub fn reverse_dns(ip: Ipv4Addr, server: Ipv4Addr, timeout: Duration) -> Option<String> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.set_read_timeout(Some(timeout)).ok();
    let id = (u32::from(ip) as u16) ^ 0x5a5a;
    s.send_to(&build_ptr_query(id, ip), (server, 53)).ok()?;
    let mut buf = [0u8; 1500];
    let start = Instant::now();
    while start.elapsed() < timeout {
        let (n, src) = s.recv_from(&mut buf).ok()?;
        if src.ip() == IpAddr::V4(server) {
            return parse_ptr_response(&buf[..n], id);
        }
    }
    None
}

// ---------- NetBIOS node status ----------

pub fn build_nbstat_query(id: u16) -> Vec<u8> {
    let mut q = vec![(id >> 8) as u8, id as u8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20];
    let mut name = [0u8; 16];
    name[0] = b'*';
    for b in name {
        q.push(b'A' + (b >> 4));
        q.push(b'A' + (b & 0x0F));
    }
    q.push(0);
    q.extend_from_slice(&[0, 0x21, 0, 1]);
    q
}

pub fn parse_nbstat_response(b: &[u8]) -> Option<String> {
    if b.len() < 57 {
        return None;
    }
    let (_, mut pos) = read_name(b, 12)?;
    pos += 10; // type, class, ttl, rdlength
    let count = *b.get(pos)? as usize;
    pos += 1;
    for i in 0..count {
        let ent = b.get(pos + i * 18..pos + i * 18 + 18)?;
        let name = String::from_utf8_lossy(&ent[..15]).trim_end().trim_end_matches('\0').to_string();
        let suffix = ent[15];
        let flags = u16::from_be_bytes([ent[16], ent[17]]);
        if suffix == 0 && flags & 0x8000 == 0 && !name.is_empty() {
            return Some(name);
        }
    }
    None
}

pub fn netbios_name(ip: Ipv4Addr, timeout: Duration) -> Option<String> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.set_read_timeout(Some(timeout)).ok();
    s.send_to(&build_nbstat_query(0x4c4f), (ip, 137)).ok()?;
    let mut buf = [0u8; 1500];
    let (n, src) = s.recv_from(&mut buf).ok()?;
    if src.ip() != IpAddr::V4(ip) {
        return None;
    }
    parse_nbstat_response(&buf[..n])
}

// ---------- SSDP / UPnP ----------

#[derive(Debug, Clone, Default, Serialize)]
pub struct SsdpInfo {
    pub server: Option<String>,
    pub location: Option<String>,
    pub st: Vec<String>,
    pub usn: Option<String>,
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
}

pub fn parse_ssdp_headers(text: &str) -> HashMap<String, String> {
    text.lines()
        .skip(1)
        .filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())))
        .collect()
}

pub fn ssdp_discover(local: Ipv4Addr, wait: Duration) -> HashMap<Ipv4Addr, SsdpInfo> {
    let mut out: HashMap<Ipv4Addr, SsdpInfo> = HashMap::new();
    let Ok(s) = UdpSocket::bind((local, 0)) else { return out };
    s.set_multicast_ttl_v4(2).ok();
    s.set_read_timeout(Some(Duration::from_millis(250))).ok();
    for st in ["ssdp:all", "roku:ecp", "upnp:rootdevice"] {
        let msg = format!("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {st}\r\n\r\n");
        let _ = s.send_to(msg.as_bytes(), ("239.255.255.250", 1900));
    }
    let start = Instant::now();
    let mut buf = [0u8; 4096];
    while start.elapsed() < wait {
        if let Ok((n, src)) = s.recv_from(&mut buf) {
            let IpAddr::V4(ip) = src.ip() else { continue };
            let h = parse_ssdp_headers(&String::from_utf8_lossy(&buf[..n]));
            let e = out.entry(ip).or_default();
            if e.server.is_none() {
                e.server = h.get("server").cloned();
            }
            if e.location.is_none() {
                e.location = h.get("location").cloned();
            }
            if e.usn.is_none() {
                e.usn = h.get("usn").cloned();
            }
            if let Some(st) = h.get("st").or_else(|| h.get("nt")) {
                if !e.st.contains(st) && e.st.len() < 12 {
                    e.st.push(st.clone());
                }
            }
        }
    }
    // Fetch UPnP descriptions, only from the responder's own IP.
    let items: Vec<(Ipv4Addr, String)> = out
        .iter()
        .filter_map(|(ip, i)| i.location.clone().map(|l| (*ip, l)))
        .filter(|(ip, l)| http::parse_url(l).map(|(h, _, _)| h == ip.to_string()).unwrap_or(false))
        .collect();
    let descs = util::par_map(&items, 16, |(_, loc)| {
        let (h, p, path) = http::parse_url(loc).ok()?;
        let r = http::request("GET", &h, p, &path, &[], None, Duration::from_millis(1500)).ok()?;
        if r.status != 200 {
            return None;
        }
        let x = String::from_utf8_lossy(&r.body).to_string();
        Some((util::xml_tag(&x, "friendlyName"), util::xml_tag(&x, "manufacturer"), util::xml_tag(&x, "modelName")))
    });
    for ((ip, _), d) in items.iter().zip(descs) {
        if let (Some((f, m, mn)), Some(e)) = (d, out.get_mut(ip)) {
            e.friendly_name = f;
            e.manufacturer = m;
            e.model_name = mn;
        }
    }
    out
}

use crate::http;

// ---------- identity heuristics ----------

pub type Hint = (String, &'static str, Vec<&'static str>);

pub fn classify_hostname(h: &str) -> Option<Hint> {
    let short = h.split('.').next().unwrap_or(h);
    let l = short.to_ascii_lowercase();
    let r = |label: String, t: &'static str, tags: Vec<&'static str>| -> Option<Hint> { Some((label, t, tags)) };
    if l.starts_with("adc-") {
        return r(format!("Alarm.com device ({short})"), "security", vec!["alarm.com"]);
    }
    if l.contains("qolsys") || l.contains("iqpanel") {
        return r("Qolsys security panel (Alarm.com)".into(), "security", vec!["alarm.com"]);
    }
    if l.contains("deako") {
        return r(format!("Deako smart switch ({short})"), "switch", vec![]);
    }
    if l.contains("iphone") {
        return r(format!("iPhone ({short})"), "phone", vec![]);
    }
    if l.contains("ipad") {
        return r(format!("iPad ({short})"), "tablet", vec![]);
    }
    if l.contains("watch") {
        return r(format!("Apple Watch ({short})"), "watch", vec![]);
    }
    if l.contains("macbook") || l.contains("imac") || l.contains("mac-mini") {
        return r(format!("Mac ({short})"), "computer", vec![]);
    }
    if l.starts_with("desktop-") || l.starts_with("laptop-") || l.contains("gamingpc") {
        return r(format!("Windows PC ({short})"), "computer", vec![]);
    }
    if l.contains("roku") {
        return r(format!("Roku ({short})"), "media", vec![]);
    }
    if l.contains("hisense") {
        return r(format!("Hisense TV ({short})"), "tv", vec![]);
    }
    if l.contains("govee") || l.contains("ihoment") {
        return r(format!("Govee light ({short})"), "light", vec![]);
    }
    if l.contains("myq") || l.contains("liftmaster") || l.contains("chamberlain") {
        return r(format!("MyQ garage opener ({short})"), "garage", vec![]);
    }
    if l.contains("levoit") || l.contains("vesync") {
        return r(format!("Levoit purifier ({short})"), "appliance", vec![]);
    }
    if l.contains("echo") || l.contains("amazon") || l.contains("kindle") || l.starts_with("fire") {
        return r(format!("Amazon device ({short})"), "smart-home", vec![]);
    }
    if l.contains("android") || l.contains("galaxy") || l.contains("pixel") {
        return r(format!("Android phone ({short})"), "phone", vec![]);
    }
    if l.contains("quest") || l.contains("oculus") {
        return r(format!("Meta Quest ({short})"), "vr", vec![]);
    }
    if l.starts_with("tl-") || l.contains("tp-link") || l.contains("tplink") {
        return r(format!("TP-Link device ({short})"), "network", vec![]);
    }
    if l.contains("gigaspire") || l.contains("calix") || l == "router" || l == "gateway" {
        return r(format!("Router ({short})"), "router", vec![]);
    }
    if l.starts_with("esp_") || l.starts_with("esp-") || l.starts_with("espressif") {
        return r(format!("Espressif IoT device ({short})"), "iot", vec![]);
    }
    None
}

#[derive(Debug, Serialize, Default)]
pub struct ScanResult {
    pub subnet: String,
    pub local_ip: String,
    pub observations: Vec<Observation>,
    pub warnings: Vec<String>,
    pub duration_ms: u128,
    pub roku_found: usize,
    pub govee_found: usize,
    pub ssdp_responders: usize,
    pub mdns_responders: usize,
    pub deako: Vec<deako::DeakoProbe>,
}

struct Enriched {
    dns: Option<String>,
    nb: Option<String>,
    roku: Option<roku::RokuInfo>,
    mdns: Option<MdnsInfo>,
}

/// Build an Observation from all collected signals except mDNS (pure; unit tested).
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub fn identify(
    ip: Ipv4Addr,
    m: &str,
    is_self: bool,
    dns: Option<String>,
    nb: Option<String>,
    rk: Option<&roku::RokuInfo>,
    gv: Option<&govee::GoveeDevice>,
    ss: Option<&SsdpInfo>,
) -> Observation {
    identify_with(ip, m, is_self, dns, nb, rk, gv, ss, None)
}

/// Build an Observation from all collected signals (pure; unit tested).
#[allow(clippy::too_many_arguments)]
pub fn identify_with(
    ip: Ipv4Addr,
    m: &str,
    is_self: bool,
    dns: Option<String>,
    nb: Option<String>,
    rk: Option<&roku::RokuInfo>,
    gv: Option<&govee::GoveeDevice>,
    ss: Option<&SsdpInfo>,
    md: Option<&MdnsInfo>,
) -> Observation {
    let vendor = oui::lookup(m).map(String::from);
    let mut o = Observation { mac: m.to_string(), ip: ip.to_string(), vendor: vendor.clone(), is_self, ..Default::default() };
    let md_host = md.and_then(|x| x.hostname.clone());
    o.hostname = dns.clone().or_else(|| nb.clone()).or_else(|| md_host.clone());
    let (host_hint, host_src) = if let Some(h) = dns.as_deref().and_then(classify_hostname) {
        (Some(h), "dns")
    } else if let Some(h) = nb.as_deref().and_then(classify_hostname) {
        (Some(h), "netbios")
    } else if let Some(h) = md_host.as_deref().and_then(classify_hostname) {
        (Some(h), "mdns")
    } else {
        (None, "unknown")
    };
    let md_hint = md.and_then(mdns::hint);
    let vendor_hint = vendor.as_deref().and_then(oui::vendor_hint);
    // tags from every signal (so the alarm lock applies no matter which identity wins)
    for t in host_hint.iter().flat_map(|h| h.2.iter()).chain(vendor_hint.iter().flat_map(|h| h.tags.iter())) {
        if !o.tags.iter().any(|x| x == t) {
            o.tags.push(t.to_string());
        }
    }
    if ss.is_some() {
        o.capabilities.push("upnp".into());
    }
    if let Some(x) = md {
        if !x.services.is_empty() || x.hostname.is_some() {
            o.capabilities.push("mdns".into());
        }
        o.services = x.services.clone();
        if x.services.iter().any(|s| s.starts_with("_deako.")) && !o.capabilities.iter().any(|c| c == "deako-mdns") {
            o.capabilities.push("deako-mdns".into());
        }
    }
    let fallback_type = host_hint.as_ref().map(|h| h.1).or(vendor_hint.as_ref().map(|h| h.device_type)).map(String::from);
    if is_self {
        o.auto_label = Some(match &o.hostname {
            Some(h) => format!("This PC - lanorch host ({h})"),
            None => "This PC - lanorch host".into(),
        });
        o.source = "self".into();
        o.device_type = Some("computer".into());
    } else if let Some(r) = rk {
        o.auto_label = Some(r.label());
        o.model = r.model();
        o.source = "roku-ecp".into();
        o.device_type = Some(r.device_type().into());
        o.capabilities.push("roku-ecp".into());
    } else if let Some(g) = gv {
        o.auto_label = Some(format!("Govee {} light", g.sku));
        o.model = Some(g.sku.clone());
        o.source = "govee-lan".into();
        o.device_type = Some("light".into());
        o.capabilities.push("govee-lan".into());
    } else if let Some(s) = ss.filter(|s| s.friendly_name.is_some() || s.model_name.is_some()) {
        let mut l = s.friendly_name.clone().or_else(|| s.model_name.clone()).unwrap_or_default();
        if let (Some(mf), Some(mn)) = (&s.manufacturer, &s.model_name) {
            if !l.contains(mn.as_str()) {
                l = format!("{l} ({mf} {mn})");
            }
        }
        o.auto_label = Some(l);
        o.model = s.model_name.clone();
        o.source = "ssdp".into();
        o.device_type = fallback_type;
    } else if let Some(v) = vendor_hint.as_ref().filter(|v| v.tags.contains(&"alarm.com") && host_src != "dns" && host_src != "netbios") {
        // security panels (e.g. Qolsys runs Android and answers mDNS as "Android-3") keep their vendor identity
        o.auto_label = Some(v.label.into());
        o.source = "oui".into();
        o.device_type = Some(v.device_type.into());
    } else if let Some((mut l, t)) = md_hint {
        let has = |p: &str| md.map(|x| x.services.iter().any(|s| s.starts_with(p))).unwrap_or(false);
        if vendor.as_deref().map(|v| v.starts_with("Amazon")).unwrap_or(false) && has("_matter") && l.contains("Matter device") {
            l = if has("_spotify-connect.") {
                "Amazon Echo speaker (Matter controller, Spotify Connect)".into()
            } else {
                "Amazon Echo/Alexa device (Matter controller)".into()
            };
        }
        o.auto_label = Some(l);
        o.source = "mdns".into();
        o.device_type = if t == "device" { fallback_type } else { Some(t.into()) };
    } else if let Some(h) = host_hint {
        o.auto_label = Some(h.0);
        o.source = host_src.into();
        o.device_type = Some(h.1.into());
    } else if let Some(v) = vendor_hint {
        o.auto_label = Some(v.label.into());
        o.source = "oui".into();
        o.device_type = Some(v.device_type.into());
    } else if let Some(v) = &vendor {
        o.auto_label = Some(format!("{v} device"));
        o.source = "oui".into();
    } else if mac::is_randomized(m) {
        o.auto_label = Some("Private (randomized) MAC - likely a phone, watch or tablet".into());
        o.source = "unknown".into();
        o.device_type = Some("mobile?".into());
    } else {
        o.source = "unknown".into();
    }
    o
}

pub fn scan(opts: &ScanOptions) -> Result<ScanResult, String> {
    let start = Instant::now();
    let local = local_ipv4().ok_or("could not determine this machine's LAN IPv4 address")?;
    let subnet = match &opts.subnet {
        Some(s) => Subnet::parse(s)?,
        None => Subnet { network: Ipv4Addr::from(u32::from(local) & 0xFFFF_FF00), prefix: 24 },
    };
    let mut warnings = Vec::new();
    let ssdp_h = if opts.ssdp { Some(std::thread::spawn(move || ssdp_discover(local, Duration::from_millis(3000)))) } else { None };
    let mdns_h = if opts.mdns { Some(std::thread::spawn(move || mdns::browse(local, Duration::from_millis(3000)))) } else { None };
    let govee_h = if opts.govee { Some(std::thread::spawn(move || govee::scan(local, Duration::from_millis(3000)))) } else { None };

    let hosts: Vec<Ipv4Addr> = subnet.hosts().into_iter().filter(|h| *h != local).collect();
    poke(&hosts, local);
    if opts.ping {
        let t = opts.timeout_ms;
        util::par_map(&hosts, 64, |ip| ping(*ip, t));
    } else {
        std::thread::sleep(Duration::from_millis(800));
    }
    let mut seen_ip = std::collections::HashSet::new();
    let mut entries: Vec<(Ipv4Addr, String, bool)> = read_neighbors()
        .into_iter()
        .filter(|n| subnet.contains(n.ip) && n.ip != local && n.ip != subnet.broadcast() && seen_ip.insert(n.ip))
        .map(|n| (n.ip, n.mac, false))
        .collect();
    match self_mac(local) {
        Some(m) => entries.push((local, m, true)),
        None => warnings.push("could not determine this PC's own MAC address".into()),
    }

    let ssdp = ssdp_h.and_then(|h| h.join().ok()).unwrap_or_default();
    let gov = match govee_h.map(|h| h.join()) {
        Some(Ok(Ok(v))) => v,
        Some(Ok(Err(e))) => {
            warnings.push(e);
            Vec::new()
        }
        _ => Vec::new(),
    };
    let dns_server = Ipv4Addr::from(u32::from(subnet.network) + 1);
    let enriched: Vec<Enriched> = util::par_map(&entries, 32, |(ip, _m, is_self)| Enriched {
        dns: if opts.dns { reverse_dns(*ip, dns_server, Duration::from_millis(800)) } else { None },
        nb: if opts.netbios { netbios_name(*ip, Duration::from_millis(600)) } else { None },
        roku: if opts.roku && !*is_self { roku::probe(&ip.to_string(), Duration::from_millis(350)) } else { None },
        mdns: if opts.mdns && !*is_self { mdns::query_host(*ip, Duration::from_millis(700)) } else { None },
    });
    let mut browsed = mdns_h.and_then(|h| h.join().ok()).unwrap_or_default();
    let mut mdns_responders = 0;
    let mut observations = Vec::new();
    let mut roku_found = 0;
    for ((ip, m, is_self), e) in entries.iter().zip(enriched) {
        if e.roku.is_some() {
            roku_found += 1;
        }
        let gv = gov.iter().find(|g| g.ip == ip.to_string());
        // merge unicast (per-host) and multicast (browse) mDNS answers
        let md = match (e.mdns, browsed.remove(ip)) {
            (Some(mut a), Some(b)) => {
                for s in b.services {
                    if !a.services.contains(&s) {
                        a.services.push(s);
                    }
                }
                for s in b.instances {
                    if !a.instances.contains(&s) {
                        a.instances.push(s);
                    }
                }
                for s in b.txt {
                    if !a.txt.contains(&s) {
                        a.txt.push(s);
                    }
                }
                if a.hostname.is_none() {
                    a.hostname = b.hostname;
                }
                Some(a)
            }
            (a, b) => a.or(b),
        };
        if md.is_some() {
            mdns_responders += 1;
        }
        observations.push(identify_with(*ip, m, *is_self, e.dns, e.nb, e.roku.as_ref(), gv, ssdp.get(ip), md.as_ref()));
    }
    // Deako local API: read-only DEVICE_LIST probe on devices that look like Deako.
    let mut deako_results = Vec::new();
    if opts.deako {
        let idx: Vec<usize> = observations
            .iter()
            .enumerate()
            .filter(|(_, o)| {
                o.hostname.as_deref().map(|h| h.to_ascii_lowercase().contains("deako")).unwrap_or(false)
                    || o.services.iter().any(|s| s.starts_with("_deako."))
            })
            .map(|(i, _)| i)
            .collect();
        let ips: Vec<String> = idx.iter().map(|i| observations[*i].ip.clone()).collect();
        let res = util::par_map(&ips, 8, |ip| deako::probe(ip, Duration::from_millis(2500)));
        for (i, p) in idx.into_iter().zip(res) {
            if p.responded {
                let o = &mut observations[i];
                if !o.capabilities.iter().any(|c| c == "deako-local") {
                    o.capabilities.push("deako-local".into());
                }
            }
            deako_results.push(p);
        }
    }
    for g in &gov {
        if !entries.iter().any(|(ip, _, _)| ip.to_string() == g.ip) {
            warnings.push(format!("Govee {} answered from {} but is not in the ARP table yet", g.sku, g.ip));
        }
    }
    if opts.govee && gov.is_empty() && !warnings.iter().any(|w| w.starts_with("Govee LAN")) {
        warnings.push("Govee LAN scan got no replies (LAN Control off, or Windows Firewall blocking inbound UDP 4002 for lanorch.exe)".into());
    }
    Ok(ScanResult {
        subnet: subnet.to_string(),
        local_ip: local.to_string(),
        observations,
        warnings,
        duration_ms: start.elapsed().as_millis(),
        roku_found,
        govee_found: gov.len(),
        ssdp_responders: ssdp.len(),
        mdns_responders,
        deako: deako_results,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnets() {
        let s = Subnet::parse("192.0.2.77/24").unwrap();
        assert_eq!(s.to_string(), "192.0.2.0/24");
        assert_eq!(s.hosts().len(), 254);
        assert!(s.contains("192.0.2.213".parse().unwrap()));
        assert!(!s.contains("198.51.100.177".parse().unwrap()));
        assert_eq!(s.broadcast(), "192.0.2.255".parse::<Ipv4Addr>().unwrap());
        assert_eq!(Subnet::parse("10.0.0.0/22").unwrap().hosts().len(), 1022);
        assert!(Subnet::parse("10.0.0.0/16").is_err());
        assert!(Subnet::parse("10.0.0.0").is_err());
    }

    #[test]
    fn windows_arp() {
        let t = "\nInterface: 192.0.2.107 --- 0x19\n  Internet Address      Physical Address      Type\n  192.0.2.1           B8-94-70-A7-c2-4e     dynamic   \n  192.0.2.117         4E-8D-B6-A7-52-6f     dynamic   \n  192.0.2.255         ff-ff-ff-ff-ff-ff     static    \n  224.0.0.22            01-00-5e-00-00-16     static    \n\nInterface: 192.0.2.16 --- 0x41\n  198.51.100.177         00-15-5d-a7-9a-57     dynamic   \n";
        let n = parse_arp_windows(t);
        assert_eq!(n.len(), 3);
        assert_eq!(n[0], Neighbor { ip: "192.0.2.1".parse().unwrap(), mac: "B8:94:70:A7:C2:4E".into() });
        let s = Subnet::parse("192.0.2.0/24").unwrap();
        assert_eq!(n.iter().filter(|x| s.contains(x.ip)).count(), 2);
    }

    #[test]
    fn linux_arp() {
        let t = "IP address       HW type     Flags       HW address            Mask     Device\n192.0.2.1      0x1         0x2         B8:94:70:A7:c2:4e     *        eth0\n192.0.2.9      0x1         0x0         00:00:00:00:00:00     *        eth0\n";
        let n = parse_proc_net_arp(t);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].mac, "B8:94:70:A7:C2:4E");
    }

    #[test]
    fn ipconfig_self() {
        let t = "Windows IP Configuration\n\n   Host Name . . . . . . . . . . . . : WorkstationPC\n\nEthernet adapter Ethernet 6:\n\n   Physical Address. . . . . . . . . : 04-7C-16-A7-60-CA\n   IPv4 Address. . . . . . . . . . . : 192.0.2.107(Preferred) \n\nEthernet adapter vEthernet (WSL):\n\n   Physical Address. . . . . . . . . : 00-15-5D-A7-5D-D7\n   IPv4 Address. . . . . . . . . . . : 192.0.2.16(Preferred) \n";
        assert_eq!(parse_ipconfig_self_mac(t, "192.0.2.107").unwrap(), "04:7C:16:A7:60:CA");
        assert_eq!(parse_ipconfig_self_mac(t, "192.0.2.16").unwrap(), "00:15:5D:A7:5D:D7");
        assert!(parse_ipconfig_self_mac(t, "10.0.0.1").is_none());
    }

    #[test]
    fn ptr_roundtrip() {
        let ip: Ipv4Addr = "192.0.2.110".parse().unwrap();
        let q = build_ptr_query(0x1234, ip);
        let (name, end) = read_name(&q, 12).unwrap();
        assert_eq!(name, "110.2.0.192.in-addr.arpa");
        assert_eq!(end + 4, q.len());
        // response: header with 1 answer, question copied, answer name = pointer to 0x0C
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1;
        r.extend_from_slice(&[0xC0, 0x0C, 0, 12, 0, 1, 0, 0, 0, 60]);
        let mut target = vec![13u8];
        target.extend_from_slice(b"ADC-4F2A9B1C0");
        target.push(4);
        target.extend_from_slice(b"home");
        target.push(5);
        target.extend_from_slice(b"local");
        target.push(0);
        r.extend_from_slice(&(target.len() as u16).to_be_bytes());
        r.extend_from_slice(&target);
        assert_eq!(parse_ptr_response(&r, 0x1234).unwrap(), "ADC-4F2A9B1C0.home.local");
        assert!(parse_ptr_response(&r, 0x9999).is_none());
        let mut nx = q.clone();
        nx[3] = 0x83; // NXDOMAIN
        assert!(parse_ptr_response(&nx, 0x1234).is_none());
    }

    #[test]
    fn nbstat() {
        let q = build_nbstat_query(7);
        assert_eq!(q.len(), 50);
        let mut r = q.clone();
        r[2] = 0x84;
        r[5] = 0;
        r[7] = 1; // 1 answer, 0 questions
        r.extend_from_slice(&[0, 0, 0, 0]); // ttl
        r.extend_from_slice(&[0, 37]); // rdlength (unchecked)
        r.push(2);
        let mut e1 = b"WORKGROUP      ".to_vec();
        e1.extend_from_slice(&[0x00, 0x84, 0x00]); // group name
        let mut e2 = b"WORKSTATION    ".to_vec();
        e2.extend_from_slice(&[0x00, 0x04, 0x00]);
        r.extend_from_slice(&e1);
        r.extend_from_slice(&e2);
        assert_eq!(parse_nbstat_response(&r).unwrap(), "WORKSTATION");
        assert!(parse_nbstat_response(&r[..40]).is_none());
    }

    #[test]
    fn hostnames() {
        let h = classify_hostname("ADC-1A2B3C.home.local").unwrap();
        assert_eq!(h.1, "security");
        assert_eq!(h.2, vec!["alarm.com"]);
        assert_eq!(classify_hostname("Deako-000001").unwrap().1, "switch");
        assert_eq!(classify_hostname("DESKTOP-ABC123").unwrap().1, "computer");
        assert_eq!(classify_hostname("Users-iPhone.home.local").unwrap().1, "phone");
        assert!(classify_hostname("xyz").is_none());
    }

    #[test]
    fn ssdp_headers() {
        let h = parse_ssdp_headers("HTTP/1.1 200 OK\r\nCache-Control: max-age=3600\r\nST: roku:ecp\r\nLOCATION: http://192.0.2.126:8060/\r\nUSN: uuid:roku:ecp:X\r\nSERVER: Roku/12.0 UPnP/1.0 Roku/12.0\r\n\r\n");
        assert_eq!(h["st"], "roku:ecp");
        assert_eq!(h["location"], "http://192.0.2.126:8060/");
        assert!(h["server"].starts_with("Roku"));
    }

    #[test]
    fn mdns_identity() {
        let ip: Ipv4Addr = "192.0.2.179".parse().unwrap();
        let md = MdnsInfo {
            hostname: Some("amazon-1a2b.local".into()),
            services: vec!["_amzn-wplay._tcp.local".into()],
            instances: vec!["Bedroom Fire TV".into()],
            txt: vec![],
        };
        let o = identify_with(ip, "90:39:5F:A7:E0:1A", false, None, None, None, None, None, Some(&md));
        assert_eq!(o.source, "mdns");
        assert_eq!(o.auto_label.as_deref(), Some("Bedroom Fire TV (Amazon Fire TV)"));
        assert_eq!(o.hostname.as_deref(), Some("amazon-1a2b.local"));
        assert!(o.capabilities.contains(&"mdns".to_string()));
        assert_eq!(o.services, vec!["_amzn-wplay._tcp.local"]);
        // Alarm.com OUI keeps its lock tag even when mDNS names it
        let o = identify_with(ip, "B8:3A:9D:A7:52:62", false, None, None, None, None, None, Some(&md));
        assert!(o.tags.contains(&"alarm.com".to_string()));
        // Deako service marks the device for the local API probe
        let dk = MdnsInfo { services: vec!["_deako._tcp.local".into()], ..Default::default() };
        let o = identify_with(ip, "B0:B2:1C:A7:83:28", false, None, None, None, None, None, Some(&dk));
        assert!(o.capabilities.contains(&"deako-mdns".to_string()));
        assert_eq!(o.device_type.as_deref(), Some("switch"));
        // Qolsys panel answering mDNS as an Android host stays a security panel (and locked)
        let q = MdnsInfo { hostname: Some("Android-3.local".into()), ..Default::default() };
        let o = identify_with(ip, "3C:31:78:A7:4A:11", false, None, None, None, None, None, Some(&q));
        assert_eq!(o.device_type.as_deref(), Some("security"));
        assert!(o.tags.contains(&"alarm.com".to_string()));
        // Amazon + Matter + Spotify Connect = Echo speaker; Frameo service = photo frame
        let am = MdnsInfo { services: vec!["_matter._tcp.local".into(), "_spotify-connect._tcp.local".into()], instances: vec!["SpotifyConnect".into()], ..Default::default() };
        let o = identify_with(ip, "90:39:5F:A7:E0:1A", false, None, None, None, None, None, Some(&am));
        assert!(o.auto_label.as_deref().unwrap().starts_with("Amazon Echo speaker"), "{:?}", o.auto_label);
        let fr = MdnsInfo { hostname: Some("Android.local".into()), services: vec!["_frameo._tcp.local".into()], ..Default::default() };
        let o = identify_with(ip, "00:C5:26:A7:8D:4C", false, None, None, None, None, None, Some(&fr));
        assert_eq!(o.device_type.as_deref(), Some("display"));
    }

    #[test]
    fn identity_priority() {
        let ip: Ipv4Addr = "192.0.2.110".parse().unwrap();
        // Alarm.com by OUI: identity from OUI, tagged for the lock
        let o = identify(ip, "B8:3A:9D:A7:52:62", false, None, None, None, None, None);
        assert_eq!(o.source, "oui");
        assert_eq!(o.tags, vec!["alarm.com"]);
        assert_eq!(o.device_type.as_deref(), Some("security"));
        // Hostname beats OUI
        let o = identify(ip, "B0:B2:1C:A7:83:28", false, Some("Deako-000001.home.local".into()), None, None, None, None);
        assert_eq!(o.source, "dns");
        assert_eq!(o.device_type.as_deref(), Some("switch"));
        // Roku ECP beats everything
        let rk = roku::RokuInfo { vendor_name: Some("Roku".into()), model_name: Some("Roku Streambar Pro".into()), ..Default::default() };
        let o = identify(ip, "BC:D7:D4:A7:67:67", false, Some("roku.home.local".into()), None, Some(&rk), None, None);
        assert_eq!(o.source, "roku-ecp");
        assert_eq!(o.capabilities, vec!["roku-ecp"]);
        // Govee
        let g = govee::GoveeDevice { ip: "192.0.2.153".into(), device_id: "x".into(), sku: "H615C".into(), ble_version_hard: None, wifi_version_soft: None };
        let o = identify("192.0.2.153".parse().unwrap(), "60:74:F4:A7:B0:BF", false, None, None, None, Some(&g), None);
        assert_eq!(o.auto_label.as_deref(), Some("Govee H615C light"));
        assert_eq!(o.capabilities, vec!["govee-lan"]);
        // randomized unknown
        let o = identify(ip, "4E:8D:B6:A7:52:6F", false, None, None, None, None, None);
        assert_eq!(o.source, "unknown");
        assert!(o.vendor.is_none());
        // ADC hostname on a non-Alarm OUI still gets tagged
        let o = identify(ip, "00:11:22:33:44:55", false, Some("ADC-XYZ.home.local".into()), None, None, None, None);
        assert!(o.tags.contains(&"alarm.com".to_string()));
    }
}
