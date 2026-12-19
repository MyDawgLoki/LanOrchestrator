//! Natural-language command planner for lanorch.
//! A local Ollama model (optional) or the built-in deterministic parser turns a plain-English request
//! into a structured plan. The plan is then run through the same policy gate as every other entry point:
//! read-only plans run only when asked (execute), mutating plans are dry-run previews unless confirm,
//! and plans that would change a read_only / Alarm.com / Qolsys device are refused with POLICY_DENIED.
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;
use serde_json::{json, Value};

use crate::drop::DropStore;
use crate::http;
use crate::ops;
use crate::policy::{self, Operation};
use crate::registry::{Device, Registry};
use crate::scanner::ScanOptions;
use crate::util;
use crate::watcher::{self, AlertLog};

pub const DEFAULT_OLLAMA_URL: &str = "http://127.0.0.1:11434";

pub const READ_TOOLS: &[&str] = &[
    "help", "list_devices", "get_device_status", "scan_network", "deako_probe", "drop_list_files", "drop_get_clipboard", "drop_read_file",
    "list_node_files", "read_node_file", "alerts_list",
];
pub const WRITE_TOOLS: &[&str] = &["control_device", "write_node_file", "drop_set_clipboard"];

pub fn is_mutating(tool: &str) -> bool {
    WRITE_TOOLS.contains(&tool)
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Plan {
    pub request: String,
    pub tool: String,
    /// Target devices by MAC.
    pub devices: Vec<String>,
    pub device_names: Vec<String>,
    pub args: Value,
    /// Computed locally from the tool, never taken from the model.
    pub mutating: bool,
    pub source: String,
    pub explanation: String,
}

#[derive(Debug, Clone)]
pub struct AskOptions {
    pub use_llm: bool,
    pub ollama_url: String,
    pub model: Option<String>,
    pub llm_timeout: Duration,
    pub execute: bool,
    pub confirm: bool,
}

impl Default for AskOptions {
    fn default() -> Self {
        AskOptions {
            use_llm: true,
            ollama_url: std::env::var("LANORCH_OLLAMA_URL").ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| DEFAULT_OLLAMA_URL.into()),
            model: std::env::var("LANORCH_OLLAMA_MODEL").ok().filter(|s| !s.trim().is_empty()),
            llm_timeout: Duration::from_secs(120),
            execute: false,
            confirm: false,
        }
    }
}

pub const EXAMPLES: &[&str] = &[
    "show devices", "show online devices", "check roku status", "check deako lights", "list drop files", "what's on the clipboard",
    "set clipboard to hello", "show alerts", "scan the network", "turn off kitchen light", "set kitchen light brightness to 40",
    "make kitchen light blue", "mute living room tv", "volume up on the streambar", "launch netflix on living room tv",
    "read notes.txt from WorkstationPC", "list files on WorkstationPC",
];

// ---------- device matching ----------

const STOP: &[&str] = &[
    "the", "a", "an", "my", "on", "off", "in", "of", "to", "at", "for", "please", "status", "check", "is", "it", "and", "show", "me", "what", "whats",
    "how", "get", "state", "info", "now", "can", "you", "up", "down", "turn", "set", "from", "all", "device", "devices", "lanorch", "doing",
    "ping", "are", "with", "power", "switch",
];

fn words_of(s: &str) -> Vec<String> {
    s.to_ascii_lowercase()
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == ':' || c == '-' || c == '\''))
        .map(|w| w.trim_matches(|c: char| c == '.' || c == '\'' || c == '-').replace('\'', ""))
        .filter(|w| !w.is_empty())
        .collect()
}

fn hay_words(d: &Device) -> Vec<String> {
    let mut h = String::new();
    for s in [Some(d.display_name()), d.label.clone(), d.auto_label.clone(), d.hostname.clone(), d.model.clone(), d.vendor.clone()].into_iter().flatten() {
        h.push(' ');
        h.push_str(&s.replace('.', " "));
    }
    words_of(&h)
}

fn type_bonus(word: &str, d: &Device) -> i32 {
    let t = d.device_type.as_deref().unwrap_or("");
    let table: &[(&[&str], &[(&str, i32)])] = &[
        (&["tv", "television"], &[("tv", 4), ("media", 1)]),
        (&["light", "lights", "lamp", "strip", "led", "leds"], &[("light", 3), ("switch", 1)]),
        (&["switches"], &[("switch", 3)]),
        (&["garage", "door"], &[("garage", 3)]),
        (&["purifier", "air"], &[("appliance", 3)]),
        (&["speaker", "echo", "alexa"], &[("smart-home", 2), ("speaker", 3)]),
        (&["soundbar", "streambar", "bar"], &[("media", 3)]),
        (&["phone"], &[("phone", 3)]),
        (&["pc", "computer", "laptop"], &[("computer", 3)]),
        (&["alarm", "security", "panel"], &[("security", 3)]),
        (&["frame"], &[("display", 3)]),
    ];
    for (ws, types) in table {
        if ws.contains(&word) {
            return types.iter().find(|(ty, _)| *ty == t).map(|(_, b)| *b).unwrap_or(0);
        }
    }
    0
}

/// Devices best matching a free-text phrase (all devices that share the top score).
pub fn match_devices<'a>(reg: &'a Registry, phrase: &str) -> Vec<&'a Device> {
    let p = phrase.trim();
    if p.is_empty() {
        return vec![];
    }
    // exact MAC / IP / label / hostname
    if let Ok(m) = reg.resolve(p) {
        return reg.devices.get(&m).into_iter().collect();
    }
    let ws = words_of(p);
    for w in &ws {
        if w.contains(':') || w.chars().filter(|c| *c == '.').count() == 3 {
            if let Ok(m) = reg.resolve(w) {
                return reg.devices.get(&m).into_iter().collect();
            }
        }
    }
    let ws: Vec<String> = ws.into_iter().filter(|w| !STOP.contains(&w.as_str())).collect();
    if ws.is_empty() {
        return vec![];
    }
    let mut best = 0;
    let mut out: Vec<&Device> = Vec::new();
    for d in reg.sorted() {
        let hay = hay_words(d);
        let mut score = 0;
        for w in &ws {
            if hay.iter().any(|h| h == w) {
                score += 3;
            } else if w.len() >= 4 && hay.iter().any(|h| h.starts_with(w.as_str())) {
                score += 1;
            }
            score += type_bonus(w, d);
        }
        if score > best {
            best = score;
            out = vec![d];
        } else if score == best && score > 0 {
            out.push(d);
        }
    }
    out
}

fn is_controllable(d: &Device) -> bool {
    d.has_cap("roku-ecp") || d.has_cap("govee-lan") || d.has_cap("deako-local")
}

// ---------- deterministic parser ----------

fn find_ci(hay: &str, needle: &str) -> Option<usize> {
    hay.to_ascii_lowercase().find(&needle.to_ascii_lowercase())
}

fn after_ci<'a>(hay: &'a str, needle: &str) -> Option<&'a str> {
    find_ci(hay, needle).map(|i| hay[i + needle.len()..].trim())
}

const ROKU_APPS: &[(&str, &str)] = &[
    ("netflix", "12"), ("youtube", "837"), ("hulu", "2285"), ("prime video", "13"), ("prime", "13"), ("amazon", "13"), ("disney", "291097"),
    ("spotify", "22297"), ("max", "61322"), ("hbo", "61322"), ("peacock", "593099"), ("paramount", "31440"), ("roku channel", "151908"),
    ("plex", "13535"), ("pluto", "74519"), ("tubi", "41468"), ("apple tv", "551012"), ("espn", "34376"),
];

const ROKU_KEYS: &[(&str, &str)] = &[
    ("home", "Home"), ("back", "Back"), ("select", "Select"), ("ok", "Select"), ("enter", "Select"), ("up", "Up"), ("down", "Down"),
    ("left", "Left"), ("right", "Right"), ("play", "Play"), ("pause", "Play"), ("rewind", "Rev"), ("fast forward", "Fwd"),
    ("forward", "Fwd"), ("info", "Info"), ("options", "Info"), ("search", "Search"), ("mute", "VolumeMute"), ("replay", "InstantReplay"),
];

const COLORS: &[(&str, &str)] = &[
    ("red", "#FF0000"), ("green", "#00FF00"), ("blue", "#0000FF"), ("white", "#FFFFFF"), ("purple", "#8000FF"), ("orange", "#FF8000"),
    ("yellow", "#FFD000"), ("pink", "#FF40A0"), ("cyan", "#00FFFF"), ("teal", "#008080"), ("magenta", "#FF00FF"),
];

fn strip_words(text: &str, remove: &[&str]) -> String {
    let mut t = format!(" {} ", text.to_ascii_lowercase());
    for r in remove {
        t = t.replace(&format!(" {r} "), " ");
    }
    t.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn first_number(t: &str) -> Option<u32> {
    t.split(|c: char| !c.is_ascii_digit()).find(|s| !s.is_empty()).and_then(|s| s.parse().ok())
}

fn norm(text: &str) -> String {
    let mut t = text.trim().to_ascii_lowercase();
    for p in ["hey lanorch", "lanorch", "please", "can you", "could you", "would you", "i want to", "i'd like to"] {
        t = t.replace(p, " ");
    }
    t = t.replace("what's", "what is").replace("whats", "what is").replace("tv's", "tv");
    t.trim_end_matches(['?', '!', '.']).split_whitespace().collect::<Vec<_>>().join(" ")
}

fn plan_of(request: &str, tool: &str, devs: &[&Device], args: Value, expl: String) -> Plan {
    Plan {
        request: request.to_string(),
        tool: tool.to_string(),
        devices: devs.iter().map(|d| d.mac.clone()).collect(),
        device_names: devs.iter().map(|d| d.display_name()).collect(),
        args,
        mutating: is_mutating(tool),
        source: "rules".into(),
        explanation: expl,
    }
}

fn need_devices<'a>(reg: &'a Registry, phrase: &str, what: &str) -> Result<Vec<&'a Device>, String> {
    let m = match_devices(reg, phrase);
    if m.is_empty() {
        return Err(format!("no device in the registry matches '{}' ({what}); try a label, IP or MAC from 'lanorch list'", phrase.trim()));
    }
    Ok(m)
}

/// Built-in parser: always available, no network.
pub fn parse_rules(text: &str, reg: &Registry) -> Result<Plan, String> {
    let raw = text.trim();
    let t = norm(raw);
    if t.is_empty() {
        return Err("empty request".into());
    }
    let w: Vec<&str> = t.split_whitespace().collect();
    let has = |x: &str| w.contains(&x);
    let starts = |x: &str| t.starts_with(x);

    if t == "help" || t.contains("what can you do") || t == "commands" {
        return Ok(plan_of(raw, "help", &[], json!({}), "list example requests".into()));
    }
    // alerts / changes
    if has("alert") || has("alerts") || t.contains("what changed") || t.contains("new devices") || has("events") {
        let limit = first_number(&t).unwrap_or(20).clamp(1, 500);
        return Ok(plan_of(raw, "alerts_list", &[], json!({"limit": limit}), "show the newest watcher alerts".into()));
    }
    // clipboard
    if t.contains("clipboard") {
        let setter = ["set clipboard to ", "set the clipboard to ", "set shared clipboard to ", "set the shared clipboard to "];
        for s in setter {
            if let Some(v) = after_ci(raw, s) {
                return Ok(plan_of(raw, "drop_set_clipboard", &[], json!({"text": v}), "set the shared PC/phone clipboard".into()));
            }
        }
        if starts("copy ") || starts("put ") {
            if let (Some(i), Some(j)) = (Some(raw.find(' ').unwrap_or(0) + 1), find_ci(raw, " to the clipboard").or_else(|| find_ci(raw, " to clipboard")).or_else(|| find_ci(raw, " on the clipboard")).or_else(|| find_ci(raw, " on clipboard"))) {
                if j > i {
                    return Ok(plan_of(raw, "drop_set_clipboard", &[], json!({"text": raw[i..j].trim().trim_matches('"')}), "set the shared PC/phone clipboard".into()));
                }
            }
        }
        return Ok(plan_of(raw, "drop_get_clipboard", &[], json!({}), "read the shared PC/phone clipboard".into()));
    }
    // drop box
    let mentions_drop = has("drop") || has("dropped") || has("dropbox") || t.contains("drop box");
    if mentions_drop {
        for verb in ["read ", "show ", "open ", "get ", "cat "] {
            if starts(verb) {
                let rest = &raw[verb.len()..];
                if let Some(j) = find_ci(rest, " from") {
                    let name = rest[..j].trim().trim_matches('"').trim_start_matches("dropped file ").trim_start_matches("file ");
                    if !name.is_empty() && name.contains('.') {
                        return Ok(plan_of(raw, "drop_read_file", &[], json!({"name": name}), "read a file from the drop box".into()));
                    }
                }
            }
        }
        return Ok(plan_of(raw, "drop_list_files", &[], json!({}), "list files in the drop box".into()));
    }
    // node files: "read <path> from|on <device>", "list files [in <path>] on <device>", "ls <path> on <device>"
    for verb in ["read ", "cat ", "open ", "show file ", "get file ", "get "] {
        if starts(verb) {
            let rest = &raw[verb.len()..];
            let sep = find_ci(rest, " from ").map(|i| (i, 6)).or_else(|| find_ci(rest, " on ").map(|i| (i, 4)));
            if let Some((i, n)) = sep {
                let path = rest[..i].trim().trim_matches('"');
                let dev = rest[i + n..].trim();
                if (path.contains('.') || path.contains('/') || path.contains('\\')) && !dev.is_empty() {
                    let d = need_devices(reg, dev, "node")?;
                    return Ok(plan_of(raw, "read_node_file", &d, json!({"path": path.replace('\\', "/")}), format!("read {path} from a paired node")));
                }
            }
        }
    }
    if starts("list files") || starts("ls ") || starts("show files") {
        if let Some(i) = find_ci(raw, " on ") {
            let dev = raw[i + 4..].trim();
            let head = &raw[..i];
            let path = after_ci(head, " in ").or_else(|| head.strip_prefix("ls ").map(|s| s.trim())).unwrap_or("").trim_matches('"').to_string();
            let d = need_devices(reg, dev, "node")?;
            return Ok(plan_of(raw, "list_node_files", &d, json!({"path": path.replace('\\', "/")}), "list files on a paired node".into()));
        }
    }
    if has("scan") || has("rescan") || t.contains("discover devices") {
        return Ok(plan_of(raw, "scan_network", &[], json!({}), "read-only LAN scan (Govee discovery off to avoid a firewall prompt)".into()));
    }
    // control verbs
    let control: Option<(String, Option<String>, Vec<&str>)> = (|| {
        let off = ["turn off", "switch off", "power off", "shut off", "shut down", "kill"];
        let on = ["turn on", "switch on", "power on"];
        for p in off {
            if t.contains(p) {
                return Some(("off".into(), None, p.split(' ').collect()));
            }
        }
        for p in on {
            if t.contains(p) {
                return Some(("on".into(), None, p.split(' ').collect()));
            }
        }
        if t.starts_with("turn ") && (t.ends_with(" off") || t.ends_with(" on")) {
            let a = if t.ends_with(" off") { "off" } else { "on" };
            return Some((a.into(), None, vec!["turn"]));
        }
        for v in ["disarm", "arm", "unlock", "lock", "open", "close"] {
            if has(v) && !t.contains(" on ") || (has(v) && w.first() == Some(&v)) {
                if v == "open" && ROKU_APPS.iter().any(|(n, _)| t.contains(n)) {
                    break;
                }
                return Some((v.into(), None, vec![v]));
            }
        }
        if has("unmute") || has("mute") {
            return Some(("keypress".into(), Some("VolumeMute".into()), vec!["mute", "unmute"]));
        }
        if t.contains("volume up") || t.contains("turn up") || has("louder") {
            return Some(("keypress".into(), Some("VolumeUp".into()), vec!["volume", "up", "turn", "louder"]));
        }
        if t.contains("volume down") || t.contains("turn down") || has("quieter") {
            return Some(("keypress".into(), Some("VolumeDown".into()), vec!["volume", "down", "turn", "quieter"]));
        }
        if let Some(rest) = t.strip_prefix("press ") {
            for (k, key) in ROKU_KEYS {
                if rest.starts_with(k) {
                    return Some(("keypress".into(), Some((*key).into()), vec!["press", k, "button", "key"]));
                }
            }
        }
        for v in ["launch", "open", "start", "play", "put on"] {
            if t.starts_with(v) {
                for (n, id) in ROKU_APPS {
                    if t.contains(n) {
                        let mut rm: Vec<&str> = v.split(' ').collect();
                        rm.extend(n.split(' '));
                        return Some(("launch".into(), Some((*id).into()), rm));
                    }
                }
            }
        }
        if has("pause") || has("resume") || t.starts_with("play ") || t == "play" {
            return Some(("keypress".into(), Some("Play".into()), vec!["pause", "resume", "play"]));
        }
        if has("brightness") || has("dim") || has("brighten") {
            if let Some(n) = first_number(&t) {
                return Some(("brightness".into(), Some(n.min(100).max(1).to_string()), vec!["brightness", "dim", "brighten", "percent"]));
            }
        }
        if has("warm") && (has("white") || has("light")) {
            return Some(("color_temp".into(), Some("2700".into()), vec!["warm", "white", "make", "color", "colour"]));
        }
        if has("cool") && has("white") {
            return Some(("color_temp".into(), Some("6500".into()), vec!["cool", "white", "make", "color", "colour"]));
        }
        if has("color") || has("colour") || t.starts_with("make ") {
            if let Some(hex) = w.iter().find(|x| x.starts_with('#') && x.len() == 7) {
                return Some(("color".into(), Some(hex.to_ascii_uppercase()), vec!["make", "color", "colour", hex]));
            }
            for (n, hex) in COLORS {
                if has(n) {
                    return Some(("color".into(), Some((*hex).into()), vec!["make", "color", "colour", n]));
                }
            }
        }
        None
    })();
    if let Some((action, value, verbs)) = control {
        let mut rm: Vec<&str> = verbs;
        rm.extend(["the", "my", "on", "off", "to", "set", "percent", "%", "volume"]);
        let mut phrase = strip_words(&t, &rm);
        if let Some(v) = &value {
            phrase = strip_words(&phrase, &[&v.to_ascii_lowercase()]);
        }
        let phrase: String = phrase.split_whitespace().filter(|x| x.parse::<u32>().is_err() && !x.ends_with('%')).collect::<Vec<_>>().join(" ");
        let mut d = need_devices(reg, &phrase, "control target")?;
        // ties: prefer devices that actually have a control adapter, unless any tie is a locked device
        if d.len() > 1 && !d.iter().any(|x| x.policy_locked || policy::is_alarm_locked(x)) {
            let c: Vec<&Device> = d.iter().copied().filter(|x| is_controllable(x)).collect();
            if !c.is_empty() {
                d = c;
            }
        }
        let mut args = json!({"action": action});
        if let Some(v) = value {
            args["value"] = json!(v);
        }
        let expl = format!("control: {} {}", args["action"].as_str().unwrap_or(""), args["value"].as_str().unwrap_or("")).trim().to_string();
        return Ok(plan_of(raw, "control_device", &d, args, expl));
    }
    // deako
    if has("deako") || ((has("lights") || has("switches")) && w.len() <= 4) {
        return Ok(plan_of(raw, "deako_probe", &[], json!({}), "read-only Deako DEVICE_LIST (switch names + on/off state)".into()));
    }
    // list devices
    let listy = has("devices") || t.contains("on the network") || t.contains("on my network") || t == "list" || t.contains("who is online");
    if listy {
        let online = has("online") || t.contains("on the network") || t.contains("on my network");
        return Ok(plan_of(raw, "list_devices", &[], json!({"online_only": online}), "list registry devices (no network traffic)".into()));
    }
    // status of a specific device
    let phrase = strip_words(&t, &["check", "status", "of", "is", "the", "what", "how", "show", "get", "ping", "on", "info", "state", "doing"]);
    let d = match_devices(reg, &phrase);
    if !d.is_empty() {
        return Ok(plan_of(raw, "get_device_status", &d, json!({}), "read-only live status".into()));
    }
    if has("lights") || has("light") {
        return Ok(plan_of(raw, "deako_probe", &[], json!({}), "read-only Deako DEVICE_LIST (switch names + on/off state)".into()));
    }
    Err(format!("could not understand '{raw}'. Try one of: {}", EXAMPLES.join(" | ")))
}

// ---------- Ollama ----------

fn ollama_base(url: &str) -> Result<(String, u16, String), String> {
    let u = url.trim().trim_end_matches('/');
    let u = u.strip_suffix("/api/generate").unwrap_or(u);
    let u = u.strip_suffix("/v1").unwrap_or(u);
    let (h, p, path) = http::parse_url(u)?;
    if !watcher::is_loopback_host(&h) {
        return Err(format!("Ollama URL must be on this computer (127.0.0.1/localhost), got '{h}'"));
    }
    Ok((h, p, path.trim_end_matches('/').to_string()))
}

/// GET /api/tags. Ok(model names) when Ollama answers.
pub fn ollama_models(url: &str, timeout: Duration) -> Result<Vec<String>, String> {
    let (h, p, base) = ollama_base(url)?;
    let r = http::request("GET", &h, p, &format!("{base}/api/tags"), &[], None, timeout)?;
    if r.status != 200 {
        return Err(format!("Ollama /api/tags returned HTTP {}", r.status));
    }
    let v: Value = serde_json::from_slice(&r.body).map_err(|e| format!("bad /api/tags JSON: {e}"))?;
    Ok(v["models"].as_array().into_iter().flatten().filter_map(|m| m["name"].as_str().map(String::from)).collect())
}

pub fn build_prompt(text: &str, reg: &Registry) -> String {
    let devs: Vec<Value> = reg
        .sorted()
        .iter()
        .map(|d| {
            json!({"mac": d.mac, "name": d.display_name(), "ip": d.ip, "type": d.device_type, "online": d.online,
                   "policy": d.access_policy.as_str(), "locked": d.policy_locked, "adapters": d.capabilities})
        })
        .collect();
    format!(
        "You convert a home-network request into ONE JSON action plan for the lanorch tool. Reply with JSON only, no prose.\n\
Schema: {{\"tool\": string, \"devices\": [mac, ...], \"args\": object, \"explanation\": string}}\n\
Tools (args):\n\
- list_devices {{\"online_only\": bool}}\n- get_device_status (devices) {{}}\n- scan_network {{}}\n- deako_probe {{}} (Deako light switch states)\n\
- drop_list_files {{}}\n- drop_get_clipboard {{}}\n- drop_read_file {{\"name\": str}}\n- drop_set_clipboard {{\"text\": str}}\n\
- list_node_files (one device) {{\"path\": str}}\n- read_node_file (one device) {{\"path\": str}}\n- alerts_list {{\"limit\": int}}\n\
- control_device (one device) {{\"action\": str, \"value\": str}}. Roku actions: keypress (value: Home, Back, Select, Up, Down, Left, Right, Play, \
VolumeUp, VolumeDown, VolumeMute, PowerOff), launch (value: app id, Netflix=12, YouTube=837), power_on, power_off. Govee actions: on, off, \
brightness (1-100), color (#RRGGBB), color_temp (2000-9000).\n\
- help {{}}\n\
Use device MACs exactly as listed. Pick the single best device for control. Never invent devices.\n\
Devices: {}\n\
Request: {}\n",
        serde_json::to_string(&devs).unwrap_or_default(),
        text
    )
}

fn extract_json(s: &str) -> Option<Value> {
    let mut s = s.to_string();
    while let (Some(a), Some(b)) = (s.find("<think>"), s.find("</think>")) {
        if b < a {
            break;
        }
        s.replace_range(a..b + 8, "");
    }
    let a = s.find('{')?;
    let b = s.rfind('}')?;
    serde_json::from_str(&s[a..=b]).ok()
}

/// Validate a model's plan against the registry. Mutating is recomputed locally.
pub fn plan_from_llm(v: &Value, reg: &Registry, request: &str, model: &str) -> Result<Plan, String> {
    let tool = v["tool"].as_str().ok_or("model reply has no tool")?.trim().to_string();
    if !READ_TOOLS.contains(&tool.as_str()) && !WRITE_TOOLS.contains(&tool.as_str()) {
        return Err(format!("model chose unsupported tool '{tool}'"));
    }
    let mut keys: Vec<String> = v["devices"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect();
    if let Some(d) = v["device"].as_str() {
        keys.push(d.to_string());
    }
    let mut devs: Vec<&Device> = Vec::new();
    for k in &keys {
        let m = reg.resolve(k).map_err(|_| format!("model chose unknown device '{k}'"))?;
        if let Some(d) = reg.devices.get(&m) {
            if !devs.iter().any(|x| x.mac == d.mac) {
                devs.push(d);
            }
        }
    }
    let src = v["args"].as_object().cloned().unwrap_or_default();
    let mut args = json!({});
    for k in ["action", "value", "path", "name", "text", "limit", "online_only", "content"] {
        if let Some(x) = src.get(k) {
            args[k] = match x {
                Value::Number(n) if k != "limit" => json!(n.to_string()),
                other => other.clone(),
            };
        }
    }
    let needs_dev = ["get_device_status", "control_device", "read_node_file", "list_node_files", "write_node_file"];
    if needs_dev.contains(&tool.as_str()) && devs.is_empty() {
        return Err(format!("model chose {tool} without a device"));
    }
    if tool == "control_device" && args["action"].as_str().is_none() {
        return Err("model chose control_device without an action".into());
    }
    let mut p = plan_of(request, &tool, &devs, args, v["explanation"].as_str().unwrap_or("").chars().take(300).collect());
    p.source = format!("ollama:{model}");
    Ok(p)
}

pub fn plan_llm(text: &str, reg: &Registry, o: &AskOptions) -> Result<Plan, String> {
    let (h, p, base) = ollama_base(&o.ollama_url)?;
    let model = match &o.model {
        Some(m) => m.clone(),
        None => ollama_models(&o.ollama_url, Duration::from_millis(1500))?
            .into_iter()
            .next()
            .ok_or("Ollama is running but has no models; pull one yourself (lanorch never downloads models) or pass --model")?,
    };
    let body = json!({"model": model, "prompt": build_prompt(text, reg), "stream": false, "format": "json", "options": {"temperature": 0}});
    let bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
    let r = http::request("POST", &h, p, &format!("{base}/api/generate"), &[("Content-Type", "application/json".into())], Some(&bytes), o.llm_timeout)?;
    if r.status != 200 {
        return Err(format!("Ollama /api/generate returned HTTP {}: {}", r.status, util::trunc(&String::from_utf8_lossy(&r.body), 200)));
    }
    let v: Value = serde_json::from_slice(&r.body).map_err(|e| format!("bad Ollama reply: {e}"))?;
    let txt = v["response"].as_str().ok_or("Ollama reply has no response field")?;
    let plan = extract_json(txt).ok_or_else(|| format!("model did not return JSON: {}", util::trunc(txt, 160)))?;
    plan_from_llm(&plan, reg, text, &model)
}

/// Plan with the local LLM when enabled, falling back to the built-in parser.
pub fn plan(text: &str, reg: &Registry, o: &AskOptions) -> Result<(Plan, Vec<String>), String> {
    let mut notes = Vec::new();
    if o.use_llm {
        match plan_llm(text, reg, o) {
            Ok(p) => return Ok((p, notes)),
            Err(e) => notes.push(format!("local LLM not used ({e}); used the built-in parser")),
        }
    }
    parse_rules(text, reg).map(|p| (p, notes))
}

// ---------- execution with the safety gate ----------

fn data_dir_of(reg_path: &Path) -> PathBuf {
    reg_path.parent().unwrap_or(Path::new(".")).to_path_buf()
}

/// Hard gate for mutating plans: runs before anything else, ignores confirm.
pub fn gate(reg: &Registry, plan: &Plan) -> Result<(), String> {
    if !plan.mutating {
        return Ok(());
    }
    let op = match plan.tool.as_str() {
        "control_device" => Some(Operation::Control),
        "write_node_file" => Some(Operation::CodeWrite),
        _ => None,
    };
    for m in &plan.devices {
        let d = reg.get(m)?;
        if d.policy_locked || policy::is_alarm_locked(d) {
            return Err(format!(
                "POLICY_DENIED: {} ({}) is an Alarm.com/Qolsys security device, hard-locked read_only; lanorch never changes it (confirm does not override this)",
                d.display_name(),
                d.mac
            ));
        }
        if let Some(op) = op {
            policy::check(d, op)?;
        }
    }
    if op.is_some() && plan.devices.len() != 1 {
        return Err(format!("ambiguous target: '{}' matches {}; name one device (label, IP or MAC)", plan.request, plan.device_names.join(", ")));
    }
    Ok(())
}

pub fn run_plan(reg_path: &Path, plan: &Plan, execute: bool, confirm: bool) -> Result<Value, String> {
    let mut reg = Registry::load(reg_path)?;
    gate(&reg, plan)?;
    let mut out = json!({"plan": plan});
    if !plan.mutating && !execute {
        out["executed"] = json!(false);
        out["hint"] = json!("read-only plan; re-run with --execute (HTTP/MCP: execute=true) to run it");
        return Ok(out);
    }
    let dry = plan.mutating && !confirm;
    let a = |k: &str| plan.args.get(k).and_then(|v| match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    });
    let dev0 = plan.devices.first().cloned().unwrap_or_default();
    let store = || DropStore::new(&data_dir_of(reg_path));
    let res: Value = match plan.tool.as_str() {
        "help" => json!({"examples": EXAMPLES}),
        "list_devices" => {
            let online = plan.args["online_only"].as_bool().unwrap_or(false);
            let rows: Vec<Value> = reg
                .sorted()
                .iter()
                .filter(|d| !online || d.online)
                .map(|d| json!({"mac": d.mac, "ip": d.ip, "name": d.display_name(), "type": d.device_type, "policy": d.access_policy.as_str(), "locked": d.policy_locked, "online": d.online}))
                .collect();
            json!({"count": rows.len(), "devices": rows})
        }
        "get_device_status" => {
            let v: Vec<Value> = plan.devices.iter().map(|m| ops::device_status(&reg, m).unwrap_or_else(|e| json!({"mac": m, "error": e}))).collect();
            json!({"statuses": v})
        }
        "scan_network" => {
            let mut o = ScanOptions::default();
            o.govee = false;
            ops::scan_and_merge(&mut reg, &o)?
        }
        "deako_probe" => {
            let v = ops::deako_probe(&mut reg, &plan.devices)?;
            reg.save()?;
            v
        }
        "drop_list_files" => store().list(),
        "drop_get_clipboard" => store().get_clipboard(),
        "drop_read_file" => {
            let b = store().read_file(&a("name").ok_or("plan has no file name")?)?;
            match String::from_utf8(b.clone()) {
                Ok(t) => json!({"size": b.len(), "content": t}),
                Err(_) => json!({"size": b.len(), "content_b64": util::b64_encode(&b)}),
            }
        }
        "list_node_files" => ops::node_list(&reg, &dev0, &a("path").unwrap_or_default())?,
        "read_node_file" => {
            let b = ops::node_read(&reg, &dev0, &a("path").ok_or("plan has no path")?)?;
            match String::from_utf8(b.clone()) {
                Ok(t) => json!({"size": b.len(), "content": t}),
                Err(_) => json!({"size": b.len(), "content_b64": util::b64_encode(&b)}),
            }
        }
        "alerts_list" => {
            let log = AlertLog::load(&data_dir_of(reg_path))?;
            let n = plan.args["limit"].as_u64().unwrap_or(20).clamp(1, 500) as usize;
            json!({"events": log.query(n, None, None), "total": log.events.len()})
        }
        "control_device" => match ops::control(&reg, &dev0, &a("action").ok_or("plan has no action")?, a("value").as_deref(), confirm) {
            Ok(v) => v,
            Err(e) if !confirm && e.contains("has no control adapter") => json!({
                "dry_run": true,
                "device": plan.device_names.first(),
                "mac": dev0,
                "action": plan.args["action"],
                "value": plan.args.get("value"),
                "note": format!("{e}. Nothing was sent. For a Govee light, run one scan with Govee discovery (plain 'lanorch scan'; Windows may show a one-time firewall prompt) so lanorch learns its LAN adapter."),
            }),
            Err(e) => return Err(e),
        },
        "write_node_file" => {
            let content = a("content").ok_or("plan has no content")?;
            ops::node_write(&reg, &dev0, &a("path").ok_or("plan has no path")?, content.as_bytes(), confirm)?
        }
        "drop_set_clipboard" => {
            let text = a("text").ok_or("plan has no text")?;
            if dry {
                json!({"dry_run": true, "would_set_chars": text.chars().count(), "hint": "nothing changed; re-run with --confirm (confirm=true) to set it"})
            } else {
                store().set_clipboard(&text, "ask")?
            }
        }
        other => return Err(format!("unsupported tool '{other}'")),
    };
    let really_dry = dry || res["dry_run"].as_bool().unwrap_or(false);
    out["executed"] = json!(!really_dry);
    out["dry_run"] = json!(really_dry);
    out["result"] = res;
    Ok(out)
}

/// Plan + gate + run. Policy refusals are returned as Err("POLICY_DENIED: ...").
pub fn ask(reg_path: &Path, text: &str, o: &AskOptions) -> Result<Value, String> {
    let reg = Registry::load(reg_path)?;
    let (p, notes) = plan(text, &reg, o)?;
    drop(reg);
    let mut v = run_plan(reg_path, &p, o.execute, o.confirm)?;
    if !notes.is_empty() {
        v["notes"] = json!(notes);
    }
    Ok(v)
}

// ---------- optional local Whisper ----------

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub enum WhisperKind {
    /// whisper.cpp (whisper-cli / main): needs a ggml model file.
    Cpp,
    /// openai-whisper Python CLI (whisper.exe in a Scripts folder): needs a cached .pt model.
    OpenAi,
}

pub const WHISPER_HELP: &str = "No local Whisper CLI found. Put whisper.cpp's whisper-cli.exe plus a ggml model (for example ggml-base.en.bin) in C:\\Tools\\Whisper\\ (or anywhere on PATH), or pass --whisper-bin <path> [--whisper-model <file>]. lanorch never downloads Whisper or models.";

fn exe_names() -> &'static [&'static str] {
    if cfg!(windows) {
        &["whisper-cli.exe", "whisper.exe"]
    } else {
        &["whisper-cli", "whisper"]
    }
}

pub fn whisper_kind(p: &Path) -> WhisperKind {
    let n = p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let in_scripts = p.parent().and_then(|d| d.file_name()).map(|d| { let d = d.to_string_lossy().to_ascii_lowercase(); d == "scripts" || d == "bin" && p.to_string_lossy().contains("venv") }).unwrap_or(false);
    if n.starts_with("whisper-cli") || n.starts_with("main") || !in_scripts {
        WhisperKind::Cpp
    } else {
        WhisperKind::OpenAi
    }
}

fn walk_find(dir: &Path, names: &[&str], depth: u32, out: &mut Vec<PathBuf>) {
    if depth == 0 || out.len() >= 4 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut subdirs = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        let n = e.file_name().to_string_lossy().to_ascii_lowercase();
        if p.is_dir() {
            if !matches!(n.as_str(), "node_modules" | ".git" | "target" | "windowsapps") {
                subdirs.push(p);
            }
        } else if names.contains(&n.as_str()) {
            out.push(p);
        }
    }
    for s in subdirs {
        walk_find(&s, names, depth - 1, out);
    }
}

/// Locate a local Whisper CLI: explicit path, PATH, then C:\Tools (3 levels).
pub fn find_whisper(explicit: Option<&str>) -> Option<(PathBuf, WhisperKind)> {
    if let Some(e) = explicit {
        let p = PathBuf::from(e);
        return p.is_file().then(|| { let k = whisper_kind(&p); (p, k) });
    }
    if let Some(path) = std::env::var_os("PATH") {
        for d in std::env::split_paths(&path) {
            for n in exe_names() {
                let p = d.join(n);
                if p.is_file() {
                    let k = whisper_kind(&p);
                    return Some((p, k));
                }
            }
        }
    }
    let mut found = Vec::new();
    for root in ["C:\\Tools"] {
        if cfg!(windows) {
            walk_find(Path::new(root), exe_names(), 3, &mut found);
        }
    }
    found.sort_by_key(|p| (whisper_kind(p) != WhisperKind::Cpp, p.to_string_lossy().len()));
    found.into_iter().next().map(|p| { let k = whisper_kind(&p); (p, k) })
}

pub fn find_ggml_model(bin: &Path, explicit: Option<&str>) -> Option<PathBuf> {
    if let Some(e) = explicit {
        let p = PathBuf::from(e);
        return p.is_file().then_some(p);
    }
    let dir = bin.parent()?;
    for d in [dir.to_path_buf(), dir.join("models"), dir.parent().map(|p| p.join("models")).unwrap_or_default()] {
        if let Ok(rd) = std::fs::read_dir(&d) {
            let mut v: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| {
                let n = p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
                n.starts_with("ggml-") && n.ends_with(".bin")
            }).collect();
            v.sort();
            if let Some(p) = v.into_iter().next() {
                return Some(p);
            }
        }
    }
    None
}

/// Transcribe a local audio file with a local Whisper CLI (no downloads).
pub fn transcribe(audio: &str, whisper_bin: Option<&str>, whisper_model: Option<&str>) -> Result<String, String> {
    if !Path::new(audio).is_file() {
        return Err(format!("audio file not found: {audio}"));
    }
    let (bin, kind) = find_whisper(whisper_bin).ok_or_else(|| WHISPER_HELP.to_string())?;
    let out = match kind {
        WhisperKind::Cpp => {
            let model = find_ggml_model(&bin, whisper_model).ok_or_else(|| {
                format!("whisper.cpp found at {} but no ggml model next to it; place ggml-base.en.bin beside it (or in a models folder) or pass --whisper-model <file>. lanorch never downloads models.", bin.display())
            })?;
            util::hidden_command(&bin.to_string_lossy())
                .args(["-m", &model.to_string_lossy(), "-f", audio, "-nt", "-np"])
                .output()
                .map_err(|e| format!("cannot run {}: {e}", bin.display()))?
        }
        WhisperKind::OpenAi => {
            let name = whisper_model.unwrap_or("base");
            let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(PathBuf::from).unwrap_or_default();
            let cached = home.join(".cache").join("whisper").join(format!("{name}.pt"));
            if !cached.is_file() {
                return Err(format!("openai-whisper found at {} but model '{name}' is not cached at {}; lanorch will not let it download models. Use whisper.cpp or pass --whisper-model with a cached model name.", bin.display(), cached.display()));
            }
            let tmp = std::env::temp_dir().join(format!("lanorch-whisper-{}", std::process::id()));
            std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
            let o = util::hidden_command(&bin.to_string_lossy())
                .args([audio, "--model", name, "--output_format", "txt", "--output_dir", &tmp.to_string_lossy(), "--fp16", "False", "--verbose", "False"])
                .output()
                .map_err(|e| format!("cannot run {}: {e}", bin.display()))?;
            let stem = Path::new(audio).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            let txt = std::fs::read_to_string(tmp.join(format!("{stem}.txt"))).unwrap_or_default();
            std::fs::remove_dir_all(&tmp).ok();
            if txt.trim().is_empty() {
                return Err(format!("whisper produced no text: {}", util::trunc(&String::from_utf8_lossy(&o.stderr), 300)));
            }
            return Ok(txt.split_whitespace().collect::<Vec<_>>().join(" "));
        }
    };
    if !out.status.success() {
        return Err(format!("whisper failed: {}", util::trunc(&String::from_utf8_lossy(&out.stderr), 300)));
    }
    let t = String::from_utf8_lossy(&out.stdout).split_whitespace().collect::<Vec<_>>().join(" ");
    if t.is_empty() {
        return Err("whisper returned no text".into());
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::AccessPolicy;
    use crate::registry::obs;
    use std::io::{Read, Write};

    fn test_reg(dir: &Path) -> PathBuf {
        let p = dir.join("devices.json");
        let mut r = Registry::new(&p);
        let mut roku = obs("BC:D7:D4:A7:67:67", "192.0.2.126");
        roku.capabilities.push("roku-ecp".into());
        roku.device_type = Some("media".into());
        let mut tv = obs("88:B8:63:A7:0D:6F", "192.0.2.213");
        tv.capabilities.push("roku-ecp".into());
        tv.device_type = Some("tv".into());
        let mut gov = obs("60:74:F4:A7:B0:BF", "192.0.2.153");
        gov.capabilities.push("govee-lan".into());
        let mut dk = obs("B0:B2:1C:A7:83:28", "192.0.2.122");
        dk.device_type = Some("switch".into());
        dk.capabilities.push("deako-local".into());
        let mut pc = obs("04:7C:16:A7:60:CA", "192.0.2.107");
        pc.device_type = Some("computer".into());
        let mut alarm = obs("B8:3A:9D:A7:52:62", "192.0.2.110");
        alarm.capabilities.push("roku-ecp".into());
        let mut q = obs("3C:31:78:A7:4A:11", "192.0.2.184");
        q.auto_label = Some("Qolsys security panel (Alarm.com)".into());
        q.device_type = Some("security".into());
        let mut lev = obs("80:B5:4E:A7:6D:74", "192.0.2.218");
        lev.device_type = Some("appliance".into());
        r.merge(vec![roku, tv, gov, dk, pc, alarm, q, obs("B8:3A:9D:A7:55:24", "192.0.2.120"), lev], 1);
        r.save().unwrap();
        p
    }

    fn rules(t: &str, reg: &Registry) -> Plan {
        parse_rules(t, reg).unwrap_or_else(|e| panic!("{t}: {e}"))
    }

    #[test]
    fn parser_examples() {
        let dir = util::temp_dir("planner");
        let reg = Registry::load(&test_reg(&dir)).unwrap();
        assert_eq!(rules("show devices", &reg).tool, "list_devices");
        assert_eq!(rules("show online devices", &reg).args["online_only"], true);
        let p = rules("check roku status", &reg);
        assert_eq!((p.tool.as_str(), p.devices.len()), ("get_device_status", 2));
        assert_eq!(rules("check deako lights", &reg).tool, "deako_probe");
        assert_eq!(rules("list drop files", &reg).tool, "drop_list_files");
        assert_eq!(rules("what's on the clipboard?", &reg).tool, "drop_get_clipboard");
        let p = rules("Set clipboard to Hello World", &reg);
        assert_eq!((p.tool.as_str(), p.args["text"].as_str().unwrap(), p.mutating), ("drop_set_clipboard", "Hello World", true));
        let p = rules("turn off kitchen light", &reg);
        assert_eq!((p.tool.as_str(), p.devices[0].as_str(), p.args["action"].as_str().unwrap()), ("control_device", "60:74:F4:A7:B0:BF", "off"));
        assert!(p.mutating);
        let p = rules("mute living room tv", &reg);
        assert_eq!((p.devices[0].as_str(), p.args["value"].as_str().unwrap()), ("88:B8:63:A7:0D:6F", "VolumeMute"));
        let p = rules("launch netflix on living room tv", &reg);
        assert_eq!((p.args["action"].as_str().unwrap(), p.args["value"].as_str().unwrap(), p.devices[0].as_str()), ("launch", "12", "88:B8:63:A7:0D:6F"));
        let p = rules("set kitchen light brightness to 40%", &reg);
        assert_eq!((p.args["action"].as_str().unwrap(), p.args["value"].as_str().unwrap()), ("brightness", "40"));
        let p = rules("make kitchen light blue", &reg);
        assert_eq!(p.args["value"], "#0000FF");
        let p = rules("volume up on the streambar", &reg);
        assert_eq!((p.devices[0].as_str(), p.args["value"].as_str().unwrap()), ("BC:D7:D4:A7:67:67", "VolumeUp"));
        let p = rules("read notes.txt from WorkstationPC", &reg);
        assert_eq!((p.tool.as_str(), p.devices[0].as_str(), p.args["path"].as_str().unwrap()), ("read_node_file", "04:7C:16:A7:60:CA", "notes.txt"));
        assert_eq!(rules("list files in src on WorkstationPC", &reg).args["path"], "src");
        assert_eq!(rules("show alerts", &reg).tool, "alerts_list");
        assert_eq!(rules("scan the network", &reg).tool, "scan_network");
        let p = rules("disarm the alarm", &reg);
        assert_eq!(p.tool, "control_device");
        assert!(!p.devices.is_empty() && p.devices.iter().all(|m| reg.devices[m].policy_locked));
        assert!(parse_rules("bake me a cake", &reg).is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn safety_gate() {
        let dir = util::temp_dir("planner-gate");
        let rp = test_reg(&dir);
        let reg = Registry::load(&rp).unwrap();
        // mutating plan without confirm: preview only (Govee message built, nothing sent)
        let v = run_plan(&rp, &rules("turn off kitchen light", &reg), false, false).unwrap();
        assert_eq!((v["dry_run"].as_bool(), v["executed"].as_bool()), (Some(true), Some(false)));
        assert_eq!(v["result"]["adapter"], "govee-lan");
        // Deako stays preview-only even with confirm
        let v = run_plan(&rp, &rules("turn off Deako switch 1", &reg), true, true).unwrap();
        assert_eq!(v["dry_run"], true);
        // Alarm.com / Qolsys: refused with or without confirm, by rules or forced plans
        for text in ["disarm the alarm", "turn off 192.0.2.110", "turn off the qolsys panel", "power off B8:3A:9D:A7:55:24"] {
            let p = rules(text, &reg);
            for confirm in [false, true] {
                let e = run_plan(&rp, &p, true, confirm).unwrap_err();
                assert!(e.starts_with("POLICY_DENIED"), "{text}: {e}");
            }
        }
        // read_only computer: control and node reads refused
        let mut p = rules("turn off kitchen light", &reg);
        p.devices = vec!["04:7C:16:A7:60:CA".into()];
        assert!(run_plan(&rp, &p, true, true).unwrap_err().starts_with("POLICY_DENIED"));
        assert!(run_plan(&rp, &rules("read notes.txt from WorkstationPC", &reg), true, false).unwrap_err().starts_with("POLICY_DENIED"));
        // read-only plan: not executed unless asked
        let v = run_plan(&rp, &rules("list drop files", &reg), false, false).unwrap();
        assert_eq!(v["executed"], false);
        let v = run_plan(&rp, &rules("show devices", &reg), true, false).unwrap();
        assert_eq!(v["result"]["count"], 9);
        // a control target without a known adapter still gets a preview (and an error once confirmed)
        let p = rules("turn off the levoit purifier", &reg);
        assert_eq!(p.devices, vec!["80:B5:4E:A7:6D:74".to_string()]);
        let v = run_plan(&rp, &p, false, false).unwrap();
        assert_eq!(v["dry_run"], true);
        assert!(v["result"]["note"].as_str().unwrap().contains("Nothing was sent"));
        assert!(run_plan(&rp, &p, false, true).is_err());
        // reading an alarm device's status is allowed (read-only)
        assert!(gate(&reg, &rules("check 192.0.2.110", &reg)).is_ok());
        // clipboard set is a preview without confirm
        let v = run_plan(&rp, &rules("set clipboard to secret", &reg), false, false).unwrap();
        assert_eq!(v["dry_run"], true);
        assert_eq!(DropStore::new(&dir).get_clipboard()["text"], "");
        let v = run_plan(&rp, &rules("set clipboard to secret", &reg), false, true).unwrap();
        assert_eq!(v["executed"], true);
        // explicitly enabling control on the TV allows a preview; ambiguous controls are refused
        let mut reg2 = Registry::load(&rp).unwrap();
        reg2.set_policy("192.0.2.213", AccessPolicy::Control).unwrap();
        let mut amb = rules("turn off kitchen light", &reg2);
        amb.devices = vec!["60:74:F4:A7:B0:BF".into(), "88:B8:63:A7:0D:6F".into()];
        amb.device_names = vec!["a".into(), "b".into()];
        assert!(gate(&reg2, &amb).unwrap_err().starts_with("ambiguous"));
        std::fs::remove_dir_all(dir).ok();
    }

    fn mock_ollama(reply: &'static str) -> (String, std::thread::JoinHandle<String>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 65536];
            loop {
                let n = s.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(i) = http::find(&buf, b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                    let cl = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse::<usize>().ok()).unwrap_or(0);
                    if buf.len() >= i + 4 + cl {
                        break;
                    }
                }
            }
            let body = serde_json::to_string(&json!({"model": "m", "response": reply, "done": true})).unwrap();
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
            String::from_utf8_lossy(&buf).into_owned()
        });
        (url, h)
    }

    #[test]
    fn llm_plans_are_validated_and_gated() {
        let dir = util::temp_dir("planner-llm");
        let rp = test_reg(&dir);
        let reg = Registry::load(&rp).unwrap();
        // the model claims a harmless plan against the alarm panel: mutating is recomputed, the gate refuses
        let (url, h) = mock_ollama("<think>hmm</think>{\"tool\":\"control_device\",\"devices\":[\"192.0.2.110\"],\"args\":{\"action\":\"off\"},\"mutating\":false}");
        let o = AskOptions { use_llm: true, ollama_url: url, model: Some("test-model".into()), llm_timeout: Duration::from_secs(5), execute: true, confirm: true };
        let (p, notes) = plan("switch off the alarm", &reg, &o).unwrap();
        let req = h.join().unwrap();
        assert!(req.starts_with("POST /api/generate"));
        assert!(req.contains("\"format\":\"json\""));
        assert!(notes.is_empty());
        assert_eq!((p.source.as_str(), p.mutating), ("ollama:test-model", true));
        assert!(run_plan(&rp, &p, true, true).unwrap_err().starts_with("POLICY_DENIED"));
        // unsupported tool from the model: fall back to the rule parser
        let (url, h) = mock_ollama("{\"tool\":\"set_access_policy\",\"devices\":[\"192.0.2.110\"],\"args\":{\"policy\":\"control\"}}");
        let o2 = AskOptions { ollama_url: url, ..o.clone() };
        let (p, notes) = plan("show devices", &reg, &o2).unwrap();
        h.join().unwrap();
        assert_eq!((p.tool.as_str(), p.source.as_str()), ("list_devices", "rules"));
        assert!(notes[0].contains("unsupported tool"));
        // unknown device from the model is rejected
        assert!(plan_from_llm(&json!({"tool":"get_device_status","devices":["00:00:00:00:00:01"]}), &reg, "x", "m").is_err());
        // Ollama not running / not local: rules fallback
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let o3 = AskOptions { ollama_url: format!("http://127.0.0.1:{port}"), ..o.clone() };
        let (p, notes) = plan("list drop files", &reg, &o3).unwrap();
        assert_eq!(p.source, "rules");
        assert_eq!(notes.len(), 1);
        let o4 = AskOptions { ollama_url: "http://192.0.2.50:11434".into(), ..o.clone() };
        assert!(plan("list drop files", &reg, &o4).unwrap().1[0].contains("this computer"));
        // the prompt carries policies so the model can see locks
        assert!(build_prompt("x", &reg).contains("\"locked\":true"));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn whisper_detection() {
        let dir = util::temp_dir("whisper");
        assert!(find_whisper(Some(&dir.join("nope.exe").to_string_lossy())).is_none());
        let e = transcribe(&dir.join("missing.wav").to_string_lossy(), None, None).unwrap_err();
        assert!(e.contains("audio file not found"));
        std::fs::write(dir.join("a.wav"), b"RIFF").unwrap();
        let fake = dir.join(if cfg!(windows) { "whisper-cli.exe" } else { "whisper-cli" });
        std::fs::write(&fake, b"x").unwrap();
        let e = transcribe(&dir.join("a.wav").to_string_lossy(), Some(&fake.to_string_lossy()), None).unwrap_err();
        assert!(e.contains("no ggml model"), "{e}");
        assert_eq!(whisper_kind(Path::new("C:/venv/Scripts/whisper.exe")), WhisperKind::OpenAi);
        assert_eq!(whisper_kind(Path::new("C:/Tools/Whisper/whisper-cli.exe")), WhisperKind::Cpp);
        std::fs::write(dir.join("ggml-base.en.bin"), b"x").unwrap();
        assert!(find_ggml_model(&fake, None).is_some());
        assert!(WHISPER_HELP.contains("C:\\Tools"));
        std::fs::remove_dir_all(dir).ok();
    }
}
