//! lanorch - cross-device LAN orchestrator (Milestone 3).
mod adapters;
mod doctor;
mod drop;
mod http;
mod mac;
mod mdns;
mod mcp;
mod ops;
mod oui;
mod policy;
mod registry;
mod planner;
mod scanner;
mod server;
mod util;
mod watcher;

use std::collections::HashMap;
use std::process::ExitCode;

use crate::adapters::ssh::SshTarget;
use crate::drop::DropStore;
use crate::policy::AccessPolicy;
use crate::registry::{Device, Registry};
use crate::scanner::ScanOptions;

const HELP: &str = "lanorch - cross-device LAN orchestrator (Milestone 3)

USAGE:
  lanorch scan [--json] [--subnet CIDR] [--timeout MS] [--no-ping] [--no-govee] [--no-ssdp] [--no-roku]
               [--no-mdns] [--no-deako]
      Read-only scan: ping sweep + ARP table, reverse DNS, NetBIOS, SSDP/UPnP, mDNS/DNS-SD, Roku ECP,
      Govee LAN, Deako local API (DEVICE_LIST only). Devices are stored by MAC address in devices.json.
  lanorch mdns [--json] [--timeout MS]       Read-only mDNS/DNS-SD browse + per-host queries (no 5353 listener)
  lanorch deako probe [device...] [--json]   Read-only Deako DEVICE_LIST on TCP 23 (never sends CONTROL)
  lanorch list [--json] [--online]           Show the registry (no network traffic)
  lanorch show <device>                      Show one device as JSON
  lanorch label <device> \"<Label>\"           Set a label (\"\" clears it)
  lanorch notes <device> \"<text>\"            Set notes
  lanorch policy <device> <read_only|control|code_rw>
                                             Alarm.com/security devices are locked to read_only
  lanorch status <device>                    Read-only live status (Roku, Govee, node, ping)
  lanorch control <device> <action> [value] [--confirm]
      Roku: keypress <Key> | launch <appId> | power_on | power_off | power
      Govee: on | off | brightness <1-100> | color <#RRGGBB> | color_temp <2000-9000>
      Deako: on | off  (preview only - lanorch never sends Deako commands)
      Dry run unless --confirm. Requires access_policy control.
  lanorch node pair <device> --url http://<ip>:7879 --token-file <file>
  lanorch node pair <device> --ssh-user <user> --root <remote-dir> [--ssh-host H] [--ssh-port 22]
                    [--identity <key-file>] [--accept-new-host-key]
      SSH/SFTP transport (system OpenSSH, key auth only, BatchMode). Computers you own only.
  lanorch node unpair <device>
  lanorch node ls <device> [path]
  lanorch node read <device> <path> [--out <local-file>]
  lanorch node write <device> <path> --from <local-file> [--confirm]
      File/code access on a paired lanorch node; requires access_policy code_rw.
  lanorch agent --root <dir> --token-file <file> [--bind 0.0.0.0:7879] [--read-only]
      Run on a computer you own to share <dir> with paired controllers.
  lanorch gen-token <file>                   Write a random 256-bit token to <file>
  lanorch drop init                          Create the drop folder + token (never overwrites the token)
  lanorch drop token                         Print the drop token (for iOS Shortcuts; keep it private)
  lanorch drop clip [text] [--from-clipboard] [--to-clipboard]
      No text: print the shared clipboard (--to-clipboard also copies it to the Windows clipboard).
      With text or --from-clipboard: set the shared clipboard.
  lanorch drop ls | get <name> [--out F] | put <local-file> [--name N] | rm <name>
  lanorch drop send <name> <device> <remote-path> [--confirm]
      Copy a dropped file to a paired code_rw node (dry run unless --confirm).
  lanorch serve [--port 7878] [--bind 127.0.0.1]
      HTTP API. Default loopback only. --bind 0.0.0.0 lets phones reach /health and the
      token-protected /api/drop/* endpoints (the device API stays loopback-only); Windows Firewall
      will ask once whether to allow lanorch.exe.
  lanorch mcp                                MCP server over stdio

  lanorch ask \"<request>\" [--execute] [--confirm] [--no-llm] [--model M] [--ollama-url URL] [--llm-timeout SECS]
              [--audio file.wav [--whisper-bin PATH] [--whisper-model FILE]] [--json]
      Plain English -> plan (local Ollama at 127.0.0.1:11434 if running, else the built-in parser).
      Read-only plans run with --execute. Control/write plans are DRY-RUN previews unless --confirm.
      Read-only / Alarm.com / Qolsys targets are refused (POLICY_DENIED) even with --confirm.
      Model: --model, LANORCH_OLLAMA_MODEL, else the first installed model. lanorch never pulls models.
  lanorch watch [--once] [--interval SECS] [--count N] [--no-govee] [--webhook http://127.0.0.1:PORT/path]
                [--allow-remote-webhook] [--json]
      Read-only: scan, diff against the previous registry, append events to alerts.json (last 500).
  lanorch alerts [--limit N] [--since 2h|7d|ISO] [--kind K] [--clear] [--json]
  lanorch doctor [--json] [--no-system]       Environment report (Ollama, Whisper, OpenSSH, OpenSky, DeskDive, firewall)
  lanorch mcp-config [--client claude|cursor|opencode|deskdive|opensky]   Ready-to-paste MCP wiring

  <device> = MAC address (preferred), IP, label or hostname.
  Global: --data-dir <dir> (default: folder of lanorch.exe, or LANORCH_DATA_DIR)
";

const VALUE_FLAGS: &[&str] = &[
    "data-dir", "subnet", "timeout", "port", "url", "token-file", "from", "out", "root", "bind", "ssh-user", "ssh-host", "ssh-port",
    "identity", "name", "model", "ollama-url", "llm-timeout", "audio", "whisper-bin", "whisper-model", "interval", "count", "webhook", "limit",
    "since", "kind", "client",
];

struct Args {
    pos: Vec<String>,
    flags: HashMap<String, Option<String>>,
}

impl Args {
    fn has(&self, k: &str) -> bool {
        self.flags.contains_key(k)
    }
    fn val(&self, k: &str) -> Option<&str> {
        self.flags.get(k).and_then(|v| v.as_deref())
    }
    fn pos(&self, i: usize, what: &str) -> Result<&str, String> {
        self.pos.get(i).map(|s| s.as_str()).ok_or_else(|| format!("missing {what} (see lanorch --help)"))
    }
}

fn parse_args(raw: Vec<String>) -> Result<Args, String> {
    let mut a = Args { pos: Vec::new(), flags: HashMap::new() };
    let mut it = raw.into_iter();
    while let Some(x) = it.next() {
        if x == "-h" {
            a.flags.insert("help".into(), None);
        } else if x == "-V" {
            a.flags.insert("version".into(), None);
        } else if let Some(name) = x.strip_prefix("--") {
            let (name, inline) = match name.split_once('=') {
                Some((n, v)) => (n.to_string(), Some(v.to_string())),
                None => (name.to_string(), None),
            };
            if VALUE_FLAGS.contains(&name.as_str()) {
                let v = match inline {
                    Some(v) => v,
                    None => it.next().ok_or_else(|| format!("--{name} needs a value"))?,
                };
                a.flags.insert(name, Some(v));
            } else {
                a.flags.insert(name, None);
            }
        } else {
            a.pos.push(x);
        }
    }
    Ok(a)
}

fn print_table(devs: &[&Device]) {
    println!(
        "{:<15} {:<17} {:<4} {:<26} {:<40} {:<9} {:<10} {}",
        "IP", "MAC", "RAND", "VENDOR (OUI)", "IDENTITY", "SOURCE", "TYPE", "POLICY"
    );
    for d in devs {
        let pol = if d.policy_locked { format!("{} (locked)", d.access_policy.as_str()) } else { d.access_policy.as_str().to_string() };
        println!(
            "{:<15} {:<17} {:<4} {:<26} {:<40} {:<9} {:<10} {}{}",
            d.ip.clone().unwrap_or_default(),
            d.mac,
            if d.randomized_mac { "yes" } else { "" },
            util::trunc(d.vendor.as_deref().unwrap_or("-"), 26),
            util::trunc(&d.display_name(), 40),
            d.identity_source,
            util::trunc(d.device_type.as_deref().unwrap_or("-"), 10),
            pol,
            if d.online { "" } else { "  [offline]" }
        );
    }
}

fn print_json(v: &impl serde::Serialize) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn run(raw: Vec<String>) -> Result<(), String> {
    let a = parse_args(raw)?;
    if a.has("version") {
        println!("lanorch {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if a.has("help") || a.pos.is_empty() || a.pos[0] == "help" {
        print!("{HELP}");
        return Ok(());
    }
    let data_dir = util::data_dir(a.val("data-dir"));
    let reg_path = data_dir.join("devices.json");
    let json_out = a.has("json");
    match a.pos[0].as_str() {
        "scan" => {
            let mut opts = ScanOptions::default();
            opts.subnet = a.val("subnet").map(String::from);
            opts.ping = !a.has("no-ping");
            opts.govee = !a.has("no-govee");
            opts.ssdp = !a.has("no-ssdp");
            opts.roku = !a.has("no-roku");
            opts.mdns = !a.has("no-mdns");
            opts.deako = !a.has("no-deako");
            if let Some(t) = a.val("timeout") {
                opts.timeout_ms = t.parse::<u64>().map_err(|_| "--timeout must be milliseconds")?.clamp(100, 5000);
            }
            let mut reg = Registry::load(&reg_path)?;
            let v = ops::scan_and_merge(&mut reg, &opts)?;
            if json_out {
                print_json(&v);
            } else {
                let macs: Vec<&str> = v["devices"].as_array().map(|a| a.iter().filter_map(|d| d["mac"].as_str()).collect()).unwrap_or_default();
                let devs: Vec<&Device> = macs.iter().filter_map(|m| reg.devices.get(*m)).collect();
                print_table(&devs);
                println!();
                println!(
                    "Scanned {} from {} in {:.1}s: {} devices, {} identified, {} labeled, {} Roku via ECP, {} Govee via LAN, {} SSDP responders, {} mDNS responders.",
                    v["subnet"].as_str().unwrap_or(""),
                    v["local_ip"].as_str().unwrap_or(""),
                    v["duration_ms"].as_u64().unwrap_or(0) as f64 / 1000.0,
                    v["found"], v["identified"], v["labeled"], v["roku_found"], v["govee_found"], v["ssdp_responders"], v["mdns_responders"]
                );
                for p in v["deako_probes"].as_array().into_iter().flatten() {
                    println!(
                        "Deako {}: port 23 {}, {}",
                        p["ip"].as_str().unwrap_or(""),
                        if p["port_open"] == true { "open" } else { "closed" },
                        if p["responded"] == true { format!("answered DEVICE_LIST ({} switches)", p["devices"].as_array().map(|d| d.len()).unwrap_or(0)) } else { "no local API answer".into() }
                    );
                }
                if let Some(l) = v["alarm_locked_read_only"].as_array() {
                    println!("Alarm.com/security devices hard-locked read_only: {}", l.len());
                }
                if let Some(u) = v["unlabeled"].as_array().filter(|u| !u.is_empty()) {
                    println!("No user label yet (name them with: lanorch label <mac> \"Name\"):");
                    for x in u {
                        println!("  - {}", x.as_str().unwrap_or(""));
                    }
                }
                for w in v["warnings"].as_array().into_iter().flatten() {
                    println!("note: {}", w.as_str().unwrap_or(""));
                }
                println!("Registry: {}", reg_path.display());
            }
        }
        "list" => {
            let reg = Registry::load(&reg_path)?;
            let devs: Vec<&Device> = reg.sorted().into_iter().filter(|d| !a.has("online") || d.online).collect();
            if json_out { print_json(&devs) } else { print_table(&devs) }
        }
        "show" => {
            let reg = Registry::load(&reg_path)?;
            print_json(reg.get(a.pos(1, "<device>")?)?);
        }
        "label" => {
            let mut reg = Registry::load(&reg_path)?;
            let d = reg.set_label(a.pos(1, "<device>")?, a.pos.get(2).map(|s| s.as_str()).unwrap_or(""))?;
            reg.save()?;
            println!("{} ({}) -> {}", d.mac, d.ip.clone().unwrap_or_default(), d.display_name());
        }
        "notes" => {
            let mut reg = Registry::load(&reg_path)?;
            let d = reg.set_notes(a.pos(1, "<device>")?, a.pos.get(2).map(|s| s.as_str()).unwrap_or(""))?;
            reg.save()?;
            println!("{}: notes = {}", d.mac, d.notes.unwrap_or_default());
        }
        "policy" => {
            let mut reg = Registry::load(&reg_path)?;
            let p = AccessPolicy::parse(a.pos(2, "<policy>")?)?;
            let d = reg.set_policy(a.pos(1, "<device>")?, p)?;
            reg.save()?;
            println!("{} ({}) access_policy = {}", d.display_name(), d.mac, d.access_policy.as_str());
        }
        "status" => {
            let reg = Registry::load(&reg_path)?;
            print_json(&ops::device_status(&reg, a.pos(1, "<device>")?)?);
        }
        "control" => {
            let reg = Registry::load(&reg_path)?;
            let v = ops::control(&reg, a.pos(1, "<device>")?, a.pos(2, "<action>")?, a.pos.get(3).map(|s| s.as_str()), a.has("confirm"))?;
            print_json(&v);
        }
        "node" => node_cmd(&a, &reg_path)?,
        "mdns" => {
            let local = scanner::local_ipv4().ok_or("no local IPv4 address")?;
            let wait = std::time::Duration::from_millis(a.val("timeout").and_then(|t| t.parse().ok()).unwrap_or(2500).clamp(300, 10000));
            let mut found = mdns::browse(local, wait);
            let reg = Registry::load(&reg_path)?;
            let ips: Vec<std::net::Ipv4Addr> = reg.sorted().iter().filter(|d| d.online).filter_map(|d| d.ip.as_deref()?.parse().ok()).collect();
            let per = util::par_map(&ips, 16, |ip| mdns::query_host(*ip, std::time::Duration::from_millis(700)));
            for (ip, info) in ips.iter().zip(per) {
                if let Some(i) = info {
                    let e = found.entry(*ip).or_default();
                    if e.hostname.is_none() {
                        e.hostname = i.hostname;
                    }
                    for x in i.services {
                        if !e.services.contains(&x) {
                            e.services.push(x);
                        }
                    }
                    for x in i.instances {
                        if !e.instances.contains(&x) {
                            e.instances.push(x);
                        }
                    }
                    for x in i.txt {
                        if !e.txt.contains(&x) {
                            e.txt.push(x);
                        }
                    }
                }
            }
            let mut rows: Vec<_> = found.into_iter().collect();
            rows.sort_by_key(|(ip, _)| u32::from(*ip));
            let out: Vec<serde_json::Value> = rows
                .iter()
                .map(|(ip, i)| {
                    let d = reg.resolve(&ip.to_string()).ok().and_then(|m| reg.devices.get(&m));
                    serde_json::json!({
                        "ip": ip.to_string(), "mac": d.map(|d| d.mac.clone()), "known_as": d.map(|d| d.display_name()),
                        "hint": mdns::hint(i).map(|(l, t)| serde_json::json!({"label": l, "type": t})),
                        "hostname": i.hostname, "services": i.services, "instances": i.instances, "txt": i.txt,
                    })
                })
                .collect();
            if json_out {
                print_json(&out);
            } else {
                for r in &out {
                    println!(
                        "{:<15} {:<28} host={} services={}",
                        r["ip"].as_str().unwrap_or(""),
                        util::trunc(r["known_as"].as_str().unwrap_or("-"), 28),
                        r["hostname"].as_str().unwrap_or("-"),
                        r["services"].as_array().map(|s| s.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(",")).unwrap_or_default()
                    );
                    if let Some(h) = r["hint"].as_object() {
                        println!("{:<15} hint: {} ({})", "", h["label"].as_str().unwrap_or(""), h["type"].as_str().unwrap_or(""));
                    }
                }
                println!("{} mDNS responders.", out.len());
            }
        }
        "deako" => {
            if a.pos.get(1).map(|s| s.as_str()) != Some("probe") {
                return Err("usage: lanorch deako probe [device...]".into());
            }
            let mut reg = Registry::load(&reg_path)?;
            let v = ops::deako_probe(&mut reg, &a.pos[2..].to_vec())?;
            reg.save()?;
            if json_out {
                print_json(&v);
            } else {
                for p in v["probes"].as_array().into_iter().flatten() {
                    let r = &p["result"];
                    println!(
                        "{:<15} {:<30} port23={} answered={} expected={} {}",
                        r["ip"].as_str().unwrap_or(""),
                        util::trunc(p["name"].as_str().unwrap_or(""), 30),
                        r["port_open"], r["responded"], r["expected_devices"],
                        r["error"].as_str().map(|e| format!("({e})")).unwrap_or_default()
                    );
                    for d in r["devices"].as_array().into_iter().flatten() {
                        println!("{:<15}   - {} power={} dim={}", "", d["name"].as_str().unwrap_or("?"), d["power"], d["dim"]);
                    }
                }
            }
        }
        "drop" => drop_cmd(&a, &data_dir, &reg_path)?,
        "agent" => {
            let root = a.val("root").ok_or("--root <dir> is required")?;
            let tf = a.val("token-file").ok_or("--token-file <file> is required")?;
            let token = std::fs::read_to_string(tf).map_err(|e| format!("cannot read token file {tf}: {e}"))?.trim().to_string();
            adapters::node::run_agent(adapters::node::AgentConfig {
                root: root.into(),
                token,
                bind: a.val("bind").map(String::from).unwrap_or_else(|| format!("0.0.0.0:{}", adapters::node::DEFAULT_PORT)),
                read_only: a.has("read-only"),
            })?;
        }
        "gen-token" => {
            let f = a.pos(1, "<file>")?;
            if std::path::Path::new(f).exists() {
                return Err(format!("{f} already exists; not overwriting"));
            }
            std::fs::write(f, util::hex(&util::random_bytes(32)?)).map_err(|e| e.to_string())?;
            println!("wrote a new token to {f} (copy this file to the node; keep it private)");
        }
        "serve" => {
            let port: u16 = a.val("port").unwrap_or("7878").parse().map_err(|_| "--port must be a number")?;
            server::serve(port, reg_path, a.val("bind").unwrap_or("127.0.0.1"))?;
        }
        "mcp" => mcp::run_stdio(mcp::McpCtx { reg_path })?,
        "ask" => ask_cmd(&a, &reg_path)?,
        "watch" => watch_cmd(&a, &reg_path)?,
        "alerts" => alerts_cmd(&a, &data_dir)?,
        "doctor" => {
            let url = a.val("ollama-url").map(String::from).unwrap_or_else(|| planner::AskOptions::default().ollama_url);
            let v = doctor::doctor(&data_dir, &reg_path, &url, a.val("whisper-bin"), !a.has("no-system"));
            if json_out { print_json(&v) } else { doctor::print_doctor(&v) }
        }
        "mcp-config" => {
            let exe = doctor::exe_path();
            let dd = a.val("data-dir");
            match a.val("client") {
                Some(c) => print!("{}", doctor::mcp_config(&c.to_ascii_lowercase(), &exe, dd)?),
                None => {
                    for c in doctor::CLIENTS {
                        println!("==================== {c} ====================");
                        print!("{}", doctor::mcp_config(c, &exe, dd)?);
                        println!();
                    }
                }
            }
        }
        other => return Err(format!("unknown command '{other}' (see lanorch --help)")),
    }
    Ok(())
}

fn node_cmd(a: &Args, reg_path: &std::path::Path) -> Result<(), String> {
    let sub = a.pos(1, "node subcommand (pair, unpair, ls, read, write)")?;
    let dev = a.pos(2, "<device>")?;
    match sub {
        "pair" if a.has("ssh-user") => {
            let mut reg = Registry::load(reg_path)?;
            let t = SshTarget {
                host: a.val("ssh-host").unwrap_or("").to_string(),
                user: a.val("ssh-user").unwrap_or("").to_string(),
                port: a.val("ssh-port").unwrap_or("22").parse().map_err(|_| "--ssh-port must be a number")?,
                root: a.val("root").ok_or("--root <remote-dir> is required")?.to_string(),
                identity_file: a.val("identity").map(String::from),
                accept_new_host_key: a.has("accept-new-host-key"),
            };
            let d = reg.pair_ssh(dev, t, util::now_unix())?;
            reg.save()?;
            let t = d.node.as_ref().and_then(|n| n.ssh.clone()).ok_or("pairing missing")?;
            println!(
                "paired {} ({}) over SSH as {}:{}; access_policy is {} (enable file access with: lanorch policy {} code_rw)",
                d.display_name(), d.mac, t.destination(), t.root, d.access_policy.as_str(), d.mac
            );
            println!("Connection test (read-only, only after code_rw is enabled): lanorch node ls {}", d.mac);
        }
        "pair" => {
            let mut reg = Registry::load(reg_path)?;
            let url = a.val("url").ok_or("--url http://<ip>:7879 is required")?;
            let tf = a.val("token-file").ok_or("--token-file <file> is required")?;
            let d = reg.pair_node(dev, url, tf, util::now_unix())?;
            reg.save()?;
            let health = adapters::node::NodeClient::from_pairing(d.node.as_ref().unwrap()).and_then(|c| c.health());
            println!("paired {} ({}) with {url}; access_policy is {} (enable file access with: lanorch policy {} code_rw)", d.display_name(), d.mac, d.access_policy.as_str(), d.mac);
            match health {
                Ok(_) => println!("agent health check: ok"),
                Err(e) => println!("agent health check failed (pairing saved anyway): {e}"),
            }
        }
        "unpair" => {
            let mut reg = Registry::load(reg_path)?;
            let d = reg.unpair_node(dev)?;
            reg.save()?;
            println!("unpaired {} ({})", d.display_name(), d.mac);
        }
        "ls" => {
            let reg = Registry::load(reg_path)?;
            print_json(&ops::node_list(&reg, dev, a.pos.get(3).map(|s| s.as_str()).unwrap_or(""))?);
        }
        "read" => {
            let reg = Registry::load(reg_path)?;
            let b = ops::node_read(&reg, dev, a.pos(3, "<path>")?)?;
            match a.val("out") {
                Some(o) => {
                    std::fs::write(o, &b).map_err(|e| e.to_string())?;
                    println!("saved {} bytes to {o}", b.len());
                }
                None => print!("{}", String::from_utf8_lossy(&b)),
            }
        }
        "write" => {
            let reg = Registry::load(reg_path)?;
            let from = a.val("from").ok_or("--from <local-file> is required")?;
            let data = std::fs::read(from).map_err(|e| format!("{from}: {e}"))?;
            print_json(&ops::node_write(&reg, dev, a.pos(3, "<path>")?, &data, a.has("confirm"))?);
        }
        other => return Err(format!("unknown node subcommand '{other}'")),
    }
    Ok(())
}

#[cfg(windows)]
fn ps_encoded(script: &str) -> String {
    let utf16: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    util::b64_encode(&utf16)
}

#[cfg(windows)]
fn windows_clipboard_get() -> Result<String, String> {
    let script = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $t = Get-Clipboard -Raw; if ($t) { [Console]::Out.Write($t) }";
    let out = util::hidden_command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &ps_encoded(script)])
        .output()
        .map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(windows)]
fn windows_clipboard_set(text: &str) -> Result<(), String> {
    use std::io::Write;
    let script = "[Console]::InputEncoding=[Text.Encoding]::UTF8; $t = [Console]::In.ReadToEnd(); Set-Clipboard -Value $t";
    let mut c = util::hidden_command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &ps_encoded(script)])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    c.stdin.take().ok_or("no stdin")?.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    c.wait().map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(not(windows))]
fn windows_clipboard_get() -> Result<String, String> {
    Err("--from-clipboard is only supported on Windows".into())
}

#[cfg(not(windows))]
fn windows_clipboard_set(_t: &str) -> Result<(), String> {
    Err("--to-clipboard is only supported on Windows".into())
}

fn scan_opts_from(a: &Args) -> ScanOptions {
    let mut opts = ScanOptions::default();
    opts.subnet = a.val("subnet").map(String::from);
    opts.ping = !a.has("no-ping");
    opts.govee = !a.has("no-govee");
    opts.ssdp = !a.has("no-ssdp");
    opts.roku = !a.has("no-roku");
    opts.mdns = !a.has("no-mdns");
    opts.deako = !a.has("no-deako");
    if let Some(t) = a.val("timeout").and_then(|t| t.parse::<u64>().ok()) {
        opts.timeout_ms = t.clamp(100, 5000);
    }
    opts
}

fn ask_cmd(a: &Args, reg_path: &std::path::Path) -> Result<(), String> {
    let mut o = planner::AskOptions::default();
    o.execute = a.has("execute");
    o.confirm = a.has("confirm");
    o.use_llm = !a.has("no-llm");
    if let Some(u) = a.val("ollama-url") {
        o.ollama_url = u.to_string();
    }
    if let Some(m) = a.val("model") {
        o.model = Some(m.to_string());
    }
    if let Some(t) = a.val("llm-timeout") {
        o.llm_timeout = std::time::Duration::from_secs(t.parse::<u64>().map_err(|_| "--llm-timeout must be seconds")?.clamp(5, 900));
    }
    let mut text = a.pos[1..].join(" ");
    let mut transcript = None;
    if let Some(audio) = a.val("audio") {
        let t = planner::transcribe(audio, a.val("whisper-bin"), a.val("whisper-model"))?;
        if !a.has("json") {
            println!("heard: {t}");
        }
        transcript = Some(t.clone());
        text = if text.trim().is_empty() { t } else { format!("{text} {t}") };
    }
    if text.trim().is_empty() {
        return Err("usage: lanorch ask '<request>' (or --audio file.wav)".into());
    }
    let mut v = planner::ask(reg_path, &text, &o)?;
    if let Some(t) = transcript {
        v["transcript"] = serde_json::json!(t);
    }
    if a.has("json") {
        print_json(&v);
        return Ok(());
    }
    let p = &v["plan"];
    let devs = p["device_names"].as_array().map(|d| d.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
    println!("plan [{}]: {} {} {}", p["source"].as_str().unwrap_or(""), p["tool"].as_str().unwrap_or(""), if devs.is_empty() { String::new() } else { format!("-> {devs}") }, if p["args"].as_object().map(|o| o.is_empty()).unwrap_or(true) { String::new() } else { p["args"].to_string() });
    for n in v["notes"].as_array().into_iter().flatten() {
        println!("note: {}", n.as_str().unwrap_or(""));
    }
    if v["executed"] == false && v["dry_run"].is_null() {
        println!("{}", v["hint"].as_str().unwrap_or(""));
        return Ok(());
    }
    if v["dry_run"] == true {
        println!("DRY RUN - nothing was sent. Re-run with --confirm to execute.");
    }
    print_json(&v["result"]);
    Ok(())
}

fn print_events(evs: &[serde_json::Value]) {
    for e in evs {
        println!(
            "{:<5} {}  {:<21} {:<15} {:<17} {}{}",
            e["id"], e["time"].as_str().unwrap_or(""), e["kind"].as_str().unwrap_or(""), e["ip"].as_str().unwrap_or("-"), e["mac"].as_str().unwrap_or(""),
            e["name"].as_str().unwrap_or(""),
            e["detail"].as_str().filter(|d| !d.is_empty()).map(|d| format!("  ({d})")).unwrap_or_default()
        );
    }
}

fn watch_cmd(a: &Args, reg_path: &std::path::Path) -> Result<(), String> {
    let o = watcher::WatchOptions { scan: scan_opts_from(a), webhook: a.val("webhook").map(String::from), allow_remote_webhook: a.has("allow-remote-webhook") };
    if let Some(w) = &o.webhook {
        watcher::check_webhook(w, o.allow_remote_webhook)?;
    }
    let interval = a.val("interval").map(|i| i.parse::<u64>().map_err(|_| "--interval must be seconds")).transpose()?.unwrap_or(300).max(15);
    let count = if a.has("once") { Some(1) } else { a.val("count").map(|c| c.parse::<u64>().map_err(|_| "--count must be a number")).transpose()? };
    let mut round = 0u64;
    loop {
        round += 1;
        let v = watcher::watch_once(reg_path, &o)?;
        if a.has("json") {
            print_json(&v);
        } else {
            let evs = v["events"].as_array().cloned().unwrap_or_default();
            println!("[{}] scanned {} devices in {:.1}s: {} new event(s); alerts.json holds {}", v["scanned_at"].as_str().unwrap_or(""), v["found"], v["duration_ms"].as_u64().unwrap_or(0) as f64 / 1000.0, evs.len(), v["alerts_total"]);
            print_events(&evs);
            if let Some(w) = v.get("webhook") {
                println!("webhook: {w}");
            }
        }
        if count.map(|c| round >= c).unwrap_or(false) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(interval));
    }
    Ok(())
}

fn alerts_cmd(a: &Args, data_dir: &std::path::Path) -> Result<(), String> {
    let mut log = watcher::AlertLog::load(data_dir)?;
    if a.has("clear") {
        let n = log.clear();
        log.save()?;
        println!("cleared {n} alert(s)");
        return Ok(());
    }
    let limit = a.val("limit").map(|l| l.parse::<usize>().map_err(|_| "--limit must be a number")).transpose()?.unwrap_or(50).clamp(1, watcher::MAX_EVENTS);
    let since = a.val("since").map(|s| watcher::parse_since(s, util::now_unix())).transpose()?;
    if let Some(k) = a.val("kind") {
        if !watcher::KINDS.contains(&k) {
            return Err(format!("unknown --kind '{k}' (one of: {})", watcher::KINDS.join(", ")));
        }
    }
    let evs = log.query(limit, since, a.val("kind"));
    if a.has("json") {
        print_json(&serde_json::json!({"events": evs, "total": log.events.len()}));
    } else {
        let vals: Vec<serde_json::Value> = evs.iter().map(|e| serde_json::json!(e)).collect();
        print_events(&vals);
        println!("{} shown, {} in {}", evs.len(), log.events.len(), log.path.display());
    }
    Ok(())
}

fn drop_cmd(a: &Args, data_dir: &std::path::Path, reg_path: &std::path::Path) -> Result<(), String> {
    let store = DropStore::new(data_dir);
    match a.pos(1, "drop subcommand (init, token, clip, ls, get, put, rm, send)")? {
        "init" => {
            let (p, created) = store.init_token()?;
            println!("drop box: {}", store.root.display());
            println!("token file: {} ({})", p.display(), if created { "created" } else { "already existed, unchanged" });
            println!("show it with: lanorch drop token   (paste it into the iOS Shortcuts; keep it private)");
        }
        "token" => println!("{}", store.load_token().ok_or("no token yet; run: lanorch drop init")?),
        "clip" => {
            let text = if a.has("from-clipboard") { Some(windows_clipboard_get()?) } else { a.pos.get(2).cloned() };
            match text {
                Some(t) => {
                    let v = store.set_clipboard(&t, "cli")?;
                    println!("shared clipboard set ({} chars)", v["chars"]);
                }
                None => {
                    let c = store.get_clipboard();
                    let t = c["text"].as_str().unwrap_or("").to_string();
                    if a.has("to-clipboard") {
                        windows_clipboard_set(&t)?;
                        println!("copied {} chars to the Windows clipboard", t.chars().count());
                    } else {
                        println!("{t}");
                    }
                }
            }
        }
        "ls" => {
            let v = store.list();
            if a.has("json") {
                print_json(&v);
            } else {
                for f in v["files"].as_array().into_iter().flatten() {
                    println!("{:>10}  {}  {}", f["size"], f["modified"].as_str().unwrap_or(""), f["name"].as_str().unwrap_or(""));
                }
                println!("{} files, {} bytes", v["count"], v["total_bytes"]);
            }
        }
        "get" => {
            let name = a.pos(2, "<name>")?;
            let b = store.read_file(name)?;
            match a.val("out") {
                Some(o) => {
                    std::fs::write(o, &b).map_err(|e| e.to_string())?;
                    println!("saved {} bytes to {o}", b.len());
                }
                None => print!("{}", String::from_utf8_lossy(&b)),
            }
        }
        "put" => {
            let f = a.pos(2, "<local-file>")?;
            let data = std::fs::read(f).map_err(|e| format!("{f}: {e}"))?;
            let name = match a.val("name") {
                Some(n) => n.to_string(),
                None => std::path::Path::new(f).file_name().map(|n| n.to_string_lossy().into_owned()).ok_or("cannot get file name")?,
            };
            print_json(&store.put_file(&name, &data)?);
        }
        "rm" => print_json(&store.delete_file(a.pos(2, "<name>")?)?),
        "send" => {
            let reg = Registry::load(reg_path)?;
            print_json(&ops::drop_send(&reg, &store, a.pos(2, "<name>")?, a.pos(3, "<device>")?, a.pos(4, "<remote-path>")?, a.has("confirm"))?);
        }
        other => return Err(format!("unknown drop subcommand '{other}'")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn args() {
        let a = parse_args(vec!["scan".into(), "--json".into(), "--subnet".into(), "192.0.2.0/24".into(), "--timeout=300".into()]).unwrap();
        assert_eq!(a.pos, vec!["scan"]);
        assert!(a.has("json"));
        assert_eq!(a.val("subnet"), Some("192.0.2.0/24"));
        assert_eq!(a.val("timeout"), Some("300"));
        assert!(parse_args(vec!["--port".into()]).is_err());
    }
}
