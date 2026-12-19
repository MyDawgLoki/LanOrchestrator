//! lanorch doctor (read-only environment report) and mcp-config (ready-to-paste client wiring).
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

use crate::drop::DropStore;
use crate::planner;
use crate::registry::Registry;
use crate::watcher::AlertLog;

/// Executable path without the Windows verbatim prefix.
pub fn exe_path() -> String {
    let p = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "lanorch".into());
    p.strip_prefix(r"\\?\").map(String::from).unwrap_or(p)
}

fn on_path(names: &[&str]) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for d in std::env::split_paths(&path) {
        for n in names {
            let p = d.join(n);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn first_file(cands: &[PathBuf]) -> Option<PathBuf> {
    cands.iter().find(|p| p.is_file()).cloned()
}

fn env_path(k: &str) -> Option<PathBuf> {
    std::env::var_os(k).map(PathBuf::from)
}

pub fn find_ssh() -> (Option<PathBuf>, Option<PathBuf>) {
    let w = if cfg!(windows) { ".exe" } else { "" };
    let sys = env_path("SystemRoot").map(|r| r.join("System32").join("OpenSSH"));
    let f = |n: &str| on_path(&[&format!("{n}{w}")]).or_else(|| sys.as_ref().map(|s| s.join(format!("{n}{w}"))).filter(|p| p.is_file()));
    (f("ssh"), f("sftp"))
}

pub fn find_ollama_exe() -> Option<PathBuf> {
    let mut c = vec![PathBuf::from(r"C:\Tools\Ollama\ollama.exe")];
    if let Some(l) = env_path("LOCALAPPDATA") {
        c.push(l.join("Programs").join("Ollama").join("ollama.exe"));
    }
    on_path(&["ollama.exe", "ollama"]).or_else(|| if cfg!(windows) { first_file(&c) } else { None })
}

/// Models on disk (read-only listing of the manifests folder).
pub fn ollama_models_on_disk() -> Vec<String> {
    let mut roots = Vec::new();
    if let Some(m) = env_path("OLLAMA_MODELS") {
        roots.push(m);
    }
    if let Some(h) = env_path("USERPROFILE").or_else(|| env_path("HOME")) {
        roots.push(h.join(".ollama").join("models"));
    }
    let mut out = Vec::new();
    for r in roots {
        let man = r.join("manifests");
        let Ok(regs) = std::fs::read_dir(&man) else { continue };
        for reg in regs.flatten() {
            let regn = reg.file_name().to_string_lossy().into_owned();
            for ns in std::fs::read_dir(reg.path()).into_iter().flatten().flatten() {
                let nsn = ns.file_name().to_string_lossy().into_owned();
                for model in std::fs::read_dir(ns.path()).into_iter().flatten().flatten() {
                    let mn = model.file_name().to_string_lossy().into_owned();
                    for tag in std::fs::read_dir(model.path()).into_iter().flatten().flatten() {
                        let tn = tag.file_name().to_string_lossy().into_owned();
                        let name = if regn == "registry.ollama.ai" {
                            if nsn == "library" { format!("{mn}:{tn}") } else { format!("{nsn}/{mn}:{tn}") }
                        } else {
                            format!("{regn}/{nsn}/{mn}:{tn}")
                        };
                        if !out.contains(&name) {
                            out.push(name);
                        }
                    }
                }
            }
        }
    }
    out
}

pub fn find_opensky() -> Option<PathBuf> {
    let mut c = vec![PathBuf::from(r"C:\Tools\Opensky\Opensky.exe")];
    if let Some(l) = env_path("LOCALAPPDATA") {
        c.push(l.join("Programs").join("Opensky").join("Opensky.exe"));
    }
    if cfg!(windows) { first_file(&c) } else { None }
}

pub fn find_deskdive() -> Option<PathBuf> {
    let c = vec![PathBuf::from(r"C:\Tools\DeskDive\deskdive.exe"), PathBuf::from(r"C:\Tools\Installers\DeskDive\deskdive.exe")];
    on_path(&["deskdive.exe", "deskdive"]).or_else(|| if cfg!(windows) { first_file(&c) } else { None })
}

#[cfg(windows)]
fn windows_firewall_facts() -> Value {
    let script = "$r = @(Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue | Where-Object { $_.Program -like '*lanorch*' }).Count; \
$p = (Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { $_.InterfaceAlias + '=' + $_.NetworkCategory }) -join ', '; \
[Console]::Out.Write([string]$r + '|' + $p)";
    let enc: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    match crate::util::hidden_command("powershell").args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &crate::util::b64_encode(&enc)]).output() {
        Ok(o) => {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let (n, p) = s.split_once('|').unwrap_or((&s, ""));
            json!({"lanorch_rules": n.trim().parse::<u64>().ok(), "network_profiles": p})
        }
        Err(e) => json!({"error": e.to_string()}),
    }
}

#[cfg(not(windows))]
fn windows_firewall_facts() -> Value {
    json!({"note": "not Windows"})
}

pub fn doctor(data_dir: &Path, reg_path: &Path, ollama_url: &str, whisper_bin: Option<&str>, system: bool) -> Value {
    let reg = Registry::load(reg_path);
    let registry = match &reg {
        Ok(r) => {
            let ds = r.sorted();
            let locked: Vec<String> = ds.iter().filter(|d| d.policy_locked).map(|d| format!("{} {} ({})", d.ip.clone().unwrap_or_default(), d.display_name(), d.mac)).collect();
            json!({
                "path": reg_path.display().to_string(),
                "devices": ds.len(),
                "online": ds.iter().filter(|d| d.online).count(),
                "labeled": ds.iter().filter(|d| d.label.is_some()).count(),
                "alarm_locked_read_only": locked.len(),
                "locked_devices": locked,
                "control_enabled": ds.iter().filter(|d| d.access_policy.as_str() == "control").count(),
                "code_rw": ds.iter().filter(|d| d.access_policy.as_str() == "code_rw").count(),
                "paired_nodes": ds.iter().filter(|d| d.node.is_some()).count(),
            })
        }
        Err(e) => json!({"path": reg_path.display().to_string(), "error": e}),
    };
    let alerts = match AlertLog::load(data_dir) {
        Ok(l) => json!({"events": l.events.len(), "last": l.events.last().map(|e| format!("{} {} {}", e.time, e.kind, e.name))}),
        Err(e) => json!({"error": e}),
    };
    let store = DropStore::new(data_dir);
    let files = store.list();
    let (ssh, sftp) = find_ssh();
    let ollama = match planner::ollama_models(ollama_url, Duration::from_millis(1500)) {
        Ok(m) => json!({"url": ollama_url, "reachable": true, "models": m, "default_model": std::env::var("LANORCH_OLLAMA_MODEL").ok().or_else(|| m.first().cloned())}),
        Err(e) => json!({
            "url": ollama_url, "reachable": false, "error": e,
            "installed_at": find_ollama_exe().map(|p| p.display().to_string()),
            "models_on_disk": ollama_models_on_disk(),
            "hint": "start Ollama yourself (the Ollama app or 'ollama serve'); 'lanorch ask' uses the built-in parser until then. lanorch never pulls models.",
        }),
    };
    let whisper = match planner::find_whisper(whisper_bin) {
        Some((p, k)) => json!({"found": true, "path": p.display().to_string(), "kind": k, "ggml_model": planner::find_ggml_model(&p, None).map(|m| m.display().to_string())}),
        None => json!({"found": false, "hint": planner::WHISPER_HELP}),
    };
    let mut v = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "binary": exe_path(),
        "data_dir": data_dir.display().to_string(),
        "registry": registry,
        "alerts": alerts,
        "drop": {"folder": store.root.display().to_string(), "token_present": store.load_token().is_some(), "files": files["count"]},
        "openssh": {"ssh": ssh.map(|p| p.display().to_string()), "sftp": sftp.map(|p| p.display().to_string())},
        "ollama": ollama,
        "whisper": whisper,
        "integrations": {
            "opensky": find_opensky().map(|p| p.display().to_string()),
            "deskdive": find_deskdive().map(|p| p.display().to_string()),
        },
        "firewall_note": "lanorch serve binds 127.0.0.1 by default (no firewall prompt). 'serve --bind 0.0.0.0' (phone drop box) makes Windows ask once; allow Private only. lanorch never edits firewall rules.",
    });
    if system {
        v["firewall"] = windows_firewall_facts();
    }
    v
}

pub fn print_doctor(v: &Value) {
    let s = |p: &str| v.pointer(p).map(|x| match x { Value::String(s) => s.clone(), Value::Null => "-".into(), o => o.to_string() }).unwrap_or_else(|| "-".into());
    println!("lanorch {}  ({})", s("/version"), s("/binary"));
    println!("data dir:   {}", s("/data_dir"));
    println!("registry:   {} devices, {} online, {} labeled, {} Alarm.com/Qolsys locked read_only, {} control, {} code_rw, {} paired nodes",
        s("/registry/devices"), s("/registry/online"), s("/registry/labeled"), s("/registry/alarm_locked_read_only"), s("/registry/control_enabled"), s("/registry/code_rw"), s("/registry/paired_nodes"));
    for l in v["registry"]["locked_devices"].as_array().into_iter().flatten() {
        println!("            locked: {}", l.as_str().unwrap_or(""));
    }
    println!("alerts:     {} events (last: {})", s("/alerts/events"), s("/alerts/last"));
    println!("drop box:   token {}, {} files ({})", if v["drop"]["token_present"] == true { "present" } else { "not set up (lanorch drop init)" }, s("/drop/files"), s("/drop/folder"));
    println!("OpenSSH:    ssh={}  sftp={}", s("/openssh/ssh"), s("/openssh/sftp"));
    if v["ollama"]["reachable"] == true {
        println!("Ollama:     reachable at {}; models: {}", s("/ollama/url"), v["ollama"]["models"].as_array().map(|m| m.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default());
    } else {
        println!("Ollama:     NOT reachable at {} ({})", s("/ollama/url"), s("/ollama/error"));
        println!("            installed: {}; models on disk: {}", s("/ollama/installed_at"), v["ollama"]["models_on_disk"].as_array().map(|m| m.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).filter(|x| !x.is_empty()).unwrap_or_else(|| "none".into()));
        println!("            {}", s("/ollama/hint"));
    }
    if v["whisper"]["found"] == true {
        println!("Whisper:    {} ({}), model: {}", s("/whisper/path"), s("/whisper/kind"), s("/whisper/ggml_model"));
    } else {
        println!("Whisper:    not found. {}", s("/whisper/hint"));
    }
    println!("OpenSky:    {}", s("/integrations/opensky"));
    println!("DeskDive:   {}", s("/integrations/deskdive"));
    if v.get("firewall").is_some() {
        println!("firewall:   lanorch rules: {}; profiles: {}", s("/firewall/lanorch_rules"), s("/firewall/network_profiles"));
    }
    println!("note:       {}", s("/firewall_note"));
}

pub const CLIENTS: &[&str] = &["claude", "cursor", "opencode", "deskdive", "opensky"];

/// Ready-to-paste wiring for one client.
pub fn mcp_config(client: &str, exe: &str, data_dir: Option<&str>) -> Result<String, String> {
    let mut args = vec!["mcp".to_string()];
    if let Some(d) = data_dir {
        args = vec!["--data-dir".into(), d.into(), "mcp".into()];
    }
    let std_block = json!({"mcpServers": {"lanorch": {"command": exe, "args": args}}});
    let pretty = |v: &Value| serde_json::to_string_pretty(v).unwrap_or_default();
    let quoted_args = args.iter().map(|a| if a.contains(' ') { format!("\"{a}\"") } else { a.clone() }).collect::<Vec<_>>().join(" ");
    Ok(match client {
        "claude" => format!(
            "# Claude Code (one line, user scope):\nclaude mcp add --scope user lanorch -- \"{exe}\" {quoted_args}\n\n\
# or project .mcp.json / Claude Desktop (%APPDATA%\\Claude\\claude_desktop_config.json):\n{}\n",
            pretty(&std_block)
        ),
        "cursor" => format!("# Cursor: %USERPROFILE%\\.cursor\\mcp.json (global) or <project>\\.cursor\\mcp.json\n{}\n", pretty(&std_block)),
        "opencode" => {
            let mut cmd = vec![exe.to_string()];
            cmd.extend(args.clone());
            format!(
                "# OpenCode: opencode.json (project) or %USERPROFILE%\\.config\\opencode\\opencode.json\n{}\n",
                pretty(&json!({"$schema": "https://opencode.ai/config.json", "mcp": {"lanorch": {"type": "local", "command": cmd, "enabled": true}}}))
            )
        }
        "deskdive" => {
            let dd = find_deskdive().map(|p| p.display().to_string()).unwrap_or_else(|| "C:\\path\\to\\deskdive.exe".into());
            let both = json!({"mcpServers": {
                "lanorch": {"command": exe, "args": args},
                "deskdive": {"command": dd, "args": ["mcp", "--headless"]},
            }});
            format!(
                "# DeskDive is itself an MCP server (desktop tools), not an MCP client, so it does not load other servers.\n\
# Attach both side by side in one agent (Claude Code, Cursor, OpenCode) so it can see the LAN and the desktop:\n{}\n\
# DeskDive's own config file (--config <TOML>) only routes its models; point it at the same local Ollama if you like.\n",
                pretty(&both)
            )
        }
        "opensky" => format!(
            "# OpenSky 0.6.x has no MCP client/tool-plugin setting (it connects to an OpenAI-compatible model server only).\n\
# Share the local model instead: in OpenSky choose Settings -> Your AI -> Connect your own server -> http://localhost:11434/v1\n\
# and run lanorch next to it. To drive lanorch from scripts or voice transcripts:\n\
\"{exe}\" ask \"check roku status\" --execute\n\
# or over the local HTTP API (start: \"{exe}\" serve):\n\
powershell -NoProfile -Command \"Invoke-RestMethod -Method Post -Uri http://127.0.0.1:7878/api/ask -Headers @{{'X-Lanorch'='1'}} -ContentType 'application/json' -Body '{{\\\"text\\\":\\\"show devices\\\",\\\"execute\\\":true}}'\"\n"
        ),
        other => return Err(format!("unknown client '{other}' (choose: {})", CLIENTS.join(", "))),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util;

    #[test]
    fn mcp_config_snippets() {
        let exe = r"C:\Tools\LanOrchestrator\lanorch.exe";
        let c = mcp_config("cursor", exe, None).unwrap();
        let j: Value = serde_json::from_str(&c[c.find('{').unwrap()..]).unwrap();
        assert_eq!(j["mcpServers"]["lanorch"]["command"], exe);
        assert_eq!(j["mcpServers"]["lanorch"]["args"][0], "mcp");
        assert!(mcp_config("claude", exe, None).unwrap().contains("claude mcp add --scope user lanorch -- \"C:\\Tools\\LanOrchestrator\\lanorch.exe\" mcp"));
        let o = mcp_config("opencode", exe, Some(r"D:\lan data")).unwrap();
        let j: Value = serde_json::from_str(&o[o.find('{').unwrap()..]).unwrap();
        assert_eq!(j["mcp"]["lanorch"]["command"][2], r"D:\lan data");
        assert!(mcp_config("deskdive", exe, None).unwrap().contains("\"deskdive\""));
        assert!(mcp_config("opensky", exe, None).unwrap().contains("/api/ask"));
        assert!(mcp_config("vscode", exe, None).is_err());
    }

    #[test]
    fn doctor_report() {
        let dir = util::temp_dir("doctor");
        let v = doctor(&dir, &dir.join("devices.json"), "http://127.0.0.1:9", None, false);
        assert_eq!(v["registry"]["devices"], 0);
        assert_eq!(v["drop"]["token_present"], false);
        assert_eq!(v["ollama"]["reachable"], false);
        assert!(v["firewall_note"].as_str().unwrap().contains("127.0.0.1"));
        std::fs::remove_dir_all(dir).ok();
    }
}
