//! MCP server over stdio (newline-delimited JSON-RPC 2.0).
use std::io::{BufRead, Write};
use std::path::PathBuf;

use serde_json::{json, Value};

use crate::drop::DropStore;
use crate::ops;
use crate::planner::{self, AskOptions};
use crate::watcher::{self, AlertLog, WatchOptions};
use crate::policy::AccessPolicy;
use crate::registry::Registry;
use crate::scanner::ScanOptions;
use crate::util;

pub struct McpCtx {
    pub reg_path: PathBuf,
}

fn tools() -> Value {
    let dev = json!({"type":"string","description":"MAC address (preferred), IP, label or hostname"});
    json!([
        {"name":"scan_network","description":"Read-only LAN scan: ping sweep + ARP, reverse DNS, NetBIOS, SSDP, Roku ECP and Govee LAN discovery. Updates the MAC-keyed registry and returns every device with MAC, vendor, identity and access policy.",
         "inputSchema":{"type":"object","properties":{"subnet":{"type":"string","description":"CIDR, default: this PC's /24"},"timeout_ms":{"type":"integer"}}}},
        {"name":"list_devices","description":"List devices in the registry (no network traffic).","inputSchema":{"type":"object","properties":{"online_only":{"type":"boolean"}}}},
        {"name":"label_device","description":"Set the user label for a device (local registry only; empty label clears it).",
         "inputSchema":{"type":"object","properties":{"device":dev,"label":{"type":"string"}},"required":["device","label"]}},
        {"name":"set_access_policy","description":"Set a device's access policy: read_only, control or code_rw. Alarm.com/security devices are locked to read_only.",
         "inputSchema":{"type":"object","properties":{"device":dev,"policy":{"type":"string","enum":["read_only","control","code_rw"]}},"required":["device","policy"]}},
        {"name":"get_device_status","description":"Read-only status (Roku device-info/active app, Govee devStatus, paired node health, ping).",
         "inputSchema":{"type":"object","properties":{"device":dev},"required":["device"]}},
        {"name":"control_device","description":"Control a smart device (Roku: keypress/launch/power_on/power_off/power; Govee: on/off/brightness/color/color_temp). Requires access_policy control. DRY RUN unless confirm=true.",
         "inputSchema":{"type":"object","properties":{"device":dev,"action":{"type":"string"},"value":{"type":"string"},"confirm":{"type":"boolean","default":false}},"required":["device","action"]}},
        {"name":"list_node_files","description":"List files under the shared root of a paired lanorch node (requires code_rw).",
         "inputSchema":{"type":"object","properties":{"device":dev,"path":{"type":"string"}},"required":["device"]}},
        {"name":"read_node_file","description":"Read a file from a paired lanorch node (requires code_rw). Path is relative to the node's shared root.",
         "inputSchema":{"type":"object","properties":{"device":dev,"path":{"type":"string"}},"required":["device","path"]}},
        {"name":"write_node_file","description":"Write a file on a paired node (agent or SSH; requires code_rw). DRY RUN unless confirm=true.",
         "inputSchema":{"type":"object","properties":{"device":dev,"path":{"type":"string"},"content":{"type":"string"},"content_b64":{"type":"string"},"confirm":{"type":"boolean","default":false}},"required":["device","path"]}},
        {"name":"deako_probe","description":"Read-only Deako local API check (TCP 23 DEVICE_LIST). Lists switch names and on/off/dim state; never changes them.",
         "inputSchema":{"type":"object","properties":{"device":{"type":"string","description":"optional; default = every Deako-looking device"}}}},
        {"name":"ask","description":"Plain-English request -> structured plan (local Ollama if running, else built-in parser). Read-only plans run when execute=true. Control/write plans are DRY-RUN previews unless confirm=true. Plans that would change read_only / Alarm.com / Qolsys devices are refused (POLICY_DENIED) even with confirm.",
         "inputSchema":{"type":"object","properties":{"text":{"type":"string"},"execute":{"type":"boolean","default":false},"confirm":{"type":"boolean","default":false},"no_llm":{"type":"boolean","default":false},"model":{"type":"string"}},"required":["text"]}},
        {"name":"alerts_list","description":"Read the watcher alert log (new_device, ip_changed, came_online, went_offline, randomized_mac_seen, security_device_seen).",
         "inputSchema":{"type":"object","properties":{"limit":{"type":"integer","default":50},"since":{"type":"string","description":"30m, 2h, 7d, unix seconds or ISO UTC"},"kind":{"type":"string"}}}},
        {"name":"watch_once","description":"Run one read-only watch round: scan, diff against the previous registry, append alerts. No device is changed.",
         "inputSchema":{"type":"object","properties":{"no_govee":{"type":"boolean","default":true}}}},
        {"name":"drop_get_clipboard","description":"Read the shared PC/phone clipboard text from the drop box.","inputSchema":{"type":"object","properties":{}}},
        {"name":"drop_set_clipboard","description":"Set the shared drop-box clipboard text (phone can fetch it).",
         "inputSchema":{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}},
        {"name":"drop_list_files","description":"List files in the drop box.","inputSchema":{"type":"object","properties":{}}},
        {"name":"drop_read_file","description":"Read a file from the drop box (text, or base64 for binary).",
         "inputSchema":{"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}},
        {"name":"drop_put_file","description":"Put a file into the drop box (phone can download it).",
         "inputSchema":{"type":"object","properties":{"name":{"type":"string"},"content":{"type":"string"},"content_b64":{"type":"string"}},"required":["name"]}},
        {"name":"drop_send_to_node","description":"Copy a drop-box file to a paired code_rw node. DRY RUN unless confirm=true.",
         "inputSchema":{"type":"object","properties":{"name":{"type":"string"},"device":dev,"path":{"type":"string"},"confirm":{"type":"boolean","default":false}},"required":["name","device","path"]}}
    ])
}

fn call_tool(ctx: &McpCtx, name: &str, args: &Value) -> Result<Value, String> {
    let s = |k: &str| -> Option<String> {
        match args.get(k) {
            Some(Value::String(v)) => Some(v.clone()),
            Some(Value::Number(n)) => Some(n.to_string()),
            Some(Value::Bool(b)) => Some(if *b { "on".into() } else { "off".into() }),
            _ => None,
        }
    };
    let need = |k: &str| s(k).ok_or_else(|| format!("missing argument '{k}'"));
    let confirm = args.get("confirm").and_then(|c| c.as_bool()).unwrap_or(false);
    let reg = || Registry::load(&ctx.reg_path);
    let store = || DropStore::new(ctx.reg_path.parent().unwrap_or(std::path::Path::new(".")));
    match name {
        "scan_network" => ops::scan_and_merge(&mut reg()?, &ScanOptions::from_json(args)),
        "list_devices" => {
            let r = reg()?;
            let only = args.get("online_only").and_then(|b| b.as_bool()).unwrap_or(false);
            let macs: Vec<String> = r.sorted().into_iter().filter(|d| !only || d.online).map(|d| d.mac.clone()).collect();
            Ok(ops::summarize(&r, &macs))
        }
        "label_device" => {
            let mut r = reg()?;
            let d = r.set_label(&need("device")?, &s("label").unwrap_or_default())?;
            r.save()?;
            Ok(json!(d))
        }
        "set_access_policy" => {
            let mut r = reg()?;
            let d = r.set_policy(&need("device")?, AccessPolicy::parse(&need("policy")?)?)?;
            r.save()?;
            Ok(json!(d))
        }
        "get_device_status" => ops::device_status(&reg()?, &need("device")?),
        "control_device" => ops::control(&reg()?, &need("device")?, &need("action")?, s("value").as_deref(), confirm),
        "list_node_files" => ops::node_list(&reg()?, &need("device")?, &s("path").unwrap_or_default()),
        "read_node_file" => {
            let b = ops::node_read(&reg()?, &need("device")?, &need("path")?)?;
            Ok(match String::from_utf8(b.clone()) {
                Ok(t) => json!({"size": b.len(), "content": t}),
                Err(_) => json!({"size": b.len(), "content_b64": util::b64_encode(&b)}),
            })
        }
        "write_node_file" => {
            let data = match (s("content"), s("content_b64")) {
                (_, Some(b)) => util::b64_decode(&b)?,
                (Some(t), None) => t.into_bytes(),
                _ => return Err("provide content or content_b64".into()),
            };
            ops::node_write(&reg()?, &need("device")?, &need("path")?, &data, confirm)
        }
        "deako_probe" => {
            let mut r = reg()?;
            let keys: Vec<String> = s("device").into_iter().collect();
            let v = ops::deako_probe(&mut r, &keys)?;
            r.save()?;
            Ok(v)
        }
        "ask" => {
            let mut o = AskOptions::default();
            o.execute = args.get("execute").and_then(|v| v.as_bool()).unwrap_or(false);
            o.confirm = confirm;
            o.use_llm = !args.get("no_llm").and_then(|v| v.as_bool()).unwrap_or(false);
            if let Some(m) = s("model") {
                o.model = Some(m);
            }
            planner::ask(&ctx.reg_path, &need("text")?, &o)
        }
        "alerts_list" => {
            let log = AlertLog::load(ctx.reg_path.parent().unwrap_or(std::path::Path::new(".")))?;
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50).clamp(1, watcher::MAX_EVENTS as u64) as usize;
            let since = match s("since") {
                Some(x) => Some(watcher::parse_since(&x, util::now_unix())?),
                None => None,
            };
            Ok(json!({"events": log.query(limit, since, s("kind").as_deref()), "total": log.events.len()}))
        }
        "watch_once" => {
            let mut scan = ScanOptions::default();
            scan.govee = !args.get("no_govee").and_then(|v| v.as_bool()).unwrap_or(true);
            watcher::watch_once(&ctx.reg_path, &WatchOptions { scan, webhook: None, allow_remote_webhook: false })
        }
        "drop_get_clipboard" => Ok(store().get_clipboard()),
        "drop_set_clipboard" => store().set_clipboard(&need("text")?, "mcp"),
        "drop_list_files" => Ok(store().list()),
        "drop_read_file" => {
            let b = store().read_file(&need("name")?)?;
            Ok(match String::from_utf8(b.clone()) {
                Ok(t) => json!({"size": b.len(), "content": t}),
                Err(_) => json!({"size": b.len(), "content_b64": util::b64_encode(&b)}),
            })
        }
        "drop_put_file" => {
            let data = match (s("content"), s("content_b64")) {
                (_, Some(b)) => util::b64_decode(&b)?,
                (Some(t), None) => t.into_bytes(),
                _ => return Err("provide content or content_b64".into()),
            };
            store().put_file(&need("name")?, &data)
        }
        "drop_send_to_node" => ops::drop_send(&reg()?, &store(), &need("name")?, &need("device")?, &need("path")?, confirm),
        _ => Err(format!("unknown tool '{name}'")),
    }
}

/// Handle one JSON-RPC message. Returns None for notifications.
pub fn handle(ctx: &McpCtx, req: &Value) -> Option<Value> {
    let id = req.get("id").cloned()?;
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
    let result: Result<Value, (i64, String)> = match method {
        "initialize" => Ok(json!({
            "protocolVersion": params.get("protocolVersion").and_then(|v| v.as_str()).unwrap_or("2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "lanorch", "version": env!("CARGO_PKG_VERSION")},
            "instructions": "LAN orchestrator. scan_network/list_devices/get_device_status are read-only. control_device and write_node_file are dry runs unless confirm=true. Alarm.com/security devices are hard-locked read_only. ask previews control plans unless confirm=true and always refuses locked devices."
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tools()})),
        "tools/call" => {
            let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            Ok(match call_tool(ctx, name, &args) {
                Ok(v) => json!({"content":[{"type":"text","text": serde_json::to_string_pretty(&v).unwrap_or_default()}], "isError": false}),
                Err(e) => json!({"content":[{"type":"text","text": e}], "isError": true}),
            })
        }
        _ => Err((-32601, format!("method not found: {method}"))),
    };
    Some(match result {
        Ok(r) => json!({"jsonrpc":"2.0","id":id,"result":r}),
        Err((c, msg)) => json!({"jsonrpc":"2.0","id":id,"error":{"code":c,"message":msg}}),
    })
}

/// Handle one raw input line (tolerates a UTF-8 BOM, which Windows PowerShell adds when piping).
pub fn handle_line(ctx: &McpCtx, line: &str) -> Option<Value> {
    let line = line.trim_start_matches('\u{feff}').trim();
    if line.is_empty() {
        return None;
    }
    match serde_json::from_str::<Value>(line) {
        Ok(v) => handle(ctx, &v),
        Err(e) => Some(json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":format!("parse error: {e}")}})),
    }
}

pub fn run_stdio(ctx: McpCtx) -> Result<(), String> {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        if let Some(r) = handle_line(&ctx, &line) {
            writeln!(out, "{r}").map_err(|e| e.to_string())?;
            out.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::obs;

    fn ctx() -> McpCtx {
        let dir = util::temp_dir("mcp");
        let p = dir.join("devices.json");
        let mut r = Registry::new(&p);
        let mut roku = obs("BC:D7:D4:A7:67:67", "192.0.2.126");
        roku.capabilities.push("roku-ecp".into());
        r.merge(vec![obs("B8:3A:9D:A7:52:62", "192.0.2.110"), roku], 1);
        r.save().unwrap();
        McpCtx { reg_path: p }
    }

    fn call(c: &McpCtx, name: &str, args: Value) -> Value {
        handle(c, &json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":name,"arguments":args}})).unwrap()
    }

    #[test]
    fn protocol_basics() {
        let c = ctx();
        let r = handle(&c, &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}})).unwrap();
        assert_eq!(r["result"]["serverInfo"]["name"], "lanorch");
        assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
        assert!(handle(&c, &json!({"jsonrpc":"2.0","method":"notifications/initialized"})).is_none());
        let r = handle(&c, &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).unwrap();
        let names: Vec<&str> = r["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
        for t in [
            "scan_network", "list_devices", "label_device", "get_device_status", "control_device", "set_access_policy", "read_node_file",
            "write_node_file", "list_node_files", "deako_probe", "drop_get_clipboard", "drop_set_clipboard", "drop_list_files",
            "drop_read_file", "drop_put_file", "drop_send_to_node", "ask", "alerts_list", "watch_once",
        ] {
            assert!(names.contains(&t), "{t}");
        }
        let r = handle_line(&c, "\u{feff}{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}").unwrap();
        assert_eq!(r["id"], 9);
        assert_eq!(handle_line(&c, "{not json").unwrap()["error"]["code"], -32700);
        assert!(handle_line(&c, "   ").is_none());
        let r = handle(&c, &json!({"jsonrpc":"2.0","id":3,"method":"bogus"})).unwrap();
        assert_eq!(r["error"]["code"], -32601);
        assert_eq!(r["id"], 3);
    }

    #[test]
    fn tools_and_policy() {
        let c = ctx();
        let r = call(&c, "list_devices", json!({}));
        assert_eq!(r["result"]["isError"], false);
        let r = call(&c, "label_device", json!({"device":"192.0.2.110","label":"Alarm keypad"}));
        assert_eq!(r["result"]["isError"], false);
        // Alarm.com: control, policy change and file writes are all rejected
        for (tool, args) in [
            ("control_device", json!({"device":"192.0.2.110","action":"power_off","confirm":true})),
            ("set_access_policy", json!({"device":"192.0.2.110","policy":"code_rw"})),
            ("write_node_file", json!({"device":"192.0.2.110","path":"a.txt","content":"x","confirm":true})),
            ("read_node_file", json!({"device":"192.0.2.110","path":"a.txt"})),
        ] {
            let r = call(&c, tool, args);
            assert_eq!(r["result"]["isError"], true, "{tool}");
            assert!(r["result"]["content"][0]["text"].as_str().unwrap().starts_with("POLICY_DENIED"), "{tool}");
        }
        // drop box + sending a drop to the Alarm.com device is refused
        assert_eq!(call(&c, "drop_put_file", json!({"name":"hello.txt","content":"hi"}))["result"]["isError"], false);
        assert_eq!(call(&c, "drop_set_clipboard", json!({"text":"clip"}))["result"]["isError"], false);
        assert!(call(&c, "drop_get_clipboard", json!({}))["result"]["content"][0]["text"].as_str().unwrap().contains("clip"));
        let r = call(&c, "drop_send_to_node", json!({"name":"hello.txt","device":"192.0.2.110","path":"hello.txt","confirm":true}));
        assert_eq!(r["result"]["isError"], true);
        assert!(r["result"]["content"][0]["text"].as_str().unwrap().starts_with("POLICY_DENIED"));
        assert_eq!(call(&c, "drop_read_file", json!({"name":"../devices.json"}))["result"]["isError"], true);
        // ask: Alarm.com target refused even with confirm; read-only plan executes
        let r = call(&c, "ask", json!({"text":"turn off 192.0.2.110","confirm":true,"no_llm":true}));
        assert_eq!(r["result"]["isError"], true);
        assert!(r["result"]["content"][0]["text"].as_str().unwrap().starts_with("POLICY_DENIED"));
        let r = call(&c, "ask", json!({"text":"list drop files","execute":true,"no_llm":true}));
        assert_eq!(r["result"]["isError"], false);
        let r = call(&c, "alerts_list", json!({"limit": 3}));
        assert_eq!(r["result"]["isError"], false);
        // Roku control is a dry run without confirm (no network)
        let r = call(&c, "control_device", json!({"device":"BC:D7:D4:A7:67:67","action":"keypress","value":"Home"}));
        assert_eq!(r["result"]["isError"], false);
        assert!(r["result"]["content"][0]["text"].as_str().unwrap().contains("\"dry_run\": true"));
        let r = call(&c, "nope", json!({}));
        assert_eq!(r["result"]["isError"], true);
        let r = call(&c, "label_device", json!({}));
        assert!(r["result"]["content"][0]["text"].as_str().unwrap().contains("missing argument"));
    }
}
