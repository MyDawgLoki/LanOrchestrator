<h1 align="center">LanOrchestrator</h1>

<p align="center">
  A single native Rust binary that maps every device on your home LAN by MAC address, labels and identifies them,
  and controls them safely through a CLI, a localhost HTTP API, an MCP server, or plain English.
</p>

<p align="center">
  <img alt="Language" src="https://img.shields.io/badge/language-Rust-orange">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-7c5cff">
  <img alt="Interfaces" src="https://img.shields.io/badge/interfaces-CLI%20%7C%20HTTP%20%7C%20MCP-0a66c2">
</p>

---

## What it is

LanOrchestrator (`lanorch`) discovers the devices on your local network and stores them in a registry keyed by **MAC address**, so labels and policies survive DHCP IP changes. It identifies devices automatically from several sources and exposes the same operations through four front ends:

1. **A command-line tool** (`lanorch <command>`).
2. **A localhost HTTP API** (`lanorch serve`).
3. **An MCP server** over stdio (`lanorch mcp`), so an AI agent such as Claude, Cursor, DeskDive or Grok Bot can drive it.
4. **Plain English** (`lanorch ask`), planned by a local Ollama model when one is running, or by a built-in offline parser.

Every device has an access policy, security devices are locked to read-only, and every action that changes something is a dry run unless you confirm it.

## How it works

- **Identity by MAC.** `devices.json` (the registry) lives next to `lanorch.exe` unless you pass `--data-dir` or set `LANORCH_DATA_DIR`. A device can be named by MAC (preferred), IP, label or hostname.
- **Several identity sources, in priority order:** your own label (`custom`), the PC running lanorch (`self`), Roku ECP device info (`roku-ecp`), the Govee LAN scan (`govee-lan`), SSDP/UPnP descriptions (`ssdp`), reverse DNS and NetBIOS names (`dns` / `netbios`), and the embedded IEEE OUI vendor table (`oui`). `randomized_mac: true` marks a locally administered (private) MAC, which can change.
- **Few dependencies.** Only `serde` and `serde_json`. Networking, the HTTP server and client, DNS/NetBIOS/SSDP, mDNS and the MCP server use the Rust standard library.

## Features

### Discovery
- Read-only `scan`: ping sweep and ARP table, reverse DNS, NetBIOS, SSDP/UPnP, mDNS/DNS-SD, Roku ECP, Govee LAN and the Deako local API (`DEVICE_LIST` only).
- mDNS uses one-shot legacy unicast queries from a temporary port, so nothing listens on UDP 5353. Turn parts off with `--no-mdns`, `--no-ssdp`, `--no-govee`, `--no-roku`, `--no-deako` or `--no-ping`.
- `mdns` shows the raw mDNS view per host, and `deako probe` reads Deako switch names and on/off/dim state without ever sending a Deako `CONTROL` message.

### Access policies

| Policy | Allows | Default for |
|---|---|---|
| `read_only` | scan, list and status reads | unknown devices, computers, phones, and **always** Alarm.com |
| `control` | adapter actions (Roku keypress/launch/power, Govee on/off/brightness/color) | known smart devices |
| `code_rw` | list, read and write files on a paired node | nothing; must be enabled per device |

- **Alarm.com hard lock:** any device with hostname `ADC-*`, OUI `B8:3A:9D` (Alarm.com), OUI `3C:31:78` (Qolsys IQ alarm panel), or the `alarm.com` tag is forced to `read_only` on discovery, on every scan and on every load of `devices.json`. Control, policy changes, pairing and file operations are refused with `POLICY_DENIED` (HTTP 403 `policy_denied`, MCP `isError: true`).
- Every mutating action is a **dry run** unless you pass `--confirm` (CLI) or `"confirm": true` (API/MCP).

### Control
- Roku: `keypress <Key>`, `launch <appId>`, `power_on`, `power_off`, `power`.
- Govee: `on`, `off`, `brightness <1-100>`, `color <#RRGGBB>`, `color_temp <2000-9000>`.
- Deako: `on` / `off` show only a preview of the message; lanorch never sends Deako commands.

### Paired computers (file and code access)
- Pair a computer you own through a lanorch **agent** (bearer token) or through its existing **OpenSSH** server over SFTP (key auth only; lanorch never stores or asks for passwords).
- Paths are relative to the shared root. Absolute paths, drive letters, UNC paths, `..`, alternate data streams, reserved device names and symlink escapes are rejected, and files are capped at 8 MB.
- Pairing is refused for read-only-locked, IoT, phone, network and security devices.

### PC and phone drop box
- A shared clipboard and file drop folder between the PC and a phone, protected by a private token.
- Limits: plain file names only, 25 MB per file, 500 files, 1 GB total, and 1 MB of clipboard text.
- With `serve --bind 0.0.0.0`, other devices can reach only `/health` and the token-protected `/api/drop/*` endpoints; the device API stays loopback-only.

### Plain English and voice
- `lanorch ask "turn off kitchen light"` builds a plan. If Ollama is running on `127.0.0.1:11434`, it proposes one JSON plan, which lanorch validates: the tool must be on lanorch's own list, every device must be in the registry, and the "mutating" flag is recomputed locally.
- Read-only plans only run with `--execute`. Control, write and clipboard-set plans are dry-run previews unless `--confirm`.
- `--audio file.wav` transcribes locally with whisper.cpp first. Nothing is downloaded.

### Watcher, alerts and diagnostics
- `watch` scans, compares with the previous registry and records `new_device`, `ip_changed`, `came_online`, `went_offline`, `randomized_mac_seen` and `security_device_seen` events in `alerts.json` (newest 500). An optional webhook posts new events to loopback, or elsewhere only with `--allow-remote-webhook`.
- `doctor` reports the environment (data dir, registry, alerts, drop token status, OpenSSH, Ollama, Whisper, OpenSky, DeskDive, firewall rules and network profiles). It only reads.
- `mcp-config --client claude|cursor|opencode|deskdive|opensky` prints ready-to-paste MCP wiring.

## Command reference

```text
lanorch scan [--json] [--subnet CIDR] [--timeout MS] [--no-ping] [--no-govee] [--no-ssdp] [--no-roku] [--no-mdns] [--no-deako]
lanorch mdns [--json] [--timeout MS]
lanorch deako probe [device...] [--json]
lanorch list [--json] [--online]
lanorch show <device>
lanorch label <device> "<Label>"
lanorch notes <device> "<text>"
lanorch policy <device> <read_only|control|code_rw>
lanorch status <device>
lanorch control <device> <action> [value] [--confirm]
lanorch node pair <device> --url http://<ip>:7879 --token-file <file>
lanorch node pair <device> --ssh-user <user> --root <remote-dir> [--ssh-host H] [--ssh-port 22] [--identity <key-file>] [--accept-new-host-key]
lanorch node unpair <device>
lanorch node ls <device> [path]
lanorch node read <device> <path> [--out <local-file>]
lanorch node write <device> <path> --from <local-file> [--confirm]
lanorch agent --root <dir> --token-file <file> [--bind 0.0.0.0:7879] [--read-only]
lanorch gen-token <file>
lanorch drop init | token | clip | ls | get | put | rm | send
lanorch serve [--port 7878] [--bind 127.0.0.1]
lanorch mcp
lanorch ask "<request>" [--execute] [--confirm] [--no-llm] [--model M] [--ollama-url URL] [--llm-timeout SECS] [--audio file.wav] [--json]
lanorch watch [--once] [--interval SECS] [--count N] [--no-govee] [--webhook URL] [--allow-remote-webhook] [--json]
lanorch alerts [--limit N] [--since 2h|7d|ISO] [--kind K] [--clear] [--json]
lanorch doctor [--json] [--no-system]
lanorch mcp-config [--client claude|cursor|opencode|deskdive|opensky]
```

Run `lanorch --help` for the full description of every command.

## HTTP API and MCP

`lanorch serve` listens on `127.0.0.1:7878` by default. POST requests need the header `X-Lanorch: 1`, and requests with an `Origin` header are refused (protection against browser CSRF).

| Method | Path |
|---|---|
| GET | `/health`, `/devices`, `/devices/:dev`, `/devices/:dev/status` |
| POST | `/scan`, `/devices/:dev/label`, `/devices/:dev/notes`, `/devices/:dev/policy`, `/devices/:dev/action` |
| POST | `/devices/:dev/files/list`, `/devices/:dev/files/read`, `/devices/:dev/files/write` |
| POST | `/api/ask` |
| GET | `/api/alerts?limit=50&since=24h&kind=new_device` |
| GET/POST/DELETE | `/api/drop/clipboard`, `/api/drop/files`, `/api/drop/files/<name>` (token required) |

MCP tools (19): `scan_network`, `list_devices`, `label_device`, `set_access_policy`, `get_device_status`, `control_device`, `list_node_files`, `read_node_file`, `write_node_file`, `deako_probe`, `drop_get_clipboard`, `drop_set_clipboard`, `drop_list_files`, `drop_read_file`, `drop_put_file`, `drop_send_to_node`, `ask`, `alerts_list`, `watch_once`.

Example MCP client configuration:

```json
{ "mcpServers": { "lanorch": { "command": "lanorch", "args": ["mcp"] } } }
```

Use the full path to `lanorch.exe` if it is not on your PATH.

## Requirements

- Windows or Linux on the local network you want to map.
- To build: a recent stable [Rust toolchain](https://rustup.rs/).
- Optional: Ollama for plain-English planning, whisper.cpp for voice, the system OpenSSH client for SSH pairings.

## Build from source

```powershell
git clone https://github.com/MyDawgLoki/LanOrchestrator.git
cd LanOrchestrator
cargo build --release
cargo test
```

The binary is `target/release/lanorch.exe` (`lanorch` on Linux).

## How to use

```powershell
lanorch scan                          # read-only scan, prints the labeled table
lanorch list                          # registry only, no network traffic
lanorch label 00:11:22:33:44:55 "Office printer"
lanorch status "Living Room TV"
lanorch control "Kitchen light" off   # dry run: shows what it would send
lanorch control "Kitchen light" off --confirm
lanorch serve                         # HTTP API on 127.0.0.1:7878
lanorch mcp                           # MCP server over stdio
```

Paired node over the lanorch agent:

```powershell
# on the node
lanorch gen-token C:/lanorch/node.token
lanorch agent --root D:/SharedCode --token-file C:/lanorch/node.token
# on the controller (copy the token file over yourself)
lanorch node pair <mac> --url http://192.0.2.50:7879 --token-file C:/lanorch/node.token
lanorch policy <mac> code_rw
lanorch node ls <mac> src
lanorch node read <mac> src/main.rs
lanorch node write <mac> src/main.rs --from ./main.rs --confirm
```

Phone drop box:

```powershell
lanorch drop init
lanorch drop token          # paste into your phone's shortcuts; keep it private
lanorch serve --bind 0.0.0.0
```

## Notes and limits

- Govee discovery needs inbound UDP 4002. If the firewall has no rule for `lanorch`, the Govee scan gets no replies. lanorch never changes firewall settings.
- Scanning covers the PC's /24 (or `--subnet` /22 to /30). Sleeping devices may not answer every scan.
- Roku control needs **Control by mobile apps** enabled on the Roku.
- The first time the agent or `serve --bind 0.0.0.0` listens on the LAN, Windows Firewall asks whether to allow it. Allow it on Private networks only.
- lanorch never registers scheduled tasks or services by itself.

## Project layout

| Path | Contents |
| --- | --- |
| `src/main.rs` | CLI parsing and command dispatch |
| `src/scanner.rs`, `src/mdns.rs`, `src/mac.rs`, `src/oui.rs`, `src/oui_data.tsv` | Discovery and identity |
| `src/registry.rs`, `src/policy.rs` | MAC-keyed registry and access policies |
| `src/adapters/` | Roku, Govee, Deako, node and SSH adapters |
| `src/http.rs`, `src/server.rs`, `src/mcp.rs` | HTTP API and MCP server |
| `src/drop.rs` | Clipboard and file drop box |
| `src/planner.rs`, `src/watcher.rs`, `src/doctor.rs`, `src/ops.rs` | Plain-English planner, watcher/alerts, diagnostics and operations |

## Contributing

LanOrchestrator is open source, and you are welcome to fork it and create your own branches. Only the maintainer can commit to this repository directly. If you want a change included, open a pull request from your fork; nothing is merged without the maintainer's approval.
