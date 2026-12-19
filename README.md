# lanorch — cross-device LAN orchestrator (Milestone 3)

A single native Rust binary (no runtime, no Electron) that maps every device on the home LAN, keyed by
**MAC address** so labels and policies survive DHCP IP changes. It identifies devices automatically and
exposes the same operations through a CLI, a localhost HTTP API, and an MCP server, so Claude Code, Cursor,
DeskDive, OpenSky or Grok Bot can drive it.

## Quick start (WorkstationPC)

```powershell
cd C:\Tools\LanOrchestrator
.lanorch.exe scan            # read-only scan, prints the labeled table
.lanorch.exe list            # registry only, no network traffic
.lanorch.exe label 00:C5:26:A7:8D:4C "Office printer"
.lanorch.exe status "Roku Streambar Pro"
```

`devices.json` (the registry) lives next to `lanorch.exe` unless you pass `--data-dir` or set `LANORCH_DATA_DIR`.

## How a device gets its identity (highest priority first)

| Source | What it is |
|---|---|
| `custom` | Your label (`lanorch label`), stored by MAC. A small example list of known devices is pre-seeded. |
| `self` | The PC running lanorch |
| `roku-ecp` | `GET http://<ip>:8060/query/device-info` → exact vendor/model/serial, TV vs Streambar |
| `govee-lan` | Govee LAN UDP scan (239.255.255.250:4001 → replies on 4002) → exact SKU (e.g. H615C) |
| `ssdp` | UPnP M-SEARCH + device description (friendlyName / manufacturer / model) |
| `dns` / `netbios` | Reverse DNS (PTR via the router) and NetBIOS names, with hostname patterns (ADC-*, Deako*, iPhone*, DESKTOP-*, …) |
| `oui` | Embedded IEEE OUI vendor table (~12k home-network vendor prefixes) |
| `unknown` | Nothing matched |

`randomized_mac: true` means the MAC is locally administered (private Wi-Fi address on phones/watches), so it
can change and has no vendor.

## Access policies

| Policy | Allows | Default for |
|---|---|---|
| `read_only` | scan, list, status reads | unknown devices, computers, phones — **always** Alarm.com |
| `control` | adapter actions (Roku keypress/launch/power, Govee on/off/brightness/color) | known smart devices (TV, lights, switches, garage, appliances) |
| `code_rw` | list/read/write files on a **paired lanorch node** | nothing — must be enabled per device |

**Alarm.com hard lock:** any device with hostname `ADC-*`, OUI `B8:3A:9D` (Alarm.com), OUI `3C:31:78` (Qolsys IQ
alarm panel), or the `alarm.com` tag is forced to `read_only` on discovery, on every scan, and on every load of
`devices.json` (hand edits can't unlock it). Control, policy changes, pairing and file operations are refused with
`POLICY_DENIED` in the CLI, HTTP API (403 `policy_denied`) and MCP (`isError: true`). Local labels and notes are still allowed.

Every mutating action is a **dry run** unless you pass `--confirm` (CLI) or `"confirm": true` (API/MCP).

## Paired-node file/code access

For computers you own. Nothing is reachable unless the node's owner runs the agent:

```powershell
# on the node
lanorch gen-token C:lanorch
ode.token
lanorch agent --root D:SharedCode --token-file C:lanorch
ode.token [--read-only]
# on the controller (copy the token file over yourself)
lanorch node pair <mac> --url http://192.0.2.50:7879 --token-file C:lanorch
ode.token
lanorch policy <mac> code_rw
lanorch node ls <mac> src
lanorch node read <mac> src/main.rs
lanorch node write <mac> src/main.rs --from .main.rs --confirm
```

Paths are relative to the shared root; absolute paths, drive letters, UNC paths, `..`, alternate data streams,
reserved device names and symlink/junction escapes are rejected. Every request needs the bearer token
(constant-time compared), and files are capped at 8 MB. The token value is never stored in `devices.json`, only its file path.
The agent listens on the LAN, so Windows Firewall will ask about it the first time you run it.

## HTTP API (127.0.0.1 only)

`lanorch serve --port 7878`. POST requests need the header `X-Lanorch: 1`, and requests with an `Origin` header are refused
(protection against browser CSRF).

| Method | Path | Body |
|---|---|---|
| GET | /health, /devices, /devices/:dev, /devices/:dev/status | |
| POST | /scan | `{subnet?, timeout_ms?}` |
| POST | /devices/:dev/label | `{label}` |
| POST | /devices/:dev/notes | `{notes}` |
| POST | /devices/:dev/policy | `{policy}` |
| POST | /devices/:dev/action | `{action, value?, confirm?}` |
| POST | /devices/:dev/files/list, /read, /write | `{path, content? / content_b64?, confirm?}` |

## MCP

`lanorch mcp` (stdio). Tools: `scan_network`, `list_devices`, `label_device`, `set_access_policy`, `get_device_status`, `control_device`, `list_node_files`, `read_node_file`, `write_node_file`.

Example client config:
```json
{ "mcpServers": { "lanorch": { "command": "C:\Tools\LanOrchestrator\lanorch.exe", "args": ["mcp"] } } }
```

## Milestone 2 additions

### Discovery: mDNS + SSDP/UPnP (read-only)
- `scan` now also asks mDNS/DNS-SD (Bonjour) who is out there. It uses one-shot "legacy unicast" queries from a
  temporary port: nothing listens on UDP 5353 and no inbound firewall rule is needed. SSDP M-SEARCH + UPnP
  description fetch were already part of the scan.
- Turn either off with `--no-mdns` / `--no-ssdp`. `lanorch mdns [--json]` shows the raw mDNS view per host
  (hostname, services such as `_amzn-wplay._tcp`, instance names, TXT model hints).

### Deako (read-only)
- `lanorch deako probe [device...]` connects to TCP 23 on each Deako switch (or on the ones you name) and sends a
  single `DEVICE_LIST` request, the same one the Deako app / pydeako uses. It shows the switch names it reports and
  their on/off/dim state. lanorch never sends a Deako `CONTROL` message. `lanorch control <deako> on|off` only shows
  the message it *would* send, even with `--confirm`.
- `scan` runs the same probe on devices that look like Deako (by hostname or a `_deako._tcp` mDNS service). Switches
  that answer get the `deako-local` capability. Skip it with `--no-deako`.

### SSH/SFTP node transport
Pair a computer you own over its existing OpenSSH server (key auth only; lanorch never stores or asks for passwords):

    lanorch node pair <device> --ssh-user user --root /home/user/code [--ssh-host 192.0.2.50] [--ssh-port 22] [--identity C:\Users\me\.ssh\id_ed25519] [--accept-new-host-key]
    lanorch policy <device> code_rw          # explicit opt-in; required for ls/read/write
    lanorch node ls <device> src
    lanorch node read <device> src/main.rs
    lanorch node write <device> notes/todo.md --from todo.md --confirm

- It runs the system `sftp` (Windows: C:\Windows\System32\OpenSSH) with BatchMode, StrictHostKeyChecking=yes
  (`--accept-new-host-key` switches to accept-new for the first connection) and an 8s timeout.
- Every remote path is joined onto `--root` and validated first: no `..`, no absolute paths, no shell or glob
  characters, no quotes.
- Pairing is refused for read-only-locked, IoT, phone, network and security devices. Alarm.com/Qolsys devices can
  never be paired or written to, whatever is in devices.json.

### PC <-> iPhone drop box (clipboard + files)
    lanorch drop init                         # creates <data-dir>\drop\ and a private token (never overwritten)
    lanorch drop token                        # print the token to paste into the Shortcuts below
    lanorch drop clip "some text"             # set the shared clipboard   (--from-clipboard: take the Windows clipboard)
    lanorch drop clip [--to-clipboard]        # read it (optionally copy it to the Windows clipboard)
    lanorch drop ls | get <name> [--out F] | put <file> [--name N] | rm <name>
    lanorch drop send <name> <device> <remote-path> [--confirm]   # to a paired code_rw node

Files live only in `drop\files\`. The limits are: plain file names only (no folders, `..` or device names), 25 MB per
file, 500 files, 1 GB in total, and 1 MB of clipboard text.

HTTP (every call needs `Authorization: Bearer <token>` or `X-Lanorch-Token: <token>`):

| Method | Path | Body / result |
|---|---|---|
| GET  | /api/drop/clipboard[?format=text] | JSON {text, updated_at} or plain text |
| POST | /api/drop/clipboard | JSON {"text": "..."} or a raw text body |
| GET  | /api/drop/files | {files:[{name,size,modified}], count, total_bytes} |
| POST | /api/drop/files?name=<file> | raw bytes (or an X-Filename header, or JSON {name, content_b64}) |
| GET  | /api/drop/files/<name> | the file bytes |
| DELETE | /api/drop/files/<name> | deletes it |

**Phone access:** run `lanorch serve --bind 0.0.0.0` (it refuses to start in LAN mode before `drop init`). Other
devices can then reach only `/health` and `/api/drop/*`; the device/registry API stays loopback-only. The first LAN
start makes **Windows Firewall ask whether to allow lanorch.exe**. Allow it on *Private* networks only. Ethernet 6 is
currently classed *Public*, so either switch it to Private in Settings > Network or allow Public, knowingly. Without
`--bind` the server stays on 127.0.0.1 and no prompt appears.

#### iOS Shortcuts (replace PC_IP with the PC`s address, e.g. 192.0.2.x, and TOKEN with `lanorch drop token`)
1. **Send clipboard to PC**: *Get Clipboard* -> *Get Contents of URL*
   - URL `http://PC_IP:7878/api/drop/clipboard`, Method **POST**
   - Headers: `Authorization` = `Bearer TOKEN`
   - Request Body **JSON**: key `text` (Text) = *Clipboard*
2. **Get PC clipboard**: *Get Contents of URL* `http://PC_IP:7878/api/drop/clipboard?format=text` (GET, same header)
   -> *Copy to Clipboard*.
3. **Send to PC** (turn on *Show in Share Sheet*, accepting Images and Files): *Get Details of Files* (Name) of
   *Shortcut Input* -> *URL Encode* -> *Get Contents of URL*
   - URL `http://PC_IP:7878/api/drop/files?name=[URL Encoded Text]`, Method **POST**
   - Header `Authorization` = `Bearer TOKEN`
   - Request Body **File** = *Shortcut Input*
4. **Get file from PC**:
   - *Get Contents of URL* `http://PC_IP:7878/api/drop/files` (header as above)
   - *Get Dictionary Value* `files`, then *Repeat with Each* -> *Get Dictionary Value* `name`
   - *Choose from List* -> *URL Encode*
   - *Get Contents of URL* `http://PC_IP:7878/api/drop/files/[URL Encoded Text]` -> *Save File* (or *Quick Look*).

On the PC, `lanorch drop clip --to-clipboard` puts text the phone sent onto the Windows clipboard, and
`lanorch drop clip --from-clipboard` shares the Windows clipboard with the phone.

### MCP tools added
`deako_probe`, `drop_get_clipboard`, `drop_set_clipboard`, `drop_list_files`, `drop_read_file`, `drop_put_file`,
`drop_send_to_node` (a dry run unless confirm=true; needs code_rw). The node tools also work over SSH pairings.

## Milestone 3 additions

### `lanorch ask`: plain English, optional local LLM
    lanorch ask "show devices" --execute
    lanorch ask "check roku status" --execute
    lanorch ask "check deako lights" --execute
    lanorch ask "turn off kitchen light"            # DRY RUN preview (shows the exact message it would send)
    lanorch ask "mute living room tv" --confirm     # only now is anything sent (needs access_policy control)
    lanorch ask "turn off the alarm" --confirm      # POLICY_DENIED: Alarm.com/Qolsys stay read_only, always

- **Planner.** If Ollama is running on this PC (http://127.0.0.1:11434), lanorch sends it the request plus the
  device list (names, types, policies, locks) and asks for one JSON plan. lanorch then validates that plan:
  - the tool must be on lanorch`s own list;
  - every device must be in the registry;
  - the "mutating" flag is recomputed locally and never trusted from the model.
  If Ollama isn`t running, or its reply fails validation, the built-in parser takes over (always offline). Use
  `--no-llm` to skip the model.
- **Model selection.** The model comes from `--model`, then `LANORCH_OLLAMA_MODEL`, then the first installed model.
  `--ollama-url` (or `LANORCH_OLLAMA_URL`) must point at localhost. lanorch never pulls models.
- **Safety gate** (the same for the CLI, `POST /api/ask` and the MCP `ask` tool):
  - Read-only plans only show the plan unless `--execute` / `execute=true`.
  - Control, write and clipboard-set plans always return a dry-run preview unless `--confirm` / `confirm=true`.
  - Deako stays preview-only.
  - Any mutating plan that touches a read_only device, or an Alarm.com/Qolsys device, fails with `POLICY_DENIED`.
    Confirm doesn`t change that.
- **Voice.** `lanorch ask --audio cmd.wav` transcribes on this PC with a local Whisper CLI first. It looks in
  `--whisper-bin`, then PATH, then C:\Tools (3 levels deep) for whisper.cpp`s `whisper-cli.exe` with a
  `ggml-*.bin` model beside it, or in a `models` folder (or pass `--whisper-model`). Nothing is downloaded. If no
  Whisper is found, it tells you where to put it (`C:\Tools\Whisper\`).

### Watcher and alerts (read-only)
    lanorch watch --once --no-govee                 # one scan + diff -> alerts.json
    lanorch watch --interval 600 --no-govee         # keep watching (Ctrl+C stops it)
    lanorch alerts --limit 20 --since 24h
    lanorch alerts --kind new_device --json
    lanorch alerts --clear

- **Event kinds:** `new_device`, `ip_changed`, `came_online`, `went_offline`, `randomized_mac_seen` and
  `security_device_seen`. `alerts.json` keeps the newest 500.
- **Webhook.** `--webhook http://127.0.0.1:PORT/path` POSTs `{"source":"lanorch","events":[...]}` when there are
  new events. Hosts other than loopback are refused unless you add `--allow-remote-webhook`.
- **Scheduling.** lanorch never registers tasks or services by itself. If you want a scheduled watch, run one of
  these yourself from an elevated prompt:

      schtasks /Create /TN "lanorch watch" /SC MINUTE /MO 15 /RU SYSTEM /TR "\"C:\Tools\LanOrchestrator\lanorch.exe\" watch --once --no-govee" /F

  `/RU SYSTEM` runs it hidden. Without it the task runs as you and flashes a console window each time. Remove it with
  `schtasks /Delete /TN "lanorch watch" /F`.

### `lanorch doctor` and `lanorch mcp-config`
- **doctor** (`--json` gives machine-readable output) reports:
  - the binary path, data dir and registry stats, including the locked Alarm.com/Qolsys devices;
  - the alert count and drop-token status (never the token itself);
  - where ssh/sftp are, whether Ollama answers (or where it`s installed and which models are on disk);
  - whether Whisper is present, and the OpenSky and DeskDive paths;
  - how many firewall rules mention lanorch, and the network profiles.
  It only reads.
- **mcp-config** (`--client claude|cursor|opencode|deskdive|opensky`) prints ready-to-paste wiring. DeskDive is an MCP
  server itself, so attach both to the same agent. OpenSky 0.6 has no MCP client: share the local Ollama with it
  (Connect your own server -> http://localhost:11434/v1) and call lanorch through `ask` or the HTTP API.

### New HTTP endpoints (loopback only)
- `POST /api/ask` takes `{"text": "...", "execute": bool, "confirm": bool, "no_llm": bool, "model": "..."}`. It needs
  the `X-Lanorch: 1` header. A policy refusal returns 403 `policy_denied`.
- `GET /api/alerts?limit=50&since=24h&kind=new_device`.

### New MCP tools
`ask`, `alerts_list`, `watch_once` (19 tools in total).

## Build & test

```
cargo test            # 52 unit tests
cargo build --release # target/release/lanorch(.exe)
```
Only two dependencies are used: serde and serde_json. Networking, the HTTP server/client, DNS/NetBIOS/SSDP and the MCP server all use only the Rust standard library.

## Notes / limits (M1)
- Govee discovery needs inbound UDP 4002. If Windows Firewall has no rule for lanorch.exe, the Govee scan
  gets no replies; the strip is still identified by its MAC/seed label. lanorch never changes firewall settings.
- Scanning covers the PC's /24 (or `--subnet` /22–/30). Devices that are asleep may not answer every scan.
- Roku control needs "Control by mobile apps" enabled on the Roku.
