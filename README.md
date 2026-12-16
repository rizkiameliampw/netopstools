# NetOpsTools

**Offline-first Windows network diagnostics & multi-session console suite** built in **Rust + Tauri v2**, designed for IT/OT field technicians working across both enterprise networks and air-gapped industrial networks (PCN / UCN).

## Features

### Network Diagnostics
- **ICMP Ping (No-Admin Win32):** Native `IcmpSendEcho` (`Iphlpapi.dll`) with per-host session tabs, **Continuous (`-t`)** / **Counted (`-n`)** modes, **Side-by-Side Compare** view, live RTT sparkline, and `Stop All`.
- **TCP Ping (`tcping`):** Continuous TCP reachability & RTT monitor distinguishing `OPEN` (SYN-ACK), `REFUSED` (RST — proves host is up even when ICMP is blocked), and `TIMEOUT`. Includes quick **OT/Industrial** (`502` Modbus, `4840` OPC-UA, `102` S7, `44818` EtherNet/IP, `20000` DNP3, `2404` IEC-104) and **IT** port presets.
- **ICMP Traceroute:** No-admin Win32 live hop-by-hop traceroute with optional Reverse DNS (PTR) lookup.
- **Async TCP Port Scanner:** Bounded high-concurrency scanner with `OT Industrial`, `Common IT`, `Nmap Top 1000`, and `Custom` presets.
- **LAN / Subnet Scanner:** Auto-detects Windows adapters (`GetAdaptersAddresses`), scans via Win32 `SendARP` + ICMP fallback, resolves **Reverse DNS (PTR)** (highlights unmapped/stray hosts), and performs instant **Offline OUI vendor lookup** (40,706 IEEE prefixes bundled).
- **DNS Lookup:** Native RFC 1035 UDP resolver (`A`, `AAAA`, `CNAME`, `MX`, `NS`, `PTR`, `TXT`, `SRV`, `SOA`) with auto-detected Windows System DNS and custom server support.
- **WiFi Scanner & Spectrum Analyzer:** Native Windows `WlanApi` BSSID scanner with virtual multi-SSID OUI masking (Ruijie / UniFi), dynamic grouping (`No Group | AP | SSID | Vendor | CH`), collapsible AP cards, configurable auto-scan interval, **AP Base-MAC CSV Mapper**, and **2.4 / 5 / 6 GHz SVG Spectrum** chart.
- **Wake on LAN (WoL):** 102-byte UDP Magic Packet broadcast (port `9`/`7`) with one-click trigger from LAN Scanner.
- **IPv4 Subnet Calculator & OUI Lookup:** Instant CIDR math, binary mask, and offline MAC vendor lookup (supports `:`, `-`, and Cisco `.` notation).
- **Watcher:** Continuous background ICMP / TCP port health monitor with Uptime %, Outage Event Log (`UP ↔ DOWN`), offline audio alert, and sidebar `DOWN` badge.

### Multi-Session Console & Credential Vault
- **SSH (`russh`):** Modern **and legacy network-gear compatibility** (`ssh-rsa`, `diffie-hellman-group14-sha1`, `diffie-hellman-group-exchange-sha1`, `diffie-hellman-group1-sha1`, `ecdh-sha2-nistp*`, `aes*-cbc`, `hmac-sha1`) with Password, Keyboard-Interactive (TACACS+), Private Key, and interactive terminal `login as:` / `password:` prompting.
- **Telnet & Serial (COM):** Async RFC 854 IAC Telnet + auto-detected Windows USB-to-Serial `COM` ports (`9600`–`115200` baud).
- **Multi-Tab `xterm.js` Terminal:** Bundled `Liberation Mono` font, customizable font/colors, **Syntax Highlighting Profiles** (`Network Device`, `Linux / Server`, custom regex rules), automatic `.log` capture, and PuTTY/MobaXterm **select-to-copy + right-click paste**.
- **Saved Sessions & DPAPI Vault:** Collapsible nested folder tree with **Drag & Drop**, MobaXterm `.mxtsessions` importer, and reusable named credentials encrypted at rest via **Windows DPAPI**.

## Download & Install

Grab the latest binaries from **[Releases](../../releases)**:

| File | Description |
|---|---|
| `NetOpsTools_0.1.0_x64-setup.exe` | **Windows NSIS Installer** (per-user, no Admin required, adds Start Menu shortcut) |
| `netopstools-gui.exe` | **Portable single `.exe`** — run anywhere with zero install |
| `netopstools.exe` | **CLI companion** (`ping`, `tcping`, `scan`, `lan`, `trace`, `dns`, `wifi`, `wol`, `ipcalc`, `oui`) |

### Portable Mode (USB / Air-Gapped)
Create an empty file named `portable.flag` in the same folder as `netopstools-gui.exe`. The SQLite database (`netopstools.db`), OUI cache (`oui.tsv`), and terminal logs (`logs/`) will be stored in `.\data\` next to the executable instead of `%LOCALAPPDATA%\NetOpsTools\`.

## CLI Examples

```powershell
netopstools.exe info
netopstools.exe ping 192.168.1.1 -c 4
netopstools.exe tcping 10.10.1.50 502 -c 4
netopstools.exe scan 192.168.1.1 --preset ot
netopstools.exe lan 192.168.1.0/24 --resolve-dns
netopstools.exe trace 8.8.8.8 --resolve-dns
netopstools.exe dns example.com -t A
netopstools.exe wifi
netopstools.exe ipcalc 172.16.0.10/24
netopstools.exe oui 0000.0c11.2233
```

## Build from Source

### Prerequisites (Windows)
- Rust stable (MSVC toolchain) + Visual Studio Build Tools 2022 (Desktop development with C++ & Windows SDK)
- Node.js LTS + npm

### Commands
```powershell
# Run desktop app in dev mode
cd crates\netopstools-gui
npm install
npm run tauri dev

# Build optimized Release NSIS installer + standalone GUI
npm run tauri build

# Run workspace tests
cd ..\..
cargo test --workspace
```

## License

MIT
