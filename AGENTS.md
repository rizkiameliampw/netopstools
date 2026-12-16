# NetOpsTools (`apps/desktop/netopstools`)

Windows native network diagnostics & multi-session console suite (Rust + Tauri v2 + CLI/TUI) for IT/OT technician laptops.

## Rules (Inherits `D:\AG-Projects\AGENTS.md`)
- **Clean Git Repo:** Keep blueprints, audit notes, and phase docs in `D:\AG-Projects\docs\projects\netopstools\`. Keep `.mxtsessions` exports, local vaults, and sensitive backups in `D:\AG-Projects\_local-backups\netopstools\`.
- **100% Offline-First:** Zero runtime CDNs, external fonts, or telemetry. All frontend assets, icons, `xterm.js`, charts, and default OUI database must be bundled locally.
- **Security:** Never hardcode credentials or store plaintext passwords. Use Windows DPAPI (`CryptProtectData`) by default and Argon2id + AES-256-GCM for portable/master-password vaults.
- **Legacy OT/Network Compatibility:** Maintain legacy SSH negotiation support (`ssh-rsa`, `diffie-hellman-group14-sha1`, `aes128-cbc`, `hmac-sha1`) for Ruijie RGOS, older Cisco/FortiGate/WLC/MikroTik gear.
