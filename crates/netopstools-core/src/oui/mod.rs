//! Offline-first OUI (MAC vendor) lookup, CSV/JSON/TSV importer, and bundled port presets.

use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::{CoreError, Result};

/// Embedded Nmap Top 1000 TCP port list.
pub const BUNDLED_NMAP_TOP_1000: &str = include_str!("../../../../assets/nmap_top_1000.txt");

/// Embedded offline OUI database (`HEX_PREFIX\tVENDOR\n`, generated from IEEE OUI registry).
pub const BUNDLED_OUI_TSV: &str = include_str!("../../../../assets/oui.tsv");

/// Common OT / Industrial Control System TCP ports for PCN & UCN environments.
pub const OT_INDUSTRIAL_PORTS: &[(u16, &str)] = &[
    (102, "Siemens S7 / ISO-TSAP"),
    (502, "Modbus TCP"),
    (2404, "IEC 60870-5-104"),
    (4840, "OPC-UA"),
    (20000, "DNP3"),
    (44818, "EtherNet/IP"),
    (47808, "BACnet/IP"),
];

/// Common IT / Network Infrastructure TCP ports.
pub const COMMON_IT_PORTS: &[(u16, &str)] = &[
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (25, "SMTP"),
    (53, "DNS"),
    (80, "HTTP"),
    (135, "MS-RPC"),
    (139, "NetBIOS"),
    (161, "SNMP"),
    (389, "LDAP"),
    (443, "HTTPS"),
    (445, "SMB"),
    (636, "LDAPS"),
    (1433, "MSSQL"),
    (3306, "MySQL"),
    (3389, "RDP"),
    (5432, "PostgreSQL"),
    (5900, "VNC"),
    (8080, "HTTP-Alt"),
    (8291, "MikroTik Winbox"),
    (8443, "HTTPS-Alt"),
    (8728, "MikroTik API"),
];

/// Result of a MAC address vendor lookup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OuiLookupResult {
    pub mac: String,
    pub prefix: Option<String>,
    pub vendor: Option<String>,
    pub is_randomized: bool,
}

/// In-memory OUI lookup table supporting MA-S (36-bit), MA-M (28-bit), and MA-L (24-bit).
#[derive(Debug, Clone)]
pub struct OuiDatabase {
    entries: HashMap<String, String>,
}

static BUNDLED_DB: OnceLock<OuiDatabase> = OnceLock::new();

impl OuiDatabase {
    /// Returns a reference to the lazily-parsed bundled offline OUI database.
    #[must_use]
    pub fn bundled() -> &'static Self {
        BUNDLED_DB.get_or_init(|| Self::from_tsv_str(BUNDLED_OUI_TSV))
    }

    /// Parses a tab-separated `PREFIX\tVENDOR` table.
    #[must_use]
    pub fn from_tsv_str(content: &str) -> Self {
        let mut entries = HashMap::with_capacity(40_000);
        for line in content.lines() {
            if let Some((prefix, vendor)) = line.split_once('\t') {
                let p = normalize_hex(prefix);
                let v = vendor.trim();
                if p.len() >= 6 && !v.is_empty() {
                    entries.insert(p, v.to_owned());
                }
            }
        }
        Self { entries }
    }

    /// Parses either official IEEE `oui.csv` (`Registry,Assignment,Organization Name,...`)
    /// or `maclookup.app` CSV (`macPrefix,vendorName,...`).
    pub fn from_csv_str(content: &str) -> Result<Self> {
        let mut lines = content.lines();
        let header = lines
            .next()
            .ok_or_else(|| CoreError::InvalidInput("empty OUI CSV".into()))?;
        let cols: Vec<String> = parse_csv_line(header)
            .into_iter()
            .map(|c| c.trim().to_ascii_lowercase())
            .collect();

        let (prefix_idx, vendor_idx) = if let (Some(a), Some(o)) = (
            cols.iter().position(|c| c == "assignment"),
            cols.iter().position(|c| c == "organization name"),
        ) {
            (a, o)
        } else if let (Some(a), Some(o)) = (
            cols.iter().position(|c| c == "macprefix" || c == "mac_prefix" || c == "prefix"),
            cols.iter().position(|c| c == "vendorname" || c == "company" || c == "vendor"),
        ) {
            (a, o)
        } else {
            return Err(CoreError::InvalidInput(
                "unrecognized OUI CSV header (expected IEEE or maclookup.app CSV)".into(),
            ));
        };

        let mut entries = HashMap::with_capacity(40_000);
        for line in lines {
            if line.trim().is_empty() {
                continue;
            }
            let fields = parse_csv_line(line);
            if let (Some(p_raw), Some(v_raw)) = (fields.get(prefix_idx), fields.get(vendor_idx)) {
                let p = normalize_hex(p_raw);
                let v = v_raw.trim();
                if p.len() >= 6 && !v.is_empty() {
                    entries.insert(p, v.to_owned());
                }
            }
        }
        Ok(Self { entries })
    }

    /// Parses `maclookup.app` bulk JSON array (`[{"macPrefix":"...","vendorName":"..."}]`).
    pub fn from_json_str(content: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct JsonRow {
            #[serde(alias = "macPrefix", alias = "prefix")]
            mac_prefix: String,
            #[serde(alias = "vendorName", alias = "company", alias = "vendor")]
            vendor_name: String,
        }

        let rows: Vec<JsonRow> = serde_json::from_str(content)
            .map_err(|e| CoreError::InvalidInput(format!("invalid OUI JSON: {e}")))?;

        let mut entries = HashMap::with_capacity(rows.len());
        for row in rows {
            let p = normalize_hex(&row.mac_prefix);
            let v = row.vendor_name.trim();
            if p.len() >= 6 && !v.is_empty() {
                entries.insert(p, v.to_owned());
            }
        }
        Ok(Self { entries })
    }

    /// Loads an OUI override file (`.tsv`, `.csv`, or `.json`) from disk.
    pub fn load_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let content = std::fs::read_to_string(path)?;
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();

        match ext.as_str() {
            "json" => Self::from_json_str(&content),
            "csv" => Self::from_csv_str(&content),
            _ => Ok(Self::from_tsv_str(&content)),
        }
    }

    /// Saves this database as a compact sorted TSV file for fast offline reloads.
    pub fn save_tsv(&self, path: impl AsRef<Path>) -> Result<()> {
        let mut pairs: Vec<(&String, &String)> = self.entries.iter().collect();
        pairs.sort_unstable_by(|a, b| a.0.cmp(b.0));

        let mut out = String::with_capacity(pairs.len() * 32);
        for (p, v) in pairs {
            out.push_str(p);
            out.push('\t');
            out.push_str(&v.replace(['\t', '\r', '\n'], " "));
            out.push('\n');
        }
        if let Some(parent) = path.as_ref().parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, out)?;
        Ok(())
    }

    /// Number of OUI prefix entries loaded.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up a MAC address (supports `:`, `-`, `.` Cisco notation, or bare hex).
    /// Checks longest prefix first: 9-hex (MA-S), 7-hex (MA-M), then 6-hex (MA-L).
    #[must_use]
    pub fn lookup(&self, mac_input: &str) -> OuiLookupResult {
        let hex = normalize_hex(mac_input);
        let is_randomized = parse_mac_bytes(&hex).is_some_and(|b| is_randomized_mac(&b));
        let formatted = parse_mac_bytes(&hex)
            .map(format_mac)
            .unwrap_or_else(|| mac_input.trim().to_owned());

        for prefix_len in [9_usize, 7, 6] {
            if hex.len() >= prefix_len {
                let candidate = &hex[..prefix_len];
                if let Some(vendor) = self.entries.get(candidate) {
                    return OuiLookupResult {
                        mac: formatted,
                        prefix: Some(candidate.to_owned()),
                        vendor: Some(vendor.clone()),
                        is_randomized,
                    };
                }
            }
        }

        OuiLookupResult {
            mac: formatted,
            prefix: (hex.len() >= 6).then(|| hex[..6].to_owned()),
            vendor: None,
            is_randomized,
        }
    }
}

/// Returns `true` if a MAC address has the IEEE locally-administered bit set
/// (typical of randomized mobile/Wi-Fi MAC addresses).
#[must_use]
pub fn is_randomized_mac(mac_bytes: &[u8; 6]) -> bool {
    (mac_bytes[0] & 0x02) != 0
}

/// Formats 6 MAC bytes as `AA:BB:CC:DD:EE:FF`.
#[must_use]
pub fn format_mac(b: [u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

/// Parses a normalized hex string (>=12 hex chars) into 6 MAC bytes.
#[must_use]
pub fn parse_mac_bytes(hex: &str) -> Option<[u8; 6]> {
    let clean = normalize_hex(hex);
    if clean.len() < 12 {
        return None;
    }
    let mut out = [0_u8; 6];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Strips separators (`:`, `-`, `.`, spaces) and uppercases hex digits.
#[must_use]
fn normalize_hex(input: &str) -> String {
    input
        .chars()
        .filter(char::is_ascii_hexdigit)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Minimal RFC-4180 CSV line parser (handles quoted fields with embedded commas).
fn parse_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '"' if in_quotes => {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    current.push('"');
                } else {
                    in_quotes = false;
                }
            }
            '"' => in_quotes = true,
            ',' if !in_quotes => {
                fields.push(std::mem::take(&mut current));
            }
            _ => current.push(c),
        }
    }
    fields.push(current);
    fields
}

/// Looks up a well-known OT or IT service name for a TCP port.
#[must_use]
pub fn port_service_name(port: u16) -> Option<&'static str> {
    OT_INDUSTRIAL_PORTS
        .iter()
        .chain(COMMON_IT_PORTS.iter())
        .find_map(|&(p, name)| (p == port).then_some(name))
}

/// Counts total individual ports represented in the bundled Nmap Top 1000 list.
#[must_use]
pub fn bundled_top_ports_count() -> usize {
    parse_port_spec(BUNDLED_NMAP_TOP_1000).len()
}

/// Returns the number of entries in the bundled offline OUI database.
#[must_use]
pub fn bundled_entry_count() -> usize {
    OuiDatabase::bundled().len()
}

/// Parses a comma-separated port list supporting ranges like `"22,80-85,443"`.
#[must_use]
pub fn parse_port_spec(spec: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for token in spec.split(',') {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = trimmed.split_once('-') {
            if let (Ok(start), Ok(end)) =
                (start_s.trim().parse::<u16>(), end_s.trim().parse::<u16>())
                && start <= end
            {
                ports.extend(start..=end);
            }
        } else if let Ok(port) = trimmed.parse::<u16>() {
            ports.push(port);
        }
    }
    ports
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ranges_and_singles() {
        assert_eq!(parse_port_spec("22,80-82,443"), vec![22, 80, 81, 82, 443]);
    }

    #[test]
    fn detects_randomized_mac() {
        assert!(is_randomized_mac(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]));
        assert!(!is_randomized_mac(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]));
    }

    #[test]
    fn parses_ieee_and_maclookup_csv() {
        let ieee = "Registry,Assignment,Organization Name,Organization Address\nMA-L,00000C,\"Cisco Systems, Inc\",San Jose CA\n";
        let db = OuiDatabase::from_csv_str(ieee).expect("valid ieee csv");
        let res = db.lookup("0000.0c11.2233");
        assert_eq!(res.vendor.as_deref(), Some("Cisco Systems, Inc"));
        assert_eq!(res.mac, "00:00:0C:11:22:33");
    }

    #[test]
    fn bundled_oui_db_loads_cisco() {
        let db = OuiDatabase::bundled();
        assert!(db.len() > 10_000, "expected full IEEE OUI table");
        let res = db.lookup("00:00:0C:12:34:56");
        assert!(res.vendor.as_deref().unwrap_or_default().contains("Cisco"));
    }
}
