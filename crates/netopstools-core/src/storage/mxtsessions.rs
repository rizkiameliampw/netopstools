//! Importer for MobaXterm `.mxtsessions` bookmark files.
//! Supports nested `SubRep=Folder\Subfolder` sections and SSH (`#109#`),
//! Telnet (`#98#`), and Serial (`#131#`) entries.

use std::path::Path;

use serde::Serialize;

use crate::Result;
use crate::storage::VaultStore;
use crate::storage::vault::SessionInput;

/// Summary returned after importing a `.mxtsessions` file.
#[derive(Debug, Clone, Serialize)]
pub struct MxtImportSummary {
    pub folders_created: usize,
    pub sessions_imported: usize,
    pub skipped: usize,
}

impl VaultStore {
    /// Parses and imports sessions from a MobaXterm `.mxtsessions` file on disk.
    pub fn import_mxtsessions_file(&self, path: impl AsRef<Path>) -> Result<MxtImportSummary> {
        let content = std::fs::read_to_string(path)?;
        self.import_mxtsessions_str(&content)
    }

    /// Parses and imports sessions from MobaXterm `.mxtsessions` text content.
    pub fn import_mxtsessions_str(&self, content: &str) -> Result<MxtImportSummary> {
        let mut current_folder_id: Option<i64> = None;
        let mut folders_created = 0_usize;
        let mut sessions_imported = 0_usize;
        let mut skipped = 0_usize;

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                current_folder_id = None;
                continue;
            }
            let Some((key, val)) = line.split_once('=') else {
                continue;
            };
            if key.eq_ignore_ascii_case("SubRep") {
                let mut parent = None;
                for segment in val.split(['\\', '/']).map(str::trim).filter(|s| !s.is_empty()) {
                    let fid = self.create_folder(segment, parent)?;
                    parent = Some(fid);
                    folders_created += 1;
                }
                current_folder_id = parent;
                continue;
            }
            if key.eq_ignore_ascii_case("ImgNum") {
                continue;
            }

            // Entry format: Name=#<icon>#<type>%<field1>%<field2>%...
            if !val.starts_with('#') {
                continue;
            }
            let Some(rest) = val.strip_prefix('#') else {
                continue;
            };
            let Some((icon_str, payload)) = rest.split_once('#') else {
                skipped += 1;
                continue;
            };
            let fields: Vec<&str> = payload.split('%').collect();
            let sess_type = fields.first().copied().unwrap_or("");

            // MobaXterm session type codes: 0 = SSH (icon 109), 1 = Telnet (icon 98), 8 = Serial (icon 131)
            let input = if sess_type == "0" || icon_str == "109" {
                let host = fields.get(1).copied().unwrap_or("").trim();
                let port = fields.get(2).and_then(|p| p.parse::<u16>().ok()).unwrap_or(22);
                let user = fields.get(3).copied().unwrap_or("").trim();
                if host.is_empty() {
                    skipped += 1;
                    continue;
                }
                SessionInput {
                    id: None,
                    folder_id: current_folder_id,
                    name: key.trim().to_owned(),
                    protocol: "ssh".into(),
                    host: Some(host.to_owned()),
                    port: Some(port),
                    credential_id: None,
                    username: (!user.is_empty()).then(|| user.to_owned()),
                    legacy_ssh: true,
                    serial_port: None,
                    baud_rate: None,
                    data_bits: None,
                    parity: None,
                    stop_bits: None,
                    flow_control: None,
                    auto_log: true,
                }
            } else if sess_type == "1" || icon_str == "98" {
                let host = fields.get(1).copied().unwrap_or("").trim();
                let port = fields.get(2).and_then(|p| p.parse::<u16>().ok()).unwrap_or(23);
                if host.is_empty() {
                    skipped += 1;
                    continue;
                }
                SessionInput {
                    id: None,
                    folder_id: current_folder_id,
                    name: key.trim().to_owned(),
                    protocol: "telnet".into(),
                    host: Some(host.to_owned()),
                    port: Some(port),
                    credential_id: None,
                    username: None,
                    legacy_ssh: false,
                    serial_port: None,
                    baud_rate: None,
                    data_bits: None,
                    parity: None,
                    stop_bits: None,
                    flow_control: None,
                    auto_log: true,
                }
            } else if sess_type == "8" || icon_str == "131" {
                let com = fields.get(1).copied().unwrap_or("COM1").trim();
                let baud = fields.get(2).and_then(|b| b.parse::<u32>().ok()).unwrap_or(9600);
                SessionInput {
                    id: None,
                    folder_id: current_folder_id,
                    name: key.trim().to_owned(),
                    protocol: "serial".into(),
                    host: None,
                    port: None,
                    credential_id: None,
                    username: None,
                    legacy_ssh: false,
                    serial_port: Some(com.to_owned()),
                    baud_rate: Some(baud),
                    data_bits: Some(8),
                    parity: Some("none".into()),
                    stop_bits: Some(1),
                    flow_control: Some("none".into()),
                    auto_log: true,
                }
            } else {
                skipped += 1;
                continue;
            };

            self.upsert_session(&input)?;
            sessions_imported += 1;
        }

        Ok(MxtImportSummary {
            folders_created,
            sessions_imported,
            skipped,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_mobaxterm_bookmarks() {
        let sample = "\
[Bookmarks_1]
SubRep=Firewall
ImgNum=41
CNI-FGT-Site=#109#0%172.19.0.1%22%admin%%-1%-1%
[Bookmarks_2]
SubRep=Switch
Core-SW=#98#1%172.10.10.6%23%
Console-COM3=#131#8%COM3%9600%
";
        let store = VaultStore::open_in_memory().expect("db");
        let summary = store.import_mxtsessions_str(sample).expect("import");
        assert_eq!(summary.sessions_imported, 3);
        assert_eq!(store.list_folders().expect("folders").len(), 2);
        assert_eq!(store.list_sessions().expect("sessions").len(), 3);
    }
}
