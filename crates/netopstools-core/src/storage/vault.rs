//! CRUD operations for hierarchical session folders, reusable DPAPI-encrypted
//! credential profiles, and saved SSH / Telnet / Serial sessions.

use rusqlite::params;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::storage::{VaultStore, dpapi};
use crate::{CoreError, Result};

/// Folder node in the session tree (e.g., `Firewall`, `Switch`, `WLC`, `Mikrotik`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderRecord {
    pub id: i64,
    pub parent_id: Option<i64>,
    pub name: String,
    pub sort_order: i64,
}

/// Safe public summary of a reusable named credential (never exposes secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialSummary {
    pub id: i64,
    pub name: String,
    pub username: String,
    pub has_password: bool,
    pub has_private_key: bool,
    pub encryption_mode: String,
    pub updated_at: String,
}

/// Input payload to create or update a named credential profile.
#[derive(Debug, Clone, Deserialize)]
pub struct CredentialInput {
    pub id: Option<i64>,
    pub name: String,
    pub username: String,
    /// When updating, `None` keeps the existing encrypted password; `Some("")` clears it.
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub passphrase: Option<String>,
}

/// Decrypted credential used transiently when authenticating an SSH/Telnet session.
pub struct ResolvedCredential {
    pub username: String,
    pub password: Option<Zeroizing<String>>,
    pub private_key: Option<Zeroizing<String>>,
    pub passphrase: Option<Zeroizing<String>>,
}

/// Saved SSH, Telnet, or Serial session entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: i64,
    pub folder_id: Option<i64>,
    pub name: String,
    pub protocol: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub credential_id: Option<i64>,
    pub credential_name: Option<String>,
    pub username: Option<String>,
    pub legacy_ssh: bool,
    pub serial_port: Option<String>,
    pub baud_rate: Option<u32>,
    pub data_bits: Option<u8>,
    pub parity: Option<String>,
    pub stop_bits: Option<u8>,
    pub flow_control: Option<String>,
    pub auto_log: bool,
    pub sort_order: i64,
}

/// Input payload to create or update a saved session.
#[derive(Debug, Clone, Deserialize)]
pub struct SessionInput {
    pub id: Option<i64>,
    pub folder_id: Option<i64>,
    pub name: String,
    pub protocol: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub credential_id: Option<i64>,
    pub username: Option<String>,
    pub legacy_ssh: bool,
    pub serial_port: Option<String>,
    pub baud_rate: Option<u32>,
    pub data_bits: Option<u8>,
    pub parity: Option<String>,
    pub stop_bits: Option<u8>,
    pub flow_control: Option<String>,
    pub auto_log: bool,
}

impl VaultStore {
    /// Lists all session folders ordered by `sort_order`, then `name`.
    pub fn list_folders(&self) -> Result<Vec<FolderRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, parent_id, name, sort_order FROM folders ORDER BY sort_order, name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(FolderRecord {
                id: row.get(0)?,
                parent_id: row.get(1)?,
                name: row.get(2)?,
                sort_order: row.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Creates a new folder (or returns existing folder ID with the same parent + name).
    pub fn create_folder(&self, name: &str, parent_id: Option<i64>) -> Result<i64> {
        Self::validate_name(name)?;
        let trimmed = name.trim();
        let existing: Option<i64> = match parent_id {
            Some(pid) => self
                .conn
                .query_row(
                    "SELECT id FROM folders WHERE parent_id = ?1 AND name = ?2",
                    params![pid, trimmed],
                    |r| r.get(0),
                )
                .ok(),
            None => self
                .conn
                .query_row(
                    "SELECT id FROM folders WHERE parent_id IS NULL AND name = ?1",
                    params![trimmed],
                    |r| r.get(0),
                )
                .ok(),
        };
        if let Some(id) = existing {
            return Ok(id);
        }

        self.conn.execute(
            "INSERT INTO folders (parent_id, name) VALUES (?1, ?2)",
            params![parent_id, trimmed],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Deletes a folder (sessions inside become top-level via `ON DELETE SET NULL`).
    pub fn delete_folder(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM folders WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// Moves a folder under a new parent (or `None` for top-level), preventing cycles.
    pub fn move_folder(&self, id: i64, new_parent_id: Option<i64>) -> Result<()> {
        if new_parent_id == Some(id) {
            return Err(CoreError::InvalidInput("cannot move folder into itself".into()));
        }
        // Walk up from `new_parent_id` to ensure `id` is not an ancestor.
        let mut cursor = new_parent_id;
        let mut guard = 0;
        while let Some(pid) = cursor {
            if pid == id {
                return Err(CoreError::InvalidInput(
                    "cannot move folder into one of its own subfolders".into(),
                ));
            }
            cursor = self
                .conn
                .query_row(
                    "SELECT parent_id FROM folders WHERE id = ?1",
                    params![pid],
                    |r| r.get::<_, Option<i64>>(0),
                )
                .ok()
                .flatten();
            guard += 1;
            if guard > 64 {
                break;
            }
        }

        self.conn.execute(
            "UPDATE folders SET parent_id = ?1 WHERE id = ?2",
            params![new_parent_id, id],
        )?;
        Ok(())
    }

    /// Moves a saved session into a target folder (or `None` for Root).
    pub fn move_session(&self, session_id: i64, folder_id: Option<i64>) -> Result<()> {
        self.conn.execute(
            "UPDATE sessions SET folder_id = ?1 WHERE id = ?2",
            params![folder_id, session_id],
        )?;
        Ok(())
    }

    /// Lists all saved credential profiles without exposing decrypted secrets.
    pub fn list_credentials(&self) -> Result<Vec<CredentialSummary>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, username, secret_blob IS NOT NULL, private_key_blob IS NOT NULL,
                    encryption_mode, updated_at
             FROM credentials ORDER BY name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(CredentialSummary {
                id: row.get(0)?,
                name: row.get(1)?,
                username: row.get(2)?,
                has_password: row.get::<_, i64>(3)? != 0,
                has_private_key: row.get::<_, i64>(4)? != 0,
                encryption_mode: row.get(5)?,
                updated_at: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Creates or updates a named credential profile, encrypting secrets via Windows DPAPI.
    pub fn upsert_credential(&self, input: &CredentialInput) -> Result<i64> {
        Self::validate_name(&input.name)?;
        Self::validate_name(&input.username)?;

        let protect_opt = |opt: &Option<String>| -> Result<Option<Vec<u8>>> {
            match opt {
                Some(s) if !s.is_empty() => Ok(Some(dpapi::protect(s.as_bytes())?)),
                _ => Ok(None),
            }
        };

        if let Some(id) = input.id {
            self.conn.execute(
                "UPDATE credentials SET name = ?1, username = ?2, updated_at = datetime('now')
                 WHERE id = ?3",
                params![input.name.trim(), input.username.trim(), id],
            )?;
            if let Some(pw) = &input.password {
                let blob = if pw.is_empty() {
                    None
                } else {
                    Some(dpapi::protect(pw.as_bytes())?)
                };
                self.conn.execute(
                    "UPDATE credentials SET secret_blob = ?1 WHERE id = ?2",
                    params![blob, id],
                )?;
            }
            if let Some(pk) = &input.private_key {
                let blob = if pk.is_empty() {
                    None
                } else {
                    Some(dpapi::protect(pk.as_bytes())?)
                };
                self.conn.execute(
                    "UPDATE credentials SET private_key_blob = ?1 WHERE id = ?2",
                    params![blob, id],
                )?;
            }
            if let Some(pp) = &input.passphrase {
                let blob = if pp.is_empty() {
                    None
                } else {
                    Some(dpapi::protect(pp.as_bytes())?)
                };
                self.conn.execute(
                    "UPDATE credentials SET passphrase_blob = ?1 WHERE id = ?2",
                    params![blob, id],
                )?;
            }
            Ok(id)
        } else {
            let secret_blob = protect_opt(&input.password)?;
            let pk_blob = protect_opt(&input.private_key)?;
            let pp_blob = protect_opt(&input.passphrase)?;

            self.conn.execute(
                "INSERT INTO credentials (name, username, secret_blob, private_key_blob, passphrase_blob, encryption_mode)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'dpapi')",
                params![
                    input.name.trim(),
                    input.username.trim(),
                    secret_blob,
                    pk_blob,
                    pp_blob
                ],
            )?;
            Ok(self.conn.last_insert_rowid())
        }
    }

    /// Decrypts a credential profile for immediate authentication use.
    pub fn resolve_credential(&self, id: i64) -> Result<ResolvedCredential> {
        let (username, secret_blob, pk_blob, pp_blob): (
            String,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
        ) = self.conn.query_row(
            "SELECT username, secret_blob, private_key_blob, passphrase_blob
             FROM credentials WHERE id = ?1",
            params![id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;

        let unprotect_str = |blob: Option<Vec<u8>>| -> Result<Option<Zeroizing<String>>> {
            match blob {
                Some(b) => {
                    let bytes = dpapi::unprotect(&b)?;
                    let s = String::from_utf8(bytes)
                        .map_err(|_| CoreError::Crypto("decrypted secret is not valid UTF-8".into()))?;
                    Ok(Some(Zeroizing::new(s)))
                }
                None => Ok(None),
            }
        };

        Ok(ResolvedCredential {
            username,
            password: unprotect_str(secret_blob)?,
            private_key: unprotect_str(pk_blob)?,
            passphrase: unprotect_str(pp_blob)?,
        })
    }

    /// Deletes a named credential profile.
    pub fn delete_credential(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM credentials WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// Looks up and decrypts a credential profile by its exact profile name
    /// (case-insensitive), used to auto-resolve MobaXterm `[profile]` placeholders.
    pub fn resolve_credential_by_name(&self, name: &str) -> Result<Option<ResolvedCredential>> {
        let id: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM credentials WHERE lower(name) = lower(?1)",
                params![name.trim()],
                |row| row.get(0),
            )
            .ok();
        match id {
            Some(cid) => Ok(Some(self.resolve_credential(cid)?)),
            None => Ok(None),
        }
    }

    /// Lists all saved sessions joined with their linked credential name.
    pub fn list_sessions(&self) -> Result<Vec<SessionRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT s.id, s.folder_id, s.name, s.protocol, s.host, s.port,
                    s.credential_id, c.name, s.username, s.legacy_ssh,
                    s.serial_port, s.baud_rate, s.data_bits, s.parity,
                    s.stop_bits, s.flow_control, s.auto_log, s.sort_order
             FROM sessions s
             LEFT JOIN credentials c ON c.id = s.credential_id
             ORDER BY s.sort_order, s.name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(SessionRecord {
                id: row.get(0)?,
                folder_id: row.get(1)?,
                name: row.get(2)?,
                protocol: row.get(3)?,
                host: row.get(4)?,
                port: row.get::<_, Option<i64>>(5)?.and_then(|p| u16::try_from(p).ok()),
                credential_id: row.get(6)?,
                credential_name: row.get(7)?,
                username: row.get(8)?,
                legacy_ssh: row.get::<_, i64>(9)? != 0,
                serial_port: row.get(10)?,
                baud_rate: row.get::<_, Option<i64>>(11)?.and_then(|v| u32::try_from(v).ok()),
                data_bits: row.get::<_, Option<i64>>(12)?.and_then(|v| u8::try_from(v).ok()),
                parity: row.get(13)?,
                stop_bits: row.get::<_, Option<i64>>(14)?.and_then(|v| u8::try_from(v).ok()),
                flow_control: row.get(15)?,
                auto_log: row.get::<_, i64>(16)? != 0,
                sort_order: row.get(17)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Creates or updates a saved session.
    pub fn upsert_session(&self, input: &SessionInput) -> Result<i64> {
        Self::validate_name(&input.name)?;
        let proto = input.protocol.trim().to_ascii_lowercase();
        if !matches!(proto.as_str(), "ssh" | "telnet" | "serial") {
            return Err(CoreError::InvalidInput(format!(
                "unsupported protocol '{proto}'"
            )));
        }

        if let Some(id) = input.id {
            self.conn.execute(
                "UPDATE sessions
                 SET folder_id=?1, name=?2, protocol=?3, host=?4, port=?5,
                     credential_id=?6, username=?7, legacy_ssh=?8,
                     serial_port=?9, baud_rate=?10, data_bits=?11, parity=?12,
                     stop_bits=?13, flow_control=?14, auto_log=?15
                 WHERE id=?16",
                params![
                    input.folder_id,
                    input.name.trim(),
                    proto,
                    input.host.as_deref().map(str::trim),
                    input.port.map(i64::from),
                    input.credential_id,
                    input.username.as_deref().map(str::trim),
                    i64::from(input.legacy_ssh),
                    input.serial_port.as_deref().map(str::trim),
                    input.baud_rate.map(i64::from),
                    input.data_bits.map(i64::from),
                    input.parity.as_deref(),
                    input.stop_bits.map(i64::from),
                    input.flow_control.as_deref(),
                    i64::from(input.auto_log),
                    id
                ],
            )?;
            Ok(id)
        } else {
            self.conn.execute(
                "INSERT INTO sessions (
                    folder_id, name, protocol, host, port, credential_id, username,
                    legacy_ssh, serial_port, baud_rate, data_bits, parity,
                    stop_bits, flow_control, auto_log
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    input.folder_id,
                    input.name.trim(),
                    proto,
                    input.host.as_deref().map(str::trim),
                    input.port.map(i64::from),
                    input.credential_id,
                    input.username.as_deref().map(str::trim),
                    i64::from(input.legacy_ssh),
                    input.serial_port.as_deref().map(str::trim),
                    input.baud_rate.map(i64::from),
                    input.data_bits.map(i64::from),
                    input.parity.as_deref(),
                    input.stop_bits.map(i64::from),
                    input.flow_control.as_deref(),
                    i64::from(input.auto_log),
                ],
            )?;
            Ok(self.conn.last_insert_rowid())
        }
    }

    /// Deletes a saved session.
    pub fn delete_session(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM sessions WHERE id = ?1", params![id])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crud_folders_credentials_and_sessions() {
        let store = VaultStore::open_in_memory().expect("db");
        let sw_folder = store.create_folder("Switch", None).expect("folder");
        let cred_id = store
            .upsert_credential(&CredentialInput {
                id: None,
                name: "lokaladmin-sw".into(),
                username: "lokaladmin".into(),
                password: Some("SuperSecret123!".into()),
                private_key: None,
                passphrase: None,
            })
            .expect("cred");

        let resolved = store.resolve_credential(cred_id).expect("resolve");
        assert_eq!(resolved.username, "lokaladmin");
        assert_eq!(resolved.password.as_deref().map(String::as_str), Some("SuperSecret123!"));

        let sess_id = store
            .upsert_session(&SessionInput {
                id: None,
                folder_id: Some(sw_folder),
                name: "172.19.0.47 (Ruijie)".into(),
                protocol: "ssh".into(),
                host: Some("172.19.0.47".into()),
                port: Some(22),
                credential_id: Some(cred_id),
                username: None,
                legacy_ssh: true,
                serial_port: None,
                baud_rate: None,
                data_bits: None,
                parity: None,
                stop_bits: None,
                flow_control: None,
                auto_log: true,
            })
            .expect("session");

        let sessions = store.list_sessions().expect("list");
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].id, sess_id);
        assert_eq!(sessions[0].credential_name.as_deref(), Some("lokaladmin-sw"));
    }
}
