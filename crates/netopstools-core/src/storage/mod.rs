//! Local SQLite persistence and Windows DPAPI secret protection.

use std::path::Path;

use rusqlite::Connection;

use crate::{CoreError, Result};

pub mod dpapi;
pub mod mxtsessions;
pub mod vault;

/// SQLite-backed local store for session tree, encrypted credentials, known hosts, and history.
pub struct VaultStore {
    conn: Connection,
}

impl VaultStore {
    /// Opens (or creates) the SQLite database at `path` and runs schema migrations.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;",
        )?;
        let store = Self { conn };
        store.migrate()?;
        Ok(store)
    }

    /// Opens an in-memory SQLite database (useful for unit tests).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        let store = Self { conn };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&self) -> Result<()> {
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS folders (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                parent_id   INTEGER REFERENCES folders(id) ON DELETE CASCADE,
                name        TEXT NOT NULL,
                sort_order  INTEGER NOT NULL DEFAULT 0,
                created_at  TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS credentials (
                id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                name                TEXT NOT NULL UNIQUE,
                username            TEXT NOT NULL,
                secret_blob         BLOB,
                private_key_blob    BLOB,
                passphrase_blob     BLOB,
                encryption_mode     TEXT NOT NULL DEFAULT 'dpapi',
                updated_at          TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS sessions (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                folder_id       INTEGER REFERENCES folders(id) ON DELETE SET NULL,
                name            TEXT NOT NULL,
                protocol        TEXT NOT NULL CHECK (protocol IN ('ssh', 'telnet', 'serial')),
                host            TEXT,
                port            INTEGER,
                credential_id   INTEGER REFERENCES credentials(id) ON DELETE SET NULL,
                username        TEXT,
                legacy_ssh      INTEGER NOT NULL DEFAULT 1,
                serial_port     TEXT,
                baud_rate       INTEGER,
                data_bits       INTEGER,
                parity          TEXT,
                stop_bits       INTEGER,
                flow_control    TEXT,
                auto_log        INTEGER NOT NULL DEFAULT 1,
                sort_order      INTEGER NOT NULL DEFAULT 0,
                created_at      TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS known_hosts (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                host            TEXT NOT NULL,
                port            INTEGER NOT NULL,
                key_algorithm   TEXT NOT NULL,
                fingerprint     TEXT NOT NULL,
                first_seen_at   TEXT NOT NULL DEFAULT (datetime('now')),
                UNIQUE(host, port, key_algorithm)
            );

            CREATE TABLE IF NOT EXISTS tool_history (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                tool        TEXT NOT NULL,
                target      TEXT NOT NULL,
                summary     TEXT,
                created_at  TEXT NOT NULL DEFAULT (datetime('now'))
            );
            ",
        )?;
        Ok(())
    }

    /// Returns the number of saved credential profiles.
    pub fn credential_count(&self) -> Result<i64> {
        let count = self
            .conn
            .query_row("SELECT COUNT(*) FROM credentials", [], |row| row.get(0))?;
        Ok(count)
    }

    /// Helper for validating non-empty names.
    pub fn validate_name(name: &str) -> Result<()> {
        if name.trim().is_empty() {
            return Err(CoreError::InvalidInput("name cannot be empty".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initializes_schema_cleanly() {
        let store = VaultStore::open_in_memory().expect("in-memory db should open");
        assert_eq!(store.credential_count().expect("count query"), 0);
    }
}
