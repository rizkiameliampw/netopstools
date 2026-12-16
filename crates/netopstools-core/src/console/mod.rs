//! Multi-session interactive terminal engine supporting SSH (`russh` with legacy
//! `ssh-rsa`/SHA1/CBC compatibility), Telnet (RFC 854 IAC), and Serial (Windows COM).

pub mod serial;
pub mod ssh;
pub mod telnet;

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::{CoreError, Result};

/// Event pushed from a running console session to the GUI/CLI consumer.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConsoleEvent {
    Data {
        session_id: String,
        data: String,
    },
    Status {
        session_id: String,
        connected: bool,
        message: String,
    },
}

/// Control commands sent from UI/CLI into an active console session task.
pub enum SessionCommand {
    Input(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Close,
}

/// Callback invoked whenever a session produces terminal bytes or status changes.
pub type EventSink = Arc<dyn Fn(ConsoleEvent) + Send + Sync>;

/// Parameters to open an SSH session.
#[derive(Debug, Clone, Deserialize)]
pub struct SshConnectParams {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub passphrase: Option<String>,
    pub legacy_ssh: bool,
    pub cols: u32,
    pub rows: u32,
    pub log_path: Option<PathBuf>,
}

/// Parameters to open a Telnet session.
#[derive(Debug, Clone, Deserialize)]
pub struct TelnetConnectParams {
    pub host: String,
    pub port: u16,
    pub cols: u32,
    pub rows: u32,
    pub log_path: Option<PathBuf>,
}

/// Parameters to open a Serial (COM) console session.
#[derive(Debug, Clone, Deserialize)]
pub struct SerialConnectParams {
    pub port_name: String,
    pub baud_rate: u32,
    pub data_bits: u8,
    pub parity: String,
    pub stop_bits: u8,
    pub flow_control: String,
    pub log_path: Option<PathBuf>,
}

/// Manages multiple concurrent SSH, Telnet, and Serial sessions.
pub struct SessionManager {
    next_id: AtomicU64,
    sessions: Arc<Mutex<HashMap<String, mpsc::UnboundedSender<SessionCommand>>>>,
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn alloc_id(&self, prefix: &str) -> String {
        let n = self.next_id.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{n}")
    }

    fn register(&self, id: &str, tx: mpsc::UnboundedSender<SessionCommand>) -> Result<()> {
        let mut map = self
            .sessions
            .lock()
            .map_err(|_| CoreError::Network("session manager lock poisoned".into()))?;
        map.insert(id.to_owned(), tx);
        Ok(())
    }

    /// Opens an async SSH session and returns its unique `session_id`.
    pub async fn open_ssh(&self, params: SshConnectParams, sink: EventSink) -> Result<String> {
        let session_id = self.alloc_id("ssh");
        let (tx, rx) = mpsc::unbounded_channel();
        self.register(&session_id, tx)?;
        let sessions = Arc::clone(&self.sessions);
        let id_clone = session_id.clone();

        tokio::spawn(async move {
            if let Err(err) = ssh::run_ssh_session(id_clone.clone(), params, rx, Arc::clone(&sink)).await {
                sink(ConsoleEvent::Status {
                    session_id: id_clone.clone(),
                    connected: false,
                    message: format!("SSH error: {err}"),
                });
            }
            if let Ok(mut map) = sessions.lock() {
                map.remove(&id_clone);
            }
        });

        Ok(session_id)
    }

    /// Opens an async Telnet session and returns its unique `session_id`.
    pub async fn open_telnet(
        &self,
        params: TelnetConnectParams,
        sink: EventSink,
    ) -> Result<String> {
        let session_id = self.alloc_id("telnet");
        let (tx, rx) = mpsc::unbounded_channel();
        self.register(&session_id, tx)?;
        let sessions = Arc::clone(&self.sessions);
        let id_clone = session_id.clone();

        tokio::spawn(async move {
            if let Err(err) =
                telnet::run_telnet_session(id_clone.clone(), params, rx, Arc::clone(&sink)).await
            {
                sink(ConsoleEvent::Status {
                    session_id: id_clone.clone(),
                    connected: false,
                    message: format!("Telnet error: {err}"),
                });
            }
            if let Ok(mut map) = sessions.lock() {
                map.remove(&id_clone);
            }
        });

        Ok(session_id)
    }

    /// Opens a Windows Serial (COM) console session and returns its unique `session_id`.
    pub fn open_serial(&self, params: SerialConnectParams, sink: EventSink) -> Result<String> {
        let session_id = self.alloc_id("serial");
        let (tx, rx) = mpsc::unbounded_channel();
        self.register(&session_id, tx)?;
        let sessions = Arc::clone(&self.sessions);
        let id_clone = session_id.clone();

        std::thread::spawn(move || {
            if let Err(err) = serial::run_serial_session(id_clone.clone(), params, rx, Arc::clone(&sink)) {
                sink(ConsoleEvent::Status {
                    session_id: id_clone.clone(),
                    connected: false,
                    message: format!("Serial error: {err}"),
                });
            }
            if let Ok(mut map) = sessions.lock() {
                map.remove(&id_clone);
            }
        });

        Ok(session_id)
    }

    /// Sends keystrokes/bytes to an active console session.
    pub fn send_input(&self, session_id: &str, data: Vec<u8>) -> Result<()> {
        let map = self
            .sessions
            .lock()
            .map_err(|_| CoreError::Network("session manager lock poisoned".into()))?;
        let tx = map
            .get(session_id)
            .ok_or_else(|| CoreError::Network(format!("session '{session_id}' is not active")))?;
        tx.send(SessionCommand::Input(data))
            .map_err(|_| CoreError::Network("session channel closed".into()))
    }

    /// Notifies an active SSH/Telnet session of a terminal resize.
    pub fn resize(&self, session_id: &str, cols: u32, rows: u32) -> Result<()> {
        let map = self
            .sessions
            .lock()
            .map_err(|_| CoreError::Network("session manager lock poisoned".into()))?;
        if let Some(tx) = map.get(session_id) {
            let _ = tx.send(SessionCommand::Resize { cols, rows });
        }
        Ok(())
    }

    /// Closes an active console session.
    pub fn close(&self, session_id: &str) -> Result<()> {
        let mut map = self
            .sessions
            .lock()
            .map_err(|_| CoreError::Network("session manager lock poisoned".into()))?;
        if let Some(tx) = map.remove(session_id) {
            let _ = tx.send(SessionCommand::Close);
        }
        Ok(())
    }
}

/// Optional append-only session log file writer.
pub(crate) struct SessionLogger(Option<File>);

impl SessionLogger {
    pub(crate) fn open(path: Option<&PathBuf>) -> Self {
        let file = path.and_then(|p| {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            OpenOptions::new().create(true).append(true).open(p).ok()
        });
        Self(file)
    }

    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) {
        if let Some(f) = &mut self.0 {
            let _ = f.write_all(bytes);
        }
    }
}
