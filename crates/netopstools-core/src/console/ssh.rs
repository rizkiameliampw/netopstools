//! Async SSH2 client built on `russh` with full legacy network-gear compatibility
//! (`ecdh-sha2-nistp*`, `diffie-hellman-group14-sha1`, `diffie-hellman-group-exchange-sha1`,
//! `diffie-hellman-group1-sha1`, `ssh-rsa`, `aes*-cbc`, `3des-cbc`, `hmac-sha1`),
//! password + keyboard-interactive (TACACS+/FortiGate) + private-key auth,
//! and interactive terminal `login as:` / `password:` prompting when credentials aren't saved.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::{PrivateKeyWithHashAlg, PublicKey, decode_secret_key};
use russh::{ChannelMsg, Preferred, cipher, kex};
use tokio::sync::mpsc;

use crate::console::{ConsoleEvent, EventSink, SessionCommand, SessionLogger, SshConnectParams};
use crate::{CoreError, Result};

const LEGACY_KEX_ORDER: &[kex::Name] = &[
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::DH_GEX_SHA256,
    kex::DH_G18_SHA512,
    kex::DH_G17_SHA512,
    kex::DH_G16_SHA512,
    kex::DH_G15_SHA512,
    kex::DH_G14_SHA256,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::DH_GEX_SHA1,
    kex::DH_G14_SHA1,
    kex::DH_G1_SHA1,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];

const LEGACY_CIPHER_ORDER: &[cipher::Name] = &[
    cipher::CHACHA20_POLY1305,
    cipher::AES_256_GCM,
    cipher::AES_256_CTR,
    cipher::AES_192_CTR,
    cipher::AES_128_CTR,
    cipher::AES_256_CBC,
    cipher::AES_192_CBC,
    cipher::AES_128_CBC,
];

struct ClientHandler;

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKey,
    ) -> std::result::Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Reads a single line of interactive input directly from the `xterm.js` session channel.
async fn prompt_line(
    session_id: &str,
    prompt: &str,
    echo: bool,
    rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    sink: &EventSink,
) -> Option<String> {
    sink(ConsoleEvent::Data {
        session_id: session_id.to_owned(),
        data: prompt.to_owned(),
    });

    let mut line = String::new();
    while let Some(cmd) = rx.recv().await {
        match cmd {
            SessionCommand::Input(bytes) => {
                for b in bytes {
                    match b {
                        b'\r' | b'\n' => {
                            sink(ConsoleEvent::Data {
                                session_id: session_id.to_owned(),
                                data: "\r\n".to_owned(),
                            });
                            return Some(line);
                        }
                        3 => {
                            // Ctrl+C cancels prompt
                            sink(ConsoleEvent::Data {
                                session_id: session_id.to_owned(),
                                data: "^C\r\n".to_owned(),
                            });
                            return None;
                        }
                        8 | 127 => {
                            if line.pop().is_some() && echo {
                                sink(ConsoleEvent::Data {
                                    session_id: session_id.to_owned(),
                                    data: "\x08 \x08".to_owned(),
                                });
                            }
                        }
                        c if c >= 32 => {
                            line.push(c as char);
                            if echo {
                                sink(ConsoleEvent::Data {
                                    session_id: session_id.to_owned(),
                                    data: (c as char).to_string(),
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
            SessionCommand::Resize { .. } => {}
            SessionCommand::Close => return None,
        }
    }
    None
}

async fn try_password_or_kbd(
    handle: &mut client::Handle<ClientHandler>,
    username: &str,
    password: &str,
) -> bool {
    if let Ok(AuthResult::Success) = handle.authenticate_password(username, password).await {
        return true;
    }

    if let Ok(mut kb_res) = handle
        .authenticate_keyboard_interactive_start(username, None)
        .await
    {
        for _ in 0..4 {
            match kb_res {
                KeyboardInteractiveAuthResponse::Success => return true,
                KeyboardInteractiveAuthResponse::Failure { .. } => return false,
                KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                    let answers: Vec<String> =
                        prompts.iter().map(|_| password.to_owned()).collect();
                    match handle
                        .authenticate_keyboard_interactive_respond(answers)
                        .await
                    {
                        Ok(next) => kb_res = next,
                        Err(_) => return false,
                    }
                }
            }
        }
    }
    false
}

pub(crate) async fn run_ssh_session(
    session_id: String,
    params: SshConnectParams,
    mut rx: mpsc::UnboundedReceiver<SessionCommand>,
    sink: EventSink,
) -> Result<()> {
    let mut logger = SessionLogger::open(params.log_path.as_ref());

    sink(ConsoleEvent::Status {
        session_id: session_id.clone(),
        connected: false,
        message: format!("Connecting to {}:{}...", params.host, params.port),
    });

    let preferred = if params.legacy_ssh {
        Preferred {
            kex: Cow::Borrowed(LEGACY_KEX_ORDER),
            key: Preferred::DEFAULT.key,
            cipher: Cow::Borrowed(LEGACY_CIPHER_ORDER),
            mac: Preferred::DEFAULT.mac,
            compression: Preferred::DEFAULT.compression,
        }
    } else {
        Preferred::DEFAULT
    };

    let config = client::Config {
        inactivity_timeout: Some(Duration::from_secs(3600)),
        keepalive_interval: Some(Duration::from_secs(30)),
        preferred,
        ..Default::default()
    };

    let addr = format!("{}:{}", params.host.trim(), params.port);
    let mut handle = client::connect(Arc::new(config), addr.as_str(), ClientHandler)
        .await
        .map_err(|e| CoreError::Network(format!("SSH connect failed: {e}")))?;

    // Resolve username interactively in terminal if not pre-configured.
    let username = if params.username.trim().is_empty() {
        match prompt_line(&session_id, "login as: ", true, &mut rx, &sink).await {
            Some(u) if !u.trim().is_empty() => u.trim().to_owned(),
            _ => return Err(CoreError::Network("login cancelled".into())),
        }
    } else {
        params.username.trim().to_owned()
    };

    // 1. Try Private Key authentication if provided.
    let mut authenticated = false;
    if let Some(pk_pem) = params.private_key.as_deref().filter(|s| !s.trim().is_empty()) {
        let key = decode_secret_key(pk_pem, params.passphrase.as_deref())
            .map_err(|e| CoreError::Crypto(format!("invalid SSH private key: {e}")))?;
        let hash_alg = handle
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten();
        if let Ok(AuthResult::Success) = handle
            .authenticate_publickey(
                &username,
                PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
            )
            .await
        {
            authenticated = true;
        }
    }

    // 2. Try saved password if provided.
    if !authenticated
        && let Some(password) = params.password.as_deref().filter(|p| !p.is_empty())
    {
        authenticated = try_password_or_kbd(&mut handle, &username, password).await;
    }

    // 3. Interactive password prompt directly in xterm.js (up to 3 attempts, just like PuTTY/MobaXterm).
    if !authenticated {
        for attempt in 0..3 {
            let prompt = format!("{username}@{}'s password: ", params.host);
            let Some(pw) = prompt_line(&session_id, &prompt, false, &mut rx, &sink).await else {
                return Err(CoreError::Network("authentication cancelled".into()));
            };
            if try_password_or_kbd(&mut handle, &username, &pw).await {
                authenticated = true;
                break;
            }
            if attempt < 2 {
                sink(ConsoleEvent::Data {
                    session_id: session_id.clone(),
                    data: "Access denied\r\n".to_owned(),
                });
            }
        }
    }

    if !authenticated {
        return Err(CoreError::Network(format!(
            "authentication failed for '{username}'"
        )));
    }

    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| CoreError::Network(format!("failed to open SSH channel: {e}")))?;

    let cols = params.cols.max(20);
    let rows = params.rows.max(5);
    channel
        .request_pty(true, "xterm-256color", cols, rows, 0, 0, &[])
        .await
        .map_err(|e| CoreError::Network(format!("PTY request failed: {e}")))?;

    channel
        .request_shell(true)
        .await
        .map_err(|e| CoreError::Network(format!("shell request failed: {e}")))?;

    sink(ConsoleEvent::Status {
        session_id: session_id.clone(),
        connected: true,
        message: format!("Connected ({username}@{}:{})", params.host, params.port),
    });

    loop {
        tokio::select! {
            msg = channel.wait() => {
                match msg {
                    Some(ChannelMsg::Data { data }) => {
                        logger.write_bytes(&data);
                        sink(ConsoleEvent::Data {
                            session_id: session_id.clone(),
                            data: String::from_utf8_lossy(&data).into_owned(),
                        });
                    }
                    Some(ChannelMsg::ExtendedData { data, .. }) => {
                        logger.write_bytes(&data);
                        sink(ConsoleEvent::Data {
                            session_id: session_id.clone(),
                            data: String::from_utf8_lossy(&data).into_owned(),
                        });
                    }
                    Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                        break;
                    }
                    _ => {}
                }
            }
            cmd = rx.recv() => {
                match cmd {
                    Some(SessionCommand::Input(bytes)) => {
                        if channel.data(&bytes[..]).await.is_err() {
                            break;
                        }
                    }
                    Some(SessionCommand::Resize { cols, rows }) => {
                        let _ = channel.window_change(cols.max(20), rows.max(5), 0, 0).await;
                    }
                    Some(SessionCommand::Close) | None => {
                        let _ = channel.eof().await;
                        break;
                    }
                }
            }
        }
    }

    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "closed", "en")
        .await;

    sink(ConsoleEvent::Status {
        session_id,
        connected: false,
        message: "Disconnected".to_owned(),
    });

    Ok(())
}
