//! Async Telnet client with lightweight RFC 854 IAC option negotiation
//! (ECHO, SGA, NAWS window size, TTYPE) for legacy switches/RTUs/routers.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::console::{ConsoleEvent, EventSink, SessionCommand, SessionLogger, TelnetConnectParams};
use crate::{CoreError, Result};

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;

const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;
const OPT_TTYPE: u8 = 24;
const OPT_NAWS: u8 = 31;

pub(crate) async fn run_telnet_session(
    session_id: String,
    params: TelnetConnectParams,
    mut rx: mpsc::UnboundedReceiver<SessionCommand>,
    sink: EventSink,
) -> Result<()> {
    let mut logger = SessionLogger::open(params.log_path.as_ref());
    let addr = format!("{}:{}", params.host.trim(), params.port);

    sink(ConsoleEvent::Status {
        session_id: session_id.clone(),
        connected: false,
        message: format!("Connecting Telnet {addr}..."),
    });

    let stream = TcpStream::connect(&addr)
        .await
        .map_err(|e| CoreError::Network(format!("Telnet connect failed: {e}")))?;
    let (mut reader, mut writer) = stream.into_split();

    sink(ConsoleEvent::Status {
        session_id: session_id.clone(),
        connected: true,
        message: format!("Connected (Telnet {addr})"),
    });

    let mut cols = params.cols.clamp(20, 500) as u16;
    let mut rows = params.rows.clamp(5, 200) as u16;
    let mut buf = [0_u8; 4096];

    loop {
        tokio::select! {
            read_res = reader.read(&mut buf) => {
                match read_res {
                    Ok(0) => break,
                    Ok(n) => {
                        let (display, replies) = filter_iac(&buf[..n], cols, rows);
                        if !replies.is_empty() && writer.write_all(&replies).await.is_err() {
                            break;
                        }
                        if !display.is_empty() {
                            logger.write_bytes(&display);
                            sink(ConsoleEvent::Data {
                                session_id: session_id.clone(),
                                data: String::from_utf8_lossy(&display).into_owned(),
                            });
                        }
                    }
                    Err(_) => break,
                }
            }
            cmd = rx.recv() => {
                match cmd {
                    Some(SessionCommand::Input(bytes)) => {
                        if writer.write_all(&bytes).await.is_err() {
                            break;
                        }
                    }
                    Some(SessionCommand::Resize { cols: c, rows: r }) => {
                        cols = c.clamp(20, 500) as u16;
                        rows = r.clamp(5, 200) as u16;
                        let naws = build_naws(cols, rows);
                        let _ = writer.write_all(&naws).await;
                    }
                    Some(SessionCommand::Close) | None => break,
                }
            }
        }
    }

    sink(ConsoleEvent::Status {
        session_id,
        connected: false,
        message: "Disconnected".to_owned(),
    });

    Ok(())
}

fn build_naws(cols: u16, rows: u16) -> Vec<u8> {
    let [c_hi, c_lo] = cols.to_be_bytes();
    let [r_hi, r_lo] = rows.to_be_bytes();
    vec![IAC, SB, OPT_NAWS, c_hi, c_lo, r_hi, r_lo, IAC, SE]
}

fn filter_iac(input: &[u8], cols: u16, rows: u16) -> (Vec<u8>, Vec<u8>) {
    let mut display = Vec::with_capacity(input.len());
    let mut replies = Vec::new();
    let mut i = 0;

    while i < input.len() {
        if input[i] != IAC {
            display.push(input[i]);
            i += 1;
            continue;
        }
        if i + 1 >= input.len() {
            break;
        }
        let cmd = input[i + 1];
        match cmd {
            IAC => {
                display.push(IAC);
                i += 2;
            }
            DO | DONT | WILL | WONT => {
                if i + 2 >= input.len() {
                    break;
                }
                let opt = input[i + 2];
                match (cmd, opt) {
                    (DO, OPT_NAWS) => {
                        replies.extend_from_slice(&[IAC, WILL, OPT_NAWS]);
                        replies.extend_from_slice(&build_naws(cols, rows));
                    }
                    (DO, OPT_TTYPE) => {
                        replies.extend_from_slice(&[IAC, WILL, OPT_TTYPE]);
                    }
                    (DO, OPT_SGA) => {
                        replies.extend_from_slice(&[IAC, WILL, OPT_SGA]);
                    }
                    (DO, _) => {
                        replies.extend_from_slice(&[IAC, WONT, opt]);
                    }
                    (WILL, OPT_ECHO | OPT_SGA) => {
                        replies.extend_from_slice(&[IAC, DO, opt]);
                    }
                    (WILL, _) => {
                        replies.extend_from_slice(&[IAC, DONT, opt]);
                    }
                    _ => {}
                }
                i += 3;
            }
            SB => {
                let start = i + 2;
                let mut end = start;
                while end + 1 < input.len() {
                    if input[end] == IAC && input[end + 1] == SE {
                        break;
                    }
                    end += 1;
                }
                if start < end && input[start] == OPT_TTYPE {
                    // Send TTYPE IS "xterm-256color"
                    replies.extend_from_slice(&[IAC, SB, OPT_TTYPE, 0]);
                    replies.extend_from_slice(b"xterm-256color");
                    replies.extend_from_slice(&[IAC, SE]);
                }
                i = (end + 2).min(input.len());
            }
            _ => {
                i += 2;
            }
        }
    }

    (display, replies)
}
