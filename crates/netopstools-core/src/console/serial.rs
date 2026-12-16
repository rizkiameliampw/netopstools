//! Windows Serial (COM) console enumeration and interactive I/O via `serialport`.

use std::io::{ErrorKind, Read, Write};
use std::time::Duration;

use serde::Serialize;
use serialport::{DataBits, FlowControl, Parity, SerialPortType, StopBits};
use tokio::sync::mpsc;

use crate::console::{ConsoleEvent, EventSink, SerialConnectParams, SessionCommand, SessionLogger};
use crate::{CoreError, Result};

/// Available local COM port metadata.
#[derive(Debug, Clone, Serialize)]
pub struct SerialPortInfo {
    pub port_name: String,
    pub description: String,
}

/// Lists all available Windows COM ports (FTDI, Prolific, CP210x, onboard RS-232).
pub fn list_serial_ports() -> Result<Vec<SerialPortInfo>> {
    let ports = serialport::available_ports()
        .map_err(|e| CoreError::Io(std::io::Error::other(e.to_string())))?;

    let mut out: Vec<SerialPortInfo> = ports
        .into_iter()
        .map(|p| {
            let desc = match p.port_type {
                SerialPortType::UsbPort(u) => {
                    let prod = u.product.unwrap_or_else(|| "USB Serial".to_owned());
                    match u.manufacturer {
                        Some(m) if !m.is_empty() => format!("{prod} ({m})"),
                        _ => prod,
                    }
                }
                SerialPortType::PciPort => "PCI Serial".to_owned(),
                SerialPortType::BluetoothPort => "Bluetooth Serial".to_owned(),
                SerialPortType::Unknown => "Serial Port".to_owned(),
            };
            SerialPortInfo {
                port_name: p.port_name,
                description: desc,
            }
        })
        .collect();
    out.sort_by(|a, b| a.port_name.cmp(&b.port_name));
    Ok(out)
}

pub(crate) fn run_serial_session(
    session_id: String,
    params: SerialConnectParams,
    mut rx: mpsc::UnboundedReceiver<SessionCommand>,
    sink: EventSink,
) -> Result<()> {
    let mut logger = SessionLogger::open(params.log_path.as_ref());

    let data_bits = match params.data_bits {
        7 => DataBits::Seven,
        _ => DataBits::Eight,
    };
    let parity = match params.parity.to_ascii_lowercase().as_str() {
        "even" => Parity::Even,
        "odd" => Parity::Odd,
        _ => Parity::None,
    };
    let stop_bits = match params.stop_bits {
        2 => StopBits::Two,
        _ => StopBits::One,
    };
    let flow_control = match params.flow_control.to_ascii_lowercase().as_str() {
        "software" | "xon/xoff" => FlowControl::Software,
        "hardware" | "rts/cts" => FlowControl::Hardware,
        _ => FlowControl::None,
    };

    let mut port = serialport::new(&params.port_name, params.baud_rate)
        .data_bits(data_bits)
        .parity(parity)
        .stop_bits(stop_bits)
        .flow_control(flow_control)
        .timeout(Duration::from_millis(25))
        .open()
        .map_err(|e| CoreError::Io(std::io::Error::other(format!("open {} failed: {e}", params.port_name))))?;

    sink(ConsoleEvent::Status {
        session_id: session_id.clone(),
        connected: true,
        message: format!("Connected ({} @ {} baud)", params.port_name, params.baud_rate),
    });

    let mut buf = [0_u8; 1024];
    loop {
        // Drain any pending keystrokes/close commands from UI.
        while let Ok(cmd) = rx.try_recv() {
            match cmd {
                SessionCommand::Input(bytes) => {
                    if port.write_all(&bytes).is_err() {
                        sink(ConsoleEvent::Status {
                            session_id,
                            connected: false,
                            message: "Serial write failed".to_owned(),
                        });
                        return Ok(());
                    }
                    let _ = port.flush();
                }
                SessionCommand::Resize { .. } => {}
                SessionCommand::Close => {
                    sink(ConsoleEvent::Status {
                        session_id,
                        connected: false,
                        message: "Disconnected".to_owned(),
                    });
                    return Ok(());
                }
            }
        }

        match port.read(&mut buf) {
            Ok(n) if n > 0 => {
                logger.write_bytes(&buf[..n]);
                sink(ConsoleEvent::Data {
                    session_id: session_id.clone(),
                    data: String::from_utf8_lossy(&buf[..n]).into_owned(),
                });
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::TimedOut => {}
            Err(_) => break,
        }
    }

    sink(ConsoleEvent::Status {
        session_id,
        connected: false,
        message: "Serial port disconnected".to_owned(),
    });

    Ok(())
}
