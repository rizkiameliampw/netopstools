//! TCP Ping (`tcping`) — measures SYN->SYN-ACK (Open) and SYN->RST (Refused) RTT.
//! Essential in PCN/UCN OT networks where firewalls/PLCs drop ICMP packets.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Result status of a single TCP Ping probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TcpPingStatus {
    /// TCP handshake completed (port is listening).
    Open,
    /// Remote host responded with TCP RST (port closed, but host is reachable!).
    Refused,
    /// No response within timeout (filtered or host down).
    Timeout,
    /// Resolution or socket error.
    Error,
}

/// Single TCP Ping sample.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcpPingReply {
    pub seq: u32,
    pub target: String,
    pub resolved_ip: Option<String>,
    pub port: u16,
    pub rtt_ms: Option<f64>,
    pub status: TcpPingStatus,
    pub message: String,
}

/// Probes `target:port` once over TCP and measures RTT in milliseconds.
pub async fn tcping_once(target: &str, port: u16, probe_timeout: Duration, seq: u32) -> TcpPingReply {
    let trimmed = target.trim();
    let addr: SocketAddr = match tokio::net::lookup_host((trimmed, port)).await {
        Ok(mut iter) => match iter.next() {
            Some(a) => a,
            None => {
                return TcpPingReply {
                    seq,
                    target: trimmed.to_owned(),
                    resolved_ip: None,
                    port,
                    rtt_ms: None,
                    status: TcpPingStatus::Error,
                    message: format!("no address resolved for '{trimmed}'"),
                };
            }
        },
        Err(e) => {
            return TcpPingReply {
                seq,
                target: trimmed.to_owned(),
                resolved_ip: None,
                port,
                rtt_ms: None,
                status: TcpPingStatus::Error,
                message: format!("DNS resolution failed: {e}"),
            };
        }
    };

    let resolved_ip = Some(addr.ip().to_string());
    let started = Instant::now();

    match timeout(probe_timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            let rtt = (started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
            drop(stream);
            TcpPingReply {
                seq,
                target: trimmed.to_owned(),
                resolved_ip,
                port,
                rtt_ms: Some(rtt),
                status: TcpPingStatus::Open,
                message: "Connected (SYN-ACK)".to_owned(),
            }
        }
        Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => {
            let rtt = (started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
            TcpPingReply {
                seq,
                target: trimmed.to_owned(),
                resolved_ip,
                port,
                rtt_ms: Some(rtt),
                status: TcpPingStatus::Refused,
                message: "Port closed (RST — host reachable)".to_owned(),
            }
        }
        Ok(Err(e)) => TcpPingReply {
            seq,
            target: trimmed.to_owned(),
            resolved_ip,
            port,
            rtt_ms: None,
            status: TcpPingStatus::Error,
            message: e.to_string(),
        },
        Err(_) => TcpPingReply {
            seq,
            target: trimmed.to_owned(),
            resolved_ip,
            port,
            rtt_ms: None,
            status: TcpPingStatus::Timeout,
            message: format!("Timed out after {} ms", probe_timeout.as_millis()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn detects_open_port_rtt() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("local_addr").port();
        let reply = tcping_once("127.0.0.1", port, Duration::from_secs(2), 1).await;
        assert_eq!(reply.status, TcpPingStatus::Open);
        assert!(reply.rtt_ms.is_some());
    }
}
