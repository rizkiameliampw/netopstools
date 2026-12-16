//! Windows native ICMP Ping via `IcmpSendEcho` (`Iphlpapi.dll`).
//! Works without Administrator privileges on Windows 10/11.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{CoreError, Result};

/// Single ICMP Echo reply (or timeout/error).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IcmpPingReply {
    pub seq: u32,
    pub target: String,
    pub resolved_ip: Option<String>,
    pub rtt_ms: Option<f64>,
    pub ttl: Option<u8>,
    pub bytes: usize,
    pub ok: bool,
    pub status: String,
}

/// Resolves a hostname or IPv4 literal into an `Ipv4Addr`.
pub async fn resolve_ipv4(target: &str) -> Result<Ipv4Addr> {
    let trimmed = target.trim();
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    let addrs = tokio::net::lookup_host((trimmed, 0))
        .await
        .map_err(|e| CoreError::Network(format!("DNS resolution failed for '{trimmed}': {e}")))?;
    for addr in addrs {
        if let IpAddr::V4(v4) = addr.ip() {
            return Ok(v4);
        }
    }
    Err(CoreError::Network(format!(
        "no IPv4 address found for '{trimmed}'"
    )))
}

/// Sends a single ICMPv4 Echo request without requiring Administrator rights.
pub async fn ping_once(
    target: &str,
    seq: u32,
    timeout: Duration,
    payload_size: usize,
) -> IcmpPingReply {
    let resolved = match resolve_ipv4(target).await {
        Ok(ip) => ip,
        Err(err) => {
            return IcmpPingReply {
                seq,
                target: target.to_owned(),
                resolved_ip: None,
                rtt_ms: None,
                ttl: None,
                bytes: 0,
                ok: false,
                status: err.to_string(),
            };
        }
    };

    let target_owned = target.to_owned();
    let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(2000).max(100);
    let size = payload_size.clamp(1, 1472);

    let join = tokio::task::spawn_blocking(move || {
        send_icmp_v4_blocking(resolved, timeout_ms, size)
    })
    .await;

    match join {
        Ok(Ok((rtt_ms, ttl, bytes))) => IcmpPingReply {
            seq,
            target: target_owned,
            resolved_ip: Some(resolved.to_string()),
            rtt_ms: Some(rtt_ms),
            ttl: Some(ttl),
            bytes,
            ok: true,
            status: "OK".to_owned(),
        },
        Ok(Err(msg)) => IcmpPingReply {
            seq,
            target: target_owned,
            resolved_ip: Some(resolved.to_string()),
            rtt_ms: None,
            ttl: None,
            bytes: 0,
            ok: false,
            status: msg,
        },
        Err(join_err) => IcmpPingReply {
            seq,
            target: target_owned,
            resolved_ip: Some(resolved.to_string()),
            rtt_ms: None,
            ttl: None,
            bytes: 0,
            ok: false,
            status: format!("worker error: {join_err}"),
        },
    }
}

#[cfg(windows)]
fn send_icmp_v4_blocking(
    ip: Ipv4Addr,
    timeout_ms: u32,
    payload_size: usize,
) -> std::result::Result<(f64, u8, usize), String> {
    use std::ffi::c_void;
    use std::time::Instant;
    use windows::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, IP_REQ_TIMED_OUT, IP_SUCCESS, IcmpCloseHandle, IcmpCreateFile,
        IcmpSendEcho,
    };

    let payload = vec![0x4E_u8; payload_size]; // 'N' for NetOpsTools
    let reply_buf_len = std::mem::size_of::<ICMP_ECHO_REPLY>() + payload_size + 64;
    let mut reply_buf = vec![0_u8; reply_buf_len];

    // Win32 IcmpSendEcho expects IPv4 address in network byte order (u32::from_ne_bytes(octets)).
    let dest_addr = u32::from_ne_bytes(ip.octets());

    // SAFETY: `IcmpCreateFile` opens an ICMP handle closed before returning.
    // `payload` and `reply_buf` are valid for the exact byte lengths passed to `IcmpSendEcho`.
    unsafe {
        let handle = IcmpCreateFile().map_err(|e| format!("IcmpCreateFile failed: {e}"))?;
        let started = Instant::now();
        let count = IcmpSendEcho(
            handle,
            dest_addr,
            payload.as_ptr().cast::<c_void>(),
            u16::try_from(payload.len()).unwrap_or(32),
            None,
            reply_buf.as_mut_ptr().cast::<c_void>(),
            u32::try_from(reply_buf.len()).unwrap_or(256),
            timeout_ms,
        );
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        let _ = IcmpCloseHandle(handle);

        if count == 0 {
            return Err("Request timed out".to_owned());
        }

        let reply = reply_buf.as_ptr().cast::<ICMP_ECHO_REPLY>().read_unaligned();
        if reply.Status == IP_SUCCESS {
            // Use high-precision Instant when Windows rounds sub-ms RTT to 0.
            let rtt = if reply.RoundTripTime == 0 {
                (elapsed_ms * 100.0).round() / 100.0
            } else {
                f64::from(reply.RoundTripTime)
            };
            Ok((rtt, reply.Options.Ttl, usize::from(reply.DataSize)))
        } else if reply.Status == IP_REQ_TIMED_OUT {
            Err("Request timed out".to_owned())
        } else {
            Err(format!("ICMP error status {}", reply.Status))
        }
    }
}

#[cfg(not(windows))]
fn send_icmp_v4_blocking(
    _ip: Ipv4Addr,
    _timeout_ms: u32,
    _payload_size: usize,
) -> std::result::Result<(f64, u8, usize), String> {
    Err("ICMP via IcmpSendEcho is only supported on Windows".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pings_localhost_without_admin() {
        let reply = ping_once("127.0.0.1", 1, Duration::from_secs(2), 32).await;
        assert!(reply.ok, "localhost ping failed: {}", reply.status);
        assert!(reply.rtt_ms.is_some());
    }
}
