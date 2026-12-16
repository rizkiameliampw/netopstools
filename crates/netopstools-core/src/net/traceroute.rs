//! Windows native ICMP Traceroute via `IcmpSendEcho` + `IP_OPTION_INFORMATION` TTL.
//! Works without Administrator privileges and supports hop-by-hop streaming.

use std::net::Ipv4Addr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::net::icmp::resolve_ipv4;
use crate::net::lanscan::reverse_dns_blocking;

/// Result of probing a single TTL hop in a traceroute.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceHop {
    pub hop: u8,
    pub ip: Option<String>,
    pub hostname: Option<String>,
    pub rtt_ms: Option<f64>,
    pub reached: bool,
    pub status: String,
}

/// Probes a single `ttl` hop toward `target` (1..=64).
pub async fn trace_single_hop(
    target: &str,
    ttl: u8,
    timeout: Duration,
    resolve_dns: bool,
) -> TraceHop {
    let dest = match resolve_ipv4(target).await {
        Ok(ip) => ip,
        Err(e) => {
            return TraceHop {
                hop: ttl,
                ip: None,
                hostname: None,
                rtt_ms: None,
                reached: false,
                status: e.to_string(),
            };
        }
    };

    let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(1500).max(200);
    let join = tokio::task::spawn_blocking(move || probe_ttl_blocking(dest, ttl, timeout_ms)).await;

    match join {
        Ok(Ok((hop_ip, rtt_ms, reached, status))) => {
            let hostname = if resolve_dns {
                tokio::task::spawn_blocking(move || reverse_dns_blocking(hop_ip))
                    .await
                    .ok()
                    .flatten()
            } else {
                None
            };
            TraceHop {
                hop: ttl,
                ip: Some(hop_ip.to_string()),
                hostname,
                rtt_ms: Some(rtt_ms),
                reached,
                status,
            }
        }
        Ok(Err(msg)) => TraceHop {
            hop: ttl,
            ip: None,
            hostname: None,
            rtt_ms: None,
            reached: false,
            status: msg,
        },
        Err(e) => TraceHop {
            hop: ttl,
            ip: None,
            hostname: None,
            rtt_ms: None,
            reached: false,
            status: format!("worker error: {e}"),
        },
    }
}

#[cfg(windows)]
fn probe_ttl_blocking(
    dest: Ipv4Addr,
    ttl: u8,
    timeout_ms: u32,
) -> std::result::Result<(Ipv4Addr, f64, bool, String), String> {
    use std::ffi::c_void;
    use std::time::Instant;
    use windows::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IP_REQ_TIMED_OUT, IP_SUCCESS,
        IP_TTL_EXPIRED_TRANSIT, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
    };

    let payload = [0x54_u8; 32]; // 'T' for traceroute
    let mut reply_buf = vec![0_u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 64];
    let dest_addr = u32::from_ne_bytes(dest.octets());
    let opts = IP_OPTION_INFORMATION {
        Ttl: ttl.max(1),
        Tos: 0,
        Flags: 0,
        OptionsSize: 0,
        OptionsData: std::ptr::null_mut(),
    };

    // SAFETY: `IcmpCreateFile` handle is closed before returning; `opts`, `payload`, and `reply_buf`
    // remain valid for the duration of `IcmpSendEcho`.
    unsafe {
        let handle = IcmpCreateFile().map_err(|e| format!("IcmpCreateFile failed: {e}"))?;
        let started = Instant::now();
        let count = IcmpSendEcho(
            handle,
            dest_addr,
            payload.as_ptr().cast::<c_void>(),
            u16::try_from(payload.len()).unwrap_or(32),
            Some(&opts),
            reply_buf.as_mut_ptr().cast::<c_void>(),
            u32::try_from(reply_buf.len()).unwrap_or(256),
            timeout_ms,
        );
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        let _ = IcmpCloseHandle(handle);

        if count == 0 {
            return Err("* (Timed out)".to_owned());
        }

        let reply = reply_buf.as_ptr().cast::<ICMP_ECHO_REPLY>().read_unaligned();
        let hop_ip = Ipv4Addr::from(reply.Address.to_ne_bytes());
        let rtt = if reply.RoundTripTime == 0 {
            (elapsed_ms * 100.0).round() / 100.0
        } else {
            f64::from(reply.RoundTripTime)
        };

        if reply.Status == IP_SUCCESS {
            Ok((hop_ip, rtt, true, "Reached".to_owned()))
        } else if reply.Status == IP_TTL_EXPIRED_TRANSIT {
            Ok((hop_ip, rtt, hop_ip == dest, "Transit".to_owned()))
        } else if reply.Status == IP_REQ_TIMED_OUT {
            Err("* (Timed out)".to_owned())
        } else {
            Ok((hop_ip, rtt, false, format!("ICMP status {}", reply.Status)))
        }
    }
}

#[cfg(not(windows))]
fn probe_ttl_blocking(
    _dest: Ipv4Addr,
    _ttl: u8,
    _timeout_ms: u32,
) -> std::result::Result<(Ipv4Addr, f64, bool, String), String> {
    Err("ICMP traceroute is only supported on Windows".to_owned())
}
