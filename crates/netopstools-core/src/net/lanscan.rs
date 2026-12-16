//! Windows native LAN / Subnet Scanner using `GetAdaptersAddresses`, `SendARP`,
//! and ICMP fallback, enriched with the bundled offline OUI vendor database.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::net::icmp::ping_once;
use crate::oui::{OuiDatabase, format_mac, is_randomized_mac};
use crate::{CoreError, Result};

/// Local IPv4 interface & subnet discovered on the technician laptop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalInterface {
    pub name: String,
    pub description: String,
    pub ip: String,
    pub prefix_len: u8,
    pub cidr: String,
    pub mac: Option<String>,
}

/// Active host discovered on a LAN / subnet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanHost {
    pub ip: String,
    pub hostname: Option<String>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub is_randomized_mac: bool,
    pub rtt_ms: Option<f64>,
    pub method: String,
}

/// Summary of a LAN/subnet scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanScanReport {
    pub cidr: String,
    pub scanned_hosts: usize,
    pub elapsed_ms: u64,
    pub hosts: Vec<LanHost>,
}

/// Lists active local IPv4 network interfaces on Windows via `GetAdaptersAddresses`.
#[cfg(windows)]
pub fn list_local_interfaces() -> Result<Vec<LocalInterface>> {
    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let mut buf_len: u32 = 16_384;
    let mut buf: Vec<u8> = vec![0; buf_len as usize];

    // SAFETY: `GetAdaptersAddresses` writes into `buf` up to `buf_len` bytes and returns
    // `ERROR_BUFFER_OVERFLOW` with the required size if too small.
    let status = unsafe {
        let first = GetAdaptersAddresses(
            u32::from(AF_INET.0),
            GAA_FLAG_INCLUDE_PREFIX,
            None,
            Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
            &mut buf_len,
        );
        if first == ERROR_BUFFER_OVERFLOW.0 {
            buf.resize(buf_len as usize, 0);
            GetAdaptersAddresses(
                u32::from(AF_INET.0),
                GAA_FLAG_INCLUDE_PREFIX,
                None,
                Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                &mut buf_len,
            )
        } else {
            first
        }
    };

    if status != NO_ERROR.0 {
        return Err(CoreError::Network(format!(
            "GetAdaptersAddresses failed with code {status}"
        )));
    }

    let mut result = Vec::new();
    // SAFETY: Buffer was populated by `GetAdaptersAddresses` and remains alive during traversal.
    unsafe {
        let mut adapter = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !adapter.is_null() {
            let a = &*adapter;
            let name = a.FriendlyName.to_string().unwrap_or_default();
            let description = a.Description.to_string().unwrap_or_default();
            let mac = if a.PhysicalAddressLength == 6 {
                let mut m = [0_u8; 6];
                m.copy_from_slice(&a.PhysicalAddress[..6]);
                Some(format_mac(m))
            } else {
                None
            };

            let mut unicast = a.FirstUnicastAddress;
            while !unicast.is_null() {
                let u = &*unicast;
                if !u.Address.lpSockaddr.is_null() {
                    let sa = &*u.Address.lpSockaddr.cast::<SOCKADDR_IN>();
                    let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.S_un.S_addr));
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        let prefix = u.OnLinkPrefixLength;
                        let cidr = Ipv4Net::new(ip, prefix)
                            .map(|n| format!("{}/{}", n.network(), n.prefix_len()))
                            .unwrap_or_else(|_| format!("{ip}/{prefix}"));
                        result.push(LocalInterface {
                            name: name.clone(),
                            description: description.clone(),
                            ip: ip.to_string(),
                            prefix_len: prefix,
                            cidr,
                            mac: mac.clone(),
                        });
                    }
                }
                unicast = u.Next;
            }
            adapter = a.Next;
        }
    }

    Ok(result)
}

#[cfg(not(windows))]
pub fn list_local_interfaces() -> Result<Vec<LocalInterface>> {
    Ok(Vec::new())
}

/// Scans an IPv4 CIDR subnet (capped at 1024 hosts to prevent accidental `/8` floods)
/// using Windows `SendARP` (L2 MAC + OUI vendor) with ICMP fallback for routed subnets,
/// and optional Reverse DNS (PTR) hostname resolution.
pub async fn scan_subnet(
    cidr: &str,
    oui: &OuiDatabase,
    icmp_timeout: Duration,
    max_concurrency: usize,
    resolve_dns: bool,
) -> Result<LanScanReport> {
    let net: Ipv4Net = cidr
        .trim()
        .parse()
        .map_err(|e| CoreError::InvalidInput(format!("invalid CIDR '{cidr}': {e}")))?;

    let host_ips: Vec<Ipv4Addr> = net.hosts().take(1024).collect();
    let scanned_hosts = host_ips.len();
    let started = Instant::now();
    let sem = Arc::new(Semaphore::new(max_concurrency.clamp(1, 128)));
    let mut handles = Vec::with_capacity(scanned_hosts);

    for ip in host_ips {
        let permit = Arc::clone(&sem);
        let handle = tokio::spawn(async move {
            let _guard = permit.acquire_owned().await.ok()?;
            let t0 = Instant::now();

            // 1. Try Win32 SendARP first (fast L2 discovery + gets MAC even when ICMP is blocked).
            let arp_mac = tokio::task::spawn_blocking(move || send_arp_blocking(ip))
                .await
                .ok()
                .flatten();

            let found = if let Some(mac_bytes) = arp_mac {
                let rtt = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
                Some((Some(mac_bytes), Some(rtt), "ARP"))
            } else {
                // 2. Fallback to ICMP Echo (covers routed / L3 subnets where ARP doesn't cross).
                let icmp = ping_once(&ip.to_string(), 1, icmp_timeout, 16).await;
                if icmp.ok {
                    Some((None, icmp.rtt_ms, "ICMP"))
                } else {
                    None
                }
            };

            let (mac_opt, rtt_ms, method) = found?;
            let hostname = if resolve_dns {
                tokio::task::spawn_blocking(move || reverse_dns_blocking(ip))
                    .await
                    .ok()
                    .flatten()
            } else {
                None
            };

            Some((ip, hostname, mac_opt, rtt_ms, method))
        });
        handles.push(handle);
    }

    let mut hosts = Vec::new();
    for handle in handles {
        if let Ok(Some((ip, hostname, mac_opt, rtt_ms, method))) = handle.await {
            let (mac_str, vendor, is_rand) = if let Some(m) = mac_opt {
                let formatted = format_mac(m);
                let lookup = oui.lookup(&formatted);
                (Some(formatted), lookup.vendor, is_randomized_mac(&m))
            } else {
                (None, None, false)
            };

            hosts.push(LanHost {
                ip: ip.to_string(),
                hostname,
                mac: mac_str,
                vendor,
                is_randomized_mac: is_rand,
                rtt_ms,
                method: method.to_owned(),
            });
        }
    }

    hosts.sort_unstable_by_key(|h| h.ip.parse::<Ipv4Addr>().map(u32::from).unwrap_or(0));

    Ok(LanScanReport {
        cidr: format!("{}/{}", net.network(), net.prefix_len()),
        scanned_hosts,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
        hosts,
    })
}

#[cfg(windows)]
fn send_arp_blocking(ip: Ipv4Addr) -> Option<[u8; 6]> {
    use std::ffi::c_void;
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::IpHelper::SendARP;

    let dest_ip = u32::from_ne_bytes(ip.octets());
    let mut mac = [0_u8; 6];
    let mut mac_len: u32 = 6;

    // SAFETY: `mac` is a 6-byte stack buffer matching `mac_len = 6`.
    let status = unsafe {
        SendARP(
            dest_ip,
            0,
            mac.as_mut_ptr().cast::<c_void>(),
            &mut mac_len,
        )
    };

    if status == NO_ERROR.0 && mac_len == 6 {
        Some(mac)
    } else {
        None
    }
}

#[cfg(not(windows))]
fn send_arp_blocking(_ip: Ipv4Addr) -> Option<[u8; 6]> {
    None
}

#[cfg(windows)]
pub(crate) fn reverse_dns_blocking(ip: Ipv4Addr) -> Option<String> {
    use windows::Win32::Networking::WinSock::{
        AF_INET, IN_ADDR, IN_ADDR_0, NI_NAMEREQD, SOCKADDR, SOCKADDR_IN, WSADATA, WSAStartup,
        getnameinfo, socklen_t,
    };

    let mut sa = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(ip.octets()),
            },
        },
        sin_zero: [0; 8],
    };
    let mut host_buf = [0_u8; 256];

    // SAFETY: `WSAStartup` is idempotent per process; `sa` is a valid IPv4 `SOCKADDR_IN`
    // and `host_buf` is a 256-byte writable buffer passed to `getnameinfo`.
    unsafe {
        let mut wsa = WSADATA::default();
        let _ = WSAStartup(0x0202, &mut wsa);
        let rc = getnameinfo(
            (&mut sa as *mut SOCKADDR_IN).cast::<SOCKADDR>(),
            socklen_t(i32::try_from(std::mem::size_of::<SOCKADDR_IN>()).unwrap_or(16)),
            Some(&mut host_buf),
            None,
            i32::try_from(NI_NAMEREQD).unwrap_or(4),
        );
        if rc == 0 {
            let nul_pos = host_buf.iter().position(|&b| b == 0).unwrap_or(host_buf.len());
            let name = String::from_utf8_lossy(&host_buf[..nul_pos]).trim().to_owned();
            if !name.is_empty() && name != ip.to_string() {
                return Some(name);
            }
        }
    }
    None
}

#[cfg(not(windows))]
pub(crate) fn reverse_dns_blocking(_ip: Ipv4Addr) -> Option<String> {
    None
}
