//! Lightweight, zero-dependency RFC 1035 UDP DNS resolver supporting
//! A, AAAA, CNAME, MX, NS, PTR, TXT, SRV, and SOA against internal/AD or custom DNS servers.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::{CoreError, Result};

/// Single parsed DNS answer record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsAnswer {
    pub name: String,
    pub rtype: String,
    pub ttl: u32,
    pub value: String,
}

/// Complete DNS lookup report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsQueryReport {
    pub query: String,
    pub record_type: String,
    pub server: String,
    pub rcode: String,
    pub elapsed_ms: f64,
    pub answers: Vec<DnsAnswer>,
}

/// Lists active IPv4 DNS server addresses configured on local Windows adapters.
#[cfg(windows)]
pub fn system_dns_servers() -> Vec<String> {
    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let mut buf_len: u32 = 16_384;
    let mut buf: Vec<u8> = vec![0; buf_len as usize];

    // SAFETY: `GetAdaptersAddresses` writes into `buf` up to `buf_len` bytes.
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
        return Vec::new();
    }

    let mut servers = Vec::new();
    // SAFETY: Buffer was populated by `GetAdaptersAddresses` and stays alive during traversal.
    unsafe {
        let mut adapter = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !adapter.is_null() {
            let a = &*adapter;
            let mut dns = a.FirstDnsServerAddress;
            while !dns.is_null() {
                let d = &*dns;
                if !d.Address.lpSockaddr.is_null() {
                    let sa = &*d.Address.lpSockaddr.cast::<SOCKADDR_IN>();
                    if sa.sin_family == AF_INET {
                        let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.S_un.S_addr)).to_string();
                        if !servers.contains(&ip) {
                            servers.push(ip);
                        }
                    }
                }
                dns = d.Next;
            }
            adapter = a.Next;
        }
    }
    servers
}

#[cfg(not(windows))]
pub fn system_dns_servers() -> Vec<String> {
    Vec::new()
}

/// Sends a DNS query over UDP port 53 to `server` (or the first local Windows DNS server).
pub async fn dns_lookup(
    query: &str,
    record_type: &str,
    server: Option<&str>,
    query_timeout: Duration,
) -> Result<DnsQueryReport> {
    let rtype_upper = record_type.trim().to_ascii_uppercase();
    let qtype = record_type_to_u16(&rtype_upper)?;

    // For PTR queries on a bare IPv4 like "172.18.33.10", auto-convert to "10.33.18.172.in-addr.arpa".
    let qname = if qtype == 12
        && let Ok(ip) = query.trim().parse::<Ipv4Addr>()
    {
        let o = ip.octets();
        format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
    } else {
        query.trim().trim_end_matches('.').to_owned()
    };

    if qname.is_empty() {
        return Err(CoreError::InvalidInput("DNS query cannot be empty".into()));
    }

    let server_ip = match server.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => s.to_owned(),
        None => system_dns_servers()
            .into_iter()
            .next()
            .unwrap_or_else(|| "8.8.8.8".to_owned()),
    };

    let server_addr: SocketAddr = if server_ip.contains(':') {
        server_ip
            .parse()
            .map_err(|e| CoreError::InvalidInput(format!("invalid DNS server '{server_ip}': {e}")))?
    } else {
        format!("{server_ip}:53")
            .parse()
            .map_err(|e| CoreError::InvalidInput(format!("invalid DNS server '{server_ip}': {e}")))?
    };

    let tx_id: u16 = 0x4E54; // "NT"
    let packet = build_dns_query(tx_id, &qname, qtype)?;

    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let started = Instant::now();
    sock.send_to(&packet, server_addr).await?;

    let mut buf = [0_u8; 4096];
    let (n, _) = timeout(query_timeout, sock.recv_from(&mut buf))
        .await
        .map_err(|_| CoreError::Network(format!("DNS query to {server_addr} timed out")))??;
    let elapsed_ms = (started.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;

    let (rcode, answers) = parse_dns_response(&buf[..n])?;

    Ok(DnsQueryReport {
        query: qname,
        record_type: rtype_upper,
        server: server_addr.to_string(),
        rcode,
        elapsed_ms,
        answers,
    })
}

fn record_type_to_u16(rt: &str) -> Result<u16> {
    match rt {
        "A" => Ok(1),
        "NS" => Ok(2),
        "CNAME" => Ok(5),
        "SOA" => Ok(6),
        "PTR" => Ok(12),
        "MX" => Ok(15),
        "TXT" => Ok(16),
        "AAAA" => Ok(28),
        "SRV" => Ok(33),
        "ANY" => Ok(255),
        _ => Err(CoreError::InvalidInput(format!(
            "unsupported DNS record type '{rt}'"
        ))),
    }
}

fn u16_to_record_type(code: u16) -> String {
    match code {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        other => format!("TYPE{other}"),
    }
}

fn build_dns_query(tx_id: u16, name: &str, qtype: u16) -> Result<Vec<u8>> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100_u16.to_be_bytes()); // Standard query, RD=1
    pkt.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0_u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0_u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0_u16.to_be_bytes()); // ARCOUNT=0

    for label in name.split('.') {
        let len = u8::try_from(label.len())
            .map_err(|_| CoreError::InvalidInput("DNS label exceeds 63 bytes".into()))?;
        if len == 0 || len > 63 {
            return Err(CoreError::InvalidInput(format!(
                "invalid DNS label in '{name}'"
            )));
        }
        pkt.push(len);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1_u16.to_be_bytes()); // QCLASS=IN
    Ok(pkt)
}

fn read_dns_name(pkt: &[u8], mut offset: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end_offset = offset;
    let mut jumps = 0_usize;

    loop {
        if offset >= pkt.len() {
            return Err(CoreError::Network("truncated DNS name".into()));
        }
        let len = pkt[offset];
        if len == 0 {
            if !jumped {
                end_offset = offset + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= pkt.len() {
                return Err(CoreError::Network("truncated DNS pointer".into()));
            }
            if !jumped {
                end_offset = offset + 2;
                jumped = true;
            }
            let ptr = ((usize::from(len & 0x3F)) << 8) | usize::from(pkt[offset + 1]);
            offset = ptr;
            jumps += 1;
            if jumps > 32 {
                return Err(CoreError::Network("DNS compression pointer loop".into()));
            }
        } else {
            let l = usize::from(len);
            let start = offset + 1;
            let stop = start + l;
            if stop > pkt.len() {
                return Err(CoreError::Network("truncated DNS label".into()));
            }
            labels.push(String::from_utf8_lossy(&pkt[start..stop]).into_owned());
            offset = stop;
            if !jumped {
                end_offset = offset;
            }
        }
    }

    Ok((labels.join("."), end_offset))
}

fn parse_dns_response(pkt: &[u8]) -> Result<(String, Vec<DnsAnswer>)> {
    if pkt.len() < 12 {
        return Err(CoreError::Network("DNS response too short".into()));
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let rcode_num = flags & 0x000F;
    let rcode = match rcode_num {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        other => format!("RCODE({other})"),
    };

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);

    let mut pos = 12;
    for _ in 0..qdcount {
        let (_, next) = read_dns_name(pkt, pos)?;
        pos = next + 4; // QTYPE + QCLASS
        if pos > pkt.len() {
            return Err(CoreError::Network("truncated DNS question".into()));
        }
    }

    let mut answers = Vec::with_capacity(usize::from(ancount));
    for _ in 0..ancount {
        if pos >= pkt.len() {
            break;
        }
        let (name, next) = read_dns_name(pkt, pos)?;
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let ttl = u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]]);
        let rdlen = usize::from(u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]));
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > pkt.len() {
            break;
        }
        let rdata = &pkt[rdata_start..rdata_end];

        let value = match rtype {
            1 if rdata.len() == 4 => Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string(),
            28 if rdata.len() == 16 => {
                let mut octets = [0_u8; 16];
                octets.copy_from_slice(rdata);
                Ipv6Addr::from(octets).to_string()
            }
            2 | 5 | 12 => read_dns_name(pkt, rdata_start)
                .map(|(n, _)| n)
                .unwrap_or_default(),
            15 if rdata.len() >= 2 => {
                let pref = u16::from_be_bytes([rdata[0], rdata[1]]);
                let exch = read_dns_name(pkt, rdata_start + 2)
                    .map(|(n, _)| n)
                    .unwrap_or_default();
                format!("{pref} {exch}")
            }
            16 => {
                let mut parts = Vec::new();
                let mut i = 0;
                while i < rdata.len() {
                    let l = usize::from(rdata[i]);
                    i += 1;
                    if i + l <= rdata.len() {
                        parts.push(String::from_utf8_lossy(&rdata[i..i + l]).into_owned());
                    }
                    i += l;
                }
                parts.join("")
            }
            33 if rdata.len() >= 6 => {
                let prio = u16::from_be_bytes([rdata[0], rdata[1]]);
                let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
                let port = u16::from_be_bytes([rdata[4], rdata[5]]);
                let target = read_dns_name(pkt, rdata_start + 6)
                    .map(|(n, _)| n)
                    .unwrap_or_default();
                format!("{prio} {weight} {port} {target}")
            }
            6 => {
                let (mname, p1) = read_dns_name(pkt, rdata_start).unwrap_or_default();
                let (rname, _) = read_dns_name(pkt, p1).unwrap_or_default();
                format!("{mname} {rname}")
            }
            _ => format!("({rdlen} bytes)"),
        };

        answers.push(DnsAnswer {
            name,
            rtype: u16_to_record_type(rtype),
            ttl,
            value,
        });
        pos = rdata_end;
    }

    Ok((rcode, answers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_dns_query_packet() {
        let pkt = build_dns_query(0x1234, "example.com", 1).expect("query");
        assert!(pkt.len() > 20);
        assert_eq!(&pkt[0..2], &[0x12, 0x34]);
    }
}
