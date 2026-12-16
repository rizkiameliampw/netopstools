//! IPv4 CIDR / Subnet Calculator.

use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

use crate::{CoreError, Result};

/// Complete subnet calculation breakdown for an IPv4 CIDR string.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpCalcResult {
    pub input: String,
    pub ip: String,
    pub prefix_len: u8,
    pub cidr: String,
    pub network: String,
    pub broadcast: String,
    pub subnet_mask: String,
    pub wildcard_mask: String,
    pub first_host: String,
    pub last_host: String,
    pub total_addresses: u64,
    pub usable_hosts: u64,
    pub is_private: bool,
    pub is_loopback: bool,
    pub is_link_local: bool,
    pub mask_binary: String,
}

/// Calculates subnet properties from CIDR notation (e.g. `"172.19.0.47/24"` or `"10.10.1.5"` -> `/32`).
pub fn calculate_ipv4(input: &str) -> Result<IpCalcResult> {
    let trimmed = input.trim();
    let net: Ipv4Net = if trimmed.contains('/') {
        trimmed
            .parse::<Ipv4Net>()
            .map_err(|e| CoreError::InvalidInput(format!("invalid CIDR '{trimmed}': {e}")))?
    } else {
        let ip: Ipv4Addr = trimmed
            .parse()
            .map_err(|e| CoreError::InvalidInput(format!("invalid IPv4 '{trimmed}': {e}")))?;
        Ipv4Net::new(ip, 32)
            .map_err(|e| CoreError::InvalidInput(format!("invalid prefix: {e}")))?
    };

    let ip = net.addr();
    let prefix = net.prefix_len();
    let mask = net.netmask();
    let wildcard = net.hostmask();
    let network = net.network();
    let broadcast = net.broadcast();
    let total = 1_u64 << (32 - u32::from(prefix));

    let (first_host, last_host, usable_hosts) = match prefix {
        32 => (ip, ip, 1),
        31 => (network, broadcast, 2),
        _ => {
            let net_u32 = u32::from(network);
            let bcast_u32 = u32::from(broadcast);
            (
                Ipv4Addr::from(net_u32 + 1),
                Ipv4Addr::from(bcast_u32 - 1),
                total.saturating_sub(2),
            )
        }
    };

    let m = mask.octets();
    let mask_binary = format!("{:08b}.{:08b}.{:08b}.{:08b}", m[0], m[1], m[2], m[3]);

    Ok(IpCalcResult {
        input: trimmed.to_owned(),
        ip: ip.to_string(),
        prefix_len: prefix,
        cidr: format!("{network}/{prefix}"),
        network: network.to_string(),
        broadcast: broadcast.to_string(),
        subnet_mask: mask.to_string(),
        wildcard_mask: wildcard.to_string(),
        first_host: first_host.to_string(),
        last_host: last_host.to_string(),
        total_addresses: total,
        usable_hosts,
        is_private: ip.is_private(),
        is_loopback: ip.is_loopback(),
        is_link_local: ip.is_link_local(),
        mask_binary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calculates_slash_24() {
        let res = calculate_ipv4("172.19.0.47/24").expect("valid cidr");
        assert_eq!(res.network, "172.19.0.0");
        assert_eq!(res.broadcast, "172.19.0.255");
        assert_eq!(res.subnet_mask, "255.255.255.0");
        assert_eq!(res.wildcard_mask, "0.0.0.255");
        assert_eq!(res.first_host, "172.19.0.1");
        assert_eq!(res.last_host, "172.19.0.254");
        assert_eq!(res.usable_hosts, 254);
        assert!(res.is_private);
    }
}
