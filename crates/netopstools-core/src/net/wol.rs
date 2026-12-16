//! Wake-on-LAN (WoL) Magic Packet sender (UDP broadcast port 9 / 7).

use std::net::SocketAddr;

use serde::Serialize;
use tokio::net::UdpSocket;

use crate::oui::{format_mac, parse_mac_bytes};
use crate::{CoreError, Result};

/// Confirmation returned after broadcasting a WoL Magic Packet.
#[derive(Debug, Clone, Serialize)]
pub struct WolResult {
    pub mac: String,
    pub broadcast: String,
    pub port: u16,
    pub bytes_sent: usize,
}

/// Builds a standard 102-byte Wake-on-LAN Magic Packet (`6 x 0xFF` + `16 x MAC`).
#[must_use]
pub fn build_magic_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut packet = [0xFF_u8; 102];
    for i in 0..16 {
        let start = 6 + i * 6;
        packet[start..start + 6].copy_from_slice(&mac);
    }
    packet
}

/// Sends a Wake-on-LAN Magic Packet to `mac_input` via UDP broadcast.
pub async fn send_wol(mac_input: &str, broadcast_ip: &str, port: u16) -> Result<WolResult> {
    let mac = parse_mac_bytes(mac_input)
        .ok_or_else(|| CoreError::InvalidInput(format!("invalid MAC address '{mac_input}'")))?;
    let packet = build_magic_packet(mac);
    let bcast = broadcast_ip.trim();
    let dest: SocketAddr = format!("{bcast}:{port}")
        .parse()
        .map_err(|e| CoreError::InvalidInput(format!("invalid broadcast address '{bcast}:{port}': {e}")))?;

    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.set_broadcast(true)?;
    let bytes_sent = sock.send_to(&packet, dest).await?;

    Ok(WolResult {
        mac: format_mac(mac),
        broadcast: bcast.to_owned(),
        port,
        bytes_sent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_102_byte_magic_packet() {
        let pkt = build_magic_packet([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        assert_eq!(pkt.len(), 102);
        assert_eq!(&pkt[..6], &[0xFF; 6]);
        assert_eq!(&pkt[6..12], &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        assert_eq!(&pkt[96..102], &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    }
}
