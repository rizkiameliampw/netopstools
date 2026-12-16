//! Bounded async TCP Port Scanner with OT/IT/Nmap-Top-1000 presets.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::net::icmp::resolve_ipv4;
use crate::oui::{
    BUNDLED_NMAP_TOP_1000, COMMON_IT_PORTS, OT_INDUSTRIAL_PORTS, parse_port_spec,
    port_service_name,
};
use crate::{CoreError, Result};

/// Built-in scan presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortScanPreset {
    OtIndustrial,
    CommonIt,
    Top1000,
    Custom,
}

/// Single discovered open TCP port.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenPort {
    pub port: u16,
    pub service: String,
    pub rtt_ms: f64,
}

/// Complete port scan summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortScanReport {
    pub target: String,
    pub resolved_ip: String,
    pub scanned_count: usize,
    pub elapsed_ms: u64,
    pub open_ports: Vec<OpenPort>,
}

/// Resolves a preset + optional custom port spec into a deduplicated, sorted port list.
#[must_use]
pub fn resolve_ports(preset: PortScanPreset, custom_spec: Option<&str>) -> Vec<u16> {
    let mut ports: Vec<u16> = match preset {
        PortScanPreset::OtIndustrial => OT_INDUSTRIAL_PORTS.iter().map(|&(p, _)| p).collect(),
        PortScanPreset::CommonIt => COMMON_IT_PORTS.iter().map(|&(p, _)| p).collect(),
        PortScanPreset::Top1000 => parse_port_spec(BUNDLED_NMAP_TOP_1000),
        PortScanPreset::Custom => custom_spec.map(parse_port_spec).unwrap_or_default(),
    };
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Runs a bounded concurrent TCP connect scan against `target`.
pub async fn scan_ports(
    target: &str,
    ports: Vec<u16>,
    per_port_timeout: Duration,
    max_concurrency: usize,
) -> Result<PortScanReport> {
    if ports.is_empty() {
        return Err(CoreError::InvalidInput("no valid ports specified".into()));
    }
    let ip = resolve_ipv4(target).await?;
    let scanned_count = ports.len();
    let started = Instant::now();
    let sem = Arc::new(Semaphore::new(max_concurrency.clamp(1, 512)));
    let mut handles = Vec::with_capacity(scanned_count);

    for port in ports {
        let permit = Arc::clone(&sem);
        let handle = tokio::spawn(async move {
            let _guard = permit.acquire_owned().await.ok()?;
            let addr = SocketAddr::from((ip, port));
            let t0 = Instant::now();
            match timeout(per_port_timeout, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => {
                    let rtt = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
                    drop(stream);
                    Some(OpenPort {
                        port,
                        service: port_service_name(port).unwrap_or("unknown").to_owned(),
                        rtt_ms: rtt,
                    })
                }
                _ => None,
            }
        });
        handles.push(handle);
    }

    let mut open_ports = Vec::new();
    for handle in handles {
        if let Ok(Some(hit)) = handle.await {
            open_ports.push(hit);
        }
    }
    open_ports.sort_unstable_by_key(|p| p.port);

    Ok(PortScanReport {
        target: target.trim().to_owned(),
        resolved_ip: ip.to_string(),
        scanned_count,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
        open_ports,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn finds_local_listening_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let report = scan_ports("127.0.0.1", vec![port], Duration::from_secs(1), 16)
            .await
            .expect("scan");
        assert_eq!(report.open_ports.len(), 1);
        assert_eq!(report.open_ports[0].port, port);
    }
}
