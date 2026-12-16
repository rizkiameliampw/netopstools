use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use netopstools_core::net::{
    dns::dns_lookup,
    icmp::ping_once,
    ipcalc::calculate_ipv4,
    lanscan::{list_local_interfaces, scan_subnet},
    portscan::{PortScanPreset, resolve_ports, scan_ports},
    tcping::{TcpPingStatus, tcping_once},
    traceroute::trace_single_hop,
    wifi::scan_wifi_networks,
    wol::send_wol,
};
use netopstools_core::oui::OuiDatabase;

#[derive(Debug, Parser)]
#[command(name = "netopstools", about = "Offline-first network diagnostics & console CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliPreset {
    Ot,
    It,
    Top1000,
    Custom,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Print application & bundled offline asset status
    Info,
    /// Send ICMP Echo requests (Win32 IcmpSendEcho — no Admin required)
    Ping {
        target: String,
        #[arg(short, long, default_value_t = 4)]
        count: u32,
        #[arg(long, default_value_t = 2000)]
        timeout_ms: u64,
    },
    /// Probe a TCP port repeatedly and measure SYN-ACK / RST RTT
    Tcping {
        target: String,
        port: u16,
        #[arg(short, long, default_value_t = 4)]
        count: u32,
        #[arg(long, default_value_t = 2000)]
        timeout_ms: u64,
    },
    /// Scan TCP ports on a target host
    Scan {
        target: String,
        #[arg(long, value_enum, default_value_t = CliPreset::Ot)]
        preset: CliPreset,
        #[arg(long)]
        ports: Option<String>,
        #[arg(long, default_value_t = 800)]
        timeout_ms: u64,
    },
    /// List local interfaces or scan a CIDR subnet via Win32 SendARP + ICMP
    Lan {
        cidr: Option<String>,
        #[arg(long, default_value_t = 600)]
        timeout_ms: u64,
        #[arg(long, default_value_t = false)]
        resolve_dns: bool,
    },
    /// Calculate IPv4 CIDR subnet properties
    Ipcalc { cidr: String },
    /// Look up MAC address vendor from bundled offline OUI database
    Oui { mac: String },
    /// Trace ICMP hops toward a target host (no Admin required)
    Trace {
        target: String,
        #[arg(long, default_value_t = 30)]
        max_hops: u8,
        #[arg(long, default_value_t = false)]
        resolve_dns: bool,
    },
    /// Query DNS records (A, AAAA, CNAME, MX, NS, PTR, TXT, SRV, SOA)
    Dns {
        query: String,
        #[arg(short = 't', long = "type", default_value = "A")]
        record_type: String,
        #[arg(short, long)]
        server: Option<String>,
    },
    /// Scan visible WiFi APs (BSSID + OUI vendor + RSSI + channel)
    Wifi,
    /// Send a Wake-on-LAN Magic Packet
    Wol {
        mac: String,
        #[arg(long, default_value = "255.255.255.255")]
        broadcast: String,
        #[arg(long, default_value_t = 9)]
        port: u16,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Info => {
            let info = netopstools_core::app_info();
            println!("{}", serde_json::to_string_pretty(&info)?);
        }
        Commands::Ping {
            target,
            count,
            timeout_ms,
        } => {
            for seq in 1..=count {
                let r = ping_once(&target, seq, Duration::from_millis(timeout_ms), 32).await;
                if r.ok {
                    println!(
                        "seq={} host={} ({}) bytes={} ttl={} rtt={:.2} ms",
                        r.seq,
                        r.target,
                        r.resolved_ip.as_deref().unwrap_or("-"),
                        r.bytes,
                        r.ttl.unwrap_or(0),
                        r.rtt_ms.unwrap_or(0.0)
                    );
                } else {
                    println!("seq={} host={} FAIL: {}", r.seq, r.target, r.status);
                }
                if seq < count {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
        Commands::Tcping {
            target,
            port,
            count,
            timeout_ms,
        } => {
            for seq in 1..=count {
                let r = tcping_once(&target, port, Duration::from_millis(timeout_ms), seq).await;
                let tag = match r.status {
                    TcpPingStatus::Open => "OPEN",
                    TcpPingStatus::Refused => "REFUSED(UP)",
                    TcpPingStatus::Timeout => "TIMEOUT",
                    TcpPingStatus::Error => "ERROR",
                };
                match r.rtt_ms {
                    Some(ms) => println!(
                        "seq={} {}:{} [{}] rtt={:.2} ms — {}",
                        r.seq,
                        r.resolved_ip.as_deref().unwrap_or(&r.target),
                        r.port,
                        tag,
                        ms,
                        r.message
                    ),
                    None => println!(
                        "seq={} {}:{} [{}] — {}",
                        r.seq, r.target, r.port, tag, r.message
                    ),
                }
                if seq < count {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
        Commands::Scan {
            target,
            preset,
            ports,
            timeout_ms,
        } => {
            let mapped = match preset {
                CliPreset::Ot => PortScanPreset::OtIndustrial,
                CliPreset::It => PortScanPreset::CommonIt,
                CliPreset::Top1000 => PortScanPreset::Top1000,
                CliPreset::Custom => PortScanPreset::Custom,
            };
            let list = resolve_ports(mapped, ports.as_deref());
            let report = scan_ports(&target, list, Duration::from_millis(timeout_ms), 128).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Lan {
            cidr,
            timeout_ms,
            resolve_dns,
        } => match cidr {
            None => {
                let ifaces = list_local_interfaces()?;
                println!("{}", serde_json::to_string_pretty(&ifaces)?);
            }
            Some(subnet) => {
                let report = scan_subnet(
                    &subnet,
                    OuiDatabase::bundled(),
                    Duration::from_millis(timeout_ms),
                    64,
                    resolve_dns,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
        },
        Commands::Ipcalc { cidr } => {
            let res = calculate_ipv4(&cidr)?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Oui { mac } => {
            let res = OuiDatabase::bundled().lookup(&mac);
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Trace {
            target,
            max_hops,
            resolve_dns,
        } => {
            for ttl in 1..=max_hops {
                let hop = trace_single_hop(&target, ttl, Duration::from_millis(1500), resolve_dns).await;
                println!(
                    "{:>2}  {:<16}  {:<32}  {}",
                    hop.hop,
                    hop.ip.as_deref().unwrap_or("*"),
                    hop.hostname.as_deref().unwrap_or("-"),
                    hop.rtt_ms
                        .map(|ms| format!("{ms:.2} ms"))
                        .unwrap_or(hop.status)
                );
                if hop.reached {
                    break;
                }
            }
        }
        Commands::Dns {
            query,
            record_type,
            server,
        } => {
            let report = dns_lookup(&query, &record_type, server.as_deref(), Duration::from_secs(3)).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Wifi => {
            let nets = scan_wifi_networks(OuiDatabase::bundled())?;
            println!("{}", serde_json::to_string_pretty(&nets)?);
        }
        Commands::Wol {
            mac,
            broadcast,
            port,
        } => {
            let res = send_wol(&mac, &broadcast, port).await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
    }
    Ok(())
}
