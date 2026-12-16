export interface AppInfo {
  name: string;
  version: string;
  offline_ready: boolean;
  oui_entries: number;
  top_ports_count: number;
}

export interface IcmpPingReply {
  seq: number;
  target: string;
  resolved_ip: string | null;
  rtt_ms: number | null;
  ttl: number | null;
  bytes: number;
  ok: boolean;
  status: string;
}

export type TcpPingStatus = "open" | "refused" | "timeout" | "error";

export interface TcpPingReply {
  seq: number;
  target: string;
  resolved_ip: string | null;
  port: number;
  rtt_ms: number | null;
  status: TcpPingStatus;
  message: string;
}

export type PortScanPreset = "ot_industrial" | "common_it" | "top1000" | "custom";

export interface OpenPort {
  port: number;
  service: string;
  rtt_ms: number;
}

export interface PortScanReport {
  target: string;
  resolved_ip: string;
  scanned_count: number;
  elapsed_ms: number;
  open_ports: OpenPort[];
}

export interface LocalInterface {
  name: string;
  description: string;
  ip: string;
  prefix_len: number;
  cidr: string;
  mac: string | null;
}

export interface LanHost {
  ip: string;
  hostname: string | null;
  mac: string | null;
  vendor: string | null;
  is_randomized_mac: boolean;
  rtt_ms: number | null;
  method: string;
}

export interface LanScanReport {
  cidr: string;
  scanned_hosts: number;
  elapsed_ms: number;
  hosts: LanHost[];
}

export interface IpCalcResult {
  input: string;
  ip: string;
  prefix_len: number;
  cidr: string;
  network: string;
  broadcast: string;
  subnet_mask: string;
  wildcard_mask: string;
  first_host: string;
  last_host: string;
  total_addresses: number;
  usable_hosts: number;
  is_private: boolean;
  is_loopback: boolean;
  is_link_local: boolean;
  mask_binary: string;
}

export interface OuiLookupResult {
  mac: string;
  prefix: string | null;
  vendor: string | null;
  is_randomized: boolean;
}

// Phase 2: Session Tree, Credential Vault & Multi-Session Console

export interface FolderRecord {
  id: number;
  parent_id: number | null;
  name: string;
  sort_order: number;
}

export interface CredentialSummary {
  id: number;
  name: string;
  username: string;
  has_password: boolean;
  has_private_key: boolean;
  encryption_mode: string;
  updated_at: string;
}

export interface SessionRecord {
  id: number;
  folder_id: number | null;
  name: string;
  protocol: "ssh" | "telnet" | "serial";
  host: string | null;
  port: number | null;
  credential_id: number | null;
  credential_name: string | null;
  username: string | null;
  legacy_ssh: boolean;
  serial_port: string | null;
  baud_rate: number | null;
  data_bits: number | null;
  parity: string | null;
  stop_bits: number | null;
  flow_control: string | null;
  auto_log: boolean;
  sort_order: number;
}

export interface SerialPortInfo {
  port_name: string;
  description: string;
}

export interface MxtImportSummary {
  folders_created: number;
  sessions_imported: number;
  skipped: number;
}

export type ConsoleEvent =
  | { kind: "data"; session_id: string; data: string }
  | { kind: "status"; session_id: string; connected: boolean; message: string };

// Phase 3: Traceroute, DNS Lookup, WiFi Scanner & Wake on LAN

export interface TraceHop {
  hop: number;
  ip: string | null;
  hostname: string | null;
  rtt_ms: number | null;
  reached: boolean;
  status: string;
}

export interface DnsAnswer {
  name: string;
  rtype: string;
  ttl: number;
  value: string;
}

export interface DnsQueryReport {
  query: string;
  record_type: string;
  server: string;
  rcode: string;
  elapsed_ms: number;
  answers: DnsAnswer[];
}

export interface WifiNetwork {
  ssid: string;
  bssid: string;
  ap_key: string;
  ap_name: string | null;
  vendor: string | null;
  rssi_dbm: number;
  link_quality: number;
  frequency_mhz: number;
  channel: number;
  band: string;
  phy_type: string;
}

export interface WolResult {
  mac: string;
  broadcast: string;
  port: number;
  bytes_sent: number;
}
