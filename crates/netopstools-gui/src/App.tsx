import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  Activity,
  Calculator,
  Cpu,
  Eye,
  FolderTree,
  Globe,
  Play,
  Power,
  Radar,
  RefreshCw,
  Route,
  Settings,
  Terminal,
  Wifi,
  Zap,
} from "lucide-react";
import appIconUrl from "./assets/app-icon.png";
import {
  ConsoleWorkspace,
  openConsoleFromSpec,
  SessionsView,
  SettingsView,
  type ActiveConsoleTab,
  type ThemeMode,
} from "./ConsoleAndVault";
import {
  DnsLookupView,
  TracerouteView,
  WifiScannerView,
  WolView,
} from "./ExtendedTools";
import { IcmpPingWorkbench, TcpPingWorkbench } from "./PingWorkbench";
import { WatcherView } from "./WatcherView";
import {
  loadTerminalPrefs,
  saveTerminalPrefs,
  type HighlightProfileId,
  type TerminalPreferences,
} from "./terminalSettings";
import type {
  AppInfo,
  CredentialSummary,
  FolderRecord,
  IpCalcResult,
  LanScanReport,
  LocalInterface,
  OuiLookupResult,
  PortScanPreset,
  PortScanReport,
  SerialPortInfo,
  SessionRecord,
} from "./types";

type ToolTab =
  | "icmp"
  | "tcping"
  | "traceroute"
  | "portscan"
  | "lanscan"
  | "dns"
  | "wifi"
  | "wol"
  | "watcher"
  | "ipcalc"
  | "sessions"
  | "console"
  | "settings";

export function App() {
  const [tab, setTab] = useState<ToolTab>("icmp");
  const [info, setInfo] = useState<AppInfo | null>(null);

  // Quick-jump targets for ICMP / TCP Ping workbenches
  const [icmpJump, setIcmpJump] = useState<{ target: string; nonce: number }>({
    target: "",
    nonce: 0,
  });
  const [tcpJump, setTcpJump] = useState<{ target: string; port: number; nonce: number }>({
    target: "",
    port: 502,
    nonce: 0,
  });
  const [wolJump, setWolJump] = useState<{ mac: string; nonce: number }>({
    mac: "",
    nonce: 0,
  });
  const [watcherDownCount, setWatcherDownCount] = useState(0);

  // Port Scanner state
  const [scanTarget, setScanTarget] = useState("127.0.0.1");
  const [scanPreset, setScanPreset] = useState<PortScanPreset>("ot_industrial");
  const [customPorts, setCustomPorts] = useState("22,23,80,102,443,502,4840,8291");
  const [scanningPorts, setScanningPorts] = useState(false);
  const [portReport, setPortReport] = useState<PortScanReport | null>(null);
  const [portError, setPortError] = useState<string | null>(null);

  // LAN Scanner state
  const [interfaces, setInterfaces] = useState<LocalInterface[]>([]);
  const [lanCidr, setLanCidr] = useState("192.168.1.0/24");
  const [resolveDns, setResolveDns] = useState(true);
  const [lastScanResolvedDns, setLastScanResolvedDns] = useState(true);
  const [scanningLan, setScanningLan] = useState(false);
  const [lanReport, setLanReport] = useState<LanScanReport | null>(null);
  const [lanError, setLanError] = useState<string | null>(null);

  // IP Calc & OUI Lookup state
  const [calcInput, setCalcInput] = useState("172.19.0.47/24");
  const [calcResult, setCalcResult] = useState<IpCalcResult | null>(null);
  const [calcError, setCalcError] = useState<string | null>(null);
  const [macInput, setMacInput] = useState("00:00:0C:11:22:33");
  const [ouiResult, setOuiResult] = useState<OuiLookupResult | null>(null);

  // Theme & Terminal preferences
  const [theme, setTheme] = useState<ThemeMode>(
    () => (localStorage.getItem("netopstools-theme") as ThemeMode) || "dark",
  );
  const [wifiRefreshSec, setWifiRefreshSec] = useState<number>(() => {
    const saved = localStorage.getItem("netopstools-wifi-refresh-sec");
    return saved !== null ? Number(saved) : 30;
  });
  const [terminalPrefs, setTerminalPrefs] = useState<TerminalPreferences>(() =>
    loadTerminalPrefs(),
  );

  // Saved Sessions, Credential Vault & Multi-Tab Console state
  const [folders, setFolders] = useState<FolderRecord[]>([]);
  const [sessions, setSessions] = useState<SessionRecord[]>([]);
  const [credentials, setCredentials] = useState<CredentialSummary[]>([]);
  const [comPorts, setComPorts] = useState<SerialPortInfo[]>([]);
  const [consoleTabs, setConsoleTabs] = useState<ActiveConsoleTab[]>([]);
  const [activeConsoleId, setActiveConsoleId] = useState<string | null>(null);

  function refreshVaultAndSessions() {
    invoke<FolderRecord[]>("list_folders").then(setFolders).catch(() => {});
    invoke<SessionRecord[]>("list_sessions").then(setSessions).catch(() => {});
    invoke<CredentialSummary[]>("list_credentials").then(setCredentials).catch(() => {});
  }

  function refreshComPorts() {
    invoke<SerialPortInfo[]>("list_com_ports").then(setComPorts).catch(() => {});
  }

  useEffect(() => {
    localStorage.setItem("netopstools-theme", theme);
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  useEffect(() => {
    localStorage.setItem("netopstools-wifi-refresh-sec", String(wifiRefreshSec));
  }, [wifiRefreshSec]);

  useEffect(() => {
    saveTerminalPrefs(terminalPrefs);
  }, [terminalPrefs]);

  useEffect(() => {
    invoke<AppInfo>("get_app_info").then(setInfo).catch(() => {});
    invoke<LocalInterface[]>("list_interfaces")
      .then((list) => {
        setInterfaces(list);
        if (list.length > 0) {
          setLanCidr(list[0].cidr);
        }
      })
      .catch(() => {});
    refreshVaultAndSessions();
    refreshComPorts();

    // Optional background OUI refresh (every 30 days) — silently skipped when offline.
    if (localStorage.getItem("netopstools-auto-oui-sync") === "true") {
      const lastTs = Number(localStorage.getItem("netopstools-last-oui-sync-ts") || "0");
      const thirtyDaysMs = 30 * 24 * 60 * 60 * 1000;
      if (Date.now() - lastTs > thirtyDaysMs) {
        invoke<number>("sync_oui_online")
          .then(() => {
            localStorage.setItem("netopstools-last-oui-sync", new Date().toLocaleString());
            localStorage.setItem("netopstools-last-oui-sync-ts", String(Date.now()));
            invoke<AppInfo>("get_app_info").then(setInfo).catch(() => {});
          })
          .catch(() => {
            // Silently ignore when offline (PCN/UCN)
          });
      }
    }
  }, []);

  useEffect(() => {
    invoke<IpCalcResult>("calc_subnet", { cidr: calcInput })
      .then((res) => {
        setCalcResult(res);
        setCalcError(null);
      })
      .catch((err) => {
        setCalcResult(null);
        setCalcError(String(err));
      });
  }, [calcInput]);

  useEffect(() => {
    if (!macInput.trim()) return;
    invoke<OuiLookupResult>("lookup_oui", { mac: macInput })
      .then(setOuiResult)
      .catch(() => {});
  }, [macInput]);

  async function handlePortScan() {
    if (scanningPorts || !scanTarget.trim()) return;
    setScanningPorts(true);
    setPortError(null);
    try {
      const report = await invoke<PortScanReport>("run_port_scan", {
        target: scanTarget,
        preset: scanPreset,
        customPorts: scanPreset === "custom" ? customPorts : null,
        timeoutMs: 600,
        concurrency: 128,
      });
      setPortReport(report);
    } catch (err) {
      setPortError(String(err));
    } finally {
      setScanningPorts(false);
    }
  }

  async function handleLanScan() {
    if (scanningLan || !lanCidr.trim()) return;
    setScanningLan(true);
    setLanError(null);
    setLastScanResolvedDns(resolveDns);
    try {
      const report = await invoke<LanScanReport>("run_lan_scan", {
        cidr: lanCidr,
        timeoutMs: 500,
        concurrency: 64,
        resolveDns,
      });
      setLanReport(report);
    } catch (err) {
      setLanError(String(err));
    } finally {
      setScanningLan(false);
    }
  }

  async function handleReconnectConsoleTab(tabId: string) {
    const target = consoleTabs.find((t) => t.tabId === tabId);
    if (!target) return;
    invoke("console_close", { sessionId: target.sessionId }).catch(() => {});
    try {
      const newSessionId = await openConsoleFromSpec(target.connectSpec);
      setConsoleTabs((prev) =>
        prev.map((t) =>
          t.tabId === tabId
            ? {
                ...t,
                sessionId: newSessionId,
                connected: false,
                stopped: false,
                statusMessage: "Reconnecting...",
              }
            : t,
        ),
      );
    } catch (err) {
      setConsoleTabs((prev) =>
        prev.map((t) =>
          t.tabId === tabId
            ? {
                ...t,
                connected: false,
                stopped: true,
                statusMessage: `Reconnect failed: ${String(err)}`,
              }
            : t,
        ),
      );
    }
  }

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <img
            src={appIconUrl}
            alt="NetOpsTools"
            width={32}
            height={32}
            style={{ borderRadius: 6 }}
          />
          <span>NetOpsTools</span>
        </div>

        <div className="nav-section">
          <div className="nav-label">Diagnostics</div>
          <button
            className={`nav-item ${tab === "icmp" ? "active" : ""}`}
            type="button"
            onClick={() => setTab("icmp")}
          >
            <Activity size={15} />
            <span>ICMP Ping</span>
          </button>
          <button
            className={`nav-item ${tab === "tcping" ? "active" : ""}`}
            type="button"
            onClick={() => setTab("tcping")}
          >
            <Zap size={15} />
            <span>TCP Ping</span>
          </button>
          <button
            className={`nav-item ${tab === "traceroute" ? "active" : ""}`}
            type="button"
            onClick={() => setTab("traceroute")}
          >
            <Route size={15} />
            <span>Traceroute</span>
          </button>
          <button
            className={`nav-item ${tab === "portscan" ? "active" : ""}`}
            type="button"
            onClick={() => setTab("portscan")}
          >
            <Cpu size={15} />
            <span>Port Scanner</span>
          </button>
          <button
            className={`nav-item ${tab === "lanscan" ? "active" : ""}`}
            type="button"
            onClick={() => setTab("lanscan")}
          >
            <Radar size={15} />
            <span>LAN / ARP Scanner</span>
          </button>
          <button
            className={`nav-item ${tab === "dns" ? "active" : ""}`}
            type="button"
            onClick={() => setTab("dns")}
          >
            <Globe size={15} />
            <span>DNS Lookup</span>
          </button>
          <button
            className={`nav-item ${tab === "wifi" ? "active" : ""}`}
            type="button"
            onClick={() => setTab("wifi")}
          >
            <Wifi size={15} />
            <span>WiFi Scanner</span>
          </button>
          <button
            className={`nav-item ${tab === "wol" ? "active" : ""}`}
            type="button"
            onClick={() => setTab("wol")}
          >
            <Power size={15} />
            <span>Wake on LAN</span>
          </button>
          <button
            className={`nav-item ${tab === "watcher" ? "active" : ""}`}
            type="button"
            onClick={() => setTab("watcher")}
          >
            <Eye size={15} />
            <span>Watcher</span>
            {watcherDownCount > 0 && (
              <span className="tag err" style={{ marginLeft: "auto" }}>
                {watcherDownCount} DOWN
              </span>
            )}
          </button>
          <button
            className={`nav-item ${tab === "ipcalc" ? "active" : ""}`}
            type="button"
            onClick={() => setTab("ipcalc")}
          >
            <Calculator size={15} />
            <span>IP Calc &amp; OUI</span>
          </button>
        </div>

        <div className="nav-section">
          <div className="nav-label">Console</div>
          <button
            className={`nav-item ${tab === "sessions" ? "active" : ""}`}
            type="button"
            onClick={() => setTab("sessions")}
          >
            <FolderTree size={15} />
            <span>Saved Sessions</span>
          </button>
          <button
            className={`nav-item ${tab === "console" ? "active" : ""}`}
            type="button"
            onClick={() => setTab("console")}
          >
            <Terminal size={15} />
            <span>Console {consoleTabs.length > 0 ? `(${consoleTabs.length})` : ""}</span>
          </button>
        </div>

        <div className="nav-section">
          <div className="nav-label">Preferences</div>
          <button
            className={`nav-item ${tab === "settings" ? "active" : ""}`}
            type="button"
            onClick={() => setTab("settings")}
          >
            <Settings size={15} />
            <span>Settings &amp; Vault</span>
          </button>
        </div>

        <div className="sidebar-footer">
          <div>v{info?.version ?? "0.1.0"} • Win32 Native</div>
          <div>OUI DB: {info ? info.oui_entries.toLocaleString() : "—"} entries</div>
        </div>
      </aside>

      <main className="workspace">
        <header className="topbar">
          <h1>
            {tab === "icmp" && "ICMP Ping"}
            {tab === "tcping" && "TCP Ping — OT / Service Reachability"}
            {tab === "traceroute" && "ICMP Traceroute"}
            {tab === "portscan" && "TCP Port Scanner"}
            {tab === "lanscan" && "LAN / Subnet Scanner"}
            {tab === "dns" && "DNS Lookup"}
            {tab === "wifi" && "WiFi Scanner (BSSID & OUI)"}
            {tab === "wol" && "Wake on LAN"}
            {tab === "watcher" && "Watcher — Continuous Host & Port Monitor"}
            {tab === "ipcalc" && "IPv4 Subnet Calculator & OUI"}
            {tab === "sessions" && "Saved Sessions"}
            {tab === "console" && "Multi-Session Console (SSH / Telnet / Serial)"}
            {tab === "settings" && "Settings, Credential Vault & Imports"}
          </h1>
        </header>

        {/* Keep ICMP & TCP Ping workbenches mounted so running ping sessions continue across tab switches */}
        <div style={{ display: tab === "icmp" ? "flex" : "none", flex: 1, minHeight: 0 }}>
          <IcmpPingWorkbench
            externalTarget={icmpJump.target}
            externalNonce={icmpJump.nonce}
          />
        </div>

        <div style={{ display: tab === "tcping" ? "flex" : "none", flex: 1, minHeight: 0 }}>
          <TcpPingWorkbench
            externalTarget={tcpJump.target}
            externalPort={tcpJump.port}
            externalNonce={tcpJump.nonce}
          />
        </div>

        {tab === "portscan" && (
          <section className="panel-stack fill-height">
            <div className="toolbar">
              <input
                className="input"
                value={scanTarget}
                onChange={(e) => setScanTarget(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") void handlePortScan();
                }}
                placeholder="Host or IPv4 (tekan Enter untuk scan)"
              />
              <select
                className="input select-input"
                value={scanPreset}
                onChange={(e) => setScanPreset(e.target.value as PortScanPreset)}
              >
                <option value="ot_industrial">OT Industrial (7 ports)</option>
                <option value="common_it">Common IT / NetOps (22 ports)</option>
                <option value="top1000">Nmap Top 1000</option>
                <option value="custom">Custom Range</option>
              </select>
              <button
                className="btn primary"
                type="button"
                disabled={scanningPorts}
                onClick={handlePortScan}
              >
                <Play size={14} /> {scanningPorts ? "Scanning..." : "Scan"}
              </button>
            </div>

            {scanPreset === "custom" && (
              <input
                className="input"
                value={customPorts}
                onChange={(e) => setCustomPorts(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") void handlePortScan();
                }}
                placeholder="e.g. 22,80,102,443,502,8000-8100"
              />
            )}

            {portError && <div className="error-banner">{portError}</div>}

            {portReport && (
              <>
                <div className="stats-row">
                  <div className="stat">
                    <span>Target IP</span>
                    <strong className="mono">{portReport.resolved_ip}</strong>
                  </div>
                  <div className="stat">
                    <span>Open / Scanned</span>
                    <strong>
                      {portReport.open_ports.length} / {portReport.scanned_count}
                    </strong>
                  </div>
                  <div className="stat">
                    <span>Elapsed</span>
                    <strong>{portReport.elapsed_ms} ms</strong>
                  </div>
                </div>

                <div className="table-wrap fill-table">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Port</th>
                        <th>Service</th>
                        <th>RTT</th>
                        <th>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {portReport.open_ports.map((p) => (
                        <tr key={p.port}>
                          <td className="mono">{p.port}</td>
                          <td>{p.service}</td>
                          <td className="mono">{p.rtt_ms.toFixed(2)} ms</td>
                          <td>
                            <button
                              type="button"
                              className="chip"
                              onClick={() => {
                                setTcpJump({
                                  target: portReport.resolved_ip,
                                  port: p.port,
                                  nonce: Date.now(),
                                });
                                setTab("tcping");
                              }}
                            >
                              TCP Ping
                            </button>
                          </td>
                        </tr>
                      ))}
                      {portReport.open_ports.length === 0 && (
                        <tr>
                          <td colSpan={4} className="muted">
                            No open TCP ports found in selected preset.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </section>
        )}

        {tab === "lanscan" && (
          <section className="panel-stack fill-height">
            <div className="toolbar">
              {interfaces.length > 0 && (
                <select
                  className="input select-input"
                  value={lanCidr}
                  onChange={(e) => setLanCidr(e.target.value)}
                >
                  {interfaces.map((iface) => (
                    <option key={`${iface.name}-${iface.ip}`} value={iface.cidr}>
                      {iface.name} ({iface.ip}/{iface.prefix_len})
                    </option>
                  ))}
                </select>
              )}
              <input
                className="input"
                value={lanCidr}
                onChange={(e) => setLanCidr(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") void handleLanScan();
                }}
                placeholder="CIDR (e.g. 172.19.0.0/24 — tekan Enter untuk scan)"
              />
              <label className="check-label" title="Lakukan reverse DNS (PTR) untuk mendeteksi device terdaftar di DNS/AD lokal vs stray device">
                <input
                  type="checkbox"
                  checked={resolveDns}
                  onChange={(e) => setResolveDns(e.target.checked)}
                />
                Resolve DNS (PTR)
              </label>
              <button
                className="btn primary"
                type="button"
                disabled={scanningLan}
                onClick={handleLanScan}
              >
                <RefreshCw size={14} /> {scanningLan ? "Scanning..." : "Scan Subnet"}
              </button>
            </div>

            {lanError && <div className="error-banner">{lanError}</div>}

            {lanReport && (
              <>
                <div className="stats-row">
                  <div className="stat">
                    <span>Subnet</span>
                    <strong className="mono">{lanReport.cidr}</strong>
                  </div>
                  <div className="stat">
                    <span>Active Hosts</span>
                    <strong>
                      {lanReport.hosts.length} / {lanReport.scanned_hosts}
                    </strong>
                  </div>
                  <div className="stat">
                    <span>Elapsed</span>
                    <strong>{lanReport.elapsed_ms} ms</strong>
                  </div>
                </div>

                <div className="table-wrap fill-table">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>IP</th>
                        {lastScanResolvedDns && <th>Hostname (DNS)</th>}
                        <th>MAC Address</th>
                        <th>Vendor (OUI)</th>
                        <th>Method</th>
                        <th>RTT</th>
                        <th>Quick Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {lanReport.hosts.map((h) => (
                        <tr key={h.ip}>
                          <td className="mono">{h.ip}</td>
                          {lastScanResolvedDns && (
                            <td className="mono">
                              {h.hostname ? (
                                h.hostname
                              ) : (
                                <span className="tag warn">Unmapped</span>
                              )}
                            </td>
                          )}
                          <td className="mono">
                            {h.mac ?? "—"}
                            {h.is_randomized_mac && <span className="tag warn ml">RAND</span>}
                          </td>
                          <td>{h.vendor ?? <span className="muted">Unknown</span>}</td>
                          <td>
                            <span className="tag ok">{h.method}</span>
                          </td>
                          <td className="mono">
                            {h.rtt_ms !== null ? `${h.rtt_ms.toFixed(1)} ms` : "—"}
                          </td>
                          <td className="actions-cell">
                            <button
                              type="button"
                              className="chip"
                              onClick={() => {
                                setIcmpJump({ target: h.ip, nonce: Date.now() });
                                setTab("icmp");
                              }}
                            >
                              Ping
                            </button>
                            <button
                              type="button"
                              className="chip"
                              onClick={() => {
                                setScanTarget(h.ip);
                                setTab("portscan");
                              }}
                            >
                              Ports
                            </button>
                            {h.mac && (
                              <button
                                type="button"
                                className="chip"
                                onClick={() => {
                                  setWolJump({ mac: h.mac!, nonce: Date.now() });
                                  setTab("wol");
                                }}
                              >
                                WoL
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </section>
        )}

        {tab === "traceroute" && (
          <TracerouteView
            onQuickPing={(h) => {
              setIcmpJump({ target: h, nonce: Date.now() });
              setTab("icmp");
            }}
          />
        )}

        {tab === "dns" && <DnsLookupView />}

        {tab === "wifi" && <WifiScannerView refreshSec={wifiRefreshSec} />}

        {tab === "wol" && (
          <WolView externalMac={wolJump.mac} externalNonce={wolJump.nonce} />
        )}

        <div style={{ display: tab === "watcher" ? "flex" : "none", flex: 1, minHeight: 0 }}>
          <WatcherView
            savedSessions={sessions}
            onDownCountChange={setWatcherDownCount}
            onQuickPing={(h) => {
              setIcmpJump({ target: h, nonce: Date.now() });
              setTab("icmp");
            }}
          />
        </div>

        {tab === "ipcalc" && (
          <section className="panel-stack">
            <div className="card">
              <div className="card-title">IPv4 Subnet Calculator</div>
              <input
                className="input"
                value={calcInput}
                onChange={(e) => setCalcInput(e.target.value)}
                placeholder="e.g. 172.19.0.47/24"
              />
              {calcError && <div className="error-banner">{calcError}</div>}
              {calcResult && (
                <div className="kv-grid">
                  <div>
                    <span>CIDR</span>
                    <strong className="mono">{calcResult.cidr}</strong>
                  </div>
                  <div>
                    <span>Network</span>
                    <strong className="mono">{calcResult.network}</strong>
                  </div>
                  <div>
                    <span>Broadcast</span>
                    <strong className="mono">{calcResult.broadcast}</strong>
                  </div>
                  <div>
                    <span>Subnet Mask</span>
                    <strong className="mono">{calcResult.subnet_mask}</strong>
                  </div>
                  <div>
                    <span>Wildcard Mask</span>
                    <strong className="mono">{calcResult.wildcard_mask}</strong>
                  </div>
                  <div>
                    <span>Usable Range</span>
                    <strong className="mono">
                      {calcResult.first_host} – {calcResult.last_host}
                    </strong>
                  </div>
                  <div>
                    <span>Usable Hosts</span>
                    <strong className="mono">{calcResult.usable_hosts.toLocaleString()}</strong>
                  </div>
                  <div>
                    <span>Scope</span>
                    <strong>{calcResult.is_private ? "Private (RFC 1918)" : "Public / Other"}</strong>
                  </div>
                  <div className="full-span">
                    <span>Binary Mask</span>
                    <strong className="mono">{calcResult.mask_binary}</strong>
                  </div>
                </div>
              )}
            </div>

            <div className="card">
              <div className="card-title">OUI MAC Vendor Lookup</div>
              <input
                className="input"
                value={macInput}
                onChange={(e) => setMacInput(e.target.value)}
                placeholder="MAC (00:00:0C:11:22:33 or 0000.0c11.2233)"
              />
              {ouiResult && (
                <div className="kv-grid">
                  <div>
                    <span>Normalized MAC</span>
                    <strong className="mono">{ouiResult.mac}</strong>
                  </div>
                  <div>
                    <span>Vendor</span>
                    <strong>{ouiResult.vendor ?? "Not found in local DB"}</strong>
                  </div>
                  <div>
                    <span>Prefix</span>
                    <strong className="mono">{ouiResult.prefix ?? "—"}</strong>
                  </div>
                  <div>
                    <span>Randomized MAC</span>
                    <strong>
                      {ouiResult.is_randomized
                        ? "Yes (Locally Administered)"
                        : "No (Globally Unique)"}
                    </strong>
                  </div>
                </div>
              )}
            </div>
          </section>
        )}

        {tab === "sessions" && (
          <SessionsView
            folders={folders}
            sessions={sessions}
            credentials={credentials}
            comPorts={comPorts}
            onRefresh={refreshVaultAndSessions}
            onOpenTab={(newTab) => {
              setConsoleTabs((prev) => [...prev, newTab]);
              setActiveConsoleId(newTab.tabId);
              setTab("console");
            }}
            onQuickPing={(h) => {
              setIcmpJump({ target: h, nonce: Date.now() });
              setTab("icmp");
            }}
            onQuickTcpPing={(h, p) => {
              setTcpJump({ target: h, port: p, nonce: Date.now() });
              setTab("tcping");
            }}
            onQuickPortScan={(h) => {
              setScanTarget(h);
              setTab("portscan");
            }}
          />
        )}

        <div style={{ display: tab === "console" ? "flex" : "none", flex: 1, minHeight: 0 }}>
          <ConsoleWorkspace
            tabs={consoleTabs}
            activeTabId={activeConsoleId}
            credentials={credentials}
            comPorts={comPorts}
            terminalPrefs={terminalPrefs}
            onSelectTab={setActiveConsoleId}
            onCloseTab={(tabId) => {
              const target = consoleTabs.find((t) => t.tabId === tabId);
              if (target) {
                invoke("console_close", { sessionId: target.sessionId }).catch(() => {});
              }
              setConsoleTabs((prev) => {
                const next = prev.filter((t) => t.tabId !== tabId);
                if (activeConsoleId === tabId) {
                  setActiveConsoleId(next.length > 0 ? next[next.length - 1].tabId : null);
                }
                return next;
              });
            }}
            onOpenTab={(newTab) => {
              setConsoleTabs((prev) => [...prev, newTab]);
              setActiveConsoleId(newTab.tabId);
            }}
            onReconnectTab={handleReconnectConsoleTab}
            onUpdateTabStatus={(tabId, connected, message) => {
              setConsoleTabs((prev) =>
                prev.map((t) =>
                  t.tabId === tabId
                    ? { ...t, connected, stopped: !connected, statusMessage: message }
                    : t,
                ),
              );
            }}
            onChangeTabProfile={(tabId: string, profile: HighlightProfileId) => {
              setConsoleTabs((prev) =>
                prev.map((t) => (t.tabId === tabId ? { ...t, highlightProfile: profile } : t)),
              );
            }}
            onRefreshComPorts={refreshComPorts}
          />
        </div>

        {tab === "settings" && (
          <SettingsView
            info={info}
            theme={theme}
            onThemeChange={setTheme}
            wifiRefreshSec={wifiRefreshSec}
            onWifiRefreshChange={setWifiRefreshSec}
            terminalPrefs={terminalPrefs}
            onTerminalPrefsChange={setTerminalPrefs}
            credentials={credentials}
            onRefreshVault={refreshVaultAndSessions}
            onRefreshAppInfo={() => invoke<AppInfo>("get_app_info").then(setInfo).catch(() => {})}
          />
        )}
      </main>
    </div>
  );
}
