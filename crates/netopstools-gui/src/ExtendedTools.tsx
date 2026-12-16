import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  ChevronDown,
  ChevronRight,
  Pause,
  Play,
  Power,
  RefreshCw,
  Search,
  Square,
  Trash2,
} from "lucide-react";
import type { DnsQueryReport, TraceHop, WifiNetwork, WolResult } from "./types";

// ======================= TRACEROUTE =======================

export function TracerouteView({
  onQuickPing,
}: {
  onQuickPing: (host: string) => void;
}) {
  const [target, setTarget] = useState("172.18.33.1");
  const [maxHops, setMaxHops] = useState(30);
  const [resolveDns, setResolveDns] = useState(true);
  const [running, setRunning] = useState(false);
  const [hops, setHops] = useState<TraceHop[]>([]);
  const stopRef = useRef(false);

  async function startTrace() {
    if (running || !target.trim()) return;
    stopRef.current = false;
    setRunning(true);
    setHops([]);

    const limit = Math.max(1, Math.min(64, Number(maxHops) || 30));
    for (let ttl = 1; ttl <= limit; ttl += 1) {
      if (stopRef.current) break;
      try {
        const hop = await invoke<TraceHop>("trace_hop", {
          target: target.trim(),
          ttl,
          timeoutMs: 1500,
          resolveDns,
        });
        setHops((prev) => [...prev, hop]);
        if (hop.reached) break;
      } catch (err) {
        setHops((prev) => [
          ...prev,
          {
            hop: ttl,
            ip: null,
            hostname: null,
            rtt_ms: null,
            reached: false,
            status: String(err),
          },
        ]);
        break;
      }
    }
    setRunning(false);
  }

  function stopTrace() {
    stopRef.current = true;
    setRunning(false);
  }

  return (
    <section className="panel-stack fill-height">
      <div className="toolbar">
        <input
          className="input"
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") void startTrace();
          }}
          placeholder="Host atau IPv4 (tekan Enter untuk mulai)"
        />
        <input
          className="input port-input"
          type="number"
          min={1}
          max={64}
          value={maxHops}
          onChange={(e) => setMaxHops(Number(e.target.value))}
          title="Max Hops"
        />
        <label className="check-label">
          <input
            type="checkbox"
            checked={resolveDns}
            onChange={(e) => setResolveDns(e.target.checked)}
          />
          Resolve DNS
        </label>
        {!running ? (
          <button className="btn primary" type="button" onClick={startTrace}>
            <Play size={14} /> Trace
          </button>
        ) : (
          <button className="btn danger" type="button" onClick={stopTrace}>
            <Square size={14} /> Stop
          </button>
        )}
        <button className="btn" type="button" onClick={() => setHops([])}>
          <Trash2 size={14} /> Clear
        </button>
      </div>

      <div className="table-wrap fill-table">
        <table className="data-table">
          <thead>
            <tr>
              <th>Hop</th>
              <th>IP Address</th>
              <th>Hostname (PTR)</th>
              <th>RTT</th>
              <th>Status</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {hops.map((h) => (
              <tr key={h.hop}>
                <td className="mono">{h.hop}</td>
                <td className="mono">{h.ip ?? "*"}</td>
                <td className="mono">{h.hostname ?? <span className="muted">—</span>}</td>
                <td className="mono">{h.rtt_ms !== null ? `${h.rtt_ms.toFixed(2)} ms` : "—"}</td>
                <td>
                  <span className={`tag ${h.reached ? "ok" : h.ip ? "warn" : "err"}`}>
                    {h.status}
                  </span>
                </td>
                <td>
                  {h.ip && (
                    <button
                      type="button"
                      className="chip"
                      onClick={() => onQuickPing(h.ip!)}
                    >
                      Ping
                    </button>
                  )}
                </td>
              </tr>
            ))}
            {hops.length === 0 && (
              <tr>
                <td colSpan={6} className="muted">
                  Masukkan target lalu tekan Enter untuk melacak rute hop-by-hop (Win32 ICMP, tanpa Admin).
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

// ======================= DNS LOOKUP =======================

const DNS_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "PTR", "TXT", "SRV", "SOA"];

export function DnsLookupView() {
  const [query, setQuery] = useState("example.local");
  const [recordType, setRecordType] = useState("A");
  const [server, setServer] = useState("");
  const [sysDns, setSysDns] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<DnsQueryReport | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    invoke<string[]>("get_system_dns")
      .then((list) => {
        setSysDns(list);
        if (list.length > 0 && !server) {
          setServer(list[0]);
        }
      })
      .catch(() => {});
  }, []);

  async function handleLookup() {
    if (loading || !query.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await invoke<DnsQueryReport>("run_dns_lookup", {
        query: query.trim(),
        recordType,
        server: server.trim() || null,
        timeoutMs: 3000,
      });
      setReport(res);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="panel-stack fill-height">
      <div className="toolbar">
        <input
          className="input"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") void handleLookup();
          }}
          placeholder="Domain atau IP (untuk PTR) — tekan Enter"
        />
        <select
          className="input port-input"
          value={recordType}
          onChange={(e) => setRecordType(e.target.value)}
        >
          {DNS_TYPES.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
        <input
          className="input select-input"
          value={server}
          onChange={(e) => setServer(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") void handleLookup();
          }}
          placeholder="DNS Server (kosong = System DNS)"
        />
        <button className="btn primary" type="button" disabled={loading} onClick={handleLookup}>
          <Search size={14} /> {loading ? "Querying..." : "Lookup"}
        </button>
      </div>

      <div className="preset-bar">
        <span className="preset-label">DNS Server:</span>
        {sysDns.map((ip) => (
          <button
            key={ip}
            type="button"
            className={`chip ${server === ip ? "active" : ""}`}
            onClick={() => setServer(ip)}
          >
            System ({ip})
          </button>
        ))}
        <button
          type="button"
          className={`chip ${server === "8.8.8.8" ? "active" : ""}`}
          onClick={() => setServer("8.8.8.8")}
        >
          Google (8.8.8.8)
        </button>
        <button
          type="button"
          className={`chip ${server === "1.1.1.1" ? "active" : ""}`}
          onClick={() => setServer("1.1.1.1")}
        >
          Cloudflare (1.1.1.1)
        </button>
      </div>

      {error && <div className="error-banner">{error}</div>}

      {report && (
        <>
          <div className="stats-row">
            <div className="stat">
              <span>Server</span>
              <strong className="mono">{report.server}</strong>
            </div>
            <div className="stat">
              <span>Status / Answers</span>
              <strong>
                {report.rcode} ({report.answers.length})
              </strong>
            </div>
            <div className="stat">
              <span>Elapsed</span>
              <strong>{report.elapsed_ms.toFixed(2)} ms</strong>
            </div>
          </div>

          <div className="table-wrap fill-table">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Type</th>
                  <th>TTL</th>
                  <th>Value</th>
                </tr>
              </thead>
              <tbody>
                {report.answers.map((a, idx) => (
                  <tr key={`${a.name}-${idx}`}>
                    <td className="mono">{a.name}</td>
                    <td>
                      <span className="tag ok">{a.rtype}</span>
                    </td>
                    <td className="mono">{a.ttl}s</td>
                    <td className="mono">{a.value}</td>
                  </tr>
                ))}
                {report.answers.length === 0 && (
                  <tr>
                    <td colSpan={4} className="muted">
                      Tidak ada record {report.record_type} untuk {report.query} ({report.rcode}).
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}

// ======================= WIFI SCANNER =======================

type WifiGroupMode = "none" | "ap" | "ssid" | "vendor" | "channel";

interface ApInventoryEntry {
  baseMac: string;
  hostname: string;
  ip?: string;
  model?: string;
  location?: string;
}

const AP_MAP_KEY = "netopstools-wifi-ap-map-v1";

function normalizeMacHex(s: string): string {
  return s.replace(/[^0-9a-fA-F]/g, "").toUpperCase();
}

function macToBytes(mac: string): number[] | null {
  const hex = normalizeMacHex(mac);
  if (hex.length < 12) return null;
  const out: number[] = [];
  for (let i = 0; i < 6; i += 1) {
    out.push(parseInt(hex.slice(i * 2, i * 2 + 2), 16));
  }
  return out;
}

function parseCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"' && inQuotes && line[i + 1] === '"') {
      cur += '"';
      i += 1;
    } else if (ch === '"') {
      inQuotes = !inQuotes;
    } else if (ch === "," && !inQuotes) {
      out.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  out.push(cur.trim());
  return out;
}

function parseApCsvText(content: string): ApInventoryEntry[] {
  const lines = content.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith("#"));
  if (lines.length === 0) return [];

  const firstCols = parseCsvLine(lines[0]).map((c) => c.replace(/^\uFEFF/, "").toLowerCase());
  const macIdx = firstCols.findIndex((c) => c === "mac" || c === "mac address" || c === "bssid");
  const nameIdx = firstCols.findIndex(
    (c) => c === "hostname" || c === "device name" || c === "name" || c === "ap name",
  );

  // Header-based CSV (Asset IT New.csv, Ruijie Cloud export, UniFi export)
  if (macIdx >= 0 && nameIdx >= 0) {
    const roleIdx = firstCols.findIndex((c) => c === "role" || c === "device type" || c === "type");
    const ipIdx = firstCols.findIndex(
      (c) => c === "management ip" || c === "ip address" || c === "ip",
    );
    const modelIdx = firstCols.findIndex((c) => c === "model");
    const locIdx = firstCols.findIndex((c) => c === "location" || c === "site");

    const results: ApInventoryEntry[] = [];
    for (let i = 1; i < lines.length; i += 1) {
      const cols = parseCsvLine(lines[i]);
      if (roleIdx >= 0) {
        const role = (cols[roleIdx] ?? "").toLowerCase();
        if (role && !role.includes("access point") && role !== "ap") {
          continue;
        }
      }
      const rawMac = cols[macIdx] ?? "";
      const hostname = cols[nameIdx] ?? "";
      if (normalizeMacHex(rawMac).length >= 12 && hostname) {
        results.push({
          baseMac: rawMac,
          hostname,
          ip: ipIdx >= 0 ? cols[ipIdx] || undefined : undefined,
          model: modelIdx >= 0 ? cols[modelIdx] || undefined : undefined,
          location: locIdx >= 0 ? cols[locIdx] || undefined : undefined,
        });
      }
    }
    return results;
  }

  // Fallback simple format: MAC,Hostname,IP(optional)
  const results: ApInventoryEntry[] = [];
  for (const line of lines) {
    const parts = line.split(/[,\t;]+/).map((p) => p.trim());
    if (parts.length >= 2 && normalizeMacHex(parts[0]).length >= 12) {
      results.push({ baseMac: parts[0], hostname: parts[1], ip: parts[2] || undefined });
    }
  }
  return results;
}

function matchApHostname(bssid: string, inventory: ApInventoryEntry[]): ApInventoryEntry | null {
  const b = macToBytes(bssid);
  if (!b) return null;
  const bTail16 = (b[4] << 8) | b[5];
  for (const entry of inventory) {
    const base = macToBytes(entry.baseMac);
    if (!base) continue;
    // Match OUI bytes 1..2 (handles Ruijie Enterprise C4:B2:5B -> 06/0A/0E:B2:5B,
    // Ruijie Reyee D4:31:27 -> D6:31:27, and UniFi D0:21:F9 -> D2:21:F9),
    // low nibble of byte 3, and 16-bit tail within +/- 8.
    const sameOuiTail = b[1] === base[1] && b[2] === base[2];
    const sameMidNibble = (b[3] & 0x0f) === (base[3] & 0x0f);
    const baseTail16 = (base[4] << 8) | base[5];
    if (sameOuiTail && sameMidNibble && Math.abs(bTail16 - baseTail16) <= 8) {
      return entry;
    }
  }
  return null;
}

function loadApInventory(): ApInventoryEntry[] {
  try {
    const raw = localStorage.getItem(AP_MAP_KEY);
    return raw ? (JSON.parse(raw) as ApInventoryEntry[]) : [];
  } catch {
    return [];
  }
}

const SPECTRUM_PALETTE = [
  "#3b82f6",
  "#22c55e",
  "#a855f7",
  "#f59e0b",
  "#ec4899",
  "#06b6d4",
  "#ef4444",
  "#84cc16",
  "#f97316",
  "#14b8a6",
];

function WifiSpectrumChart({
  band,
  items,
}: {
  band: "2.4 GHz" | "5 GHz" | "6 GHz";
  items: Array<
    WifiNetwork & {
      resolvedApName: string | null;
      resolvedApIp: string | null;
    }
  >;
}) {
  const bandItems = items.filter((i) => i.band === band && i.channel > 0);
  const width = 880;
  const height = 270;
  const padL = 48;
  const padR = 20;
  const padT = 22;
  const padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const minDbm = -95;
  const maxDbm = -30;
  const yForDbm = (dbm: number) => {
    const clamped = Math.max(minDbm, Math.min(maxDbm, dbm));
    return padT + ((maxDbm - clamped) / (maxDbm - minDbm)) * plotH;
  };

  const [minCh, maxCh, ticks, halfWidthCh] =
    band === "2.4 GHz"
      ? [0, 15, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14], 2.0]
      : band === "5 GHz"
        ? [32, 173, [36, 44, 52, 60, 100, 116, 132, 149, 157, 165], 2.2]
        : [1, 233, [1, 33, 65, 97, 129, 161, 193, 225], 4.0];

  const xForCh = (ch: number) => padL + ((ch - minCh) / (maxCh - minCh)) * plotW;

  // Deduplicate by (ap_key + channel) keeping strongest RSSI so multi-SSID on same radio doesn't stack 7 identical curves
  const dedupMap = new Map<
    string,
    { label: string; ssids: string[]; channel: number; rssi: number; bssid: string }
  >();
  for (const it of bandItems) {
    const key = `${it.resolvedApName ?? it.ap_key}-ch${it.channel}`;
    const existing = dedupMap.get(key);
    if (existing) {
      if (!existing.ssids.includes(it.ssid)) existing.ssids.push(it.ssid);
      if (it.rssi_dbm > existing.rssi) existing.rssi = it.rssi_dbm;
    } else {
      dedupMap.set(key, {
        label: it.resolvedApName ?? it.ssid,
        ssids: [it.ssid],
        channel: it.channel,
        rssi: it.rssi_dbm,
        bssid: it.bssid,
      });
    }
  }
  const curves = Array.from(dedupMap.values()).sort((a, b) => b.rssi - a.rssi);
  const baseY = yForDbm(minDbm);

  return (
    <div className="panel-stack fill-height">
      <div className="card">
        <div className="card-header-row">
          <div className="card-title">Spectrum — {band}</div>
          <span className="muted" style={{ fontSize: 12 }}>
            {curves.length} radio(s) terdeteksi di {band}
          </span>
        </div>
        <svg viewBox={`0 0 ${width} ${height}`} className="spectrum-svg">
          {[-30, -40, -50, -60, -70, -80, -90].map((dbm) => {
            const y = yForDbm(dbm);
            return (
              <g key={dbm}>
                <line
                  x1={padL}
                  y1={y}
                  x2={width - padR}
                  y2={y}
                  stroke="var(--border)"
                  strokeDasharray="3 3"
                  strokeWidth="1"
                />
                <text x={padL - 8} y={y + 4} textAnchor="end" fontSize="10.5" fill="var(--muted)">
                  {dbm}
                </text>
              </g>
            );
          })}

          {ticks.map((ch) => {
            const x = xForCh(ch);
            return (
              <g key={ch}>
                <line
                  x1={x}
                  y1={padT}
                  x2={x}
                  y2={baseY}
                  stroke="var(--border)"
                  strokeWidth="0.6"
                  opacity="0.5"
                />
                <text x={x} y={baseY + 18} textAnchor="middle" fontSize="10.5" fill="var(--muted)">
                  {ch}
                </text>
              </g>
            );
          })}

          {curves.map((c, idx) => {
            const color = SPECTRUM_PALETTE[idx % SPECTRUM_PALETTE.length];
            const cx = xForCh(c.channel);
            const leftX = xForCh(c.channel - halfWidthCh);
            const rightX = xForCh(c.channel + halfWidthCh);
            const topLeftX = xForCh(c.channel - halfWidthCh * 0.65);
            const topRightX = xForCh(c.channel + halfWidthCh * 0.65);
            const topY = yForDbm(c.rssi);
            const d = `M ${leftX} ${baseY} L ${topLeftX} ${topY} L ${topRightX} ${topY} L ${rightX} ${baseY} Z`;

            return (
              <g key={`${c.bssid}-${c.channel}`}>
                <path d={d} fill={color} fillOpacity="0.22" stroke={color} strokeWidth="2" />
                <text
                  x={cx}
                  y={Math.max(12, topY - 5)}
                  textAnchor="middle"
                  fontSize="10.5"
                  fontWeight="600"
                  fill={color}
                >
                  {c.label} ({c.rssi})
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      <div className="table-wrap fill-table">
        <table className="data-table">
          <thead>
            <tr>
              <th>AP / Label</th>
              <th>Channel</th>
              <th>Best RSSI</th>
              <th>SSIDs on Radio</th>
            </tr>
          </thead>
          <tbody>
            {curves.map((c, idx) => {
              const color = SPECTRUM_PALETTE[idx % SPECTRUM_PALETTE.length];
              return (
                <tr key={`leg-${c.bssid}-${c.channel}`}>
                  <td>
                    <span
                      style={{
                        display: "inline-block",
                        width: 9,
                        height: 9,
                        borderRadius: "50%",
                        background: color,
                        marginRight: 8,
                      }}
                    />
                    <strong>{c.label}</strong>
                  </td>
                  <td className="mono">Ch {c.channel}</td>
                  <td className="mono">
                    <span className={`tag ${c.rssi >= -65 ? "ok" : c.rssi >= -78 ? "warn" : "err"}`}>
                      {c.rssi} dBm
                    </span>
                  </td>
                  <td className="muted">{c.ssids.join(", ")}</td>
                </tr>
              );
            })}
            {curves.length === 0 && (
              <tr>
                <td colSpan={4} className="muted">
                  Tidak ada AP terdeteksi di band {band}.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function WifiScannerView({ refreshSec }: { refreshSec: number }) {
  const [networks, setNetworks] = useState<WifiNetwork[]>([]);
  const [filter, setFilter] = useState("");
  const [viewTab, setViewTab] = useState<"list" | "2.4 GHz" | "5 GHz" | "6 GHz">("list");
  const [groupMode, setGroupMode] = useState<WifiGroupMode>("ap");
  const [collapsedGroups, setCollapsedGroups] = useState<Set<string>>(() => new Set());
  const [autoPaused, setAutoPaused] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [apInventory, setApInventory] = useState<ApInventoryEntry[]>(() => loadApInventory());
  const [showApMap, setShowApMap] = useState(false);
  const [apBulkText, setApBulkText] = useState("");
  const [apImportMsg, setApImportMsg] = useState<string | null>(null);
  const apFileInputRef = useRef<HTMLInputElement | null>(null);

  async function scanWifi() {
    setLoading(true);
    setError(null);
    try {
      const list = await invoke<WifiNetwork[]>("run_wifi_scan");
      setNetworks(list);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void scanWifi();
  }, []);

  useEffect(() => {
    if (refreshSec <= 0 || autoPaused) return;
    const id = setInterval(() => {
      void scanWifi();
    }, refreshSec * 1000);
    return () => clearInterval(id);
  }, [refreshSec, autoPaused]);

  function toggleGroup(key: string) {
    setCollapsedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  function saveApMap(entries: ApInventoryEntry[]) {
    setApInventory(entries);
    localStorage.setItem(AP_MAP_KEY, JSON.stringify(entries));
  }

  function mergeApEntries(parsed: ApInventoryEntry[], sourceLabel: string) {
    if (parsed.length === 0) {
      setApImportMsg(`Tidak ditemukan baris Access Point valid di ${sourceLabel}.`);
      return;
    }
    const merged = [...apInventory];
    let added = 0;
    let updated = 0;
    for (const item of parsed) {
      const idx = merged.findIndex(
        (x) => normalizeMacHex(x.baseMac) === normalizeMacHex(item.baseMac),
      );
      if (idx >= 0) {
        merged[idx] = item;
        updated += 1;
      } else {
        merged.push(item);
        added += 1;
      }
    }
    saveApMap(merged);
    setApImportMsg(
      `Import ${sourceLabel} selesai: ${added} AP baru ditambahkan, ${updated} AP lama diperbarui (total ${merged.length} AP).`,
    );
  }

  function handleImportApLines() {
    const parsed = parseApCsvText(apBulkText);
    mergeApEntries(parsed, "teks manual");
    if (parsed.length > 0) setApBulkText("");
  }

  async function handleApCsvFileSelected(file: File | undefined) {
    if (!file) return;
    const text = await file.text();
    const parsed = parseApCsvText(text);
    mergeApEntries(parsed, `"${file.name}"`);
  }

  const enriched = networks.map((n) => {
    const mapped = matchApHostname(n.bssid, apInventory);
    return {
      ...n,
      resolvedApName: mapped?.hostname ?? n.ap_name ?? null,
      resolvedApIp: mapped?.ip ?? null,
      resolvedApModel: mapped?.model ?? null,
      resolvedApLocation: mapped?.location ?? null,
    };
  });

  const q = filter.trim().toLowerCase();
  const visible = enriched.filter((n) => {
    if (!q) return true;
    return (
      n.ssid.toLowerCase().includes(q) ||
      n.bssid.toLowerCase().includes(q) ||
      (n.vendor ?? "").toLowerCase().includes(q) ||
      (n.resolvedApName ?? "").toLowerCase().includes(q) ||
      (n.resolvedApLocation ?? "").toLowerCase().includes(q) ||
      n.band.toLowerCase().includes(q)
    );
  });

  // Group rows dynamically based on selected mode
  const groups = new Map<string, { title: string; subtitle: string; items: typeof visible }>();
  if (groupMode !== "none") {
    for (const n of visible) {
      let key = "";
      let title = "";
      if (groupMode === "ap") {
        key = n.resolvedApName ? `name:${n.resolvedApName}` : `key:${n.ap_key}`;
        if (n.resolvedApName) {
          const meta = [n.resolvedApModel, n.resolvedApIp, n.resolvedApLocation]
            .filter(Boolean)
            .join(" • ");
          title = meta ? `${n.resolvedApName} (${meta})` : n.resolvedApName;
        } else {
          title = `${n.vendor ?? "Unknown AP"} (${n.ap_key})`;
        }
      } else if (groupMode === "ssid") {
        key = n.ssid;
        title = n.ssid;
      } else if (groupMode === "vendor") {
        key = n.vendor ?? "Unknown";
        title = n.vendor ?? "Unknown Vendor";
      } else {
        key = `${n.band}-ch${n.channel}`;
        title = `Channel ${n.channel} (${n.band})`;
      }

      const existing = groups.get(key);
      if (existing) {
        existing.items.push(n);
      } else {
        groups.set(key, { title, subtitle: "", items: [n] });
      }
    }
    for (const g of groups.values()) {
      const bands = Array.from(new Set(g.items.map((x) => x.band))).join(" + ");
      const bestRssi = Math.max(...g.items.map((x) => x.rssi_dbm));
      g.subtitle = `${g.items.length} network${g.items.length > 1 ? "s" : ""} • ${bands} • Best ${bestRssi} dBm`;
    }
  }

  return (
    <section className="panel-stack fill-height">
      <div className="toolbar">
        <input
          className="input"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter SSID, BSSID, AP Hostname, Lokasi, Vendor OUI, atau Band..."
        />
        <button className="btn" type="button" onClick={() => setShowApMap((v) => !v)}>
          AP Map ({apInventory.length})
        </button>
        {refreshSec > 0 && (
          <button
            className="btn"
            type="button"
            onClick={() => setAutoPaused((v) => !v)}
            title="Pause / Resume auto-refresh"
          >
            {autoPaused ? <Play size={14} /> : <Pause size={14} />}{" "}
            {autoPaused ? "Paused" : `Auto ${refreshSec}s`}
          </button>
        )}
        <button className="btn primary" type="button" disabled={loading} onClick={scanWifi}>
          <RefreshCw size={14} /> {loading ? "Scanning..." : "Scan WiFi"}
        </button>
      </div>

      <div className="preset-bar">
        <span className="preset-label">View:</span>
        {(
          [
            ["list", "List"],
            ["2.4 GHz", "Spectrum 2.4 GHz"],
            ["5 GHz", "Spectrum 5 GHz"],
            ["6 GHz", "Spectrum 6 GHz"],
          ] as Array<["list" | "2.4 GHz" | "5 GHz" | "6 GHz", string]>
        ).map(([v, label]) => (
          <button
            key={v}
            type="button"
            className={`chip ${viewTab === v ? "active" : ""}`}
            onClick={() => setViewTab(v)}
          >
            {label}
          </button>
        ))}

        {viewTab === "list" && (
          <>
            <span className="preset-label" style={{ marginLeft: 12 }}>
              Group by:
            </span>
            {(
              [
                ["none", "No Group"],
                ["ap", "AP"],
                ["ssid", "SSID"],
                ["vendor", "Vendor"],
                ["channel", "CH"],
              ] as Array<[WifiGroupMode, string]>
            ).map(([m, label]) => (
              <button
                key={m}
                type="button"
                className={`chip ${groupMode === m ? "active" : ""}`}
                onClick={() => setGroupMode(m)}
              >
                {label}
              </button>
            ))}
            {groupMode !== "none" && groups.size > 0 && (
              <>
                <button
                  type="button"
                  className="chip"
                  onClick={() => setCollapsedGroups(new Set(groups.keys()))}
                >
                  Collapse All
                </button>
                <button
                  type="button"
                  className="chip"
                  onClick={() => setCollapsedGroups(new Set())}
                >
                  Expand All
                </button>
              </>
            )}
          </>
        )}
      </div>

      {showApMap && (
        <div className="card">
          <div className="card-header-row">
            <div className="card-title">AP Base MAC → Hostname Mapping (Asset CSV / UniFi / Ruijie)</div>
            {apInventory.length > 0 && (
              <button
                type="button"
                className="chip"
                onClick={() => {
                  saveApMap([]);
                  setApImportMsg("Semua data AP Map telah dihapus.");
                }}
              >
                Clear All ({apInventory.length})
              </button>
            )}
          </div>
          <div className="muted" style={{ fontSize: 12 }}>
            Pilih file CSV (seperti <code>Asset IT New.csv</code>, ekspor Ruijie Cloud, atau UniFi) — otomatis filter <code>Role = Access Point</code> dan <strong>merge/update</strong> berdasarkan MAC (AP baru ditambah, AP lama diperbarui).
          </div>
          <input
            ref={apFileInputRef}
            type="file"
            accept=".csv,.txt"
            style={{ display: "none" }}
            onChange={(e) => {
              void handleApCsvFileSelected(e.target.files?.[0]);
              e.target.value = "";
            }}
          />
          <div className="toolbar">
            <button
              className="btn primary"
              type="button"
              onClick={() => apFileInputRef.current?.click()}
            >
              Browse &amp; Import CSV
            </button>
          </div>
          <textarea
            className="input mono"
            rows={2}
            value={apBulkText}
            onChange={(e) => setApBulkText(e.target.value)}
            placeholder={"Atau paste manual: d0:21:f9:88:18:9d,AP-CNIWIKA07,172.18.187.7"}
          />
          <div className="toolbar">
            <button className="btn" type="button" onClick={handleImportApLines}>
              Add Manual Lines
            </button>
            {apImportMsg && <span className="muted">{apImportMsg}</span>}
          </div>
        </div>
      )}

      {error && <div className="error-banner">{error}</div>}

      <div className="stats-row">
        <div className="stat">
          <span>Visible BSSIDs</span>
          <strong>{visible.length}</strong>
        </div>
        <div className="stat">
          <span>Physical APs (Est.)</span>
          <strong>{new Set(visible.map((n) => n.resolvedApName ?? n.ap_key)).size}</strong>
        </div>
        <div className="stat">
          <span>5 GHz / 2.4 GHz</span>
          <strong>
            {visible.filter((n) => n.band === "5 GHz" || n.band === "6 GHz").length} /{" "}
            {visible.filter((n) => n.band === "2.4 GHz").length}
          </strong>
        </div>
      </div>

      {viewTab !== "list" ? (
        <WifiSpectrumChart band={viewTab} items={visible} />
      ) : groupMode === "none" ? (
        <div className="table-wrap fill-table">
          <table className="data-table">
            <thead>
              <tr>
                <th>SSID</th>
                <th>AP Hostname</th>
                <th>BSSID (MAC)</th>
                <th>Vendor (OUI)</th>
                <th>Band</th>
                <th>Ch</th>
                <th>RSSI</th>
                <th>Standard</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((n, idx) => (
                <tr key={`${n.bssid}-${idx}`}>
                  <td>
                    <strong>{n.ssid}</strong>
                  </td>
                  <td className="mono">{n.resolvedApName ?? <span className="muted">—</span>}</td>
                  <td className="mono">{n.bssid}</td>
                  <td>{n.vendor ?? <span className="muted">Unknown</span>}</td>
                  <td>
                    <span className={`tag ${n.band === "5 GHz" || n.band === "6 GHz" ? "ok" : "warn"}`}>
                      {n.band}
                    </span>
                  </td>
                  <td className="mono">{n.channel}</td>
                  <td className="mono">
                    <span
                      className={`tag ${
                        n.rssi_dbm >= -65 ? "ok" : n.rssi_dbm >= -78 ? "warn" : "err"
                      }`}
                    >
                      {n.rssi_dbm} dBm ({n.link_quality}%)
                    </span>
                  </td>
                  <td className="muted">{n.phy_type}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="wifi-groups-wrap">
          {Array.from(groups.entries()).map(([key, g]) => {
            const isCollapsed = collapsedGroups.has(key);
            return (
              <div key={key} className="card">
                <div
                  className="card-header-row"
                  style={{ cursor: "pointer", userSelect: "none" }}
                  onClick={() => toggleGroup(key)}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    {isCollapsed ? <ChevronRight size={15} /> : <ChevronDown size={15} />}
                    <div className="card-title">{g.title}</div>
                  </div>
                  <span className="muted" style={{ fontSize: 12 }}>
                    {g.subtitle}
                  </span>
                </div>
                {!isCollapsed && (
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>SSID</th>
                        <th>BSSID (MAC)</th>
                        <th>Band</th>
                        <th>Ch</th>
                        <th>RSSI</th>
                        <th>Standard</th>
                      </tr>
                    </thead>
                    <tbody>
                      {g.items.map((n, idx) => (
                        <tr key={`${n.bssid}-${idx}`}>
                          <td>
                            <strong>{n.ssid}</strong>
                          </td>
                          <td className="mono">{n.bssid}</td>
                          <td>
                            <span
                              className={`tag ${n.band === "5 GHz" || n.band === "6 GHz" ? "ok" : "warn"}`}
                            >
                              {n.band}
                            </span>
                          </td>
                          <td className="mono">{n.channel}</td>
                          <td className="mono">
                            <span
                              className={`tag ${
                                n.rssi_dbm >= -65 ? "ok" : n.rssi_dbm >= -78 ? "warn" : "err"
                              }`}
                            >
                              {n.rssi_dbm} dBm ({n.link_quality}%)
                            </span>
                          </td>
                          <td className="muted">{n.phy_type}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

// ======================= WAKE ON LAN =======================

export function WolView({
  externalMac,
  externalNonce,
}: {
  externalMac?: string;
  externalNonce?: number;
}) {
  const [mac, setMac] = useState("");
  const [broadcast, setBroadcast] = useState("255.255.255.255");
  const [port, setPort] = useState(9);
  const [history, setHistory] = useState<WolResult[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (externalMac && externalNonce) {
      setMac(externalMac);
    }
  }, [externalMac, externalNonce]);

  async function handleSendWol() {
    if (!mac.trim()) return;
    setError(null);
    try {
      const res = await invoke<WolResult>("send_wol_packet", {
        mac: mac.trim(),
        broadcast: broadcast.trim() || "255.255.255.255",
        port: Number(port) || 9,
      });
      setHistory((prev) => [res, ...prev.slice(0, 49)]);
    } catch (e) {
      setError(String(e));
    }
  }

  return (
    <section className="panel-stack fill-height">
      <div className="toolbar">
        <input
          className="input mono"
          value={mac}
          onChange={(e) => setMac(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") void handleSendWol();
          }}
          placeholder="Target MAC (AA:BB:CC:DD:EE:FF atau AABB.CCDD.EEFF) — tekan Enter"
        />
        <input
          className="input select-input mono"
          value={broadcast}
          onChange={(e) => setBroadcast(e.target.value)}
          placeholder="Broadcast IP (255.255.255.255)"
        />
        <select
          className="input port-input"
          value={port}
          onChange={(e) => setPort(Number(e.target.value))}
        >
          <option value={9}>UDP 9</option>
          <option value={7}>UDP 7</option>
        </select>
        <button className="btn primary" type="button" onClick={handleSendWol}>
          <Power size={14} /> Send Magic Packet
        </button>
      </div>

      {error && <div className="error-banner">{error}</div>}

      <div className="table-wrap fill-table">
        <table className="data-table">
          <thead>
            <tr>
              <th>Target MAC</th>
              <th>Broadcast</th>
              <th>Port</th>
              <th>Payload</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {history.map((h, i) => (
              <tr key={`${h.mac}-${i}`}>
                <td className="mono">{h.mac}</td>
                <td className="mono">{h.broadcast}</td>
                <td className="mono">UDP {h.port}</td>
                <td className="mono">{h.bytes_sent} bytes</td>
                <td>
                  <span className="tag ok">SENT</span>
                </td>
              </tr>
            ))}
            {history.length === 0 && (
              <tr>
                <td colSpan={5} className="muted">
                  Masukkan MAC Address target atau klik tombol "WoL" dari hasil LAN / ARP Scanner.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
