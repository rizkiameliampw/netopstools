import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Bell, BellOff, Play, Plus, Square, Trash2 } from "lucide-react";
import type { IcmpPingReply, SessionRecord, TcpPingReply } from "./types";

export interface WatcherNode {
  id: string;
  name: string;
  host: string;
  method: "icmp" | "tcp";
  port: number;
  intervalSec: number;
  status: "unknown" | "up" | "down";
  lastRttMs: number | null;
  checks: number;
  upChecks: number;
  consecutiveFails: number;
  lastCheckedAt: string | null;
  lastChangeAt: string | null;
}

interface WatcherEventLog {
  id: string;
  timestamp: string;
  nodeName: string;
  host: string;
  from: string;
  to: "UP" | "DOWN";
  detail: string;
}

const WATCHER_STORAGE_KEY = "netopstools-watcher-nodes-v1";

function loadWatcherNodes(): WatcherNode[] {
  try {
    const raw = localStorage.getItem(WATCHER_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as WatcherNode[];
    return parsed.map((n) => ({
      ...n,
      status: "unknown",
      lastRttMs: null,
      consecutiveFails: 0,
    }));
  } catch {
    return [];
  }
}

function playDownBeep() {
  try {
    const ctx = new AudioContext();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "sine";
    osc.frequency.value = 880;
    gain.gain.value = 0.12;
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.22);
  } catch {
    // AudioContext may be blocked before interaction
  }
}

function nowTimeStr(): string {
  return new Date().toLocaleTimeString();
}

export function WatcherView({
  savedSessions,
  onDownCountChange,
  onQuickPing,
}: {
  savedSessions: SessionRecord[];
  onDownCountChange: (count: number) => void;
  onQuickPing: (host: string) => void;
}) {
  const [nodes, setNodes] = useState<WatcherNode[]>(() => loadWatcherNodes());
  const [events, setEvents] = useState<WatcherEventLog[]>([]);
  const [running, setRunning] = useState(false);
  const [beepOnDown, setBeepOnDown] = useState(true);

  // Add form
  const [name, setName] = useState("");
  const [host, setHost] = useState("");
  const [method, setMethod] = useState<"icmp" | "tcp">("icmp");
  const [port, setPort] = useState(22);
  const [intervalSec, setIntervalSec] = useState(10);

  const nodesRef = useRef(nodes);
  nodesRef.current = nodes;
  const beepRef = useRef(beepOnDown);
  beepRef.current = beepOnDown;
  const lastRunMapRef = useRef<Map<string, number>>(new Map());
  const inflightRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    const toPersist = nodes.map(({ id, name: n, host: h, method: m, port: p, intervalSec: iv }) => ({
      id,
      name: n,
      host: h,
      method: m,
      port: p,
      intervalSec: iv,
      status: "unknown" as const,
      lastRttMs: null,
      checks: 0,
      upChecks: 0,
      consecutiveFails: 0,
      lastCheckedAt: null,
      lastChangeAt: null,
    }));
    localStorage.setItem(WATCHER_STORAGE_KEY, JSON.stringify(toPersist));
    onDownCountChange(nodes.filter((n) => n.status === "down").length);
  }, [nodes, onDownCountChange]);

  async function probeNode(node: WatcherNode) {
    if (inflightRef.current.has(node.id)) return;
    inflightRef.current.add(node.id);
    try {
      let isUp = false;
      let rtt: number | null = null;
      let detail = "";

      if (node.method === "icmp") {
        const res = await invoke<IcmpPingReply>("icmp_ping_once", {
          target: node.host,
          seq: node.checks + 1,
          timeoutMs: 2000,
          payloadSize: 32,
        });
        isUp = res.ok;
        rtt = res.rtt_ms;
        detail = res.status;
      } else {
        const res = await invoke<TcpPingReply>("tcp_ping_once", {
          target: node.host,
          port: node.port,
          seq: node.checks + 1,
          timeoutMs: 2000,
        });
        isUp = res.status === "open";
        rtt = res.rtt_ms;
        detail = res.message;
      }

      const ts = nowTimeStr();
      const nextStatus: "up" | "down" = isUp ? "up" : "down";

      setNodes((prev) =>
        prev.map((n) => {
          if (n.id !== node.id) return n;
          const changed = n.status !== "unknown" && n.status !== nextStatus;
          if (changed) {
            if (nextStatus === "down" && beepRef.current) {
              playDownBeep();
            }
            setEvents((ev) => [
              {
                id: `${Date.now()}-${n.id}`,
                timestamp: ts,
                nodeName: n.name,
                host: n.method === "tcp" ? `${n.host}:${n.port}` : n.host,
                from: n.status.toUpperCase(),
                to: nextStatus === "up" ? "UP" : "DOWN",
                detail,
              },
              ...ev.slice(0, 199),
            ]);
          }
          return {
            ...n,
            status: nextStatus,
            lastRttMs: rtt,
            checks: n.checks + 1,
            upChecks: n.upChecks + (isUp ? 1 : 0),
            consecutiveFails: isUp ? 0 : n.consecutiveFails + 1,
            lastCheckedAt: ts,
            lastChangeAt: changed ? ts : n.lastChangeAt,
          };
        }),
      );
    } catch {
      // ignore IPC errors
    } finally {
      inflightRef.current.delete(node.id);
    }
  }

  useEffect(() => {
    if (!running) return;
    const tick = () => {
      const now = Date.now();
      for (const node of nodesRef.current) {
        const last = lastRunMapRef.current.get(node.id) ?? 0;
        if (now - last >= node.intervalSec * 1000) {
          lastRunMapRef.current.set(node.id, now);
          void probeNode(node);
        }
      }
    };
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [running]);

  function handleAddNode() {
    const cleanHost = host.trim();
    if (!cleanHost) return;
    const cleanName = name.trim() || cleanHost;
    setNodes((prev) => [
      ...prev,
      {
        id: `w-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        name: cleanName,
        host: cleanHost,
        method,
        port: Number(port) || 22,
        intervalSec: Math.max(2, Number(intervalSec) || 10),
        status: "unknown",
        lastRttMs: null,
        checks: 0,
        upChecks: 0,
        consecutiveFails: 0,
        lastCheckedAt: null,
        lastChangeAt: null,
      },
    ]);
    setName("");
    setHost("");
  }

  function handleImportSavedHosts() {
    const existingHosts = new Set(nodes.map((n) => `${n.host}:${n.method}`));
    const additions: WatcherNode[] = [];
    for (const s of savedSessions) {
      if (!s.host) continue;
      const key = `${s.host}:icmp`;
      if (existingHosts.has(key)) continue;
      existingHosts.add(key);
      additions.push({
        id: `w-s-${s.id}-${Date.now()}`,
        name: s.name,
        host: s.host,
        method: "icmp",
        port: s.port ?? 22,
        intervalSec: 15,
        status: "unknown",
        lastRttMs: null,
        checks: 0,
        upChecks: 0,
        consecutiveFails: 0,
        lastCheckedAt: null,
        lastChangeAt: null,
      });
    }
    if (additions.length > 0) {
      setNodes((prev) => [...prev, ...additions]);
    }
  }

  const upCount = nodes.filter((n) => n.status === "up").length;
  const downCount = nodes.filter((n) => n.status === "down").length;

  return (
    <section className="panel-stack fill-height">
      <div className="toolbar">
        <input
          className="input"
          value={name}
          onChange={(e) => setName(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") handleAddNode();
          }}
          placeholder="Label (misal: Core Switch / PLC Smelter)"
        />
        <input
          className="input"
          value={host}
          onChange={(e) => setHost(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") handleAddNode();
          }}
          placeholder="Host / IPv4 (tekan Enter untuk tambah)"
        />
        <select
          className="input port-input"
          value={method}
          onChange={(e) => setMethod(e.target.value as "icmp" | "tcp")}
        >
          <option value="icmp">ICMP</option>
          <option value="tcp">TCP</option>
        </select>
        {method === "tcp" && (
          <input
            className="input port-input"
            type="number"
            min={1}
            max={65535}
            value={port}
            onChange={(e) => setPort(Number(e.target.value))}
            title="TCP Port"
          />
        )}
        <select
          className="input port-input"
          value={intervalSec}
          onChange={(e) => setIntervalSec(Number(e.target.value))}
          title="Interval cek"
        >
          <option value={5}>5s</option>
          <option value={10}>10s</option>
          <option value={30}>30s</option>
          <option value={60}>60s</option>
        </select>
        <button className="btn" type="button" onClick={handleAddNode}>
          <Plus size={14} /> Add
        </button>
      </div>

      <div className="toolbar">
        {!running ? (
          <button
            className="btn primary"
            type="button"
            disabled={nodes.length === 0}
            onClick={() => {
              lastRunMapRef.current.clear();
              setRunning(true);
            }}
          >
            <Play size={14} /> Start Watcher
          </button>
        ) : (
          <button className="btn danger" type="button" onClick={() => setRunning(false)}>
            <Square size={14} /> Stop Watcher
          </button>
        )}
        <button
          className="btn"
          type="button"
          onClick={() => setBeepOnDown((v) => !v)}
          title="Bunyikan alert saat ada perangkat berubah jadi DOWN"
        >
          {beepOnDown ? <Bell size={14} /> : <BellOff size={14} />}{" "}
          {beepOnDown ? "Beep: ON" : "Beep: OFF"}
        </button>
        {savedSessions.length > 0 && (
          <button className="btn" type="button" onClick={handleImportSavedHosts}>
            Import Saved Hosts
          </button>
        )}
      </div>

      <div className="stats-row">
        <div className="stat">
          <span>Monitored Hosts</span>
          <strong>{nodes.length}</strong>
        </div>
        <div className="stat">
          <span>UP</span>
          <strong style={{ color: "var(--ok)" }}>{upCount}</strong>
        </div>
        <div className="stat">
          <span>DOWN</span>
          <strong style={{ color: downCount > 0 ? "var(--err)" : "var(--muted)" }}>
            {downCount}
          </strong>
        </div>
      </div>

      <div className="table-wrap fill-table">
        <table className="data-table">
          <thead>
            <tr>
              <th>Status</th>
              <th>Name</th>
              <th>Target</th>
              <th>RTT</th>
              <th>Uptime</th>
              <th>Interval</th>
              <th>Last Check</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {nodes.map((n) => {
              const uptime = n.checks > 0 ? ((n.upChecks / n.checks) * 100).toFixed(1) : "—";
              return (
                <tr key={n.id}>
                  <td>
                    <span
                      className={`tag ${
                        n.status === "up" ? "ok" : n.status === "down" ? "err" : "warn"
                      }`}
                    >
                      {n.status.toUpperCase()}
                      {n.status === "down" && n.consecutiveFails > 1
                        ? ` (${n.consecutiveFails}x)`
                        : ""}
                    </span>
                  </td>
                  <td>
                    <strong>{n.name}</strong>
                  </td>
                  <td className="mono">
                    {n.method === "tcp" ? `${n.host}:${n.port} (TCP)` : `${n.host} (ICMP)`}
                  </td>
                  <td className="mono">
                    {n.lastRttMs !== null ? `${n.lastRttMs.toFixed(1)} ms` : "—"}
                  </td>
                  <td className="mono">{uptime === "—" ? "—" : `${uptime}%`}</td>
                  <td className="mono">{n.intervalSec}s</td>
                  <td className="muted mono">{n.lastCheckedAt ?? "—"}</td>
                  <td className="actions-cell">
                    <button
                      type="button"
                      className="chip"
                      onClick={() => onQuickPing(n.host)}
                    >
                      Ping
                    </button>
                    <button
                      type="button"
                      className="icon-btn"
                      onClick={() => setNodes((prev) => prev.filter((x) => x.id !== n.id))}
                    >
                      <Trash2 size={14} />
                    </button>
                  </td>
                </tr>
              );
            })}
            {nodes.length === 0 && (
              <tr>
                <td colSpan={8} className="muted">
                  Tambahkan host kritis (Firewall, Core Switch, PLC Modbus :502, WLC) atau klik "Import Saved Hosts" lalu klik Start Watcher.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {events.length > 0 && (
        <div className="card" style={{ maxHeight: 180, overflow: "auto" }}>
          <div className="card-header-row">
            <div className="card-title">State-Change Event Log ({events.length})</div>
            <button type="button" className="chip" onClick={() => setEvents([])}>
              Clear Log
            </button>
          </div>
          <table className="data-table">
            <tbody>
              {events.map((ev) => (
                <tr key={ev.id}>
                  <td className="mono muted" style={{ width: 90 }}>
                    {ev.timestamp}
                  </td>
                  <td>
                    <strong>{ev.nodeName}</strong> <span className="mono muted">({ev.host})</span>
                  </td>
                  <td>
                    <span className={`tag ${ev.to === "UP" ? "ok" : "err"}`}>
                      {ev.from} → {ev.to}
                    </span>
                  </td>
                  <td className="muted">{ev.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
