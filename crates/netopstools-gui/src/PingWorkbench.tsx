import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Columns2, Play, Square, Trash2, X } from "lucide-react";
import type { IcmpPingReply, TcpPingReply } from "./types";

const OT_PORT_PRESETS: Array<{ port: number; label: string }> = [
  { port: 502, label: "502 Modbus" },
  { port: 4840, label: "4840 OPC-UA" },
  { port: 102, label: "102 S7" },
  { port: 44818, label: "44818 EtherNet/IP" },
  { port: 20000, label: "20000 DNP3" },
  { port: 2404, label: "2404 IEC-104" },
];

const IT_PORT_PRESETS: Array<{ port: number; label: string }> = [
  { port: 22, label: "22 SSH" },
  { port: 23, label: "23 Telnet" },
  { port: 80, label: "80 HTTP" },
  { port: 443, label: "443 HTTPS" },
  { port: 3389, label: "3389 RDP" },
  { port: 8291, label: "8291 Winbox" },
];

function LatencySparkline({ samples }: { samples: Array<number | null> }) {
  const recent = samples.slice(-50);
  const valid = recent.filter((v): v is number => v !== null);
  const max = Math.max(10, ...valid);
  const width = 640;
  const height = 96;
  const step = recent.length > 1 ? width / (recent.length - 1) : width;

  const points = recent
    .map((v, i) => {
      if (v === null) return null;
      const x = i * step;
      const y = height - 10 - (v / max) * (height - 22);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .filter((p): p is string => p !== null)
    .join(" ");

  return (
    <div className="chart-box">
      <div className="chart-header">
        <span>Live RTT (ms)</span>
        <span className="muted">Peak: {valid.length ? `${max.toFixed(1)} ms` : "—"}</span>
      </div>
      <svg viewBox={`0 0 ${width} ${height}`} className="sparkline" preserveAspectRatio="none">
        <line x1="0" y1={height - 10} x2={width} y2={height - 10} stroke="var(--border)" strokeWidth="1" />
        {points && (
          <polyline
            fill="none"
            stroke="var(--accent)"
            strokeWidth="2"
            strokeLinejoin="round"
            points={points}
          />
        )}
        {recent.map((v, i) => {
          const x = i * step;
          if (v === null) {
            return <circle key={i} cx={x} cy={height - 10} r="3" fill="#ef4444" />;
          }
          const y = height - 10 - (v / max) * (height - 22);
          return <circle key={i} cx={x} cy={y} r="2.5" fill="#60a5fa" />;
        })}
      </svg>
    </div>
  );
}

function computeStats(samples: Array<number | null>) {
  const total = samples.length;
  const valid = samples.filter((v): v is number => v !== null);
  const lost = total - valid.length;
  const lossPct = total > 0 ? (lost / total) * 100 : 0;
  const min = valid.length ? Math.min(...valid) : null;
  const max = valid.length ? Math.max(...valid) : null;
  const avg = valid.length ? valid.reduce((a, b) => a + b, 0) / valid.length : null;
  return { total, lost, lossPct, min, max, avg };
}

// ======================= ICMP PING WORKBENCH =======================

interface IcmpSession {
  id: string;
  target: string;
  mode: "continuous" | "counted";
  count: number;
  running: boolean;
  replies: IcmpPingReply[];
}

export function IcmpPingWorkbench({
  externalTarget,
  externalNonce,
}: {
  externalTarget?: string;
  externalNonce?: number;
}) {
  const [targetInput, setTargetInput] = useState("127.0.0.1");
  const [mode, setMode] = useState<"continuous" | "counted">("continuous");
  const [count, setCount] = useState(4);
  const [compareMode, setCompareMode] = useState(false);
  const [sessions, setSessions] = useState<IcmpSession[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const stopMapRef = useRef<Map<string, boolean>>(new Map());

  useEffect(() => {
    if (externalTarget && externalNonce) {
      setTargetInput(externalTarget);
    }
  }, [externalTarget, externalNonce]);

  useEffect(() => {
    return () => {
      for (const k of stopMapRef.current.keys()) {
        stopMapRef.current.set(k, true);
      }
    };
  }, []);

  async function runSessionLoop(
    id: string,
    target: string,
    sessMode: "continuous" | "counted",
    maxCount: number,
    startSeq: number,
  ) {
    stopMapRef.current.set(id, false);
    setSessions((prev) => prev.map((s) => (s.id === id ? { ...s, running: true } : s)));

    let seq = startSeq;
    let sentThisRun = 0;
    while (!stopMapRef.current.get(id)) {
      if (sessMode === "counted" && sentThisRun >= maxCount) break;
      try {
        const reply = await invoke<IcmpPingReply>("icmp_ping_once", {
          target,
          seq,
          timeoutMs: 2000,
          payloadSize: 32,
        });
        setSessions((prev) =>
          prev.map((s) =>
            s.id === id ? { ...s, replies: [...s.replies.slice(-199), reply] } : s,
          ),
        );
      } catch (err) {
        setSessions((prev) =>
          prev.map((s) =>
            s.id === id
              ? {
                  ...s,
                  replies: [
                    ...s.replies.slice(-199),
                    {
                      seq,
                      target,
                      resolved_ip: null,
                      rtt_ms: null,
                      ttl: null,
                      bytes: 0,
                      ok: false,
                      status: String(err),
                    },
                  ],
                }
              : s,
          ),
        );
      }
      seq += 1;
      sentThisRun += 1;
      if (sessMode === "counted" && sentThisRun >= maxCount) break;
      await new Promise((r) => setTimeout(r, 1000));
    }

    setSessions((prev) => prev.map((s) => (s.id === id ? { ...s, running: false } : s)));
  }

  function startNewOrTargetSession() {
    const clean = targetInput.trim();
    if (!clean) return;
    const id = `icmp-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const maxCount = Math.max(1, Number(count) || 4);
    const created: IcmpSession = {
      id,
      target: clean,
      mode,
      count: maxCount,
      running: true,
      replies: [],
    };
    setSessions((prev) => [...prev, created]);
    setActiveId(id);
    void runSessionLoop(id, clean, mode, maxCount, 1);
  }

  function stopSession(id: string) {
    stopMapRef.current.set(id, true);
    setSessions((prev) => prev.map((s) => (s.id === id ? { ...s, running: false } : s)));
  }

  function stopAllSessions() {
    for (const s of sessions) {
      stopMapRef.current.set(s.id, true);
    }
    setSessions((prev) => prev.map((s) => ({ ...s, running: false })));
  }

  function closeSession(id: string) {
    stopMapRef.current.set(id, true);
    setSessions((prev) => {
      const next = prev.filter((s) => s.id !== id);
      if (activeId === id) {
        setActiveId(next.length ? next[next.length - 1].id : null);
      }
      return next;
    });
  }

  const visibleSessions = compareMode
    ? sessions
    : sessions.filter((s) => s.id === activeId);

  return (
    <section className="panel-stack fill-height">
      <div className="toolbar">
        <input
          className="input"
          value={targetInput}
          onChange={(e) => setTargetInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") startNewOrTargetSession();
          }}
          placeholder="Host or IPv4 (tekan Enter untuk mulai session baru)"
        />
        <select
          className="input"
          style={{ flex: "0 0 155px" }}
          value={mode}
          onChange={(e) => setMode(e.target.value as "continuous" | "counted")}
        >
          <option value="continuous">Continuous (-t)</option>
          <option value="counted">Counted (-n)</option>
        </select>
        {mode === "counted" && (
          <input
            className="input port-input"
            type="number"
            min={1}
            max={1000}
            value={count}
            onChange={(e) => setCount(Number(e.target.value))}
            onKeyDown={(e) => {
              if (e.key === "Enter") startNewOrTargetSession();
            }}
            title="Jumlah ping"
          />
        )}
        <button className="btn primary" type="button" onClick={startNewOrTargetSession}>
          <Play size={14} /> Start
        </button>
        {sessions.some((s) => s.running) && (
          <button className="btn danger" type="button" onClick={stopAllSessions}>
            <Square size={14} /> Stop All
          </button>
        )}
        {sessions.length > 1 && (
          <button
            className={`btn ${compareMode ? "primary" : ""}`}
            type="button"
            onClick={() => setCompareMode((v) => !v)}
            title="Tampilkan semua session bersebelahan"
          >
            <Columns2 size={14} /> {compareMode ? "Single View" : "Compare"}
          </button>
        )}
      </div>

      {sessions.length > 0 && (
        <div className="tab-strip">
          {sessions.map((s) => (
            <div
              key={s.id}
              className={`console-tab ${!compareMode && s.id === activeId ? "active" : ""}`}
              onClick={() => {
                setCompareMode(false);
                setActiveId(s.id);
              }}
            >
              <span className={`dot ${s.running ? "ok" : "warn"}`} />
              <span className="mono">{s.target}</span>
              <span className="muted" style={{ fontSize: 11 }}>
                ({s.replies.length})
              </span>
              <button
                type="button"
                className="icon-btn"
                onClick={(e) => {
                  e.stopPropagation();
                  closeSession(s.id);
                }}
              >
                <X size={12} />
              </button>
            </div>
          ))}
        </div>
      )}

      {sessions.length === 0 ? (
        <div className="card muted">
          <p style={{ margin: 0, lineHeight: 1.55 }}>
            Masukkan IP atau hostname lalu tekan <strong>↵ Enter</strong> di keyboard (atau klik
            tombol <strong>▷ Start</strong>). Setiap host baru otomatis dibuatkan tab session
            sendiri agar rapi untuk screenshot dokumentasi, dan bisa dibandingkan bersebelahan lewat
            tombol <strong>◫ Compare</strong>.
          </p>
        </div>
      ) : (
        <div className={compareMode ? "compare-grid fill-height" : "panel-stack fill-height"}>
          {visibleSessions.map((s) => {
            const stats = computeStats(s.replies.map((r) => (r.ok ? r.rtt_ms : null)));
            return (
              <div key={s.id} className="ping-session-card">
                <div className="card-header-row">
                  <div className="mono" style={{ fontWeight: 700 }}>
                    {s.target}{" "}
                    <span className="muted" style={{ fontWeight: 400, fontSize: 12 }}>
                      ({s.mode === "continuous" ? "Continuous" : `Count: ${s.count}`})
                    </span>
                  </div>
                  <div className="actions-cell">
                    {s.running ? (
                      <button className="btn danger compact-btn" type="button" onClick={() => stopSession(s.id)}>
                        <Square size={12} /> Stop
                      </button>
                    ) : (
                      <button
                        className="btn primary compact-btn"
                        type="button"
                        onClick={() =>
                          runSessionLoop(s.id, s.target, s.mode, s.count, s.replies.length + 1)
                        }
                      >
                        <Play size={12} /> Resume
                      </button>
                    )}
                    <button
                      className="btn compact-btn"
                      type="button"
                      onClick={() =>
                        setSessions((prev) =>
                          prev.map((x) => (x.id === s.id ? { ...x, replies: [] } : x)),
                        )
                      }
                    >
                      <Trash2 size={12} /> Clear
                    </button>
                  </div>
                </div>

                <div className="stats-row">
                  <div className="stat">
                    <span>Sent</span>
                    <strong>{stats.total}</strong>
                  </div>
                  <div className="stat">
                    <span>Loss</span>
                    <strong>{stats.lossPct.toFixed(1)}%</strong>
                  </div>
                  <div className="stat">
                    <span>Min / Avg / Max</span>
                    <strong>
                      {stats.min !== null
                        ? `${stats.min.toFixed(1)} / ${stats.avg?.toFixed(1)} / ${stats.max?.toFixed(1)} ms`
                        : "—"}
                    </strong>
                  </div>
                </div>

                <LatencySparkline samples={s.replies.map((r) => (r.ok ? r.rtt_ms : null))} />

                <div className="table-wrap fill-table">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Seq</th>
                        <th>IP</th>
                        <th>TTL</th>
                        <th>RTT</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {[...s.replies].reverse().map((r) => (
                        <tr key={r.seq}>
                          <td className="mono">{r.seq}</td>
                          <td className="mono">{r.resolved_ip ?? r.target}</td>
                          <td className="mono">{r.ttl ?? "—"}</td>
                          <td className="mono">
                            {r.rtt_ms !== null ? `${r.rtt_ms.toFixed(2)} ms` : "—"}
                          </td>
                          <td>
                            <span className={`tag ${r.ok ? "ok" : "err"}`}>{r.status}</span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

// ======================= TCP PING WORKBENCH =======================

interface TcpSession {
  id: string;
  target: string;
  port: number;
  mode: "continuous" | "counted";
  count: number;
  running: boolean;
  replies: TcpPingReply[];
}

export function TcpPingWorkbench({
  externalTarget,
  externalPort,
  externalNonce,
}: {
  externalTarget?: string;
  externalPort?: number;
  externalNonce?: number;
}) {
  const [targetInput, setTargetInput] = useState("127.0.0.1");
  const [portInput, setPortInput] = useState(502);
  const [mode, setMode] = useState<"continuous" | "counted">("continuous");
  const [count, setCount] = useState(4);
  const [compareMode, setCompareMode] = useState(false);
  const [sessions, setSessions] = useState<TcpSession[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const stopMapRef = useRef<Map<string, boolean>>(new Map());

  useEffect(() => {
    if (externalTarget && externalNonce) {
      setTargetInput(externalTarget);
      if (externalPort) setPortInput(externalPort);
    }
  }, [externalTarget, externalPort, externalNonce]);

  useEffect(() => {
    return () => {
      for (const k of stopMapRef.current.keys()) {
        stopMapRef.current.set(k, true);
      }
    };
  }, []);

  async function runSessionLoop(
    id: string,
    target: string,
    port: number,
    sessMode: "continuous" | "counted",
    maxCount: number,
    startSeq: number,
  ) {
    stopMapRef.current.set(id, false);
    setSessions((prev) => prev.map((s) => (s.id === id ? { ...s, running: true } : s)));

    let seq = startSeq;
    let sentThisRun = 0;
    while (!stopMapRef.current.get(id)) {
      if (sessMode === "counted" && sentThisRun >= maxCount) break;
      try {
        const reply = await invoke<TcpPingReply>("tcp_ping_once", {
          target,
          port,
          seq,
          timeoutMs: 2000,
        });
        setSessions((prev) =>
          prev.map((s) =>
            s.id === id ? { ...s, replies: [...s.replies.slice(-199), reply] } : s,
          ),
        );
      } catch (err) {
        setSessions((prev) =>
          prev.map((s) =>
            s.id === id
              ? {
                  ...s,
                  replies: [
                    ...s.replies.slice(-199),
                    {
                      seq,
                      target,
                      resolved_ip: null,
                      port,
                      rtt_ms: null,
                      status: "error",
                      message: String(err),
                    },
                  ],
                }
              : s,
          ),
        );
      }
      seq += 1;
      sentThisRun += 1;
      if (sessMode === "counted" && sentThisRun >= maxCount) break;
      await new Promise((r) => setTimeout(r, 1000));
    }

    setSessions((prev) => prev.map((s) => (s.id === id ? { ...s, running: false } : s)));
  }

  function startNewSession() {
    const clean = targetInput.trim();
    const port = Number(portInput);
    if (!clean || !port) return;
    const id = `tcp-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const maxCount = Math.max(1, Number(count) || 4);
    const created: TcpSession = {
      id,
      target: clean,
      port,
      mode,
      count: maxCount,
      running: true,
      replies: [],
    };
    setSessions((prev) => [...prev, created]);
    setActiveId(id);
    void runSessionLoop(id, clean, port, mode, maxCount, 1);
  }

  function stopSession(id: string) {
    stopMapRef.current.set(id, true);
    setSessions((prev) => prev.map((s) => (s.id === id ? { ...s, running: false } : s)));
  }

  function stopAllSessions() {
    for (const s of sessions) {
      stopMapRef.current.set(s.id, true);
    }
    setSessions((prev) => prev.map((s) => ({ ...s, running: false })));
  }

  function closeSession(id: string) {
    stopMapRef.current.set(id, true);
    setSessions((prev) => {
      const next = prev.filter((s) => s.id !== id);
      if (activeId === id) {
        setActiveId(next.length ? next[next.length - 1].id : null);
      }
      return next;
    });
  }

  const visibleSessions = compareMode
    ? sessions
    : sessions.filter((s) => s.id === activeId);

  return (
    <section className="panel-stack fill-height">
      <div className="toolbar">
        <input
          className="input"
          value={targetInput}
          onChange={(e) => setTargetInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") startNewSession();
          }}
          placeholder="Host or IPv4 (tekan Enter untuk mulai)"
        />
        <input
          className="input port-input"
          type="number"
          min={1}
          max={65535}
          value={portInput}
          onChange={(e) => setPortInput(Number(e.target.value))}
          onKeyDown={(e) => {
            if (e.key === "Enter") startNewSession();
          }}
        />
        <select
          className="input"
          style={{ flex: "0 0 155px" }}
          value={mode}
          onChange={(e) => setMode(e.target.value as "continuous" | "counted")}
        >
          <option value="continuous">Continuous (-t)</option>
          <option value="counted">Counted (-n)</option>
        </select>
        {mode === "counted" && (
          <input
            className="input port-input"
            type="number"
            min={1}
            max={1000}
            value={count}
            onChange={(e) => setCount(Number(e.target.value))}
            onKeyDown={(e) => {
              if (e.key === "Enter") startNewSession();
            }}
          />
        )}
        <button className="btn primary" type="button" onClick={startNewSession}>
          <Play size={14} /> Start
        </button>
        {sessions.some((s) => s.running) && (
          <button className="btn danger" type="button" onClick={stopAllSessions}>
            <Square size={14} /> Stop All
          </button>
        )}
        {sessions.length > 1 && (
          <button
            className={`btn ${compareMode ? "primary" : ""}`}
            type="button"
            onClick={() => setCompareMode((v) => !v)}
          >
            <Columns2 size={14} /> {compareMode ? "Single View" : "Compare"}
          </button>
        )}
      </div>

      <div className="preset-bar">
        <span className="preset-label">OT:</span>
        {OT_PORT_PRESETS.map((p) => (
          <button
            key={p.port}
            type="button"
            className={`chip ${portInput === p.port ? "active" : ""}`}
            onClick={() => setPortInput(p.port)}
          >
            {p.label}
          </button>
        ))}
        <span className="preset-label">IT:</span>
        {IT_PORT_PRESETS.map((p) => (
          <button
            key={p.port}
            type="button"
            className={`chip ${portInput === p.port ? "active" : ""}`}
            onClick={() => setPortInput(p.port)}
          >
            {p.label}
          </button>
        ))}
      </div>

      {sessions.length > 0 && (
        <div className="tab-strip">
          {sessions.map((s) => (
            <div
              key={s.id}
              className={`console-tab ${!compareMode && s.id === activeId ? "active" : ""}`}
              onClick={() => {
                setCompareMode(false);
                setActiveId(s.id);
              }}
            >
              <span className={`dot ${s.running ? "ok" : "warn"}`} />
              <span className="mono">
                {s.target}:{s.port}
              </span>
              <span className="muted" style={{ fontSize: 11 }}>
                ({s.replies.length})
              </span>
              <button
                type="button"
                className="icon-btn"
                onClick={(e) => {
                  e.stopPropagation();
                  closeSession(s.id);
                }}
              >
                <X size={12} />
              </button>
            </div>
          ))}
        </div>
      )}

      {sessions.length === 0 ? (
        <div className="card muted">
          <p style={{ margin: 0, lineHeight: 1.55 }}>
            Pilih port OT/IT atau masukkan port target lalu tekan <strong>↵ Enter</strong> di
            keyboard (atau klik tombol <strong>▷ Start</strong>). Setiap endpoint otomatis dibuatkan
            tab session sendiri agar rapi untuk screenshot dokumentasi, dan bisa dibandingkan
            bersebelahan lewat tombol <strong>◫ Compare</strong>.
          </p>
        </div>
      ) : (
        <div className={compareMode ? "compare-grid fill-height" : "panel-stack fill-height"}>
          {visibleSessions.map((s) => {
            const stats = computeStats(s.replies.map((r) => r.rtt_ms));
            return (
              <div key={s.id} className="ping-session-card">
                <div className="card-header-row">
                  <div className="mono" style={{ fontWeight: 700 }}>
                    {s.target}:{s.port}{" "}
                    <span className="muted" style={{ fontWeight: 400, fontSize: 12 }}>
                      ({s.mode === "continuous" ? "Continuous" : `Count: ${s.count}`})
                    </span>
                  </div>
                  <div className="actions-cell">
                    {s.running ? (
                      <button className="btn danger compact-btn" type="button" onClick={() => stopSession(s.id)}>
                        <Square size={12} /> Stop
                      </button>
                    ) : (
                      <button
                        className="btn primary compact-btn"
                        type="button"
                        onClick={() =>
                          runSessionLoop(s.id, s.target, s.port, s.mode, s.count, s.replies.length + 1)
                        }
                      >
                        <Play size={12} /> Resume
                      </button>
                    )}
                    <button
                      className="btn compact-btn"
                      type="button"
                      onClick={() =>
                        setSessions((prev) =>
                          prev.map((x) => (x.id === s.id ? { ...x, replies: [] } : x)),
                        )
                      }
                    >
                      <Trash2 size={12} /> Clear
                    </button>
                  </div>
                </div>

                <div className="stats-row">
                  <div className="stat">
                    <span>Probes</span>
                    <strong>{stats.total}</strong>
                  </div>
                  <div className="stat">
                    <span>Timeouts / Errors</span>
                    <strong>{stats.lossPct.toFixed(1)}%</strong>
                  </div>
                  <div className="stat">
                    <span>Min / Avg / Max</span>
                    <strong>
                      {stats.min !== null
                        ? `${stats.min.toFixed(1)} / ${stats.avg?.toFixed(1)} / ${stats.max?.toFixed(1)} ms`
                        : "—"}
                    </strong>
                  </div>
                </div>

                <LatencySparkline samples={s.replies.map((r) => r.rtt_ms)} />

                <div className="table-wrap fill-table">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Seq</th>
                        <th>Endpoint</th>
                        <th>RTT</th>
                        <th>Status</th>
                        <th>Detail</th>
                      </tr>
                    </thead>
                    <tbody>
                      {[...s.replies].reverse().map((r) => (
                        <tr key={r.seq}>
                          <td className="mono">{r.seq}</td>
                          <td className="mono">
                            {r.resolved_ip ?? r.target}:{r.port}
                          </td>
                          <td className="mono">
                            {r.rtt_ms !== null ? `${r.rtt_ms.toFixed(2)} ms` : "—"}
                          </td>
                          <td>
                            <span
                              className={`tag ${
                                r.status === "open"
                                  ? "ok"
                                  : r.status === "refused"
                                    ? "warn"
                                    : "err"
                              }`}
                            >
                              {r.status.toUpperCase()}
                            </span>
                          </td>
                          <td className="muted">{r.message}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
