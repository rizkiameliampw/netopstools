import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  ChevronDown,
  ChevronRight,
  Folder,
  FolderPlus,
  KeyRound,
  Pencil,
  Plug,
  Plus,
  RefreshCw,
  Terminal,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { TerminalPane } from "./TerminalPane";
import {
  DEFAULT_TERMINAL_PREFS,
  type HighlightColor,
  type HighlightProfileId,
  type TerminalPreferences,
} from "./terminalSettings";
import type {
  AppInfo,
  CredentialSummary,
  FolderRecord,
  MxtImportSummary,
  SerialPortInfo,
  SessionRecord,
} from "./types";

export type ConsoleConnectSpec =
  | {
      kind: "ssh";
      host: string;
      port: number;
      username: string | null;
      password: string | null;
      credentialId: number | null;
      legacySsh: boolean;
      autoLog: boolean;
    }
  | {
      kind: "telnet";
      host: string;
      port: number;
      autoLog: boolean;
    }
  | {
      kind: "serial";
      portName: string;
      baudRate: number;
      dataBits: number;
      parity: string;
      stopBits: number;
      flowControl: string;
      autoLog: boolean;
    };

export async function openConsoleFromSpec(spec: ConsoleConnectSpec): Promise<string> {
  if (spec.kind === "ssh") {
    return invoke<string>("open_ssh_session", {
      host: spec.host,
      port: spec.port,
      username: spec.username,
      password: spec.password,
      credentialId: spec.credentialId,
      legacySsh: spec.legacySsh,
      autoLog: spec.autoLog,
      cols: 120,
      rows: 34,
    });
  }
  if (spec.kind === "telnet") {
    return invoke<string>("open_telnet_session", {
      host: spec.host,
      port: spec.port,
      autoLog: spec.autoLog,
      cols: 120,
      rows: 34,
    });
  }
  return invoke<string>("open_serial_session", {
    portName: spec.portName,
    baudRate: spec.baudRate,
    dataBits: spec.dataBits,
    parity: spec.parity,
    stopBits: spec.stopBits,
    flowControl: spec.flowControl,
    autoLog: spec.autoLog,
  });
}

export interface ActiveConsoleTab {
  tabId: string;
  sessionId: string;
  title: string;
  protocol: "ssh" | "telnet" | "serial";
  connected: boolean;
  stopped: boolean;
  statusMessage: string;
  highlightProfile: HighlightProfileId;
  connectSpec: ConsoleConnectSpec;
}

export type ThemeMode = "system" | "dark" | "light";

interface SessionsViewProps {
  folders: FolderRecord[];
  sessions: SessionRecord[];
  credentials: CredentialSummary[];
  comPorts: SerialPortInfo[];
  onRefresh: () => void;
  onOpenTab: (tab: ActiveConsoleTab) => void;
  onQuickPing: (host: string) => void;
  onQuickTcpPing: (host: string, port: number) => void;
  onQuickPortScan: (host: string) => void;
}

export function SessionsView({
  folders,
  sessions,
  credentials,
  comPorts,
  onRefresh,
  onOpenTab,
  onQuickPing,
  onQuickTcpPing,
  onQuickPortScan,
}: SessionsViewProps) {
  const [filter, setFilter] = useState("");
  // "all" = every session, "root" = sessions with folder_id == null, number = specific folder + descendants
  const [selectedFolder, setSelectedFolder] = useState<"all" | "root" | number>("all");
  const [expandedIds, setExpandedIds] = useState<Set<number>>(() => new Set());
  const [newFolderName, setNewFolderName] = useState("");
  const [newFolderParentId, setNewFolderParentId] = useState<number | null>(null);
  const [dropTarget, setDropTarget] = useState<"root" | number | null>(null);
  const dragItemRef = useRef<{ kind: "session" | "folder"; id: number } | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Create / Edit Session Form state
  const [showForm, setShowForm] = useState(false);
  const [editingId, setEditingId] = useState<number | null>(null);
  const [sName, setSName] = useState("");
  const [sProtocol, setSProtocol] = useState<"ssh" | "telnet" | "serial">("ssh");
  const [sFolderId, setSFolderId] = useState<string>("");
  const [sHost, setSHost] = useState("");
  const [sPort, setSPort] = useState(22);
  const [sCredId, setSCredId] = useState<string>("");
  const [sUser, setSUser] = useState("");
  const [sLegacySsh, setSLegacySsh] = useState(true);
  const [sSerialPort, setSSerialPort] = useState(comPorts[0]?.port_name ?? "COM1");
  const [sBaudRate, setSBaudRate] = useState(9600);
  const [sAutoLog, setSAutoLog] = useState(true);

  function openNewForm() {
    setEditingId(null);
    setSName("");
    setSProtocol("ssh");
    setSFolderId(typeof selectedFolder === "number" ? String(selectedFolder) : "");
    setSHost("");
    setSPort(22);
    setSCredId("");
    setSUser("");
    setSLegacySsh(true);
    setSSerialPort(comPorts[0]?.port_name ?? "COM1");
    setSBaudRate(9600);
    setSAutoLog(true);
    setShowForm(true);
  }

  function openEditForm(s: SessionRecord) {
    setEditingId(s.id);
    setSName(s.name);
    setSProtocol(s.protocol);
    setSFolderId(s.folder_id !== null ? String(s.folder_id) : "");
    setSHost(s.host ?? "");
    setSPort(s.port ?? (s.protocol === "telnet" ? 23 : 22));
    setSCredId(s.credential_id !== null ? String(s.credential_id) : "");
    setSUser(s.username ?? "");
    setSLegacySsh(s.legacy_ssh);
    setSSerialPort(s.serial_port ?? "COM1");
    setSBaudRate(s.baud_rate ?? 9600);
    setSAutoLog(s.auto_log);
    setShowForm(true);
  }

  async function handleCreateFolder() {
    if (!newFolderName.trim()) return;
    setErrorMsg(null);
    try {
      const parentId = newFolderParentId;
      await invoke("create_folder", { name: newFolderName.trim(), parentId });
      if (parentId !== null) {
        setExpandedIds((prev) => new Set(prev).add(parentId));
      }
      setNewFolderName("");
      setNewFolderParentId(null);
      onRefresh();
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handleSaveSession() {
    if (!sName.trim()) {
      setErrorMsg("Session name is required.");
      return;
    }
    setErrorMsg(null);
    try {
      await invoke("upsert_session", {
        input: {
          id: editingId,
          folder_id: sFolderId ? Number(sFolderId) : null,
          name: sName.trim(),
          protocol: sProtocol,
          host: sProtocol === "serial" ? null : sHost.trim() || null,
          port: sProtocol === "serial" ? null : Number(sPort),
          credential_id: sProtocol === "ssh" && sCredId ? Number(sCredId) : null,
          username: sProtocol === "ssh" && !sCredId && sUser.trim() ? sUser.trim() : null,
          legacy_ssh: sLegacySsh,
          serial_port: sProtocol === "serial" ? sSerialPort : null,
          baud_rate: sProtocol === "serial" ? Number(sBaudRate) : null,
          data_bits: sProtocol === "serial" ? 8 : null,
          parity: sProtocol === "serial" ? "none" : null,
          stop_bits: sProtocol === "serial" ? 1 : null,
          flow_control: sProtocol === "serial" ? "none" : null,
          auto_log: sAutoLog,
        },
      });
      setShowForm(false);
      setEditingId(null);
      onRefresh();
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  async function handleConnectSaved(s: SessionRecord) {
    setErrorMsg(null);
    try {
      const connectSpec: ConsoleConnectSpec =
        s.protocol === "ssh"
          ? {
              kind: "ssh",
              host: s.host ?? "",
              port: s.port ?? 22,
              username: s.username,
              password: null,
              credentialId: s.credential_id,
              legacySsh: s.legacy_ssh,
              autoLog: s.auto_log,
            }
          : s.protocol === "telnet"
            ? {
                kind: "telnet",
                host: s.host ?? "",
                port: s.port ?? 23,
                autoLog: s.auto_log,
              }
            : {
                kind: "serial",
                portName: s.serial_port ?? "COM1",
                baudRate: s.baud_rate ?? 9600,
                dataBits: s.data_bits ?? 8,
                parity: s.parity ?? "none",
                stopBits: s.stop_bits ?? 1,
                flowControl: s.flow_control ?? "none",
                autoLog: s.auto_log,
              };

      const sessionId = await openConsoleFromSpec(connectSpec);

      onOpenTab({
        tabId: sessionId,
        sessionId,
        title: s.name,
        protocol: s.protocol,
        connected: false,
        stopped: false,
        statusMessage: "Connecting...",
        highlightProfile: "network",
        connectSpec,
      });
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  // Build folder hierarchy helpers
  const folderById = new Map<number, FolderRecord>();
  const childrenByParent = new Map<number | null, FolderRecord[]>();
  for (const f of folders) {
    folderById.set(f.id, f);
    const list = childrenByParent.get(f.parent_id) ?? [];
    list.push(f);
    childrenByParent.set(f.parent_id, list);
  }

  function folderFullPath(id: number): string {
    const parts: string[] = [];
    let cur: number | null = id;
    let guard = 0;
    while (cur !== null && guard < 16) {
      const f = folderById.get(cur);
      if (!f) break;
      parts.unshift(f.name);
      cur = f.parent_id;
      guard += 1;
    }
    return parts.join(" / ");
  }

  function collectDescendantIds(rootId: number): Set<number> {
    const set = new Set<number>([rootId]);
    const stack = [rootId];
    while (stack.length > 0) {
      const id = stack.pop()!;
      for (const child of childrenByParent.get(id) ?? []) {
        if (!set.has(child.id)) {
          set.add(child.id);
          stack.push(child.id);
        }
      }
    }
    return set;
  }

  function toggleExpand(id: number) {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function beginDrag(e: React.DragEvent, payload: { kind: "session" | "folder"; id: number }) {
    e.stopPropagation();
    dragItemRef.current = payload;
    e.dataTransfer.setData("text/plain", JSON.stringify(payload));
    e.dataTransfer.effectAllowed = "move";
  }

  async function handleDropOnTarget(e: React.DragEvent, targetFolderId: number | null) {
    e.preventDefault();
    e.stopPropagation();
    setDropTarget(null);
    setErrorMsg(null);
    let payload = dragItemRef.current;
    dragItemRef.current = null;
    if (!payload) {
      const raw = e.dataTransfer.getData("text/plain");
      if (raw) {
        try {
          payload = JSON.parse(raw) as { kind: "session" | "folder"; id: number };
        } catch {
          return;
        }
      }
    }
    if (!payload) return;
    try {
      if (payload.kind === "session") {
        await invoke("move_session", {
          sessionId: payload.id,
          folderId: targetFolderId,
        });
      } else if (payload.kind === "folder") {
        await invoke("move_folder", {
          id: payload.id,
          newParentId: targetFolderId,
        });
      }
      if (targetFolderId !== null) {
        setExpandedIds((prev) => new Set(prev).add(targetFolderId));
      }
      onRefresh();
    } catch (err) {
      setErrorMsg(String(err));
    }
  }

  function renderTreeNodes(parentId: number | null, depth: number) {
    const list = childrenByParent.get(parentId) ?? [];
    return list.map((f) => {
      const kids = childrenByParent.get(f.id) ?? [];
      const directSessions = sessions.filter((s) => s.folder_id === f.id);
      const hasChildren = kids.length > 0 || directSessions.length > 0;
      const isExpanded = expandedIds.has(f.id);
      const desc = collectDescendantIds(f.id);
      const count = sessions.filter((s) => s.folder_id !== null && desc.has(s.folder_id)).length;

      return (
        <div key={f.id}>
          <div
            className={`tree-row ${selectedFolder === f.id ? "active" : ""} ${
              dropTarget === f.id ? "drop-target" : ""
            }`}
            style={{ paddingLeft: `${8 + depth * 14}px` }}
            draggable
            onDragStart={(e) => beginDrag(e, { kind: "folder", id: f.id })}
            onDragEnd={() => {
              dragItemRef.current = null;
              setDropTarget(null);
            }}
            onDragOver={(e) => {
              e.preventDefault();
              e.stopPropagation();
              e.dataTransfer.dropEffect = "move";
              if (dropTarget !== f.id) setDropTarget(f.id);
            }}
            onDragLeave={() => {
              if (dropTarget === f.id) setDropTarget(null);
            }}
            onDrop={(e) => handleDropOnTarget(e, f.id)}
            onClick={() => setSelectedFolder(f.id)}
            onDoubleClick={() => hasChildren && toggleExpand(f.id)}
          >
            <button
              type="button"
              className="tree-chevron"
              onClick={(e) => {
                e.stopPropagation();
                toggleExpand(f.id);
              }}
              style={{ visibility: hasChildren ? "visible" : "hidden" }}
            >
              {isExpanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
            </button>
            <Folder size={14} className="tree-folder-icon" />
            <span className="tree-label">{f.name}</span>
            <span className="tree-count">{count}</span>
            <button
              type="button"
              className="icon-btn tree-action"
              title={`Add subfolder under ${f.name}`}
              onClick={(e) => {
                e.stopPropagation();
                setNewFolderParentId(f.id);
              }}
            >
              <FolderPlus size={12} />
            </button>
            <button
              type="button"
              className="icon-btn tree-action"
              title={`Delete ${f.name}`}
              onClick={(e) => {
                e.stopPropagation();
                invoke("delete_folder", { id: f.id }).then(() => {
                  if (selectedFolder === f.id) setSelectedFolder("all");
                  onRefresh();
                });
              }}
            >
              <Trash2 size={12} />
            </button>
          </div>
          {isExpanded && kids.length > 0 && renderTreeNodes(f.id, depth + 1)}
          {isExpanded &&
            directSessions.map((s) => (
              <div
                key={`tree-sess-${s.id}`}
                className="tree-session-row"
                style={{ paddingLeft: `${26 + depth * 14}px` }}
                draggable
                onDragStart={(e) => beginDrag(e, { kind: "session", id: s.id })}
                onDragEnd={() => {
                  dragItemRef.current = null;
                  setDropTarget(null);
                }}
                onDoubleClick={() => handleConnectSaved(s)}
                title={`${s.name} (${s.host ?? s.serial_port ?? ""}) — Double-click to connect, drag to move`}
              >
                <Terminal size={12} className="tree-session-icon" />
                <span className="tree-label">{s.name}</span>
              </div>
            ))}
        </div>
      );
    });
  }

  const q = filter.trim().toLowerCase();
  const allowedFolders =
    typeof selectedFolder === "number" ? collectDescendantIds(selectedFolder) : null;

  const filteredSessions = sessions.filter((s) => {
    if (!q) {
      if (selectedFolder === "root" && s.folder_id !== null) return false;
      if (allowedFolders && (s.folder_id === null || !allowedFolders.has(s.folder_id))) {
        return false;
      }
      return true;
    }
    return (
      s.name.toLowerCase().includes(q) ||
      (s.host ?? "").toLowerCase().includes(q) ||
      (s.credential_name ?? "").toLowerCase().includes(q) ||
      (s.username ?? "").toLowerCase().includes(q) ||
      (s.serial_port ?? "").toLowerCase().includes(q)
    );
  });

  const rootCount = sessions.filter((s) => s.folder_id === null).length;

  return (
    <section className="panel-stack fill-height">
      <div className="toolbar">
        <input
          className="input"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Quick filter all sessions by name, IP, COM port, or [credential]..."
        />
        <button className="btn primary" type="button" onClick={openNewForm}>
          <Plus size={14} /> New Session
        </button>
      </div>

      {errorMsg && <div className="error-banner">{errorMsg}</div>}

      {showForm && (
        <div className="card">
          <div className="card-header-row">
            <div className="card-title">{editingId ? "Edit Saved Session" : "Create Saved Session"}</div>
            <button type="button" className="icon-btn" onClick={() => setShowForm(false)}>
              <X size={15} />
            </button>
          </div>
          <div className="form-grid">
            <input
              className="input"
              value={sName}
              onChange={(e) => setSName(e.target.value)}
              placeholder="Session Name (e.g. 172.19.0.47 Ruijie)"
            />
            <select
              className="input"
              value={sProtocol}
              onChange={(e) => {
                const p = e.target.value as "ssh" | "telnet" | "serial";
                setSProtocol(p);
                if (p === "ssh") setSPort(22);
                if (p === "telnet") setSPort(23);
              }}
            >
              <option value="ssh">SSH</option>
              <option value="telnet">Telnet</option>
              <option value="serial">Serial (COM)</option>
            </select>
            <select
              className="input"
              value={sFolderId}
              onChange={(e) => setSFolderId(e.target.value)}
            >
              <option value="">(Root / No Folder)</option>
              {folders.map((f) => (
                <option key={f.id} value={f.id}>
                  {folderFullPath(f.id)}
                </option>
              ))}
            </select>

            {sProtocol !== "serial" ? (
              <>
                <input
                  className="input"
                  value={sHost}
                  onChange={(e) => setSHost(e.target.value)}
                  placeholder="Host / IP (e.g. 172.19.0.47)"
                />
                <input
                  className="input"
                  type="number"
                  value={sPort}
                  onChange={(e) => setSPort(Number(e.target.value))}
                  placeholder="Port"
                />
                {sProtocol === "ssh" && (
                  <>
                    <select
                      className="input"
                      value={sCredId}
                      onChange={(e) => setSCredId(e.target.value)}
                    >
                      <option value="">— Prompt / Manual Username —</option>
                      {credentials.map((c) => (
                        <option key={c.id} value={c.id}>
                          [{c.name}] ({c.username})
                        </option>
                      ))}
                    </select>
                    {!sCredId && (
                      <input
                        className="input"
                        value={sUser}
                        onChange={(e) => setSUser(e.target.value)}
                        placeholder="Optional Username (blank = prompt)"
                      />
                    )}
                  </>
                )}
              </>
            ) : (
              <>
                <input
                  className="input"
                  value={sSerialPort}
                  onChange={(e) => setSSerialPort(e.target.value)}
                  placeholder="COM Port (e.g. COM3)"
                />
                <select
                  className="input"
                  value={sBaudRate}
                  onChange={(e) => setSBaudRate(Number(e.target.value))}
                >
                  {[9600, 19200, 38400, 57600, 115200].map((b) => (
                    <option key={b} value={b}>
                      {b} baud
                    </option>
                  ))}
                </select>
              </>
            )}
          </div>

          <div className="toolbar">
            {sProtocol === "ssh" && (
              <label className="check-label">
                <input
                  type="checkbox"
                  checked={sLegacySsh}
                  onChange={(e) => setSLegacySsh(e.target.checked)}
                />
                Legacy SSH compatibility (ssh-rsa / DH-SHA1 / ECDH / CBC)
              </label>
            )}
            <label className="check-label">
              <input
                type="checkbox"
                checked={sAutoLog}
                onChange={(e) => setSAutoLog(e.target.checked)}
              />
              Auto-log session output (.log)
            </label>
            <button className="btn primary" type="button" onClick={handleSaveSession}>
              {editingId ? "Update Session" : "Save Session"}
            </button>
          </div>
        </div>
      )}

      <div className="sessions-split">
        <aside className="folder-tree-pane">
          <div className="tree-header">
            <span>Folders</span>
            <button
              type="button"
              className="icon-btn"
              title="New top-level folder"
              onClick={() => setNewFolderParentId(null)}
            >
              <FolderPlus size={14} />
            </button>
          </div>

          <div className="tree-add-box">
            <input
              className="input compact-input"
              value={newFolderName}
              onChange={(e) => setNewFolderName(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") handleCreateFolder();
              }}
              placeholder={
                newFolderParentId !== null
                  ? `Subfolder in ${folderById.get(newFolderParentId)?.name ?? ""}...`
                  : "New folder..."
              }
            />
            <button className="btn compact-btn" type="button" onClick={handleCreateFolder}>
              Add
            </button>
          </div>

          <div className="tree-list">
            <div
              className={`tree-row ${selectedFolder === "all" ? "active" : ""}`}
              onClick={() => setSelectedFolder("all")}
            >
              <Folder size={14} className="tree-folder-icon" />
              <span className="tree-label">All Sessions</span>
              <span className="tree-count">{sessions.length}</span>
            </div>
            <div
              className={`tree-row ${selectedFolder === "root" ? "active" : ""} ${
                dropTarget === "root" ? "drop-target" : ""
              }`}
              onClick={() => setSelectedFolder("root")}
              onDragOver={(e) => {
                e.preventDefault();
                e.dataTransfer.dropEffect = "move";
                if (dropTarget !== "root") setDropTarget("root");
              }}
              onDragLeave={() => {
                if (dropTarget === "root") setDropTarget(null);
              }}
              onDrop={(e) => handleDropOnTarget(e, null)}
            >
              <Folder size={14} className="tree-folder-icon" />
              <span className="tree-label">Root (Unfiled)</span>
              <span className="tree-count">{rootCount}</span>
            </div>
            {renderTreeNodes(null, 0)}
            {sessions
              .filter((s) => s.folder_id === null)
              .map((s) => (
                <div
                  key={`root-sess-${s.id}`}
                  className="tree-session-row"
                  style={{ paddingLeft: "14px" }}
                  draggable
                  onDragStart={(e) => beginDrag(e, { kind: "session", id: s.id })}
                  onDragEnd={() => {
                    dragItemRef.current = null;
                    setDropTarget(null);
                  }}
                  onDoubleClick={() => handleConnectSaved(s)}
                  title={`${s.name} (${s.host ?? s.serial_port ?? ""}) — Double-click to connect, drag to move`}
                >
                  <Terminal size={12} className="tree-session-icon" />
                  <span className="tree-label">{s.name}</span>
                </div>
              ))}
          </div>
        </aside>

        <div className="table-wrap fill-table">
          <table className="data-table">
            <thead>
              <tr>
                <th>Folder</th>
                <th>Session</th>
                <th>Protocol</th>
                <th>Target</th>
                <th>Credential</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filteredSessions.map((s) => (
                <tr
                  key={s.id}
                  draggable
                  onDragStart={(e) => beginDrag(e, { kind: "session", id: s.id })}
                  onDragEnd={() => {
                    dragItemRef.current = null;
                    setDropTarget(null);
                  }}
                  onDoubleClick={() => handleConnectSaved(s)}
                >
                  <td className="muted">
                    {s.folder_id ? folderFullPath(s.folder_id) : "Root"}
                  </td>
                  <td>
                    <strong>{s.name}</strong>
                  </td>
                  <td>
                    <span className="tag ok">{s.protocol.toUpperCase()}</span>
                  </td>
                  <td className="mono">
                    {s.protocol === "serial"
                      ? `${s.serial_port ?? "COM1"} @ ${s.baud_rate ?? 9600}`
                      : `${s.host ?? ""}:${s.port ?? 22}`}
                  </td>
                  <td className="mono">
                    {s.credential_name ? (
                      <span className="tag warn">[{s.credential_name}]</span>
                    ) : (
                      s.username ?? <span className="muted">(prompt)</span>
                    )}
                  </td>
                  <td className="actions-cell">
                    <button
                      type="button"
                      className="chip active"
                      onClick={() => handleConnectSaved(s)}
                    >
                      Connect
                    </button>
                    {s.host && (
                      <>
                        <button
                          type="button"
                          className="chip"
                          onClick={() => onQuickPing(s.host!)}
                        >
                          Ping
                        </button>
                        <button
                          type="button"
                          className="chip"
                          onClick={() => onQuickTcpPing(s.host!, s.port ?? 22)}
                        >
                          TCP
                        </button>
                        <button
                          type="button"
                          className="chip"
                          onClick={() => onQuickPortScan(s.host!)}
                        >
                          Scan
                        </button>
                      </>
                    )}
                    <button
                      type="button"
                      className="icon-btn"
                      title="Edit session"
                      onClick={() => openEditForm(s)}
                    >
                      <Pencil size={13} />
                    </button>
                    <button
                      type="button"
                      className="icon-btn"
                      title="Delete session"
                      onClick={() => invoke("delete_session", { id: s.id }).then(onRefresh)}
                    >
                      <Trash2 size={13} />
                    </button>
                  </td>
                </tr>
              ))}
              {filteredSessions.length === 0 && (
                <tr>
                  <td colSpan={6} className="muted">
                    No sessions in this folder. Click "New Session" or import `.mxtsessions` under Settings.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}

interface ConsoleWorkspaceProps {
  tabs: ActiveConsoleTab[];
  activeTabId: string | null;
  credentials: CredentialSummary[];
  comPorts: SerialPortInfo[];
  terminalPrefs: TerminalPreferences;
  onSelectTab: (tabId: string) => void;
  onCloseTab: (tabId: string) => void;
  onOpenTab: (tab: ActiveConsoleTab) => void;
  onReconnectTab: (tabId: string) => void;
  onUpdateTabStatus: (tabId: string, connected: boolean, message: string) => void;
  onChangeTabProfile: (tabId: string, profile: HighlightProfileId) => void;
  onRefreshComPorts: () => void;
}

export function ConsoleWorkspace({
  tabs,
  activeTabId,
  credentials,
  comPorts,
  terminalPrefs,
  onSelectTab,
  onCloseTab,
  onOpenTab,
  onReconnectTab,
  onUpdateTabStatus,
  onChangeTabProfile,
  onRefreshComPorts,
}: ConsoleWorkspaceProps) {
  const [proto, setProto] = useState<"ssh" | "telnet" | "serial">("ssh");
  const [host, setHost] = useState("172.19.0.47");
  const [port, setPort] = useState(22);
  const [credId, setCredId] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [comPort, setComPort] = useState(comPorts[0]?.port_name ?? "COM1");
  const [baudRate, setBaudRate] = useState(9600);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (comPorts.length > 0 && !comPorts.some((p) => p.port_name === comPort)) {
      setComPort(comPorts[0].port_name);
    }
  }, [comPorts, comPort]);

  async function handleQuickConnect() {
    setErrorMsg(null);
    try {
      const connectSpec: ConsoleConnectSpec =
        proto === "ssh"
          ? {
              kind: "ssh",
              host: host.trim(),
              port: Number(port),
              username: credId ? null : username.trim() || null,
              password: credId ? null : password || null,
              credentialId: credId ? Number(credId) : null,
              legacySsh: true,
              autoLog: true,
            }
          : proto === "telnet"
            ? {
                kind: "telnet",
                host: host.trim(),
                port: Number(port),
                autoLog: true,
              }
            : {
                kind: "serial",
                portName: comPort,
                baudRate: Number(baudRate),
                dataBits: 8,
                parity: "none",
                stopBits: 1,
                flowControl: "none",
                autoLog: true,
              };

      const sessionId = await openConsoleFromSpec(connectSpec);
      const title =
        proto === "ssh"
          ? `SSH ${host.trim()}`
          : proto === "telnet"
            ? `Telnet ${host.trim()}`
            : `${comPort} (${baudRate})`;

      onOpenTab({
        tabId: sessionId,
        sessionId,
        title,
        protocol: proto,
        connected: false,
        stopped: false,
        statusMessage: proto === "serial" ? "Opening COM port..." : "Connecting...",
        highlightProfile: terminalPrefs.defaultProfile,
        connectSpec,
      });
    } catch (e) {
      setErrorMsg(String(e));
    }
  }

  const activeTab = tabs.find((t) => t.tabId === activeTabId) ?? null;

  return (
    <section className="panel-stack fill-height">
      <div className="toolbar">
        <select
          className="input port-input"
          value={proto}
          onChange={(e) => {
            const p = e.target.value as "ssh" | "telnet" | "serial";
            setProto(p);
            if (p === "ssh") setPort(22);
            if (p === "telnet") setPort(23);
          }}
        >
          <option value="ssh">SSH</option>
          <option value="telnet">Telnet</option>
          <option value="serial">Serial</option>
        </select>

        {proto !== "serial" ? (
          <>
            <input
              className="input"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") handleQuickConnect();
              }}
              placeholder="Host / IP"
            />
            <input
              className="input port-input"
              type="number"
              value={port}
              onChange={(e) => setPort(Number(e.target.value))}
            />
            {proto === "ssh" && (
              <>
                <select
                  className="input select-input"
                  value={credId}
                  onChange={(e) => setCredId(e.target.value)}
                >
                  <option value="">Prompt / Manual Auth</option>
                  {credentials.map((c) => (
                    <option key={c.id} value={c.id}>
                      [{c.name}] ({c.username})
                    </option>
                  ))}
                </select>
                {!credId && (
                  <>
                    <input
                      className="input"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") handleQuickConnect();
                      }}
                      placeholder="Username (optional)"
                    />
                    <input
                      className="input"
                      type="password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") handleQuickConnect();
                      }}
                      placeholder="Password (optional)"
                    />
                  </>
                )}
              </>
            )}
          </>
        ) : (
          <>
            <select
              className="input"
              value={comPort}
              onChange={(e) => setComPort(e.target.value)}
            >
              {comPorts.length === 0 && <option value="COM1">COM1 (No USB Serial detected)</option>}
              {comPorts.map((p) => (
                <option key={p.port_name} value={p.port_name}>
                  {p.port_name} — {p.description}
                </option>
              ))}
            </select>
            <select
              className="input port-input"
              value={baudRate}
              onChange={(e) => setBaudRate(Number(e.target.value))}
            >
              {[9600, 19200, 38400, 57600, 115200].map((b) => (
                <option key={b} value={b}>
                  {b}
                </option>
              ))}
            </select>
            <button className="btn" type="button" onClick={onRefreshComPorts} title="Refresh COM ports">
              <RefreshCw size={14} />
            </button>
          </>
        )}

        <button className="btn primary" type="button" onClick={handleQuickConnect}>
          <Plug size={14} /> Connect
        </button>
      </div>

      {errorMsg && <div className="error-banner">{errorMsg}</div>}

      <div className="tab-strip">
        {tabs.map((t) => (
          <div
            key={t.tabId}
            className={`console-tab ${t.tabId === activeTabId ? "active" : ""}`}
            onClick={() => onSelectTab(t.tabId)}
          >
            <span className={`dot ${t.connected ? "ok" : "warn"}`} />
            <Terminal size={13} />
            <span>{t.title}</span>
            <button
              type="button"
              className="icon-btn"
              onClick={(e) => {
                e.stopPropagation();
                onCloseTab(t.tabId);
              }}
            >
              <X size={12} />
            </button>
          </div>
        ))}
        {tabs.length === 0 && (
          <div className="muted" style={{ padding: "6px 10px" }}>
            No active sessions. Use Quick Connect above or open a Saved Session.
          </div>
        )}
        {activeTab && (
          <div className="tab-strip-right">
            <button
              type="button"
              className={`btn ${activeTab.stopped ? "primary" : ""}`}
              style={{ padding: "4px 10px", fontSize: 12 }}
              onClick={() => onReconnectTab(activeTab.tabId)}
              title="Reconnect / Restart session (or press R when stopped)"
            >
              <RefreshCw size={12} /> Reconnect
            </button>
            <span className="muted" style={{ fontSize: 11.5 }}>Highlight:</span>
            <select
              className="input compact-input"
              style={{ width: 140 }}
              value={activeTab.highlightProfile}
              onChange={(e) =>
                onChangeTabProfile(activeTab.tabId, e.target.value as HighlightProfileId)
              }
            >
              <option value="network">Network Device</option>
              <option value="server">Linux / Server</option>
              <option value="none">None (Raw)</option>
            </select>
          </div>
        )}
      </div>

      <div className="terminal-host" style={{ backgroundColor: terminalPrefs.background }}>
        {tabs.map((t) => (
          <TerminalPane
            key={t.tabId}
            sessionId={t.sessionId}
            title={t.title}
            active={t.tabId === activeTabId}
            stopped={t.stopped}
            prefs={terminalPrefs}
            highlightProfile={t.highlightProfile}
            onStatusChange={(connected, msg) => onUpdateTabStatus(t.tabId, connected, msg)}
            onReconnect={() => onReconnectTab(t.tabId)}
            onCloseTab={() => onCloseTab(t.tabId)}
          />
        ))}
      </div>
    </section>
  );
}

interface SettingsViewProps {
  info: AppInfo | null;
  theme: ThemeMode;
  onThemeChange: (mode: ThemeMode) => void;
  wifiRefreshSec: number;
  onWifiRefreshChange: (sec: number) => void;
  terminalPrefs: TerminalPreferences;
  onTerminalPrefsChange: (prefs: TerminalPreferences) => void;
  credentials: CredentialSummary[];
  onRefreshVault: () => void;
  onRefreshAppInfo: () => void;
}

export function SettingsView({
  info,
  theme,
  onThemeChange,
  wifiRefreshSec,
  onWifiRefreshChange,
  terminalPrefs,
  onTerminalPrefsChange,
  credentials,
  onRefreshVault,
  onRefreshAppInfo,
}: SettingsViewProps) {
  const [subTab, setSubTab] = useState<"vault" | "imports" | "terminal" | "appearance">("vault");
  const [editProfile, setEditProfile] = useState<"network" | "server">("network");
  const [newRulePattern, setNewRulePattern] = useState("");
  const [newRuleColor, setNewRuleColor] = useState<HighlightColor>("yellow");

  // Credential Vault form
  const [name, setName] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [vaultError, setVaultError] = useState<string | null>(null);

  // Import state (Native Windows File Explorer pickers)
  const mxtInputRef = useRef<HTMLInputElement | null>(null);
  const ouiInputRef = useRef<HTMLInputElement | null>(null);
  const [importMsg, setImportMsg] = useState<string | null>(null);
  const [importErr, setImportErr] = useState<string | null>(null);
  const [syncingOui, setSyncingOui] = useState(false);
  const [autoOuiSync, setAutoOuiSync] = useState(
    () => localStorage.getItem("netopstools-auto-oui-sync") === "true",
  );
  const [lastOuiSync, setLastOuiSync] = useState<string | null>(
    () => localStorage.getItem("netopstools-last-oui-sync"),
  );

  async function handleSaveCredential() {
    if (!name.trim() || !username.trim()) {
      setVaultError("Credential name and username are required.");
      return;
    }
    setVaultError(null);
    try {
      await invoke("upsert_credential", {
        input: {
          id: null,
          name: name.trim(),
          username: username.trim(),
          password: password || null,
          private_key: privateKey.trim() || null,
          passphrase: null,
        },
      });
      setName("");
      setUsername("");
      setPassword("");
      setPrivateKey("");
      onRefreshVault();
    } catch (e) {
      setVaultError(String(e));
    }
  }

  async function handleMxtFileSelected(file: File | undefined) {
    if (!file) return;
    setImportErr(null);
    setImportMsg(null);
    try {
      const content = await file.text();
      const summary = await invoke<MxtImportSummary>("import_mxtsessions_content", { content });
      setImportMsg(
        `Imported ${summary.sessions_imported} sessions across ${summary.folders_created} folders from "${file.name}" (${summary.skipped} skipped).`,
      );
      onRefreshVault();
    } catch (e) {
      setImportErr(String(e));
    }
  }

  async function handleOuiFileSelected(file: File | undefined) {
    if (!file) return;
    setImportErr(null);
    setImportMsg(null);
    try {
      const content = await file.text();
      const count = await invoke<number>("import_oui_content", {
        filename: file.name,
        content,
      });
      const now = new Date().toLocaleString();
      localStorage.setItem("netopstools-last-oui-sync", now);
      localStorage.setItem("netopstools-last-oui-sync-ts", String(Date.now()));
      setLastOuiSync(now);
      setImportMsg(
        `Berhasil memuat & menyimpan ${count.toLocaleString()} entri OUI dari "${file.name}" secara permanen.`,
      );
      onRefreshAppInfo();
    } catch (e) {
      setImportErr(String(e));
    }
  }

  async function handleSyncOuiOnline() {
    setSyncingOui(true);
    setImportErr(null);
    setImportMsg(null);
    try {
      const count = await invoke<number>("sync_oui_online");
      const now = new Date().toLocaleString();
      localStorage.setItem("netopstools-last-oui-sync", now);
      localStorage.setItem("netopstools-last-oui-sync-ts", String(Date.now()));
      setLastOuiSync(now);
      setImportMsg(
        `Update OUI Online berhasil: ${count.toLocaleString()} entri IEEE OUI disimpan ke cache lokal.`,
      );
      onRefreshAppInfo();
    } catch (e) {
      setImportErr(String(e));
    } finally {
      setSyncingOui(false);
    }
  }

  return (
    <section className="panel-stack fill-height">
      <div className="preset-bar">
        <button
          type="button"
          className={`chip ${subTab === "vault" ? "active" : ""}`}
          onClick={() => setSubTab("vault")}
        >
          Credential Vault ({credentials.length})
        </button>
        <button
          type="button"
          className={`chip ${subTab === "imports" ? "active" : ""}`}
          onClick={() => setSubTab("imports")}
        >
          Import Sessions &amp; OUI DB
        </button>
        <button
          type="button"
          className={`chip ${subTab === "terminal" ? "active" : ""}`}
          onClick={() => setSubTab("terminal")}
        >
          Terminal &amp; Highlighting
        </button>
        <button
          type="button"
          className={`chip ${subTab === "appearance" ? "active" : ""}`}
          onClick={() => setSubTab("appearance")}
        >
          Appearance &amp; Theme
        </button>
      </div>

      {subTab === "vault" && (
        <>
          <div className="card">
            <div className="card-title">Add Reusable Credential Profile (Encrypted via Windows DPAPI)</div>
            <div className="form-grid">
              <input
                className="input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Profile Name (e.g. lokaladmin-sw, tum-tacacs)"
              />
              <input
                className="input"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="Username (e.g. lokaladmin)"
              />
              <input
                className="input"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Password (DPAPI encrypted)"
              />
              <button className="btn primary" type="button" onClick={handleSaveCredential}>
                <KeyRound size={14} /> Save Credential
              </button>
            </div>
            <textarea
              className="input mono"
              rows={3}
              value={privateKey}
              onChange={(e) => setPrivateKey(e.target.value)}
              placeholder="Optional: OpenSSH / PEM Private Key"
            />
            {vaultError && <div className="error-banner">{vaultError}</div>}
          </div>

          <div className="table-wrap fill-table">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Profile Name</th>
                  <th>Username</th>
                  <th>Secrets Stored</th>
                  <th>Encryption</th>
                  <th>Updated</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {credentials.map((c) => (
                  <tr key={c.id}>
                    <td className="mono">
                      <strong>[{c.name}]</strong>
                    </td>
                    <td className="mono">{c.username}</td>
                    <td>
                      {c.has_password && <span className="tag ok">PASSWORD</span>}
                      {c.has_private_key && <span className="tag warn ml">SSH KEY</span>}
                    </td>
                    <td className="mono">{c.encryption_mode.toUpperCase()}</td>
                    <td className="muted">{c.updated_at}</td>
                    <td>
                      <button
                        type="button"
                        className="icon-btn"
                        title="Delete credential"
                        onClick={() => invoke("delete_credential", { id: c.id }).then(onRefreshVault)}
                      >
                        <Trash2 size={14} />
                      </button>
                    </td>
                  </tr>
                ))}
                {credentials.length === 0 && (
                  <tr>
                    <td colSpan={6} className="muted">
                      No credentials stored yet. Tip: naming a profile `lokaladmin-sw` automatically matches imported MobaXterm `[lokaladmin-sw]` sessions.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </>
      )}

      {subTab === "imports" && (
        <div className="panel-stack">
          {importErr && <div className="error-banner">{importErr}</div>}
          {importMsg && <div className="ok-banner">{importMsg}</div>}

          <div className="card">
            <div className="card-title">Import MobaXterm Sessions (`.mxtsessions`)</div>
            <div className="muted">
              Select an exported `.mxtsessions` file from Windows File Explorer to import your folders and SSH/Telnet/Serial sessions.
            </div>
            <input
              ref={mxtInputRef}
              type="file"
              accept=".mxtsessions,.ini,.txt"
              style={{ display: "none" }}
              onChange={(e) => {
                handleMxtFileSelected(e.target.files?.[0]);
                e.target.value = "";
              }}
            />
            <div>
              <button
                className="btn primary"
                type="button"
                onClick={() => mxtInputRef.current?.click()}
              >
                <Upload size={14} /> Browse &amp; Import `.mxtsessions`
              </button>
            </div>
          </div>

          <div className="card">
            <div className="card-title">Offline OUI Vendor Database</div>
            <div className="muted">
              Aktif saat ini: <strong>{info ? info.oui_entries.toLocaleString() : "—"}</strong>{" "}
              entri IEEE OUI.
              {lastOuiSync ? ` Terakhir diperbarui: ${lastOuiSync}.` : " Menggunakan database bawaan."}
            </div>
            <input
              ref={ouiInputRef}
              type="file"
              accept=".csv,.json,.tsv"
              style={{ display: "none" }}
              onChange={(e) => {
                handleOuiFileSelected(e.target.files?.[0]);
                e.target.value = "";
              }}
            />
            <div className="toolbar">
              <button
                className="btn primary"
                type="button"
                disabled={syncingOui}
                onClick={handleSyncOuiOnline}
              >
                <RefreshCw size={14} /> {syncingOui ? "Downloading IEEE OUI..." : "Update OUI Online (IEEE)"}
              </button>
              <button
                className="btn"
                type="button"
                onClick={() => ouiInputRef.current?.click()}
              >
                <Upload size={14} /> Browse &amp; Import Offline (`.csv` / `.json`)
              </button>
            </div>
            <label className="check-label">
              <input
                type="checkbox"
                checked={autoOuiSync}
                onChange={(e) => {
                  const checked = e.target.checked;
                  setAutoOuiSync(checked);
                  localStorage.setItem("netopstools-auto-oui-sync", String(checked));
                }}
              />
              Auto-check update OUI setiap 30 hari saat laptop online (otomatis skip jika offline)
            </label>
          </div>
        </div>
      )}

      {subTab === "terminal" && (
        <div className="panel-stack fill-height">
          <div className="card">
            <div className="card-header-row">
              <div className="card-title">Terminal Font &amp; Colors</div>
              <button
                type="button"
                className="chip"
                onClick={() => onTerminalPrefsChange(DEFAULT_TERMINAL_PREFS)}
              >
                Reset Defaults
              </button>
            </div>
            <div className="form-grid">
              <label className="field-label">
                <span>Font Family</span>
                <select
                  className="input"
                  value={terminalPrefs.fontFamily}
                  onChange={(e) =>
                    onTerminalPrefsChange({ ...terminalPrefs, fontFamily: e.target.value })
                  }
                >
                  <option value='"Liberation Mono", "Consolas", monospace'>Liberation Mono (Bundled)</option>
                  <option value='"Cascadia Mono", "Consolas", monospace'>Cascadia Mono</option>
                  <option value='"Consolas", monospace'>Consolas</option>
                  <option value='"Courier New", monospace'>Courier New</option>
                  <option value='"JetBrains Mono", "Consolas", monospace'>JetBrains Mono</option>
                </select>
              </label>
              <label className="field-label">
                <span>Custom Windows Font (Optional)</span>
                <input
                  className="input"
                  value={terminalPrefs.fontFamily}
                  onChange={(e) =>
                    onTerminalPrefsChange({ ...terminalPrefs, fontFamily: e.target.value })
                  }
                  placeholder='"Liberation Mono", monospace'
                />
              </label>
              <label className="field-label">
                <span>Font Size (px)</span>
                <input
                  className="input"
                  type="number"
                  min={10}
                  max={22}
                  step={0.5}
                  value={terminalPrefs.fontSize}
                  onChange={(e) =>
                    onTerminalPrefsChange({
                      ...terminalPrefs,
                      fontSize: Number(e.target.value) || 13.5,
                    })
                  }
                />
              </label>
              <label className="field-label">
                <span>Background</span>
                <input
                  className="input color-input"
                  type="color"
                  value={terminalPrefs.background}
                  onChange={(e) =>
                    onTerminalPrefsChange({ ...terminalPrefs, background: e.target.value })
                  }
                />
              </label>
              <label className="field-label">
                <span>Text Color</span>
                <input
                  className="input color-input"
                  type="color"
                  value={terminalPrefs.foreground}
                  onChange={(e) =>
                    onTerminalPrefsChange({ ...terminalPrefs, foreground: e.target.value })
                  }
                />
              </label>
              <label className="field-label">
                <span>Default Highlight Profile</span>
                <select
                  className="input"
                  value={terminalPrefs.defaultProfile}
                  onChange={(e) =>
                    onTerminalPrefsChange({
                      ...terminalPrefs,
                      defaultProfile: e.target.value as HighlightProfileId,
                    })
                  }
                >
                  <option value="network">Network Device</option>
                  <option value="server">Linux / Server</option>
                  <option value="none">None (Raw)</option>
                </select>
              </label>
            </div>
          </div>

          <div className="card fill-height">
            <div className="card-header-row">
              <div className="card-title">Keyword Highlight Rules</div>
              <div className="preset-bar">
                <button
                  type="button"
                  className={`chip ${editProfile === "network" ? "active" : ""}`}
                  onClick={() => setEditProfile("network")}
                >
                  Network Device
                </button>
                <button
                  type="button"
                  className={`chip ${editProfile === "server" ? "active" : ""}`}
                  onClick={() => setEditProfile("server")}
                >
                  Linux / Server
                </button>
              </div>
            </div>

            <div className="toolbar">
              <input
                className="input"
                value={newRulePattern}
                onChange={(e) => setNewRulePattern(e.target.value)}
                placeholder="Word or regex (e.g. CRITICAL|BGP|OSPF or VLAN)"
              />
              <select
                className="input port-input"
                value={newRuleColor}
                onChange={(e) => setNewRuleColor(e.target.value as HighlightColor)}
              >
                <option value="yellow">Yellow</option>
                <option value="red">Red</option>
                <option value="green">Green</option>
                <option value="cyan">Cyan</option>
                <option value="magenta">Magenta</option>
                <option value="blue">Blue</option>
                <option value="orange">Orange</option>
              </select>
              <button
                type="button"
                className="btn primary"
                onClick={() => {
                  if (!newRulePattern.trim()) return;
                  const nextRules = [
                    ...terminalPrefs.profiles[editProfile],
                    {
                      id: `custom-${Date.now()}`,
                      pattern: newRulePattern.trim(),
                      color: newRuleColor,
                      isRegex: true,
                      caseInsensitive: true,
                    },
                  ];
                  onTerminalPrefsChange({
                    ...terminalPrefs,
                    profiles: {
                      ...terminalPrefs.profiles,
                      [editProfile]: nextRules,
                    },
                  });
                  setNewRulePattern("");
                }}
              >
                <Plus size={14} /> Add Rule
              </button>
            </div>

            <div className="table-wrap fill-table">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Pattern / Keywords</th>
                    <th>Color</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {terminalPrefs.profiles[editProfile].map((r) => (
                    <tr key={r.id}>
                      <td className="mono">{r.pattern}</td>
                      <td>
                        <span className={`swatch swatch-${r.color}`}>{r.color.toUpperCase()}</span>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="icon-btn"
                          onClick={() => {
                            const nextRules = terminalPrefs.profiles[editProfile].filter(
                              (x) => x.id !== r.id,
                            );
                            onTerminalPrefsChange({
                              ...terminalPrefs,
                              profiles: {
                                ...terminalPrefs.profiles,
                                [editProfile]: nextRules,
                              },
                            });
                          }}
                        >
                          <Trash2 size={14} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {subTab === "appearance" && (
        <div className="panel-stack">
          <div className="card">
            <div className="card-title">Theme Preference</div>
            <div className="preset-bar">
              {(["system", "dark", "light"] as ThemeMode[]).map((m) => (
                <button
                  key={m}
                  type="button"
                  className={`chip ${theme === m ? "active" : ""}`}
                  onClick={() => onThemeChange(m)}
                >
                  {m === "system" ? "Windows Default" : m === "dark" ? "Dark" : "Light"}
                </button>
              ))}
            </div>
          </div>

          <div className="card">
            <div className="card-title">WiFi Scanner Auto-Refresh Interval</div>
            <div className="preset-bar">
              {[
                { sec: 0, label: "Manual Only (Off)" },
                { sec: 5, label: "5 Seconds" },
                { sec: 10, label: "10 Seconds" },
                { sec: 30, label: "30 Seconds (Default)" },
                { sec: 60, label: "60 Seconds" },
              ].map((opt) => (
                <button
                  key={opt.sec}
                  type="button"
                  className={`chip ${wifiRefreshSec === opt.sec ? "active" : ""}`}
                  onClick={() => onWifiRefreshChange(opt.sec)}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
