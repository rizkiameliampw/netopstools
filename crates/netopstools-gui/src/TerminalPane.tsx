import { useEffect, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import {
  applyTerminalHighlight,
  type HighlightProfileId,
  type TerminalPreferences,
} from "./terminalSettings";
import type { ConsoleEvent } from "./types";

interface TerminalPaneProps {
  sessionId: string;
  active: boolean;
  prefs: TerminalPreferences;
  highlightProfile: HighlightProfileId;
  onStatusChange?: (connected: boolean, message: string) => void;
}

export function TerminalPane({
  sessionId,
  active,
  prefs,
  highlightProfile,
  onStatusChange,
}: TerminalPaneProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const lastSizeRef = useRef<{ cols: number; rows: number }>({ cols: 0, rows: 0 });

  const statusCbRef = useRef(onStatusChange);
  statusCbRef.current = onStatusChange;

  const prefsRef = useRef(prefs);
  prefsRef.current = prefs;

  const profileRef = useRef(highlightProfile);
  profileRef.current = highlightProfile;

  function safeFitAndResize() {
    const el = containerRef.current;
    const fit = fitRef.current;
    const term = termRef.current;
    if (!el || !fit || !term) return;
    // Never resize when hidden or collapsed — prevents sending tiny cols (e.g. 9) to switches!
    if (el.clientWidth < 160 || el.clientHeight < 80) return;

    try {
      fit.fit();
      const { cols, rows } = term;
      if (cols >= 20 && rows >= 5) {
        if (lastSizeRef.current.cols !== cols || lastSizeRef.current.rows !== rows) {
          lastSizeRef.current = { cols, rows };
          invoke("console_resize", { sessionId, cols, rows }).catch(() => {});
        }
      }
    } catch {
      // ignore transient layout errors
    }
  }

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const p = prefsRef.current;
    const term = new Terminal({
      cursorBlink: true,
      fontFamily: p.fontFamily,
      fontSize: p.fontSize,
      scrollback: 10000,
      theme: {
        background: p.background,
        foreground: p.foreground,
        cursor: "#3b82f6",
        selectionBackground: "rgba(59, 130, 246, 0.35)",
      },
    });

    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(el);

    termRef.current = term;
    fitRef.current = fit;
    safeFitAndResize();

    const dataDisposable = term.onData((data) => {
      invoke("console_send_input", { sessionId, data }).catch(() => {});
    });

    // PuTTY / MobaXterm UX: selecting text auto-copies to clipboard; right-click pastes.
    const handleMouseUp = () => {
      if (term.hasSelection()) {
        const selected = term.getSelection();
        if (selected) {
          navigator.clipboard?.writeText(selected).catch(() => {});
        }
      }
    };

    const handleContextMenu = (e: MouseEvent) => {
      e.preventDefault();
      navigator.clipboard
        ?.readText()
        .then((text) => {
          if (text) {
            invoke("console_send_input", { sessionId, data: text }).catch(() => {});
          }
        })
        .catch(() => {});
    };

    el.addEventListener("mouseup", handleMouseUp);
    el.addEventListener("contextmenu", handleContextMenu);

    const resizeObserver = new ResizeObserver(() => {
      safeFitAndResize();
    });
    resizeObserver.observe(el);

    let unlisten: (() => void) | null = null;
    listen<ConsoleEvent>("console-event", (event) => {
      const payload = event.payload;
      if (payload.session_id !== sessionId) return;
      if (payload.kind === "data") {
        const prof = profileRef.current;
        const rules = prof === "none" ? [] : prefsRef.current.profiles[prof] ?? [];
        const rendered = rules.length > 0 ? applyTerminalHighlight(payload.data, rules) : payload.data;
        term.write(rendered);
      } else if (payload.kind === "status") {
        statusCbRef.current?.(payload.connected, payload.message);
        if (!payload.connected) {
          term.writeln(`\r\n\x1b[33m[${payload.message}]\x1b[0m`);
        }
      }
    }).then((fn) => {
      unlisten = fn;
    });

    return () => {
      el.removeEventListener("mouseup", handleMouseUp);
      el.removeEventListener("contextmenu", handleContextMenu);
      dataDisposable.dispose();
      resizeObserver.disconnect();
      if (unlisten) unlisten();
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
    };
  }, [sessionId]);

  // Apply live font/size/background/foreground changes without disconnecting!
  useEffect(() => {
    const term = termRef.current;
    if (!term) return;
    term.options.fontFamily = prefs.fontFamily;
    term.options.fontSize = prefs.fontSize;
    term.options.theme = {
      background: prefs.background,
      foreground: prefs.foreground,
      cursor: "#3b82f6",
      selectionBackground: "rgba(59, 130, 246, 0.35)",
    };
    safeFitAndResize();
  }, [prefs.fontFamily, prefs.fontSize, prefs.background, prefs.foreground]);

  useEffect(() => {
    if (active) {
      const id = requestAnimationFrame(() => {
        safeFitAndResize();
        termRef.current?.focus();
      });
      return () => cancelAnimationFrame(id);
    }
  }, [active]);

  return (
    <div
      ref={containerRef}
      className={`terminal-canvas ${active ? "active" : "inactive"}`}
      style={{ backgroundColor: prefs.background }}
    />
  );
}
