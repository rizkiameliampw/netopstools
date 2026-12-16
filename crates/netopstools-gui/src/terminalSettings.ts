export type HighlightColor =
  | "yellow"
  | "red"
  | "green"
  | "cyan"
  | "magenta"
  | "blue"
  | "orange";

export interface HighlightRule {
  id: string;
  pattern: string;
  color: HighlightColor;
  isRegex?: boolean;
  caseInsensitive?: boolean;
}

export type HighlightProfileId = "network" | "server" | "none";

export interface TerminalPreferences {
  fontFamily: string;
  fontSize: number;
  background: string;
  foreground: string;
  defaultProfile: HighlightProfileId;
  profiles: Record<Exclude<HighlightProfileId, "none">, HighlightRule[]>;
}

const STORAGE_KEY = "netopstools-terminal-prefs-v1";

export const ANSI_COLORS: Record<HighlightColor, string> = {
  yellow: "\x1b[1;33m",
  red: "\x1b[1;31m",
  green: "\x1b[1;32m",
  cyan: "\x1b[1;36m",
  magenta: "\x1b[1;35m",
  blue: "\x1b[1;34m",
  orange: "\x1b[38;5;208m",
};

export const DEFAULT_TERMINAL_PREFS: TerminalPreferences = {
  fontFamily: '"Cascadia Mono", "Consolas", monospace',
  fontSize: 13.5,
  background: "#0b0e12",
  foreground: "#e6edf3",
  defaultProfile: "network",
  profiles: {
    network: [
      { id: "net-warn", pattern: "WARNING|DISCONNECT|WARN", color: "yellow", isRegex: true, caseInsensitive: true },
      { id: "net-down", pattern: "down|err-disabled|failure|failed|denied|error|shutdown", color: "red", isRegex: true, caseInsensitive: true },
      { id: "net-up", pattern: "up|connected|established|active|ok", color: "green", isRegex: true, caseInsensitive: true },
      { id: "net-ip", pattern: "\\d{1,3}(?:\\.\\d{1,3}){3}", color: "magenta", isRegex: true, caseInsensitive: false },
      { id: "net-hdr", pattern: "Description|Last login|VLAN", color: "cyan", isRegex: true, caseInsensitive: false },
    ],
    server: [
      { id: "srv-warn", pattern: "WARNING|WARN", color: "yellow", isRegex: true, caseInsensitive: true },
      { id: "srv-err", pattern: "ERROR|FATAL|CRITICAL|FAILED|denied", color: "red", isRegex: true, caseInsensitive: true },
      { id: "srv-ok", pattern: "OK|ACTIVE|RUNNING|SUCCESS", color: "green", isRegex: true, caseInsensitive: false },
      { id: "srv-ip", pattern: "\\d{1,3}(?:\\.\\d{1,3}){3}", color: "cyan", isRegex: true, caseInsensitive: false },
    ],
  },
};

export function loadTerminalPrefs(): TerminalPreferences {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULT_TERMINAL_PREFS;
    const parsed = JSON.parse(raw) as Partial<TerminalPreferences>;
    return {
      ...DEFAULT_TERMINAL_PREFS,
      ...parsed,
      profiles: {
        network: parsed.profiles?.network ?? DEFAULT_TERMINAL_PREFS.profiles.network,
        server: parsed.profiles?.server ?? DEFAULT_TERMINAL_PREFS.profiles.server,
      },
    };
  } catch {
    return DEFAULT_TERMINAL_PREFS;
  }
}

export function saveTerminalPrefs(prefs: TerminalPreferences): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(prefs));
}

// Matches ANSI CSI/OSC escape sequences so we never corrupt existing terminal colors or cursor moves.
const ANSI_SPLIT_RE = /(\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\))/g;

function escapeRegex(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Applies keyword/regex color highlighting ONLY to plain-text chunks outside
 * existing ANSI escape sequences.
 */
export function applyTerminalHighlight(text: string, rules: HighlightRule[]): string {
  if (!rules.length || !text) return text;

  const compiled: Array<{ re: RegExp; ansi: string }> = [];
  for (const rule of rules) {
    const pat = rule.pattern.trim();
    if (!pat) continue;
    try {
      const body = rule.isRegex ? pat : escapeRegex(pat);
      const flags = rule.caseInsensitive ? "gi" : "g";
      compiled.push({
        re: new RegExp(`(?<![A-Za-z0-9_-])(?:${body})(?![A-Za-z0-9_-])`, flags),
        ansi: ANSI_COLORS[rule.color] ?? ANSI_COLORS.yellow,
      });
    } catch {
      // Skip invalid user regex without breaking terminal output
    }
  }
  if (!compiled.length) return text;

  const segments = text.split(ANSI_SPLIT_RE);
  for (let i = 0; i < segments.length; i += 2) {
    let chunk = segments[i];
    if (!chunk) continue;
    for (const { re, ansi } of compiled) {
      // Re-split inside chunk so earlier highlight ANSI codes aren't matched by later rules
      const sub = chunk.split(ANSI_SPLIT_RE);
      for (let j = 0; j < sub.length; j += 2) {
        if (sub[j]) {
          sub[j] = sub[j].replace(re, (m) => `${ansi}${m}\x1b[0m`);
        }
      }
      chunk = sub.join("");
    }
    segments[i] = chunk;
  }

  return segments.join("");
}
