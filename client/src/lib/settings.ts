/*
 * Settings that actually change how scanning behaves. Persisted per browser,
 * read by the Analyze page and anything else that calls the engine.
 *
 * Anything that cannot take effect — accounts, API keys, live server
 * connections, notifications — deliberately has no setting here.
 */
import { useSyncExternalStore } from "react";
import { DEFAULT_THRESHOLDS, type McpServer, type RiskThresholds, type ThreatCategory } from "../threatEngine";

export interface Settings {
  thresholds: RiskThresholds;
  /** Categories whose signals are ignored entirely. */
  disabledCategories: ThreatCategory[];
  /** Which MCP server the Analyze page starts on. */
  defaultServer: McpServer | "";
}

export const DEFAULT_SETTINGS: Settings = {
  thresholds: { ...DEFAULT_THRESHOLDS },
  disabledCategories: [],
  defaultServer: "",
};

/** Every category an operator can mute. "No Threat" is not a detectable category. */
export const MUTABLE_CATEGORIES: ThreatCategory[] = [
  "Prompt Injection",
  "Indirect Prompt Injection",
  "Command Injection",
  "Credential Theft",
  "Data Exfiltration",
  "SQL Injection",
  "Cross Site Scripting",
  "Path Traversal",
  "Policy Violation",
  "Malicious Prompt",
  "Social Engineering",
  "Sensitive Data Exposure",
  "Supply Chain Attack",
  "Suspicious Repository",
];

const STORAGE_KEY = "guardianmesh.settings.v1";

const listeners = new Set<() => void>();
let cache: Settings | null = null;

function clamp(n: unknown, fallback: number): number {
  return typeof n === "number" && Number.isFinite(n) ? Math.max(0, Math.min(100, Math.round(n))) : fallback;
}

/**
 * Thresholds must ascend, or a band becomes unreachable and scores land in a
 * band the operator did not intend. Push later boundaries up rather than
 * rejecting the edit, so dragging one slider past another still behaves.
 */
export function normalizeThresholds(t: Partial<RiskThresholds> | undefined): RiskThresholds {
  const safe = clamp(t?.safe, DEFAULT_THRESHOLDS.safe);
  const low = Math.max(safe, clamp(t?.low, DEFAULT_THRESHOLDS.low));
  const medium = Math.max(low, clamp(t?.medium, DEFAULT_THRESHOLDS.medium));
  return { safe, low, medium };
}

function coerce(raw: unknown): Settings {
  const o = (raw ?? {}) as Partial<Settings>;
  const allowed = new Set<string>(MUTABLE_CATEGORIES);
  return {
    thresholds: normalizeThresholds(o.thresholds),
    disabledCategories: Array.isArray(o.disabledCategories)
      ? (o.disabledCategories.filter((c) => allowed.has(c as string)) as ThreatCategory[])
      : [],
    defaultServer: typeof o.defaultServer === "string" ? (o.defaultServer as Settings["defaultServer"]) : "",
  };
}

export function getSettings(): Settings {
  if (cache) return cache;
  try {
    cache = coerce(JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "{}"));
  } catch {
    cache = { ...DEFAULT_SETTINGS };
  }
  return cache;
}

function write(next: Settings) {
  cache = next;
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    /* storage unavailable — keep the in-memory copy */
  }
  listeners.forEach((l) => l());
}

export function updateSettings(patch: Partial<Settings>) {
  write(coerce({ ...getSettings(), ...patch }));
}

export function resetSettings() {
  write({ ...DEFAULT_SETTINGS, thresholds: { ...DEFAULT_THRESHOLDS } });
}

/** True when nothing has been changed from the shipped defaults. */
export function isDefault(s: Settings): boolean {
  return (
    s.thresholds.safe === DEFAULT_THRESHOLDS.safe &&
    s.thresholds.low === DEFAULT_THRESHOLDS.low &&
    s.thresholds.medium === DEFAULT_THRESHOLDS.medium &&
    s.disabledCategories.length === 0 &&
    s.defaultServer === ""
  );
}

if (typeof window !== "undefined") {
  window.addEventListener("storage", (e) => {
    if (e.key === STORAGE_KEY) {
      cache = null;
      listeners.forEach((l) => l());
    }
  });
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function useSettings(): Settings {
  return useSyncExternalStore(subscribe, getSettings, () => DEFAULT_SETTINGS);
}
