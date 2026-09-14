/*
 * Persists analyses run in this browser so the dashboard, audit log, report and replay
 * pages show what was actually scanned instead of hard-coded demo data.
 */
import { useSyncExternalStore } from "react";
import type { ThreatAnalysis } from "../threatEngine";

export interface AnalysisRecord extends ThreatAnalysis {
  id: string;
  /** The analysed content (truncated for storage). */
  input: string;
}

const STORAGE_KEY = "guardianmesh.analyses.v1";
const MAX_RECORDS = 500;
const MAX_INPUT_CHARS = 4000;

const listeners = new Set<() => void>();
let cache: AnalysisRecord[] | null = null;

function read(): AnalysisRecord[] {
  if (cache) return cache;
  try {
    const parsed = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "[]");
    cache = Array.isArray(parsed) ? parsed.filter((r) => r && Array.isArray(r.signals)) : [];
  } catch {
    cache = [];
  }
  return cache;
}

function write(records: AnalysisRecord[]) {
  cache = records;
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(records));
  } catch {
    /* storage full or unavailable — keep in-memory copy */
  }
  listeners.forEach((l) => l());
}

if (typeof window !== "undefined") {
  window.addEventListener("storage", (e) => {
    if (e.key === STORAGE_KEY) {
      cache = null;
      listeners.forEach((l) => l());
    }
  });
}

export function saveAnalysis(analysis: ThreatAnalysis, input: string): AnalysisRecord {
  const record: AnalysisRecord = {
    ...analysis,
    id: `THR-${analysis.timestamp.slice(0, 10).replace(/-/g, "")}-${Math.random().toString(36).slice(2, 7).toUpperCase()}`,
    input: input.length > MAX_INPUT_CHARS ? input.slice(0, MAX_INPUT_CHARS) + "…" : input,
  };
  write([record, ...read()].slice(0, MAX_RECORDS));
  return record;
}

export function getAnalysis(id: string | null | undefined): AnalysisRecord | undefined {
  return id ? read().find((r) => r.id === id) : undefined;
}

export function clearHistory() {
  write([]);
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** Newest first. */
export function useAnalysisHistory(): AnalysisRecord[] {
  return useSyncExternalStore(subscribe, read, () => []);
}

export const SERVER_LABELS: Record<string, string> = {
  github: "GitHub",
  gmail: "Gmail",
  database: "Database",
  filesystem: "Filesystem",
  slack: "Slack",
};

export function serverLabel(server: string | undefined) {
  return server ? `${SERVER_LABELS[server] ?? server} MCP` : "Unspecified";
}
