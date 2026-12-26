/*
 * Persists analyses run in this browser so the dashboard, audit log, report and replay
 * pages show what was actually scanned instead of hard-coded demo data.
 */
import { useSyncExternalStore } from "react";
import type { ThreatAnalysis } from "../threatEngine";
import { createHistoryStore, type AnalysisRecord, type HistoryBackend } from "./historyStore";

export type { AnalysisRecord };

const STORAGE_KEY = "guardianmesh.analyses.v1";

const localStorageBackend: HistoryBackend = {
  load() {
    try {
      return JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "[]");
    } catch {
      return [];
    }
  },
  persist(records) {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(records));
  },
};

const store = createHistoryStore(localStorageBackend);

if (typeof window !== "undefined") {
  window.addEventListener("storage", (e) => {
    if (e.key === STORAGE_KEY) store.refresh();
  });
}

export function saveAnalysis(analysis: ThreatAnalysis, input: string): AnalysisRecord {
  return store.save(analysis, input);
}

export function getAnalysis(id: string | null | undefined): AnalysisRecord | undefined {
  return store.get(id);
}

export function clearHistory() {
  store.clear();
}

/** Newest first. */
export function useAnalysisHistory(): AnalysisRecord[] {
  return useSyncExternalStore(store.subscribe, store.list, () => []);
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
