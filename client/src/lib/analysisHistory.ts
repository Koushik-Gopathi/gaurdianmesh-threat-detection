/*
 * Persists analyses run in this browser so the dashboard, audit log, report and replay
 * pages show what was actually scanned instead of hard-coded demo data.
 */
import { useSyncExternalStore } from "react";
import type { ThreatAnalysis } from "../threatEngine";
import { createHistoryStore, type AnalysisRecord } from "./historyStore";
import { STORAGE_KEY } from "./localStorageBackend";
import { prepareImport, type ImportResult } from "./historyImport";
import { selectBackend } from "./selectBackend";

export type { AnalysisRecord };

const store = createHistoryStore(selectBackend());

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

/** Validate then merge an exported file into history. Writes only if the file is valid. */
export function importHistory(text: string): ImportResult {
  const result = prepareImport(text, store.list());
  if (result.ok) store.replaceAll(result.records);
  return result;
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
