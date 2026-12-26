import type { HistoryBackend } from "./historyStore";

export const STORAGE_KEY = "guardianmesh.analyses.v1";

export const localStorageBackend: HistoryBackend = {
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
