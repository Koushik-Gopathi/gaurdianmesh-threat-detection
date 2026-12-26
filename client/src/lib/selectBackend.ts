/* Picks the history backend from the environment — no configuration needed. */
import { createFileBackend } from "./fileBackend";
import type { HistoryBackend } from "./historyStore";
import { localStorageBackend } from "./localStorageBackend";

export const DEFAULT_HISTORY_FILE = ".guardianmesh/history.json";

export function selectBackend(): HistoryBackend {
  if (typeof window !== "undefined" && typeof localStorage !== "undefined") return localStorageBackend;
  return createFileBackend({ path: process.env.GUARDIANMESH_HISTORY_FILE || DEFAULT_HISTORY_FILE });
}
