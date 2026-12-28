/*
 * Plain scan-history store: no React, no DOM. Persistence goes through a swappable
 * HistoryBackend so the same store runs in the browser, in Node, or in tests.
 */
import type { ThreatAnalysis } from "../threatEngine";

export interface AnalysisRecord extends ThreatAnalysis {
  id: string;
  /** The analysed content (truncated for storage). */
  input: string;
  /** Set for records written by the proxy. */
  direction?: "request" | "response";
  /** Name of the configured upstream the interaction travelled to/from. */
  upstream?: string;
  /** What the proxy actually did, distinct from `decision`, which is the engine's verdict. */
  enforced?: "allowed" | "blocked";
  /** True when the engine failed and `signals`/score are placeholders, not a real analysis. */
  screeningError?: boolean;
}

/** Optional provenance for a record. `id` overrides the generated one. */
export type RecordMeta = Partial<Pick<AnalysisRecord, "id" | "direction" | "upstream" | "enforced" | "screeningError">>;

/** Where records are kept. Records are newest first. */
export interface HistoryBackend {
  load(): AnalysisRecord[];
  persist(records: AnalysisRecord[]): void;
  /**
   * Optional atomic read-modify-write against the freshest stored state, for backends
   * shared between processes. Returns the records that were written.
   */
  update?(fn: (current: AnalysisRecord[]) => AnalysisRecord[]): AnalysisRecord[];
}

export interface HistoryStore {
  /** Throws if a shared backend (one with `update`) cannot be written: nothing is saved. */
  save(analysis: ThreatAnalysis, input: string, meta?: RecordMeta): AnalysisRecord;
  get(id: string | null | undefined): AnalysisRecord | undefined;
  /** Newest first. Same array reference until the history changes. */
  list(): AnalysisRecord[];
  clear(): void;
  /** Replace the whole history (newest first), applying the record cap. Used by import. */
  replaceAll(records: AnalysisRecord[]): void;
  subscribe(listener: () => void): () => void;
  /** Drop the cached copy and tell subscribers (use when the backend changed externally). */
  refresh(): void;
}

export const MAX_RECORDS = 500;
export const MAX_INPUT_CHARS = 4000;

export function createMemoryBackend(initial: AnalysisRecord[] = []): HistoryBackend {
  let records = initial;
  return { load: () => records, persist: (r) => void (records = r) };
}

export function createHistoryStore(
  backend: HistoryBackend,
  options: { maxRecords?: number } = {},
): HistoryStore {
  const max = options.maxRecords ?? MAX_RECORDS;
  const listeners = new Set<() => void>();
  let cache: AnalysisRecord[] | null = null;

  const notify = () => listeners.forEach((l) => l());

  function list(): AnalysisRecord[] {
    if (!cache) {
      let loaded: unknown;
      try {
        loaded = backend.load();
      } catch {
        loaded = [];
      }
      cache = Array.isArray(loaded) ? loaded.filter((r) => r && Array.isArray(r.signals)) : [];
    }
    return cache;
  }

  function write(records: AnalysisRecord[]) {
    cache = records;
    try {
      backend.persist(records);
    } catch {
      /* storage full or unavailable — keep in-memory copy */
    }
    notify();
  }

  return {
    save(analysis, input, meta = {}) {
      const record: AnalysisRecord = {
        ...analysis,
        id: `THR-${analysis.timestamp.slice(0, 10).replace(/-/g, "")}-${Math.random().toString(36).slice(2, 7).toUpperCase()}`,
        input: input.length > MAX_INPUT_CHARS ? input.slice(0, MAX_INPUT_CHARS) + "…" : input,
        ...meta,
      };
      const add = (current: AnalysisRecord[]) => [record, ...current].slice(0, max);
      if (backend.update) {
        // No fallback: persisting our cached list would overwrite other processes' records.
        cache = backend.update(add);
        notify();
      } else write(add(list()));
      return record;
    },
    get: (id) => (id ? list().find((r) => r.id === id) : undefined),
    list,
    clear: () => write([]),
    replaceAll: (records) => write(records.slice(0, max)),
    subscribe(listener) {
      listeners.add(listener);
      return () => void listeners.delete(listener);
    },
    refresh() {
      cache = null;
      notify();
    },
  };
}
