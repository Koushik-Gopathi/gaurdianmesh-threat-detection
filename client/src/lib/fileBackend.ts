/*
 * Node file-backed HistoryBackend: one JSON array of records on disk. Safe for several
 * processes at once: read-modify-write happens under a lock file, writes are atomic.
 * Uses process.getBuiltinModule so browser bundles never see a node: import.
 */
import type { AnalysisRecord, HistoryBackend } from "./historyStore";

export interface FileBackendOptions {
  path: string;
  /** Called with a clear message when the file exists but is not a valid history. */
  onCorrupt?: (message: string) => void;
}

const LOCK_TIMEOUT_MS = 10_000;
const STALE_LOCK_MS = 15_000;

type Fs = typeof import("node:fs");
type Path = typeof import("node:path");

function sleep(ms: number) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

export function createFileBackend(options: FileBackendOptions): HistoryBackend {
  const getBuiltin = (process as unknown as { getBuiltinModule(id: string): unknown }).getBuiltinModule;
  const fs = getBuiltin("node:fs") as Fs;
  const nodePath = getBuiltin("node:path") as Path;
  const file = options.path;
  const lockFile = `${file}.lock`;
  const report = options.onCorrupt ?? ((m: string) => console.error(m));

  function read(): { records: AnalysisRecord[]; corrupt: boolean } {
    let text: string;
    try {
      text = fs.readFileSync(file, "utf8");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return { records: [], corrupt: false };
      throw e;
    }
    if (text.trim() === "") return { records: [], corrupt: false };
    try {
      const parsed = JSON.parse(text);
      if (!Array.isArray(parsed)) throw new Error("not an array of records");
      return { records: parsed.filter((r) => r && Array.isArray(r.signals)), corrupt: false };
    } catch (e) {
      report(
        `GuardianMesh history file ${file} is corrupt (${(e as Error).message}); ` +
          `treating it as empty. The original is kept at ${file}.corrupt once history is next saved.`,
      );
      return { records: [], corrupt: true };
    }
  }

  function write(records: AnalysisRecord[], corrupt: boolean) {
    fs.mkdirSync(nodePath.dirname(file), { recursive: true });
    if (corrupt) fs.copyFileSync(file, `${file}.corrupt`);
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(records));
    for (let attempt = 0; ; attempt++) {
      try {
        fs.renameSync(tmp, file);
        return;
      } catch (e) {
        if (attempt >= 20) throw e;
        sleep(10); // Windows can briefly refuse a rename over a file another process is reading
      }
    }
  }

  function withLock<T>(fn: () => T): T {
    fs.mkdirSync(nodePath.dirname(file), { recursive: true });
    const start = Date.now();
    for (;;) {
      try {
        fs.closeSync(fs.openSync(lockFile, "wx"));
        break;
      } catch (e) {
        // On Windows, opening a lock file another process is deleting reports EPERM/EBUSY/EACCES
        // rather than EEXIST. That is contention, not failure: retry until the lock timeout.
        const code = (e as NodeJS.ErrnoException).code;
        if (code !== "EEXIST" && code !== "EPERM" && code !== "EBUSY" && code !== "EACCES") throw e;
        try {
          if (Date.now() - fs.statSync(lockFile).mtimeMs > STALE_LOCK_MS) fs.rmSync(lockFile, { force: true });
        } catch {
          /* lock vanished — retry */
        }
        if (Date.now() - start > LOCK_TIMEOUT_MS) throw new Error(`Timed out waiting for lock ${lockFile}`);
        sleep(5);
      }
    }
    try {
      return fn();
    } finally {
      fs.rmSync(lockFile, { force: true });
    }
  }

  return {
    load: () => {
      for (let attempt = 0; ; attempt++) {
        try {
          return read().records;
        } catch (e) {
          if (attempt >= 20) throw e;
          sleep(10);
        }
      }
    },
    persist: (records) => withLock(() => write(records, read().corrupt)),
    update: (fn) =>
      withLock(() => {
        const { records, corrupt } = read();
        const next = fn(records);
        write(next, corrupt);
        return next;
      }),
  };
}
