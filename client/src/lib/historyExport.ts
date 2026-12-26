/*
 * Scan-history export. prepareExport is pure (no DOM) so it runs under Node; the
 * browser-only download trigger is a thin shim at the bottom.
 */
import type { AnalysisRecord } from "./historyStore";

export type ExportResult =
  | { ok: true; json: string; filename: string; count: number; message: string }
  | { ok: false; message: string };

const plural = (n: number) => `scan${n === 1 ? "" : "s"}`;

export function exportFilename(now: Date): string {
  return `guardianmesh-scans-${now.toISOString().slice(0, 10)}.json`;
}

/** Plain JSON: one array of records, as held in memory. */
export function prepareExport(records: readonly AnalysisRecord[], now: Date = new Date()): ExportResult {
  if (records.length === 0) {
    return { ok: false, message: "Nothing to export yet — run a scan first." };
  }
  return {
    ok: true,
    json: JSON.stringify(records, null, 2),
    filename: exportFilename(now),
    count: records.length,
    message: `Exported ${records.length} ${plural(records.length)}.`,
  };
}

/* Browser-only shim (not unit-tested): hands the file to the user. */
export function downloadFile(filename: string, json: string): void {
  const blob = new Blob([json], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
