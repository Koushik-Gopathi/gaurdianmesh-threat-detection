/*
 * Scan-history export. prepareExport is pure (no DOM) so it runs under Node; the
 * browser-only download trigger is a thin shim at the bottom.
 */
import type { AnalysisRecord } from "./historyStore";
import { screeningFailure } from "./screeningFailure";

export type ExportResult =
  | { ok: true; json: string; filename: string; count: number; message: string }
  | { ok: false; message: string };

const plural = (n: number) => `scan${n === 1 ? "" : "s"}`;

export function exportFilename(now: Date): string {
  return `guardianmesh-scans-${now.toISOString().slice(0, 10)}.json`;
}

/**
 * JSON array of records, as held in memory, except that a failed screening's placeholder
 * verdict is written as null so no reader can take it for a measurement.
 */
export function auditJson(records: readonly AnalysisRecord[]): string {
  const out = records.map((r) =>
    r.screeningError ? { ...r, riskScore: null, confidence: null, status: null, category: null } : r,
  );
  return JSON.stringify(out, null, 2);
}

const csvCell = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""').replace(/\r?\n/g, " ")}"`;

export function auditCsv(records: readonly AnalysisRecord[]): string {
  const header = ["id", "timestamp", "decision", "status", "risk_score", "confidence", "category", "server", "indicators", "content", "enforced", "screening_error"];
  const rows = records.map((r) => {
    const verdict = screeningFailure(r)
      ? ["NOT SCREENED", "", "", "Screening failed"]
      : [r.status, r.riskScore, r.confidence, r.category];
    return [r.id, r.timestamp, r.decision, ...verdict, r.server ?? "", r.signals.map((s) => s.name).join("; "), r.input, r.enforced, !!r.screeningError]
      .map(csvCell)
      .join(",");
  });
  return [header.join(","), ...rows].join("\n");
}

/** One array of records; see auditJson. */
export function prepareExport(records: readonly AnalysisRecord[], now: Date = new Date()): ExportResult {
  if (records.length === 0) {
    return { ok: false, message: "Nothing to export yet — run a scan first." };
  }
  return {
    ok: true,
    json: auditJson(records),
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
