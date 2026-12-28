/*
 * Scan-history import. prepareImport is pure (no DOM, no writes): it validates the whole
 * file and computes the merged history, so the caller writes only on success and a bad
 * file can never touch existing history. The browser file reader is a shim at the bottom.
 */
import { MAX_RECORDS, type AnalysisRecord } from "./historyStore";

export type ImportResult =
  | {
      ok: true;
      /** The merged history, newest first, capped. Hand to store.replaceAll. */
      records: AnalysisRecord[];
      added: number;
      skipped: number;
      /** Records pushed out by the cap (oldest), existing or imported. */
      dropped: number;
      message: string;
    }
  | { ok: false; message: string };

/** Puts back the placeholder verdict that export nulled, as the proxy recorded it. */
function restorePlaceholder(r: AnalysisRecord): AnalysisRecord {
  if (!r.screeningError || r.riskScore !== null) return r;
  const status = r.enforced === "blocked" ? "HIGH RISK" : "SAFE";
  return { ...r, riskScore: 0, confidence: 0, category: "No Threat", status };
}

const plural = (n: number) => `scan${n === 1 ? "" : "s"}`;
const reject = (why: string): ImportResult => ({
  ok: false,
  message: `Import failed: ${why} Your existing history was not changed.`,
});

function isRecord(v: unknown): v is AnalysisRecord {
  if (!v || typeof v !== "object") return false;
  const r = v as Record<string, unknown>;
  return (
    typeof r.id === "string" &&
    r.id.length > 0 &&
    typeof r.input === "string" &&
    typeof r.timestamp === "string" &&
    !Number.isNaN(Date.parse(r.timestamp)) &&
    // Exports write a failed screening's placeholder score as null.
    (typeof r.riskScore === "number" || (r.screeningError === true && r.riskScore === null)) &&
    Array.isArray(r.signals)
  );
}

export function prepareImport(
  text: string,
  existing: readonly AnalysisRecord[],
  maxRecords: number = MAX_RECORDS,
): ImportResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return reject("the file is not valid JSON.");
  }
  if (!Array.isArray(parsed)) return reject("expected a JSON array of scan records.");
  if (parsed.length === 0) return reject("the file contains no scan records.");
  const badAt = parsed.findIndex((r) => !isRecord(r));
  if (badAt !== -1) return reject(`entry ${badAt + 1} is not a valid scan record.`);

  const seen = new Set(existing.map((r) => r.id));
  const fresh: AnalysisRecord[] = [];
  let skipped = 0;
  for (const r of (parsed as AnalysisRecord[]).map(restorePlaceholder)) {
    if (seen.has(r.id)) skipped++;
    else {
      seen.add(r.id);
      fresh.push(r);
    }
  }

  // Stable sort: ties keep their original order (existing first).
  const merged = [...existing, ...fresh].sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
  const records = merged.slice(0, maxRecords);
  const dropped = merged.length - records.length;
  const freshIds = new Set(fresh.map((r) => r.id));
  const added = records.filter((r) => freshIds.has(r.id)).length; // actually kept
  const message =
    `Added ${added} ${plural(added)}, skipped ${skipped} already present.` +
    (dropped > 0 ? ` ${dropped} oldest ${plural(dropped)} dropped to stay within the ${maxRecords}-scan limit.` : "");
  return { ok: true, records, added, skipped, dropped, message };
}

/* Browser-only shim (not unit-tested): reads the chosen file's text. */
export function readFileText(file: File): Promise<string> {
  return file.text();
}
