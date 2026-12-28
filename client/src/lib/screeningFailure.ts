/*
 * How a record whose screening failed must be presented: no React, no DOM.
 * Such a record's score, category and status are placeholders, so every page asks here first.
 */
import type { RiskStatus } from "../threatEngine";
import type { AnalysisRecord } from "./historyStore";
import { serverLabel } from "./mcpServers";

export interface ScreeningFailure {
  headline: string;
  /** Short form for pills, rows and exports: says what the proxy did anyway. */
  label: string;
  detail: string;
  /** Risk band to borrow colour from (via riskStyle). Not a measurement of the content. */
  band: RiskStatus;
}

const OUTCOMES: Record<"allowed" | "blocked" | "unknown", Omit<ScreeningFailure, "headline">> = {
  allowed: {
    label: "Forwarded unscreened",
    detail: "The proxy allowed it through without screening; review it manually.",
    band: "MEDIUM RISK",
  },
  blocked: { label: "Blocked unscreened", detail: "The proxy blocked it without screening.", band: "HIGH RISK" },
  unknown: { label: "Unscreened", detail: "What the proxy did with it was not recorded.", band: "MEDIUM RISK" },
};

/** Null when the record holds a real verdict. */
export function screeningFailure(record: AnalysisRecord): ScreeningFailure | null {
  if (!record.screeningError) return null;
  const outcome = OUTCOMES[record.enforced ?? "unknown"];
  return {
    headline: "Screening did not run",
    ...outcome,
    detail: `The engine failed, so there is no verdict. ${outcome.detail}`,
  };
}

export interface AuditFilters {
  search: string;
  /** "all", a risk band, or "unscreened". */
  risk: string;
  decision: string;
}

export function matchesAuditFilters(record: AnalysisRecord, { search, risk, decision }: AuditFilters): boolean {
  const failure = screeningFailure(record);
  const q = search.toLowerCase();
  const matchesSearch =
    !q ||
    [record.id, serverLabel(record.server), record.input, failure?.headline, failure?.label, ...record.signals.map((s) => s.name)].some(
      (text) => text?.toLowerCase().includes(q),
    );
  const matchesRisk = risk === "all" || (failure ? risk === "unscreened" : record.status === risk);
  return matchesSearch && matchesRisk && (decision === "all" || record.decision === decision);
}
