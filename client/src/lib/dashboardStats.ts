/*
 * The dashboard's summary arithmetic as a plain function: no React, no DOM.
 */
import type { RiskStatus } from "../threatEngine";
import type { AnalysisRecord } from "./historyStore";

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;
/** Categorical chart palette — distinct from the risk-band colours in riskStyle. */
const CATEGORY_COLORS = ["#EF4444", "#F59E0B", "#00D4AA", "#F97316", "#94A3B8", "#EAB308"];

export interface DashboardStats {
  threatsToday: number;
  blockedToday: number;
  allowedToday: number;
  servers: number;
  riskLevel: "—" | "Low" | "Medium" | "High";
  timeline: { time: string; threats: number; blocked: number }[];
  distribution: { name: string; value: number; pct: number; color: string }[];
  /** Null when every record is a screening failure: there is nothing to rate. */
  trust: number | null;
  /** Which risk band the trust figure reads as (for colouring only). */
  trustBand: RiskStatus;
  /** Interactions the engine failed to screen. Counted here and in no other figure but `servers`. */
  screeningFailures: number;
}

/** `history` is newest first. The 24h window ends at the next local hour boundary. */
export function computeDashboardStats(history: AnalysisRecord[], now: number): DashboardStats {
  const nextLocalHour = new Date(now);
  nextLocalHour.setMinutes(60, 0, 0);
  const since = nextLocalHour.getTime() - DAY_MS;
  // A screening failure's score and category are placeholders, not a verdict.
  const scored = history.filter((r) => !r.screeningError);
  const today = scored.filter((r) => Date.parse(r.timestamp) >= since);
  const flagged = today.filter((r) => r.status !== "SAFE");

  const timeline = Array.from({ length: 12 }, (_, i) => {
    const start = since + i * 2 * HOUR_MS;
    const inBucket = today.filter((r) => {
      const t = Date.parse(r.timestamp);
      return t >= start && t < start + 2 * HOUR_MS;
    });
    return {
      time: new Date(start).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
      threats: inBucket.filter((r) => r.status !== "SAFE").length,
      blocked: inBucket.filter((r) => r.decision === "blocked").length,
    };
  });

  const byCategory = new Map<string, number>();
  scored.filter((r) => r.status !== "SAFE").forEach((r) => byCategory.set(r.category, (byCategory.get(r.category) ?? 0) + 1));
  const totalFlagged = [...byCategory.values()].reduce((a, b) => a + b, 0);
  const distribution = [...byCategory.entries()]
    .sort((a, b) => b[1] - a[1])
    .map(([name, value], i) => ({ name, value, pct: Math.round((value / totalFlagged) * 100), color: CATEGORY_COLORS[i % CATEGORY_COLORS.length] }));

  const recent = scored.slice(0, 10);
  const avgRecentRisk = recent.length ? recent.reduce((a, r) => a + r.riskScore, 0) / recent.length : 0;
  const riskLevel = !recent.length ? "—" : avgRecentRisk > 60 ? "High" : avgRecentRisk > 30 ? "Medium" : "Low";
  const trust = scored.length
    ? Math.round((scored.filter((r) => r.decision === "allowed").length / scored.length) * 100)
    : history.length
      ? null
      : 100;

  return {
    threatsToday: flagged.length,
    blockedToday: today.filter((r) => r.decision === "blocked").length,
    allowedToday: today.filter((r) => r.decision === "allowed").length,
    servers: new Set(history.map((r) => r.server).filter(Boolean)).size,
    riskLevel,
    timeline,
    distribution,
    trust,
    trustBand: trust === null ? "MEDIUM RISK" : trust > 80 ? "SAFE" : trust > 50 ? "MEDIUM RISK" : "HIGH RISK",
    screeningFailures: history.length - scored.length,
  };
}
