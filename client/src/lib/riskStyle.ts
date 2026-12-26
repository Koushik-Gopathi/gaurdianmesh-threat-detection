/*
 * The one place that maps a risk band (or decision) to colour.
 * Pages and components must read colour from here — never define their own mapping.
 */
import type { Decision, RiskStatus } from "../threatEngine";

export interface RiskStyle {
  /** Card border for a verdict in this band. */
  ring: string;
  /** Text colour class. */
  text: string;
  /** Raw colour for SVG strokes. */
  stroke: string;
}

const BAND_STYLES: Record<RiskStatus, RiskStyle> = {
  SAFE: { ring: "border-teal/30", text: "text-teal", stroke: "#00D4AA" },
  "LOW RISK": { ring: "border-yellow-500/30", text: "text-yellow-500", stroke: "#EAB308" },
  "MEDIUM RISK": { ring: "border-amber/30", text: "text-amber", stroke: "#F59E0B" },
  "HIGH RISK": { ring: "border-crimson/30", text: "text-crimson", stroke: "#EF4444" },
};

export const RISK_BANDS = Object.keys(BAND_STYLES) as RiskStatus[];

export function riskStyle(band: RiskStatus): RiskStyle {
  return BAND_STYLES[band];
}

const DECISION_STYLES: Record<Decision, { label: string; cls: string }> = {
  blocked: { label: "Blocked", cls: "bg-crimson/15 text-crimson border-crimson/30" },
  warning: { label: "Held for review", cls: "bg-amber/15 text-amber border-amber/30" },
  allowed: { label: "Allowed", cls: "bg-teal/15 text-teal border-teal/30" },
};

export function decisionStyle(decision: Decision) {
  return DECISION_STYLES[decision];
}

/** Raw colour for a decision (icons, glows). Borrowed from the risk bands so they cannot drift. */
export function decisionStroke(decision: Decision): string {
  const band: RiskStatus = decision === "blocked" ? "HIGH RISK" : decision === "warning" ? "MEDIUM RISK" : "SAFE";
  return BAND_STYLES[band].stroke;
}
