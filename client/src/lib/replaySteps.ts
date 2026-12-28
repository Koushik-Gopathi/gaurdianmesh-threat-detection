/*
 * Builds the step-by-step reconstruction shown on the Attack Replay page from a stored
 * analysis. Plain data in, plain data out: colours come from riskStyle, icons are named
 * here and resolved by the page.
 */
import type { AnalysisRecord } from "./historyStore";
import { decisionStroke, riskStyle } from "./riskStyle";

export type StepStatus = "completed" | "alert" | "blocked";
export type StepIcon = "input" | "decode" | "detect" | "more" | "risk" | "blocked" | "warning" | "allowed";

export interface ReplayStep {
  id: string;
  label: string;
  sub: string;
  icon: StepIcon;
  /** Raw colour for the icon and glow. */
  stroke: string;
  description: string;
  status: StepStatus;
}

const SAFE = riskStyle("SAFE").stroke;
const WARN = riskStyle("MEDIUM RISK").stroke;
const DANGER = riskStyle("HIGH RISK").stroke;

export function buildReplaySteps(r: AnalysisRecord, serverName: string): ReplayStep[] {
  if (r.screeningError) return [];
  const decoded = r.signals.some((s) => s.layer === "decoded");
  const steps: ReplayStep[] = [
    {
      id: "input",
      label: "Interaction Received",
      sub: `${serverName} · ${r.input.length} characters`,
      icon: "input",
      stroke: SAFE,
      description: r.input.length > 220 ? r.input.slice(0, 220) + "…" : r.input,
      status: "completed",
    },
    {
      id: "normalize",
      label: "Normalisation & Decoding",
      sub: decoded ? "Encoded payload unwrapped and re-scanned" : "Unicode folded, invisible characters stripped",
      icon: "decode",
      stroke: decoded ? WARN : SAFE,
      description:
        "Text is NFKC-normalised, zero-width and tag characters are removed, leetspeak and spaced-out words are rejoined, and base64 / URL / hex / entity layers are decoded so every detector also sees the hidden content.",
      status: decoded ? "alert" : "completed",
    },
  ];

  if (r.signals.length === 0) {
    steps.push({
      id: "detect-none",
      label: "Threat Detection",
      sub: "No detector produced an indicator",
      icon: "detect",
      stroke: SAFE,
      description:
        "Prompt-injection, exfiltration, command, SQL, XSS, traversal, secret, phishing, URL and supply-chain detectors all ran without a match.",
      status: "completed",
    });
  } else {
    r.signals.slice(0, 4).forEach((s, i) => {
      steps.push({
        id: `signal-${i}`,
        label: s.name,
        sub: `${s.category} · severity ${Math.round(s.severity * 100)}%${s.layer === "decoded" ? " · in decoded payload" : ""}`,
        icon: "detect",
        stroke: s.severity >= 0.5 ? DANGER : WARN,
        description: `Matched evidence: ${s.evidence}`,
        status: "alert",
      });
    });
    if (r.signals.length > 4) {
      steps.push({
        id: "signal-more",
        label: `+${r.signals.length - 4} more indicators`,
        sub: r.signals.slice(4).map((s) => s.name).join(", "),
        icon: "more",
        stroke: WARN,
        description: "Lower-severity indicators that also contributed to the score.",
        status: "alert",
      });
    }
  }

  steps.push({
    id: "risk",
    label: "Risk Engine",
    sub: `Risk ${r.riskScore}/100 · ${r.status} · confidence ${r.confidence}%`,
    icon: "risk",
    stroke: riskStyle(r.status).stroke,
    description: `Indicator severities${r.server ? `, adjusted for the ${r.server} context,` : ""} are combined with a noisy-OR: risk = 1 − Π(1 − severity). Independent evidence adds up but never exceeds 100.`,
    status: r.status === "SAFE" ? "completed" : "alert",
  });

  steps.push({
    id: "decision",
    label: r.decision === "blocked" ? "BLOCKED" : r.decision === "warning" ? "HELD FOR REVIEW" : "ALLOWED",
    sub: r.recommendation.split(". ")[0],
    icon: r.decision,
    stroke: decisionStroke(r.decision),
    description: r.recommendation,
    status: r.decision === "blocked" ? "blocked" : r.decision === "warning" ? "alert" : "completed",
  });
  return steps;
}
