/**
 * Scores the engine on the held-out dataset and prints the report.
 * Usage: pnpm eval   (always exits 0; it is a report, not a gate)
 */
import { analyzeThreat } from "../client/src/threatEngine";
import { EVAL_DATASET } from "./dataset";
import { buildReport, renderBreakdown, type ScoredSample } from "./report";

const scored: ScoredSample[] = EVAL_DATASET.map((s) => {
  const r = analyzeThreat(s.text, { server: s.server.toLowerCase() });
  return { label: s.label, category: s.category, server: s.server, text: s.text, score: r.riskScore, verdict: r.status };
});

console.log(renderBreakdown(buildReport(scored)));
