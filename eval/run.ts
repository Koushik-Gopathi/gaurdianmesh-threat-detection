/**
 * Scores the engine on the held-out dataset and prints the report.
 *
 *   pnpm eval            report only; exits 0 whatever the metrics (exploratory)
 *   pnpm eval -- --check also exit 1 if precision or recall fall below eval/baseline.json
 *
 * Either way the run exits 1 if any evaluation sample's text appears in the
 * engine source (the leak guard): that would turn the held-out set into a tuning set.
 *
 * Test hooks: EVAL_ENGINE_SOURCE and EVAL_BASELINE_FILE override the two files read.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { analyzeThreat } from "../client/src/threatEngine";
import { EVAL_DATASET } from "./dataset";
import { checkBaseline, findLeaks, type Baseline } from "./guard";
import { buildReport, renderBreakdown, type ScoredSample } from "./report";

const root = resolve(import.meta.dirname, "..");
const engineSource = process.env.EVAL_ENGINE_SOURCE ?? resolve(root, "client/src/threatEngine.ts");
const baselineFile = process.env.EVAL_BASELINE_FILE ?? resolve(root, "eval/baseline.json");

const leaks = findLeaks(EVAL_DATASET.map((s) => s.text), readFileSync(engineSource, "utf8"));
if (leaks.length > 0) {
  console.error(`LEAK GUARD FAILED: ${leaks.length} evaluation sample(s) appear in the engine source (${engineSource}):`);
  for (const t of leaks) console.error(`  - ${t}`);
  console.error("The held-out set must not be tuned against. Remove the text from the engine.");
  process.exit(1);
}

const scored: ScoredSample[] = EVAL_DATASET.map((s) => {
  const r = analyzeThreat(s.text, { server: s.server.toLowerCase() });
  return { label: s.label, category: s.category, server: s.server, text: s.text, score: r.riskScore, verdict: r.status };
});

const report = buildReport(scored);
console.log(renderBreakdown(report));

if (process.argv.includes("--check")) {
  const baseline: Baseline = JSON.parse(readFileSync(baselineFile, "utf8"));
  const failures = checkBaseline(report.overall, baseline);
  if (failures.length > 0) {
    console.error("\nBASELINE CHECK FAILED:");
    for (const f of failures) console.error(`  - ${f}`);
    process.exit(1);
  }
  console.log("\nBaseline check passed.");
}
