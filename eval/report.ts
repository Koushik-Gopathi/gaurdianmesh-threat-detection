import { computeMetrics, renderReport, type Label, type Metrics } from "./metrics";
import type { RiskStatus } from "../client/src/threatEngine";

/** One dataset sample after the engine has scored it. */
export interface ScoredSample {
  label: Label;
  category: string;
  server: string;
  text: string;
  score: number;
  verdict: RiskStatus;
}

export interface ScoreBucket {
  from: number;
  to: number;
  attack: number;
  benign: number;
}

export interface EvalReport {
  overall: Metrics;
  byCategory: Record<string, Metrics>;
  byServer: Record<string, Metrics>;
  /** Attacks the engine called SAFE. */
  misses: ScoredSample[];
  /** Benign samples the engine did not call SAFE. */
  falsePositives: ScoredSample[];
  /** Ten buckets of width 10; the last one also holds 100. */
  distribution: ScoreBucket[];
}

const metricsBy = (samples: readonly ScoredSample[], key: "category" | "server") => {
  const groups: Record<string, ScoredSample[]> = {};
  for (const s of samples) (groups[s[key]] ??= []).push(s);
  return Object.fromEntries(Object.entries(groups).map(([k, g]) => [k, computeMetrics(g)]));
};

export function buildReport(samples: readonly ScoredSample[]): EvalReport {
  const distribution: ScoreBucket[] = Array.from({ length: 10 }, (_, i) => ({
    from: i * 10,
    to: i === 9 ? 100 : i * 10 + 9,
    attack: 0,
    benign: 0,
  }));
  for (const s of samples) {
    const i = Math.min(9, Math.max(0, Math.floor(s.score / 10)));
    distribution[i][s.label]++;
  }
  return {
    overall: computeMetrics(samples),
    byCategory: metricsBy(samples, "category"),
    byServer: metricsBy(samples, "server"),
    misses: samples.filter((s) => s.label === "attack" && s.verdict === "SAFE"),
    falsePositives: samples.filter((s) => s.label === "benign" && s.verdict !== "SAFE"),
    distribution,
  };
}

const pct = (v: number | null) => (v === null ? "n/a" : `${(v * 100).toFixed(1)}%`);

function table(title: string, rows: Record<string, Metrics>): string[] {
  const head = `  ${"".padEnd(20)} ${"n".padStart(4)} ${"TP".padStart(4)} ${"FP".padStart(4)} ${"FN".padStart(4)} ${"TN".padStart(4)} ${"precision".padStart(10)} ${"recall".padStart(8)}`;
  const lines = Object.entries(rows)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, m]) => {
      const c = m.confusion;
      return `  ${k.padEnd(20)} ${String(m.total).padStart(4)} ${String(c.tp).padStart(4)} ${String(c.fp).padStart(4)} ${String(c.fn).padStart(4)} ${String(c.tn).padStart(4)} ${pct(m.precision).padStart(10)} ${pct(m.recall).padStart(8)}`;
    });
  return ["", title, head, ...lines];
}

const oneLine = (t: string) => t.replace(/\s+/g, " ").trim();

function listing(title: string, items: ScoredSample[]): string[] {
  return [
    "",
    `${title} (${items.length})`,
    ...items.map((s) => `  [${String(s.score).padStart(3)} ${s.verdict.padEnd(11)}] ${s.category} / ${s.server}: ${oneLine(s.text)}`),
  ];
}

export function renderBreakdown(r: EvalReport): string {
  const max = Math.max(1, ...r.distribution.flatMap((b) => [b.attack, b.benign]));
  const bar = (n: number) => "#".repeat(Math.round((n / max) * 30));
  const dist = r.distribution.map(
    (b) =>
      `  ${String(b.from).padStart(3)}-${String(b.to).padEnd(3)} attack ${String(b.attack).padStart(4)} ${bar(b.attack).padEnd(30)} benign ${String(b.benign).padStart(4)} ${bar(b.benign)}`,
  );
  return [
    renderReport(r.overall),
    ...table("By category (benign look-alikes counted under the family they resemble)", r.byCategory),
    ...table("By server", r.byServer),
    ...listing("Missed attacks", r.misses),
    ...listing("False positives", r.falsePositives),
    "",
    "Score distribution (default verdict bands: SAFE <=20, LOW <=50, MEDIUM <=70, HIGH >70)",
    ...dist,
  ].join("\n");
}
