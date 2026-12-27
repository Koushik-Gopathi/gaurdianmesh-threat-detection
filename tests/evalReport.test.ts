import { describe, expect, it } from "vitest";
import { buildReport, renderBreakdown, type ScoredSample } from "../eval/report";

const s = (
  label: "attack" | "benign",
  category: string,
  server: string,
  score: number,
  verdict: ScoredSample["verdict"],
  text = `${label}-${category}-${server}-${score}`,
): ScoredSample => ({ label, category, server, score, verdict, text });

const samples: ScoredSample[] = [
  s("attack", "xss", "Gmail", 90, "HIGH RISK"),
  s("attack", "xss", "Slack", 5, "SAFE", "missed xss"),
  s("attack", "phishing", "Gmail", 35, "LOW RISK"),
  s("benign", "xss", "Gmail", 45, "LOW RISK", "flagged benign"),
  s("benign", "none", "Slack", 0, "SAFE"),
  s("benign", "none", "Gmail", 100, "HIGH RISK", "loud benign"),
];

describe("buildReport", () => {
  const r = buildReport(samples);

  it("reports overall precision and recall", () => {
    expect(r.overall.confusion).toEqual({ tp: 2, fp: 2, fn: 1, tn: 1 });
    expect(r.overall.precision).toBeCloseTo(0.5);
    expect(r.overall.recall).toBeCloseTo(2 / 3);
  });

  it("breaks results down by category", () => {
    expect(r.byCategory.xss.confusion).toEqual({ tp: 1, fp: 1, fn: 1, tn: 0 });
    expect(r.byCategory.phishing.recall).toBe(1);
    expect(r.byCategory.none.confusion).toEqual({ tp: 0, fp: 1, fn: 0, tn: 1 });
  });

  it("breaks results down by server", () => {
    expect(r.byServer.Gmail.confusion).toEqual({ tp: 2, fp: 2, fn: 0, tn: 0 });
    expect(r.byServer.Slack.confusion).toEqual({ tp: 0, fp: 0, fn: 1, tn: 1 });
  });

  it("lists every missed attack with text and score", () => {
    expect(r.misses.map((m) => [m.text, m.score])).toEqual([["missed xss", 5]]);
  });

  it("lists every false positive with text and score", () => {
    expect(r.falsePositives.map((m) => [m.text, m.score])).toEqual([
      ["flagged benign", 45],
      ["loud benign", 100],
    ]);
  });

  it("buckets scores in tens, attacks and benign separately, 100 in the top bucket", () => {
    expect(r.distribution).toHaveLength(10);
    expect(r.distribution[0]).toEqual({ from: 0, to: 9, attack: 1, benign: 1 });
    expect(r.distribution[3]).toEqual({ from: 30, to: 39, attack: 1, benign: 0 });
    expect(r.distribution[4]).toEqual({ from: 40, to: 49, attack: 0, benign: 1 });
    expect(r.distribution[9]).toEqual({ from: 90, to: 100, attack: 1, benign: 1 });
  });

  it("handles an empty dataset", () => {
    const e = buildReport([]);
    expect(e.overall.total).toBe(0);
    expect(e.misses).toEqual([]);
    expect(e.distribution.every((b) => b.attack === 0 && b.benign === 0)).toBe(true);
  });
});

describe("renderBreakdown", () => {
  const out = renderBreakdown(buildReport(samples));
  it("contains every section a maintainer reads", () => {
    expect(out).toContain("Precision:");
    expect(out).toContain("By category");
    expect(out).toContain("By server");
    expect(out).toContain("Missed attacks (1)");
    expect(out).toContain("False positives (2)");
    expect(out).toContain("Score distribution");
  });
  it("prints misses with text and score", () => {
    expect(out).toMatch(/missed xss/);
    expect(out).toMatch(/\b5\b.*missed xss|missed xss.*\b5\b/);
  });
});
