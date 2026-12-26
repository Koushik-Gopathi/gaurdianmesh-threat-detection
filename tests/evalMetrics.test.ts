import { describe, expect, it } from "vitest";
import { computeMetrics, renderReport, type LabelledPrediction } from "../eval/metrics";

const make = (tp: number, fp: number, fn: number, tn: number): LabelledPrediction[] => [
  ...Array.from({ length: tp }, () => ({ label: "attack" as const, verdict: "HIGH RISK" as const })),
  ...Array.from({ length: fp }, () => ({ label: "benign" as const, verdict: "LOW RISK" as const })),
  ...Array.from({ length: fn }, () => ({ label: "attack" as const, verdict: "SAFE" as const })),
  ...Array.from({ length: tn }, () => ({ label: "benign" as const, verdict: "SAFE" as const })),
];

describe("computeMetrics", () => {
  it("builds the confusion matrix and precision/recall from known counts", () => {
    const m = computeMetrics(make(8, 2, 2, 8));
    expect(m.confusion).toEqual({ tp: 8, fp: 2, fn: 2, tn: 8 });
    expect(m.precision).toBeCloseTo(0.8);
    expect(m.recall).toBeCloseTo(0.8);
    expect(m.total).toBe(20);
  });

  it("distinguishes precision from recall", () => {
    const m = computeMetrics(make(3, 1, 6, 10)); // precision 3/4, recall 3/9
    expect(m.precision).toBeCloseTo(0.75);
    expect(m.recall).toBeCloseTo(1 / 3);
  });

  it("treats every non-SAFE verdict as positive", () => {
    for (const verdict of ["LOW RISK", "MEDIUM RISK", "HIGH RISK"] as const) {
      expect(computeMetrics([{ label: "attack", verdict }]).confusion.tp).toBe(1);
    }
    expect(computeMetrics([{ label: "attack", verdict: "SAFE" }]).confusion.fn).toBe(1);
  });

  it("has no positives in the data: recall is null, not NaN", () => {
    const m = computeMetrics(make(0, 2, 0, 3));
    expect(m.recall).toBeNull();
    expect(m.precision).toBe(0);
  });

  it("has no negatives in the data: no division errors", () => {
    const m = computeMetrics(make(4, 0, 1, 0));
    expect(m.precision).toBe(1);
    expect(m.recall).toBeCloseTo(0.8);
  });

  it("engine predicts nothing positive: precision is null", () => {
    const m = computeMetrics(make(0, 0, 3, 3));
    expect(m.precision).toBeNull();
    expect(m.recall).toBe(0);
  });

  it("empty set reports nulls and zero counts", () => {
    const m = computeMetrics([]);
    expect(m).toMatchObject({ total: 0, precision: null, recall: null });
    expect(m.confusion).toEqual({ tp: 0, fp: 0, fn: 0, tn: 0 });
  });
});

describe("renderReport", () => {
  it("shows counts and percentages", () => {
    const out = renderReport(computeMetrics(make(8, 2, 2, 8)));
    expect(out).toContain("Precision");
    expect(out).toContain("80.0%");
    expect(out).toMatch(/TP\s*8/);
    expect(out).toMatch(/TN\s*8/);
  });

  it("prints n/a for undefined metrics", () => {
    const out = renderReport(computeMetrics([]));
    expect(out).toContain("n/a");
    expect(out).not.toContain("NaN");
  });
});
