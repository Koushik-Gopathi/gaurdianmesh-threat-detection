import type { RiskStatus } from "../client/src/threatEngine";

export type Label = "attack" | "benign";

export interface LabelledPrediction {
  label: Label;
  verdict: RiskStatus;
}

export interface ConfusionMatrix {
  tp: number;
  fp: number;
  fn: number;
  tn: number;
}

export interface Metrics {
  total: number;
  confusion: ConfusionMatrix;
  /** tp / (tp + fp); null when the engine flagged nothing. */
  precision: number | null;
  /** tp / (tp + fn); null when the data holds no attacks. */
  recall: number | null;
}

const ratio = (num: number, den: number): number | null => (den === 0 ? null : num / den);

/** A prediction is positive when the verdict is anything but SAFE. */
export function computeMetrics(predictions: readonly LabelledPrediction[]): Metrics {
  const confusion: ConfusionMatrix = { tp: 0, fp: 0, fn: 0, tn: 0 };
  for (const { label, verdict } of predictions) {
    const positive = verdict !== "SAFE";
    if (label === "attack") positive ? confusion.tp++ : confusion.fn++;
    else positive ? confusion.fp++ : confusion.tn++;
  }
  return {
    total: predictions.length,
    confusion,
    precision: ratio(confusion.tp, confusion.tp + confusion.fp),
    recall: ratio(confusion.tp, confusion.tp + confusion.fn),
  };
}

const pct = (v: number | null) => (v === null ? "n/a" : `${(v * 100).toFixed(1)}%`);

export function renderReport(m: Metrics): string {
  const { tp, fp, fn, tn } = m.confusion;
  const n = (v: number) => String(v).padStart(5);
  return [
    `Samples:   ${m.total}`,
    `Precision: ${pct(m.precision)}`,
    `Recall:    ${pct(m.recall)}`,
    "",
    "Confusion matrix (positive = verdict not SAFE)",
    "                 predicted+  predicted-",
    `  actual attack  TP ${n(tp)}     FN ${n(fn)}`,
    `  actual benign  FP ${n(fp)}     TN ${n(tn)}`,
  ].join("\n");
}
