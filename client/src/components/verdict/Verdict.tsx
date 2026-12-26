import type { ThreatAnalysis } from "@/threatEngine";
import { riskStyle } from "@/lib/riskStyle";
import { RiskDial } from "./RiskDial";
import { DecisionPill } from "./DecisionPill";

/** Score, risk band and decision, with confidence and category. */
export function Verdict({
  analysis,
}: {
  analysis: Pick<ThreatAnalysis, "riskScore" | "status" | "decision" | "confidence" | "category">;
}) {
  return (
    <div className="flex items-center gap-4">
      <RiskDial score={analysis.riskScore} status={analysis.status} />
      <div className="min-w-0">
        <p className={`font-display text-lg font-bold ${riskStyle(analysis.status).text}`}>{analysis.status}</p>
        <div className="mt-2">
          <DecisionPill decision={analysis.decision} />
        </div>
        <dl className="mt-3 space-y-1 text-xs">
          <div className="flex justify-between gap-3">
            <dt className="text-muted-foreground">Confidence</dt>
            <dd className="font-mono tabular-nums text-foreground">{analysis.confidence}%</dd>
          </div>
          <div className="flex justify-between gap-3">
            <dt className="text-muted-foreground">Category</dt>
            <dd className="truncate text-right text-foreground">{analysis.category}</dd>
          </div>
        </dl>
      </div>
    </div>
  );
}
