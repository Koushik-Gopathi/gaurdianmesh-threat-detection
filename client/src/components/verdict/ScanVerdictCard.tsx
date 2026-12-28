import type { ReactNode } from "react";
import { Card, CardContent } from "@/components/ui/card";
import type { AnalysisRecord } from "@/lib/historyStore";
import { riskStyle } from "@/lib/riskStyle";
import { screeningFailure } from "@/lib/screeningFailure";
import { UnscreenedVerdict } from "./Unscreened";
import { Verdict } from "./Verdict";
import { IndicatorRow } from "./IndicatorRow";

/**
 * A saved scan's verdict, indicators and recommendation, laid out as on the Analyze page.
 * Used by both the report and the replay so the same scan reads the same in each.
 */
export function ScanVerdictCard({
  record,
  onHover,
  showEvidence,
  children,
}: {
  record: AnalysisRecord;
  onHover?: (id: string | null) => void;
  showEvidence?: boolean;
  children?: ReactNode;
}) {
  const failure = screeningFailure(record);
  if (failure) {
    return (
      <Card className={`border border-dashed bg-card/60 ${riskStyle(failure.band).ring}`}>
        <CardContent className="p-5">
          <UnscreenedVerdict failure={failure} />
          {children}
        </CardContent>
      </Card>
    );
  }
  return (
    <Card className={`border bg-card/60 ${riskStyle(record.status).ring}`}>
      <CardContent className="p-5">
        <Verdict analysis={record} />

        <div className="mt-5 border-t border-border/30 pt-4">
          <p className="mb-2 text-xs font-medium uppercase tracking-wider text-muted-foreground">
            Indicators ({record.signals.length})
          </p>
          {record.signals.length === 0 ? (
            <p className="text-xs text-muted-foreground">No detector matched. Heuristics cannot prove content is safe.</p>
          ) : (
            <ul className="max-h-[320px] space-y-1.5 overflow-y-auto pr-1">
              {record.signals.map((s) => (
                <IndicatorRow key={s.id} signal={s} onHover={onHover} showEvidence={showEvidence} />
              ))}
            </ul>
          )}
        </div>

        <div className="mt-4 rounded-lg border border-border/30 bg-background/40 p-3">
          <p className="text-[11px] leading-relaxed text-muted-foreground">{record.recommendation}</p>
        </div>
        {children}
      </CardContent>
    </Card>
  );
}
