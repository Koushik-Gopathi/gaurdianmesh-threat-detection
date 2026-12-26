import { Badge } from "@/components/ui/badge";
import type { ThreatAnalysis } from "@/threatEngine";

type Signal = ThreatAnalysis["signals"][number];

/** One detected signal with its severity. Hover callbacks let a page highlight the matching text. */
export function IndicatorRow({
  signal,
  onHover,
  showEvidence = false,
}: {
  signal: Signal;
  onHover?: (id: string | null) => void;
  /** Also print the matched excerpt (used where the text itself is not highlighted alongside). */
  showEvidence?: boolean;
}) {
  return (
    <li
      onMouseEnter={() => onHover?.(signal.id)}
      onMouseLeave={() => onHover?.(null)}
      className="cursor-default rounded-md border border-border/30 bg-background/40 px-3 py-2 transition-colors hover:border-crimson/40"
    >
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-xs font-medium text-foreground">{signal.name}</span>
        <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
          {Math.round(signal.severity * 100)}%
        </span>
      </div>
      <div className="mt-1 flex items-center gap-2">
        <span className="text-[10px] text-muted-foreground">{signal.category}</span>
        {signal.layer === "decoded" && (
          <Badge variant="outline" className="border-amber/30 px-1 py-0 text-[9px] text-amber">
            decoded
          </Badge>
        )}
      </div>
      {showEvidence && signal.evidence && (
        <p className="mt-1.5 break-all font-mono text-[11px] text-muted-foreground">{signal.evidence}</p>
      )}
    </li>
  );
}
