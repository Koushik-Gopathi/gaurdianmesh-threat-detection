import { ShieldQuestion } from "lucide-react";
import { riskStyle } from "@/lib/riskStyle";
import type { ScreeningFailure } from "@/lib/screeningFailure";

/** Stands where DecisionPill would, so a failed screening never wears a verdict's pill. */
export function UnscreenedPill({ failure }: { failure: ScreeningFailure }) {
  const { ring, text } = riskStyle(failure.band);
  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border border-dashed px-3 py-1 text-xs font-semibold ${ring} ${text}`}>
      <ShieldQuestion size={13} /> {failure.label}
    </span>
  );
}

/** Stands where Verdict would: no dial, no score, no category. */
export function UnscreenedVerdict({ failure }: { failure: ScreeningFailure }) {
  return (
    <div>
      <p className={`mb-2 font-display text-lg font-bold ${riskStyle(failure.band).text}`}>{failure.headline}</p>
      <UnscreenedPill failure={failure} />
      <p className="mt-3 text-xs leading-relaxed text-muted-foreground">{failure.detail}</p>
    </div>
  );
}
