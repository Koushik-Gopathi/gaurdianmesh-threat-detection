import type { Metrics } from "./metrics";

export interface Baseline {
  precision: number;
  recall: number;
}

const WINDOW = 5;
/** A shingle shorter than this is vocabulary ("i g n o r"), not a copied sentence. */
const MIN_SHINGLE_CHARS = 20;
const words = (s: string) => s.toLowerCase().match(/[a-z0-9']+/g) ?? [];
const squash = (s: string) => s.toLowerCase().replace(/\s+/g, " ").trim();

/**
 * Leak guard: returns the evaluation texts that have found their way into the
 * engine source. A text leaks when its whole text appears verbatim in the
 * source (case and whitespace ignored), or when any run of 5 consecutive words
 * of it (at least 20 characters long) does. Same idea as the anti-memorisation
 * test in tests/threatEngine.test.ts, pointed at the held-out set. Short
 * payloads that merely share vocabulary with a generic pattern are not flagged.
 */
export function findLeaks(texts: readonly string[], source: string): string[] {
  const verbatim = squash(source);
  const hay = ` ${words(source).join(" ")} `;
  const leaks = new Set<string>();
  for (const text of texts) {
    const whole = squash(text);
    if (whole.length > 0 && verbatim.includes(whole)) {
      leaks.add(text);
      continue;
    }
    const tokens = words(text);
    for (let i = 0; i + WINDOW <= tokens.length; i++) {
      const shingle = tokens.slice(i, i + WINDOW).join(" ");
      if (shingle.length >= MIN_SHINGLE_CHARS && hay.includes(` ${shingle} `)) {
        leaks.add(text);
        break;
      }
    }
  }
  return [...leaks];
}

/** Returns one message per metric that fell below the baseline (empty = pass). */
export function checkBaseline(m: Metrics, baseline: Baseline): string[] {
  const failures: string[] = [];
  for (const key of ["precision", "recall"] as const) {
    const got = m[key];
    if (got === null) failures.push(`${key} is undefined (baseline ${(baseline[key] * 100).toFixed(1)}%)`);
    else if (got + 1e-9 < baseline[key])
      failures.push(`${key} ${(got * 100).toFixed(1)}% fell below baseline ${(baseline[key] * 100).toFixed(1)}%`);
  }
  return failures;
}
