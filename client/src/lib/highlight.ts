/*
 * Maps a signal's evidence excerpt back onto the original text so the UI can
 * show exactly which characters triggered a detection.
 */
import type { ThreatSignal } from "../threatEngine";

export interface Span {
  start: number;
  end: number;
  signalIds: string[];
}

/** Strips the ellipses and collapsing that excerpt() adds, leaving text to search for. */
function searchable(evidence: string): string {
  return evidence.replace(/^…/, "").replace(/…$/, "").trim();
}

/**
 * Finds each signal's evidence in `text`. Evidence is built from normalised text
 * (lower-cased, whitespace collapsed), so matching ignores case and treats any run
 * of whitespace as equal. Evidence that cannot be located is skipped.
 */
export function findSpans(text: string, signals: ThreatSignal[]): Span[] {
  const found: Span[] = [];

  for (const signal of signals) {
    const needle = searchable(signal.evidence);
    if (needle.length < 3) continue;

    // Build a regex from the needle so whitespace differences don't break the match.
    const pattern = needle
      .split(/\s+/)
      .map((word) => word.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
      .join("\\s+");
    const match = new RegExp(pattern, "i").exec(text);
    if (!match) continue;

    // excerpt() pads by a fixed character count, so a match can begin or end
    // mid-word. Grow to the enclosing word so the highlight reads correctly.
    let start = match.index;
    let end = start + match[0].length;
    while (start > 0 && /\w/.test(text[start - 1]) && /\w/.test(text[start])) start--;
    while (end < text.length && /\w/.test(text[end]) && /\w/.test(text[end - 1])) end++;
    const overlapping = found.find((s) => start < s.end && end > s.start);
    if (overlapping) {
      overlapping.start = Math.min(overlapping.start, start);
      overlapping.end = Math.max(overlapping.end, end);
      overlapping.signalIds.push(signal.id);
    } else {
      found.push({ start, end, signalIds: [signal.id] });
    }
  }

  return found.sort((a, b) => a.start - b.start);
}

export interface Segment {
  text: string;
  signalIds: string[];
}

/** Splits `text` into plain and matched segments, ready to render. */
export function segment(text: string, spans: Span[]): Segment[] {
  const out: Segment[] = [];
  let cursor = 0;
  for (const span of spans) {
    if (span.start > cursor) out.push({ text: text.slice(cursor, span.start), signalIds: [] });
    out.push({ text: text.slice(span.start, span.end), signalIds: span.signalIds });
    cursor = span.end;
  }
  if (cursor < text.length) out.push({ text: text.slice(cursor), signalIds: [] });
  return out;
}
