/*
 * Durable record of screened interactions, keyed by interaction id, so the id named in a
 * block error can be looked up later for the full analysis. Append-only JSON lines: cheap to
 * write from several proxy processes and easy to inspect. The log is for the operator —
 * its contents (which include matched evidence) must never be sent to the agent.
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import type { ScreeningResult } from "../../client/src/screenInteraction";

export interface InteractionRecord extends ScreeningResult {
  recordedAt: string;
}

export interface InteractionLog {
  record(result: ScreeningResult): void;
  get(interactionId: string): InteractionRecord | undefined;
}

export const DEFAULT_INTERACTION_LOG = ".guardianmesh/interactions.jsonl";

export function createInteractionLog(path: string): InteractionLog {
  return {
    record(result) {
      mkdirSync(dirname(path), { recursive: true });
      appendFileSync(path, JSON.stringify({ ...result, recordedAt: new Date().toISOString() }) + "\n");
    },
    get(interactionId) {
      if (!existsSync(path)) return undefined;
      const lines = readFileSync(path, "utf8").split("\n");
      for (let i = lines.length - 1; i >= 0; i--) {
        if (!lines[i]) continue;
        try {
          const rec = JSON.parse(lines[i]) as InteractionRecord;
          if (rec.interactionId === interactionId) return rec;
        } catch {
          /* skip a torn line */
        }
      }
      return undefined;
    },
  };
}
