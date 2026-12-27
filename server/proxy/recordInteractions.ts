/*
 * Records every screened interaction through the shared HistoryStore (never straight to a
 * file), so the audit log and dashboard fill with real traffic.
 *
 * Recording is best-effort: any failure is logged and swallowed, because an audit problem
 * must never take down the proxy or stop traffic.
 */
import type { HistoryStore } from "../../client/src/lib/historyStore";
import type { Interaction, ScreeningResult } from "../../client/src/screenInteraction";
import type { Decision, ThreatAnalysis } from "../../client/src/threatEngine";

/**
 * Stand-in when the engine threw (analysis is null). It is NOT a verdict: score and
 * confidence are 0, there are no signals, and the record carries screeningError = true.
 * Status/decision mirror what the proxy actually did so the log reads correctly.
 */
function placeholder(result: ScreeningResult, server: Interaction["server"]): ThreatAnalysis {
  const blocked = result.decision === "block";
  return {
    riskScore: 0, confidence: 0, category: "No Threat", detectedThreats: [], signals: [],
    explanation: "Screening failed: the engine threw, so no analysis is available.",
    recommendation: blocked ? "Blocked under the fail-closed posture." : "Forwarded under the fail-open posture; review manually.",
    timestamp: new Date().toISOString(),
    status: blocked ? "HIGH RISK" : "SAFE",
    decision: blocked ? "blocked" : "allowed",
    server: typeof server === "string" ? (server as ThreatAnalysis["server"]) : server,
  };
}

export function createInteractionRecorder(store: HistoryStore, options: { upstream: string; log?: (line: string) => void }) {
  const log = options.log ?? (() => {});
  return (result: ScreeningResult, interaction: Interaction): void => {
    try {
      const blocked = result.decision === "block";
      const analysis = result.analysis ?? placeholder(result, interaction.server);
      // The engine may say "blocked" while the proxy let it through (monitor-only): the
      // record's decision reflects what actually happened.
      const decision: Decision = blocked ? "blocked" : analysis.decision === "blocked" ? "warning" : analysis.decision;
      store.save({ ...analysis, decision }, interaction.content, {
        id: result.interactionId,
        direction: result.direction,
        upstream: options.upstream,
        enforced: blocked ? "blocked" : "allowed",
        ...(result.analysis ? {} : { screeningError: true }),
      });
    } catch (e) {
      log(`failed to record ${result.interactionId}: ${(e as Error).message}`);
    }
  };
}
