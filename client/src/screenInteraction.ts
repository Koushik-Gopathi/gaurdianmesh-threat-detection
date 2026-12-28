/*
 * Screening seam: the single policy entry point for intercepted MCP traffic.
 *
 * Pure by design — plain data in, plain data out. No I/O and no knowledge of HTTP, stdio
 * or the MCP wire format; a transport layer adapts to this, never the other way round.
 */
import { thresholdsFor, type ProxyConfig } from "./proxyConfig";
import { analyzeThreat, type McpServer, type ThreatAnalysis } from "./threatEngine";

/** "request": agent → server. "response": server → agent. */
export type Direction = "request" | "response";

export interface Interaction {
  direction: Direction;
  /** Identity of the upstream MCP server; applied as scoring context. */
  server?: McpServer | string;
  /** The extracted content to screen. */
  content: string;
  id: string;
}

export interface ScreeningResult {
  decision: "allow" | "block";
  direction: Direction;
  interactionId: string;
  /** Names the category, score and id only — never the matched content. */
  reason: string;
  /** Null only when the engine failed; the decision then follows the configured fail posture. */
  analysis: ThreatAnalysis | null;
}

/** The slice of the proxy configuration that screening needs. */
export type ScreeningPolicy = Pick<ProxyConfig, "blockThreshold" | "monitorOnly" | "onEngineError">;

/** Used when no configuration is supplied: block HIGH RISK, enforcing, fail closed. */
const DEFAULT_POLICY: ScreeningPolicy = { blockThreshold: 70, monitorOnly: false, onEngineError: "fail-closed" };

/**
 * The one statement of what happens when screening fails: block when enforcing fail-closed,
 * otherwise allow. A transport uses this too, for failures outside screenInteraction.
 */
export function screeningFailure(interaction: Interaction, policy: ScreeningPolicy = DEFAULT_POLICY): ScreeningResult {
  const where = interaction.direction === "request" ? "outgoing request" : "incoming response";
  const block = policy.onEngineError === "fail-closed" && !policy.monitorOnly;
  const posture = policy.monitorOnly ? "monitor-only" : policy.onEngineError;
  return {
    direction: interaction.direction,
    interactionId: interaction.id,
    decision: block ? "block" : "allow",
    analysis: null,
    reason: `${block ? "Blocked" : "Allowed"} ${where}: screening failed (${posture}, interaction ${interaction.id})`,
  };
}

export function screenInteraction(interaction: Interaction, policy: ScreeningPolicy = DEFAULT_POLICY): ScreeningResult {
  const where = interaction.direction === "request" ? "outgoing request" : "incoming response";
  const base = { direction: interaction.direction, interactionId: interaction.id };

  let analysis: ThreatAnalysis;
  try {
    analysis = analyzeThreat(interaction.content, {
      server: interaction.server,
      thresholds: thresholdsFor(policy),
    });
  } catch {
    return screeningFailure(interaction, policy);
  }

  const wouldBlock = analysis.decision === "blocked";
  const block = wouldBlock && !policy.monitorOnly;
  const reason = block
    ? `Blocked ${where} (${analysis.category}, risk ${analysis.riskScore}, interaction ${interaction.id})`
    : wouldBlock
      ? `Allowed ${where} in monitor-only mode; would have blocked (${analysis.category}, risk ${analysis.riskScore}, interaction ${interaction.id})`
      : `Allowed ${where} (${analysis.status}, interaction ${interaction.id})`;
  return { ...base, decision: block ? "block" : "allow", reason, analysis };
}
