/*
 * Screening seam: the single policy entry point for intercepted MCP traffic.
 *
 * Pure by design — plain data in, plain data out. No I/O and no knowledge of HTTP, stdio
 * or the MCP wire format; a transport layer adapts to this, never the other way round.
 */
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
  analysis: ThreatAnalysis;
}

export function screenInteraction(interaction: Interaction): ScreeningResult {
  const analysis = analyzeThreat(interaction.content, { server: interaction.server });
  const block = analysis.decision === "blocked";
  const where = interaction.direction === "request" ? "outgoing request" : "incoming response";
  const reason = block
    ? `Blocked ${where} (${analysis.category}, risk ${analysis.riskScore}, interaction ${interaction.id})`
    : `Allowed ${where} (${analysis.status}, interaction ${interaction.id})`;
  return { decision: block ? "block" : "allow", direction: interaction.direction, interactionId: interaction.id, reason, analysis };
}
