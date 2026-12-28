/*
 * The one list of MCP servers GuardianMesh knows. Add a server here; the compiler then asks
 * for its icon (components/mcpServerIcons.ts) and scoring weights (threatEngine).
 */
const LABELS = {
  github: "GitHub",
  gmail: "Gmail",
  database: "Database",
  filesystem: "Filesystem",
  slack: "Slack",
};

export type McpServer = keyof typeof LABELS;

export const MCP_SERVER_LABELS: Record<McpServer, string> = LABELS;

/** In display order. */
export const MCP_SERVER_IDS = Object.keys(LABELS) as McpServer[];

export function serverLabel(server: string | undefined) {
  return server ? `${(MCP_SERVER_LABELS as Record<string, string>)[server] ?? server} MCP` : "Unspecified";
}
