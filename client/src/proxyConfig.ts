/*
 * Proxy configuration: shape, validation and startup description. Pure — no I/O.
 * Reading the file lives in loadProxyConfig.ts so the screening seam stays I/O-free.
 */
import { DEFAULT_THRESHOLDS, type McpServer, type RiskThresholds } from "./threatEngine";

export const KNOWN_SERVERS: readonly McpServer[] = ["github", "gmail", "database", "filesystem", "slack"];
export type FailPosture = "fail-open" | "fail-closed";

export interface Upstream {
  name: string;
  /** Context identity applied when scoring this upstream's traffic. */
  server: McpServer;
}

export interface ProxyConfig {
  upstreams: Upstream[];
  /** Content scoring above this (0–100) is blocked. */
  blockThreshold: number;
  /** Record everything, block nothing. */
  monitorOnly: boolean;
  onEngineError: FailPosture;
}

export class ConfigError extends Error {
  constructor(public readonly problems: string[]) {
    super(`Invalid GuardianMesh configuration:\n${problems.map((p) => `  - ${p}`).join("\n")}`);
    this.name = "ConfigError";
  }
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

export function parseConfig(raw: unknown): ProxyConfig {
  if (!isObj(raw)) throw new ConfigError(["configuration: must be a JSON object"]);
  const problems: string[] = [];

  const upstreams: Upstream[] = [];
  if (!Array.isArray(raw.upstreams) || raw.upstreams.length === 0) {
    problems.push("upstreams: must be a non-empty list of { name, server }");
  } else {
    const seen = new Set<string>();
    raw.upstreams.forEach((u, i) => {
      if (!isObj(u)) return void problems.push(`upstreams[${i}]: must be an object with name and server`);
      const { name, server } = u;
      if (typeof name !== "string" || name.trim() === "") problems.push(`upstreams[${i}].name: must be a non-empty string`);
      else if (seen.has(name)) problems.push(`upstreams[${i}].name: "${name}" is already used`);
      else seen.add(name);
      if (typeof server !== "string" || !KNOWN_SERVERS.includes(server as McpServer))
        problems.push(`upstreams[${i}].server: must be one of ${KNOWN_SERVERS.join(", ")}`);
      else if (typeof name === "string") upstreams.push({ name, server: server as McpServer });
    });
  }

  const t = raw.blockThreshold;
  if (typeof t !== "number" || !Number.isInteger(t) || t < 0 || t > 100)
    problems.push("blockThreshold: must be a whole number from 0 to 100");
  if (typeof raw.monitorOnly !== "boolean") problems.push("monitorOnly: must be true or false");
  if (raw.onEngineError !== "fail-open" && raw.onEngineError !== "fail-closed")
    problems.push('onEngineError: must be "fail-open" or "fail-closed"');

  if (problems.length) throw new ConfigError(problems);
  return {
    upstreams,
    blockThreshold: t as number,
    monitorOnly: raw.monitorOnly as boolean,
    onEngineError: raw.onEngineError as FailPosture,
  };
}

/** The engine's bands such that a score above `blockThreshold` is HIGH RISK (and so blocked). */
export function thresholdsFor(config: Pick<ProxyConfig, "blockThreshold">): RiskThresholds {
  const n = config.blockThreshold;
  return { safe: Math.min(DEFAULT_THRESHOLDS.safe, n), low: Math.min(DEFAULT_THRESHOLDS.low, n), medium: n };
}

/** Human-readable active configuration, for the startup log. */
export function describeConfig(c: ProxyConfig): string {
  return [
    `GuardianMesh proxy configuration`,
    `  mode: ${c.monitorOnly ? "monitor-only (nothing is blocked)" : "enforcing"}`,
    `  blocks above risk score: ${c.blockThreshold}`,
    `  on engine error: ${c.onEngineError}`,
    `  upstreams:`,
    ...c.upstreams.map((u) => `    - ${u.name} (identity: ${u.server})`),
  ].join("\n");
}
