/*
 * GuardianMesh proxy command (MCP stdio transport).
 *
 *   pnpm proxy -- --upstream <name> -- <upstream command> [args...]
 *
 * The agent launches this command as if it were the MCP server; the proxy launches the real
 * server and sits between them. stdout is the protocol channel, so all logging goes to stderr.
 */
import { spawn } from "node:child_process";
import { pathToFileURL } from "node:url";
import { describeConfig, ConfigError } from "../../client/src/proxyConfig";
import { loadConfig } from "../../client/src/loadProxyConfig";
import { createHistoryStore } from "../../client/src/lib/historyStore";
import { selectBackend } from "../../client/src/lib/selectBackend";
import { createInteractionRecorder } from "./recordInteractions";
import { startStdioProxy } from "./stdioProxy";
import { createInteractionLog, DEFAULT_INTERACTION_LOG } from "./interactionLog";

export interface Args { config: string; upstream: string; command: string[] }

export function parseArgs(argv: string[]): Args {
  let config = "guardianmesh.config.json";
  let upstream = "";
  const sep = argv.indexOf("--");
  const flags = sep === -1 ? argv : argv.slice(0, sep);
  const command = sep === -1 ? [] : argv.slice(sep + 1);
  for (let i = 0; i < flags.length; i++) {
    if (flags[i] === "--config") config = flags[++i] ?? "";
    else if (flags[i] === "--upstream") upstream = flags[++i] ?? "";
    else throw new Error(`unknown argument ${flags[i]}`);
  }
  if (!upstream) throw new Error("--upstream <name> is required");
  if (command.length === 0) throw new Error("the upstream command is required after --");
  return { config, upstream, command };
}

function main(): void {
  const log = (s: string) => process.stderr.write(s + "\n");
  let args: Args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (e) {
    log(`${(e as Error).message}\nusage: proxy [--config file] --upstream <name> -- <command> [args...]`);
    process.exit(2);
  }
  try {
    const config = loadConfig(args.config);
    const upstream = config.upstreams.find((u) => u.name === args.upstream);
    if (!upstream) throw new ConfigError([`--upstream: "${args.upstream}" is not defined in ${args.config}`]);
    log(describeConfig(config));
    log(`  forwarding to: ${args.command.join(" ")}`);

    const interactions = createInteractionLog(process.env.GUARDIANMESH_INTERACTION_LOG || DEFAULT_INTERACTION_LOG);
    const child = spawn(args.command[0], args.command.slice(1), { stdio: ["pipe", "pipe", "inherit"] });
    child.on("error", (e) => { log(`cannot start upstream: ${e.message}`); process.exit(1); });
    child.on("close", (code) => process.exit(code ?? 1));
    const record = createInteractionRecorder(createHistoryStore(selectBackend()), { upstream: upstream.name, log });
    startStdioProxy({
      agentIn: process.stdin, agentOut: process.stdout,
      upstreamIn: child.stdin, upstreamOut: child.stdout,
      config, upstream, log,
      onScreened: (r, i) => {
        // Operator-only log: keeps the full analysis, including matched evidence.
        try { interactions.record(r); } catch (e) { log(`cannot record interaction: ${(e as Error).message}`); }
        // Shared audit history: what the dashboard and audit log read.
        record(r, i);
      },
    });
    // An upstream that exits early must not turn into an EPIPE crash.
    child.stdin.on("error", () => {});
  } catch (e) {
    log((e as Error).message);
    process.exit(1);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
