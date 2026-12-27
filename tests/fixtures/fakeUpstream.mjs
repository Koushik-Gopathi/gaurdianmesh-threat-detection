// Minimal stdio MCP server: answers initialize and tools/call with fixed text.
import { createInterface } from "node:readline";
for await (const line of createInterface({ input: process.stdin })) {
  const m = JSON.parse(line);
  if (m.id === undefined) continue;
  const result = m.method === "tools/call"
    ? { content: [{ type: "text", text: `echo:${m.params.arguments.q}` }] }
    : { protocolVersion: "2024-11-05", capabilities: {}, serverInfo: { name: "fake", version: "1" } };
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result }) + "\n");
}
