import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { parseArgs } from "../server/proxy/main";

const root = resolve(__dirname, "..");
const cfg = {
  upstreams: [{ name: "gh", server: "github" }],
  blockThreshold: 70, monitorOnly: false, onEngineError: "fail-closed",
};

function run(args: string[], input = "") {
  return new Promise<{ code: number | null; out: string; err: string }>((res) => {
    const p = spawn(process.execPath, [join(root, "node_modules/tsx/dist/cli.mjs"), join(root, "server/proxy/main.ts"), ...args], { cwd: root });
    let out = "", err = "";
    p.stdout.on("data", (d) => (out += d));
    p.stderr.on("data", (d) => (err += d));
    p.on("close", (code) => res({ code, out, err }));
    p.stdin.end(input);
  });
}

describe("parseArgs", () => {
  it("reads config, upstream and the upstream command after --", () => {
    expect(parseArgs(["--config", "c.json", "--upstream", "gh", "--", "node", "s.js", "-x"])).toEqual({
      config: "c.json", upstream: "gh", command: ["node", "s.js", "-x"],
    });
  });
  it("defaults the config path and rejects a missing command", () => {
    expect(parseArgs(["--upstream", "gh", "--", "srv"]).config).toBe("guardianmesh.config.json");
    expect(() => parseArgs(["--upstream", "gh"])).toThrow(/command/i);
  });
});

describe("proxy command (end to end over real processes)", () => {
  const dir = mkdtempSync(join(tmpdir(), "gm-"));
  const path = join(dir, "c.json");
  writeFileSync(path, JSON.stringify(cfg));
  const upstream = ["--", process.execPath, join(root, "tests/fixtures/fakeUpstream.mjs")];

  it("completes a tool call through a real upstream and logs its configuration at startup", async () => {
    const req = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"t","arguments":{"q":"hello"}}}\n`;
    const r = await run(["--config", path, "--upstream", "gh", ...upstream], req);
    expect(r.out).toBe(`{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"echo:hello"}]}}\n`);
    expect(r.err).toContain("GuardianMesh proxy configuration");
    expect(r.err).toContain("gh (identity: github)");
    expect(r.code).toBe(0);
  }, 30000);

  it("refuses to start on an invalid config, naming the problem", async () => {
    const bad = join(dir, "bad.json");
    writeFileSync(bad, JSON.stringify({ ...cfg, blockThreshold: 500 }));
    const r = await run(["--config", bad, "--upstream", "gh", ...upstream]);
    expect(r.code).not.toBe(0);
    expect(r.err).toContain("blockThreshold");
    expect(r.out).toBe("");
  }, 30000);

  it("refuses an unknown upstream name", async () => {
    const r = await run(["--config", path, "--upstream", "nope", ...upstream]);
    expect(r.code).not.toBe(0);
    expect(r.err).toContain('"nope"');
  }, 30000);

  it("survives malformed input and keeps serving", async () => {
    const good = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"q":"a"}}}\n`;
    const r = await run(["--config", path, "--upstream", "gh", ...upstream], `}{bad\n${good}`);
    const lines = r.out.split("\n").filter(Boolean).map((l) => JSON.parse(l));
    expect(lines[0].error.code).toBe(-32700);
    expect(lines[1].result.content[0].text).toBe("echo:a");
  }, 30000);
});
