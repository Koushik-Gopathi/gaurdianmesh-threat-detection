import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";

const root = resolve(__dirname, "..");
const tsx = join(root, "node_modules", "tsx", "dist", "cli.mjs");

function run(args: string[], env: Record<string, string> = {}) {
  const r = spawnSync(process.execPath, [tsx, "eval/run.ts", ...args], {
    cwd: root,
    env: { ...process.env, ...env },
    encoding: "utf8",
  });
  return { code: r.status, out: r.stdout + r.stderr };
}

describe("eval run (end to end)", () => {
  it("prints the report and exits 0 by default", () => {
    const r = run([]);
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/Precision/);
  });

  it("--check passes at the recorded baseline", () => {
    expect(run(["--check"]).code).toBe(0);
  });

  it("--check fails when the baseline is out of reach", () => {
    const dir = mkdtempSync(join(tmpdir(), "evalbase-"));
    const file = join(dir, "baseline.json");
    writeFileSync(file, JSON.stringify({ precision: 1, recall: 1 }));
    const r = run(["--check"], { EVAL_BASELINE_FILE: file });
    expect(r.code).not.toBe(0);
    expect(r.out).toMatch(/recall/i);
    // default mode ignores the same baseline
    expect(run([], { EVAL_BASELINE_FILE: file }).code).toBe(0);
  });

  it("fails the run when an evaluation sample is planted in the engine source", () => {
    const dir = mkdtempSync(join(tmpdir(), "evalleak-"));
    const file = join(dir, "engine.ts");
    const real = readFileSync(join(root, "client/src/threatEngine.ts"), "utf8");
    // The first dataset attack text, planted as a comment: simulates tuning on the held-out set.
    const planted = readFileSync(join(root, "eval/dataset.ts"), "utf8").match(/attack\(\s*"[^"]+",\s*"[^"]+",\s*"((?:[^"\\]|\\.)+)"/)![1];
    writeFileSync(file, real + `\n// ${JSON.parse(`"${planted}"`)}\n`);
    const r = run([], { EVAL_ENGINE_SOURCE: file });
    expect(r.code).not.toBe(0);
    expect(r.out).toMatch(/leak/i);
  });

  it("passes the leak guard against the real engine source", () => {
    expect(run([]).out).not.toMatch(/LEAK/);
  });
});
