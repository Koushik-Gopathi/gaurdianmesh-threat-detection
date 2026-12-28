import { describe, expect, it } from "vitest";
import { matchesAuditFilters, screeningFailure } from "../client/src/lib/screeningFailure";
import { auditCsv, auditJson, prepareExport } from "../client/src/lib/historyExport";
import { prepareImport } from "../client/src/lib/historyImport";
import { buildReplaySteps } from "../client/src/lib/replaySteps";
import { createMemoryBackend, createHistoryStore, type AnalysisRecord } from "../client/src/lib/historyStore";
import { createInteractionRecorder } from "../server/proxy/recordInteractions";

/** The record the proxy really writes when the engine throws. */
function failed(decision: "allow" | "block", id = `fail-${decision}`): AnalysisRecord {
  const store = createHistoryStore(createMemoryBackend());
  createInteractionRecorder(store, { upstream: "files" })(
    { interactionId: id, direction: "request", decision, analysis: null } as never,
    { content: "read /etc/passwd", server: "filesystem" } as never,
  );
  return store.list()[0];
}

const clean: AnalysisRecord = {
  id: "ok", input: "hello", riskScore: 0, confidence: 90, category: "No Threat", detectedThreats: [],
  signals: [], explanation: "Nothing matched.", recommendation: "Safe to proceed.",
  timestamp: "2026-12-01T10:00:00.000Z", status: "SAFE", decision: "allowed",
};

describe("screeningFailure", () => {
  it("is null for a genuine SAFE verdict", () => {
    expect(screeningFailure(clean)).toBeNull();
  });

  it("says a forwarded failure reached its destination unscreened", () => {
    expect(screeningFailure(failed("allow"))).toEqual({
      headline: "Screening did not run",
      label: "Forwarded unscreened",
      detail: "The engine failed, so there is no verdict. The proxy allowed it through without screening; review it manually.",
      band: "MEDIUM RISK",
    });
  });

  it("says a refused failure was blocked", () => {
    expect(screeningFailure(failed("block"))).toMatchObject({
      label: "Blocked unscreened",
      detail: "The engine failed, so there is no verdict. The proxy blocked it without screening.",
      band: "HIGH RISK",
    });
  });

  it("does not guess when the proxy action was not recorded", () => {
    const { enforced: _, ...record } = failed("allow");
    expect(screeningFailure(record)).toMatchObject({ label: "Unscreened", band: "MEDIUM RISK" });
  });
});

describe("matchesAuditFilters", () => {
  const all = [clean, failed("allow"), failed("block")];
  const ids = (f: Partial<Parameters<typeof matchesAuditFilters>[1]>) =>
    all.filter((r) => matchesAuditFilters(r, { search: "", risk: "all", decision: "all", ...f })).map((r) => r.id);

  it("never lists a failure under a risk level", () => {
    expect(ids({ risk: "SAFE" })).toEqual(["ok"]);
    expect(ids({ risk: "HIGH RISK" })).toEqual([]);
  });

  it("can list only the failures", () => {
    expect(ids({ risk: "unscreened" })).toEqual(["fail-allow", "fail-block"]);
  });

  it("keeps the decision filter about what actually happened", () => {
    expect(ids({ decision: "allowed" })).toEqual(["ok", "fail-allow"]);
  });

  it("finds failures by searching for what the list shows", () => {
    expect(ids({ search: "unscreened" })).toEqual(["fail-allow", "fail-block"]);
    expect(ids({ search: "did not run" })).toEqual(["fail-allow", "fail-block"]);
  });
});

describe("exports", () => {
  const rows = () => auditCsv([failed("allow"), clean]).split("\n").map((line) => line.split(","));

  it("CSV flags a failure and leaves the unmeasured cells empty", () => {
    const [header, bad, good] = rows();
    const cell = (row: string[], name: string) => row[header.indexOf(name)];
    expect(cell(bad, "screening_error")).toBe('"true"');
    expect(cell(bad, "enforced")).toBe('"allowed"');
    expect(cell(bad, "status")).toBe('"NOT SCREENED"');
    expect(cell(bad, "risk_score")).toBe('""');
    expect(cell(bad, "confidence")).toBe('""');
    expect(cell(bad, "category")).toBe('"Screening failed"');
    expect(cell(good, "screening_error")).toBe('"false"');
    expect(cell(good, "risk_score")).toBe('"0"');
    expect(cell(good, "category")).toBe('"No Threat"');
  });

  it.each([
    ["audit", (r: AnalysisRecord[]) => auditJson(r)],
    ["Settings", (r: AnalysisRecord[]) => (prepareExport(r) as { json: string }).json],
  ])("%s JSON carries the flag and no measured-looking values", (_, toJson) => {
    const [bad, good] = JSON.parse(toJson([failed("allow"), clean]));
    expect(bad).toMatchObject({ screeningError: true, enforced: "allowed", riskScore: null, confidence: null, status: null, category: null });
    expect(good).toEqual(clean);
  });

  it("imports its own export back as the same records", () => {
    const records = [failed("allow"), failed("block"), clean];
    const result = prepareImport(auditJson(records), []);
    if (!result.ok) throw new Error(result.message);
    expect(result.records).toHaveLength(3);
    expect(result.records).toEqual(expect.arrayContaining(records));
  });

  it("still rejects a missing score on a record that was screened", () => {
    expect(prepareImport(JSON.stringify([{ ...clean, riskScore: null }]), []).ok).toBe(false);
  });
});

describe("replay", () => {
  it("has no steps for a verdict that was never reached", () => {
    expect(buildReplaySteps(failed("allow"), "Filesystem MCP")).toEqual([]);
    expect(buildReplaySteps(failed("block"), "Filesystem MCP")).toEqual([]);
  });
});
