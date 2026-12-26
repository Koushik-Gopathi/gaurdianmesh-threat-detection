import { describe, expect, it } from "vitest";
import { decisionStyle, riskStyle, RISK_BANDS } from "../client/src/lib/riskStyle";

describe("riskStyle: one band-to-colour mapping", () => {
  it.each([
    ["SAFE", "border-teal/30", "text-teal", "#00D4AA"],
    ["LOW RISK", "border-yellow-500/30", "text-yellow-500", "#EAB308"],
    ["MEDIUM RISK", "border-amber/30", "text-amber", "#F59E0B"],
    ["HIGH RISK", "border-crimson/30", "text-crimson", "#EF4444"],
  ] as const)("%s", (band, ring, text, stroke) => {
    expect(riskStyle(band)).toEqual({ ring, text, stroke });
  });

  it("covers every band exactly once", () => {
    expect([...RISK_BANDS]).toEqual(["SAFE", "LOW RISK", "MEDIUM RISK", "HIGH RISK"]);
  });

  it("maps each decision to a label and colour classes", () => {
    expect(decisionStyle("blocked")).toEqual({ label: "Blocked", cls: "bg-crimson/15 text-crimson border-crimson/30" });
    expect(decisionStyle("warning")).toEqual({ label: "Held for review", cls: "bg-amber/15 text-amber border-amber/30" });
    expect(decisionStyle("allowed")).toEqual({ label: "Allowed", cls: "bg-teal/15 text-teal border-teal/30" });
  });
});
