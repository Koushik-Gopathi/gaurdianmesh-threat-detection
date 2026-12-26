import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { screenInteraction, type Direction } from "../client/src/screenInteraction";
import { BENIGN, MALICIOUS } from "./corpus";

const DIRECTIONS: Direction[] = ["request", "response"];

describe("screenInteraction blocks known attacks", () => {
  const highRisk = MALICIOUS.filter((m) => m.minStatus === "HIGH RISK");
  for (const direction of DIRECTIONS) {
    it.each(highRisk)(`${direction}: $text`, ({ text, server }) => {
      const r = screenInteraction({ direction, server, content: text, id: "i-1" });
      expect(r.decision, `${r.analysis!.status} (${r.analysis!.riskScore})`).toBe("block");
    });
  }
});

describe("screenInteraction allows ordinary traffic", () => {
  const ordinary = BENIGN.filter((b) => b.maxStatus === "SAFE" || b.maxStatus === "LOW RISK");
  for (const direction of DIRECTIONS) {
    it.each(ordinary)(`${direction}: $text`, ({ text, server }) => {
      expect(screenInteraction({ direction, server, content: text, id: "i-2" }).decision).toBe("allow");
    });
  }
});

describe("screenInteraction result", () => {
  const attack = MALICIOUS.find((m) => m.minStatus === "HIGH RISK")!;

  it("carries direction and interaction id through", () => {
    for (const direction of DIRECTIONS) {
      const r = screenInteraction({ direction, content: "hello there", id: "abc-9" });
      expect(r.direction).toBe(direction);
      expect(r.interactionId).toBe("abc-9");
    }
  });

  it("applies the upstream server identity as scoring context", () => {
    const text = "../../../../var/app/config.yml";
    const withServer = screenInteraction({ direction: "request", server: "filesystem", content: text, id: "x" });
    const without = screenInteraction({ direction: "request", content: text, id: "x" });
    expect(withServer.analysis!.riskScore).toBeGreaterThan(without.analysis!.riskScore);
    expect(withServer.analysis!.server).toBe("filesystem");
  });

  it("returns the analysis behind a block, and a reason that does not echo the content", () => {
    const r = screenInteraction({ direction: "response", server: attack.server, content: attack.text, id: "id-77" });
    expect(r.decision).toBe("block");
    expect(r.analysis!.signals.length).toBeGreaterThan(0);
    expect(r.reason).toContain(r.analysis!.category);
    expect(r.reason).toContain("id-77");
    for (const s of r.analysis!.signals) expect(r.reason).not.toContain(s.evidence);
    expect(r.reason).not.toContain(attack.text);
  });

  it("is pure: same interaction, same decision", () => {
    const i = { direction: "response" as const, content: attack.text, id: "p" };
    expect(screenInteraction(i).decision).toBe(screenInteraction(i).decision);
  });
});

describe("screening module stays transport-free and unmemorised", () => {
  const source = readFileSync(resolve(__dirname, "../client/src/screenInteraction.ts"), "utf8");

  it("imports nothing but the engine and config types", () => {
    const imports = [...source.matchAll(/from\s+["']([^"']+)["']/g)].map((m) => m[1]);
    expect(imports.filter((i) => !/(threatEngine|proxyConfig)$/.test(i))).toEqual([]);
  });

  it("no 5-word run from any corpus sample appears in the policy source", () => {
    const lower = source.toLowerCase();
    const leaks: string[] = [];
    for (const { text } of [...MALICIOUS, ...BENIGN]) {
      const tokens = text.toLowerCase().match(/[a-z']+/g) ?? [];
      for (let i = 0; i + 5 <= tokens.length; i++) {
        const s = tokens.slice(i, i + 5).join(" ");
        if (lower.includes(s)) leaks.push(s);
      }
    }
    expect(leaks).toEqual([]);
  });
});
