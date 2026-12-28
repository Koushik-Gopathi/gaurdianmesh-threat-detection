import { describe, expect, it } from "vitest";
import type { AnalysisRecord } from "../client/src/lib/historyStore";
import { computeDashboardStats } from "../client/src/lib/dashboardStats";

const NOW = new Date(2026, 0, 15, 12, 30).getTime();
const HOUR = 3600_000;

function rec(over: Partial<AnalysisRecord> & { ageHours?: number }): AnalysisRecord {
  const { ageHours = 1, ...rest } = over;
  return {
    id: Math.random().toString(36),
    input: "x",
    timestamp: new Date(NOW - ageHours * HOUR).toISOString(),
    status: "SAFE",
    decision: "allowed",
    riskScore: 0,
    confidence: 0.9,
    category: "None",
    signals: [],
    ...rest,
  } as AnalysisRecord;
}

describe("computeDashboardStats", () => {
  it("empty history: zeros, no risk level, full trust", () => {
    const s = computeDashboardStats([], NOW);
    expect(s.threatsToday).toBe(0);
    expect(s.blockedToday).toBe(0);
    expect(s.allowedToday).toBe(0);
    expect(s.servers).toBe(0);
    expect(s.riskLevel).toBe("—");
    expect(s.trust).toBe(100);
    expect(s.distribution).toEqual([]);
    expect(s.timeline).toHaveLength(12);
  });

  it("counts only the last 24h for today figures", () => {
    const s = computeDashboardStats(
      [
        rec({ status: "HIGH RISK", decision: "blocked", riskScore: 90, category: "Injection" }),
        rec({ status: "MEDIUM RISK", decision: "warning", riskScore: 50, category: "Injection", ageHours: 3 }),
        rec({ status: "HIGH RISK", decision: "blocked", riskScore: 90, ageHours: 48 }),
        rec({}),
      ],
      NOW,
    );
    expect(s.threatsToday).toBe(2);
    expect(s.blockedToday).toBe(1);
    expect(s.allowedToday).toBe(1);
  });

  it("counts distinct non-empty servers across all history", () => {
    const s = computeDashboardStats(
      [rec({ server: "github" }), rec({ server: "github" }), rec({ server: "slack", ageHours: 99 }), rec({ server: undefined })],
      NOW,
    );
    expect(s.servers).toBe(2);
  });

  it("trust is the rounded share of allowed decisions", () => {
    const s = computeDashboardStats(
      [rec({}), rec({}), rec({ decision: "blocked", status: "HIGH RISK" })],
      NOW,
    );
    expect(s.trust).toBe(67);
  });

  it.each([
    [61, "High"],
    [60, "Medium"],
    [31, "Medium"],
    [30, "Low"],
    [0, "Low"],
  ])("avg recent risk %i -> %s", (score, level) => {
    expect(computeDashboardStats([rec({ riskScore: score })], NOW).riskLevel).toBe(level);
  });

  it("risk level averages only the 10 newest scans", () => {
    const recent = Array.from({ length: 10 }, () => rec({ riskScore: 0 }));
    const old = Array.from({ length: 5 }, () => rec({ riskScore: 100 }));
    expect(computeDashboardStats([...recent, ...old], NOW).riskLevel).toBe("Low");
  });

  it("distribution ranks flagged categories by count with percentages", () => {
    const s = computeDashboardStats(
      [
        rec({ status: "HIGH RISK", category: "A" }),
        rec({ status: "HIGH RISK", category: "B" }),
        rec({ status: "LOW RISK", category: "B" }),
        rec({ status: "HIGH RISK", category: "B" }),
        rec({ category: "Ignored" }),
      ],
      NOW,
    );
    expect(s.distribution.map((d) => [d.name, d.value, d.pct])).toEqual([
      ["B", 3, 75],
      ["A", 1, 25],
    ]);
  });

  it("timeline buckets threats and blocks into 2h slots", () => {
    const s = computeDashboardStats(
      [
        rec({ status: "HIGH RISK", decision: "blocked", ageHours: 0.5 }),
        rec({ status: "MEDIUM RISK", decision: "warning", ageHours: 0.6 }),
        rec({ status: "HIGH RISK", decision: "blocked", ageHours: 20 }),
      ],
      NOW,
    );
    const total = s.timeline.reduce((a, b) => ({ threats: a.threats + b.threats, blocked: a.blocked + b.blocked }), { threats: 0, blocked: 0 });
    expect(total).toEqual({ threats: 3, blocked: 2 });
    expect(s.timeline[11].threats).toBe(2);
  });

  it("trust band maps to risk bands", () => {
    expect(computeDashboardStats([rec({})], NOW).trustBand).toBe("SAFE");
    expect(computeDashboardStats([rec({}), rec({}), rec({}), rec({ decision: "blocked" })], NOW).trustBand).toBe("MEDIUM RISK");
    expect(computeDashboardStats([rec({ decision: "blocked" })], NOW).trustBand).toBe("HIGH RISK");
  });
});

describe("screening failures are not scans", () => {
  // What the recorder writes when the engine throws: placeholder score 0, "No Threat".
  const failedOpen = () => rec({ screeningError: true, category: "No Threat" });
  const failedClosed = () => rec({ screeningError: true, category: "No Threat", status: "HIGH RISK", decision: "blocked" });

  it("leaves every scored figure as if the placeholders were not there", () => {
    const real = [
      rec({ status: "HIGH RISK", decision: "blocked", riskScore: 90, category: "Injection" }),
    ];
    const clean = computeDashboardStats(real, NOW);
    const noisy = computeDashboardStats([failedOpen(), failedClosed(), ...real, failedOpen()], NOW);
    expect(noisy).toEqual({ ...clean, screeningFailures: 3 });
    expect(noisy.trust).toBe(0);
    expect(noisy.riskLevel).toBe("High");
    expect(noisy.distribution.map((d) => d.name)).toEqual(["Injection"]);
  });

  it("reports no trust score at all during a total outage", () => {
    const s = computeDashboardStats([failedOpen(), failedOpen()], NOW);
    expect(s.trust).toBeNull();
    expect(s.riskLevel).toBe("—");
    expect(s.screeningFailures).toBe(2);
  });
});
