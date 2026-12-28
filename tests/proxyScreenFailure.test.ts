import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import type { ProxyConfig } from "../client/src/proxyConfig";
import type { ScreeningResult } from "../client/src/screenInteraction";
import { startStdioProxy } from "../server/proxy/stdioProxy";

const base: ProxyConfig = {
  upstreams: [{ name: "gh", server: "github" }],
  blockThreshold: 70,
  monitorOnly: false,
  onEngineError: "fail-closed",
};

const boom = () => {
  throw new Error("boom");
};

function harness(config: ProxyConfig = base) {
  const agentIn = new PassThrough(), agentOut = new PassThrough();
  const upstreamIn = new PassThrough(), upstreamOut = new PassThrough();
  const toAgent: Buffer[] = [], toUpstream: Buffer[] = [], screened: ScreeningResult[] = [];
  agentOut.on("data", (b) => toAgent.push(b));
  upstreamIn.on("data", (b) => toUpstream.push(b));
  startStdioProxy({
    agentIn, agentOut, upstreamIn, upstreamOut,
    config, upstream: config.upstreams[0],
    screen: boom,
    onScreened: (r) => screened.push(r),
  });
  return {
    agentIn, upstreamOut, screened,
    tick: () => new Promise((r) => setTimeout(r, 20)),
    sent: () => Buffer.concat(toUpstream).toString(),
    got: () => Buffer.concat(toAgent).toString(),
  };
}

const request = `${JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { q: "hello" } })}\n`;
const response = `${JSON.stringify({ jsonrpc: "2.0", id: 4, result: { text: "hello" } })}\n`;

describe("the screening function itself throws", () => {
  it("fail-closed: refuses the request and reports the failure", async () => {
    const h = harness();
    h.agentIn.write(request);
    await h.tick();
    expect(h.sent()).toBe("");
    const err = JSON.parse(h.got());
    expect(err.id).toBe(4);
    expect(err.error.data.interactionId).toBe(h.screened[0].interactionId);
    expect(h.screened[0]).toMatchObject({ decision: "block", analysis: null });
  });

  it("fail-closed: withholds a response from the agent", async () => {
    const h = harness();
    h.upstreamOut.write(response);
    await h.tick();
    const err = JSON.parse(h.got());
    expect(err.result).toBeUndefined();
    expect(err.error.data.category).toBe("Screening Unavailable");
  });

  it("fail-open: forwards the original bytes", async () => {
    const h = harness({ ...base, onEngineError: "fail-open" });
    h.agentIn.write(request);
    await h.tick();
    expect(h.sent()).toBe(request);
    expect(h.got()).toBe("");
    expect(h.screened[0]).toMatchObject({ decision: "allow", analysis: null });
  });

  it("monitor-only never blocks, even fail-closed", async () => {
    const h = harness({ ...base, monitorOnly: true });
    h.agentIn.write(request);
    await h.tick();
    expect(h.sent()).toBe(request);
  });
});
