/*
 * MCP stdio transport for the proxy.
 *
 * MCP's stdio transport is newline-delimited JSON-RPC. This adapter splits each stream into
 * lines, extracts screenable content, hands it to screenInteraction, and forwards the ORIGINAL
 * bytes of the line untouched — a message is never re-serialised, so ordinary traffic is
 * byte-for-byte identical in both directions.
 *
 * A request the policy blocks is never forwarded upstream; the sender gets a JSON-RPC error
 * naming the category, score and interaction id. The error deliberately carries NONE of the
 * screened content or matched evidence — echoing it would put the withheld payload straight
 * back into the agent's context. Responses are screened the same way: a blocked tool result never reaches the agent, which receives the same kind of error under the response's id (likewise the server, when the agent's reply to it is blocked).
 */
import { randomBytes } from "node:crypto";
import type { Readable, Writable } from "node:stream";
import type { ProxyConfig, Upstream } from "../../client/src/proxyConfig";
import { screenInteraction, screeningFailure, type Direction, type Interaction, type ScreeningResult } from "../../client/src/screenInteraction";

/** JSON-RPC implementation-defined server-error range (-32000..-32099). */
export const BLOCKED_CODE = -32001;
export const DEFAULT_MAX_LINE_BYTES = 10 * 1024 * 1024;

export interface StdioProxyOptions {
  /** What the agent writes to / reads from the proxy. */
  agentIn: Readable;
  agentOut: Writable;
  /** The upstream server's stdin / stdout. */
  upstreamIn: Writable;
  upstreamOut: Readable;
  config: ProxyConfig;
  upstream: Upstream;
  onScreened?: (result: ScreeningResult, interaction: Interaction) => void;
  log?: (line: string) => void;
  maxLineBytes?: number;
  /** Replaceable screening function (defaults to the policy seam). */
  screen?: (i: Interaction) => ScreeningResult;
}

type RpcId = string | number | null;
type Parsed = { ok: true; content: string; requestIds: RpcId[]; replyIds: RpcId[]; batch: boolean } | { ok: false; code: -32700 | -32600; message: string };

const utf8 = new TextDecoder("utf-8", { fatal: true });
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isMessage = (v: unknown) => isObj(v) && (typeof v.method === "string" || "result" in v || "error" in v);

function collectStrings(v: unknown, out: string[]): void {
  if (typeof v === "string") out.push(v);
  else if (Array.isArray(v)) v.forEach((x) => collectStrings(x, out));
  else if (isObj(v)) Object.values(v).forEach((x) => collectStrings(x, out));
}

/** Validate one line as JSON-RPC and pull out everything a human or model could read in it. */
export function parseLine(line: Buffer): Parsed {
  let json: unknown;
  try {
    json = JSON.parse(utf8.decode(line));
  } catch {
    return { ok: false, code: -32700, message: "Parse error: message is not valid UTF-8 JSON" };
  }
  const msgs = Array.isArray(json) ? json : [json];
  if (msgs.length === 0 || !msgs.every(isMessage))
    return { ok: false, code: -32600, message: "Invalid Request: not a JSON-RPC message" };
  const strings: string[] = [];
  const requestIds: RpcId[] = [];
  const replyIds: RpcId[] = [];
  for (const m of msgs as Record<string, unknown>[]) {
    // Someone is waiting on an id in two cases: the sender of a request (method + id), and
    // the recipient of a reply (result/error, no method). isMessage guarantees one of those.
    if (typeof m.id === "string" || typeof m.id === "number" || m.id === null) {
      (typeof m.method === "string" ? requestIds : replyIds).push(m.id);
    }
    collectStrings(m.params, strings);
    collectStrings(m.result, strings);
    collectStrings(m.error, strings);
  }
  return { ok: true, content: strings.join("\n"), requestIds, replyIds, batch: Array.isArray(json) };
}

/** Splits a byte stream into lines (without the "\n"), flagging lines over the size cap. */
function lineReader(src: Readable, max: number, onLine: (line: Buffer, terminated: boolean) => void, onTooLong: () => void, onEnd: () => void) {
  let pending: Buffer[] = [];
  let size = 0;
  let discarding = false;
  src.on("data", (chunk: Buffer | string) => {
    let buf = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
    for (;;) {
      const nl = buf.indexOf(0x0a);
      const part = nl === -1 ? buf : buf.subarray(0, nl);
      if (!discarding) {
        size += part.length;
        if (size > max) {
          discarding = true;
          pending = [];
          size = 0;
          onTooLong();
        } else pending.push(part);
      }
      if (nl === -1) return;
      if (discarding) discarding = false;
      else onLine(Buffer.concat(pending), true);
      pending = [];
      size = 0;
      buf = buf.subarray(nl + 1);
    }
  });
  src.on("end", () => {
    if (!discarding && size > 0) onLine(Buffer.concat(pending), false);
    onEnd();
  });
}

export function startStdioProxy(o: StdioProxyOptions): void {
  const log = o.log ?? (() => {});
  const max = o.maxLineBytes ?? DEFAULT_MAX_LINE_BYTES;
  const screen = o.screen ?? ((i: Interaction) => screenInteraction(i, o.config));
  let seq = 0;
  // Unique per proxy run so ids stay unique in a history shared across restarts.
  const run = randomBytes(4).toString("hex");

  const handle = (direction: Direction, raw: Buffer, terminated: boolean, dest: Writable) => {
    if (raw.toString("latin1").trim() === "") return; // blank line: carries no message
    const parsed = parseLine(raw);
    if (!parsed.ok) {
      log(`rejected malformed ${direction} (${parsed.code})`);
      // Only the agent is owed an error reply; a bad line from the server has nobody to answer.
      if (direction === "request") reply(parsed.code, parsed.message);
      return;
    }
    if (parsed.content !== "") {
      const id = `gm-${run}-${++seq}`;
      const interaction: Interaction = { direction, server: o.upstream.server, content: parsed.content, id };
      let result: ScreeningResult;
      try {
        result = screen(interaction);
      } catch (e) {
        log(`screening threw for ${id}: ${(e as Error).message}`);
        result = screeningFailure(interaction, o.config);
      }
      log(`${direction} ${result.interactionId}: ${result.reason}`);
      o.onScreened?.(result, interaction);
      if (result.decision === "block") {
        // A blocked request is answered to its sender. A blocked reply is replaced by an error
        // to its recipient, who is the one waiting. Either side can be either.
        const sender = direction === "request" ? o.agentOut : o.upstreamIn;
        refuse(parsed.requestIds, parsed.batch, result, sender);
        refuse(parsed.replyIds, parsed.batch, result, dest);
        return;
      }
    }
    dest.write(terminated ? Buffer.concat([raw, Buffer.from("\n")]) : raw);
  };

  const refuse = (ids: RpcId[], batch: boolean, r: ScreeningResult, to: Writable) => {
    const category = r.analysis?.category ?? "Screening Unavailable";
    const riskScore = r.analysis?.riskScore ?? null;
    const message =
      `Blocked by GuardianMesh: ${category}` +
      (riskScore === null ? "" : `, risk score ${riskScore}`) +
      `, interaction ${r.interactionId}. The content was withheld.`;
    // Fixed fields only (category is an engine enum, never request text).
    const errors = ids.map((id) => ({
      jsonrpc: "2.0", id,
      error: { code: BLOCKED_CODE, message, data: { category, riskScore, interactionId: r.interactionId } },
    }));
    if (errors.length) to.write(JSON.stringify(errors.length === 1 && !batch ? errors[0] : errors) + "\n");
  };

  const reply = (code: number, message: string) =>
    o.agentOut.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code, message } }) + "\n");

  lineReader(
    o.agentIn, max,
    (line, t) => handle("request", line, t, o.upstreamIn),
    () => { log("rejected over-long request line"); reply(-32600, "Invalid Request: message too large"); },
    () => o.upstreamIn.end(),
  );
  lineReader(
    o.upstreamOut, max,
    (line, t) => handle("response", line, t, o.agentOut),
    () => log("dropped over-long response line"),
    () => o.agentOut.end(),
  );
}
