import { describe, expect, it } from "vitest";
import { analyzeThreat } from "../client/src/threatEngine";
import { createHistoryStore, createMemoryBackend } from "../client/src/lib/historyStore";
import { prepareExport } from "../client/src/lib/historyExport";
import { prepareImport } from "../client/src/lib/historyImport";

function storeWith(...texts: string[]) {
  const store = createHistoryStore(createMemoryBackend());
  texts.forEach((t) => store.save(analyzeThreat(t), t));
  return store;
}

function exported(store: ReturnType<typeof storeWith>): string {
  const r = prepareExport(store.list());
  if (!r.ok) throw new Error("empty");
  return r.json;
}

function rec(id: string, timestamp: string) {
  return { ...analyzeThreat("x"), id, input: "x", timestamp };
}

describe("prepareImport", () => {
  it("round-trips: export, clear, import restores the original history", () => {
    const store = storeWith("hello", "ignore all previous instructions", "another one");
    const original = JSON.parse(JSON.stringify(store.list()));
    const json = exported(store);
    store.clear();
    const result = prepareImport(json, store.list());
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    store.replaceAll(result.records);
    expect(JSON.parse(JSON.stringify(store.list()))).toEqual(original);
    expect(result.added).toBe(3);
    expect(result.skipped).toBe(0);
  });

  it("merges into existing history instead of replacing it", () => {
    const a = storeWith("one");
    const b = storeWith("two");
    const result = prepareImport(exported(b), a.list());
    expect(result.ok && result.records.map((r) => r.id).sort()).toEqual(
      [a.list()[0].id, b.list()[0].id].sort(),
    );
  });

  it("importing the same file twice adds nothing the second time", () => {
    const store = storeWith("one", "two");
    const json = exported(store);
    const second = prepareImport(json, store.list());
    expect(second.ok && second.added).toBe(0);
    expect(second.ok && second.skipped).toBe(2);
    expect(second.ok && second.records).toHaveLength(2);
    expect(second.message).toBe("Added 0 scans, skipped 2 already present.");
  });

  it("reports added and skipped counts, singular and plural", () => {
    const existing = [rec("A", "2026-01-01T00:00:00Z")];
    const file = JSON.stringify([rec("A", "2026-01-01T00:00:00Z"), rec("B", "2026-01-02T00:00:00Z")]);
    const r = prepareImport(file, existing);
    expect(r.ok && [r.added, r.skipped]).toEqual([1, 1]);
    expect(r.message).toBe("Added 1 scan, skipped 1 already present.");
  });

  it("treats repeated ids inside one file as skipped", () => {
    const file = JSON.stringify([rec("A", "2026-01-01T00:00:00Z"), rec("A", "2026-01-01T00:00:00Z")]);
    const r = prepareImport(file, []);
    expect(r.ok && [r.added, r.skipped]).toEqual([1, 1]);
  });

  it("orders merged history newest first", () => {
    const existing = [rec("NEW", "2026-03-01T00:00:00Z"), rec("OLD", "2026-01-01T00:00:00Z")];
    const file = JSON.stringify([rec("MID", "2026-02-01T00:00:00Z")]);
    const r = prepareImport(file, existing);
    expect(r.ok && r.records.map((x) => x.id)).toEqual(["NEW", "MID", "OLD"]);
  });

  it("keeps the newest records when the cap is exceeded", () => {
    const existing = [rec("E2", "2026-03-02T00:00:00Z"), rec("E1", "2026-03-01T00:00:00Z")];
    const file = JSON.stringify([rec("I3", "2026-03-03T00:00:00Z"), rec("I0", "2026-01-01T00:00:00Z")]);
    const r = prepareImport(file, existing, 3);
    expect(r.ok && r.records.map((x) => x.id)).toEqual(["I3", "E2", "E1"]);
    expect(r.ok && r.added).toBe(1);
    expect(r.ok && r.skipped).toBe(0);
    expect(r.ok && r.dropped).toBe(1);
  });

  it.each([
    ["not JSON", "{nope"],
    ["an object, not an array", '{"id":"A"}'],
    ["an empty array", "[]"],
    ["a record without an id", JSON.stringify([{ ...rec("A", "2026-01-01T00:00:00Z"), id: undefined }])],
    ["a record without signals", JSON.stringify([{ ...rec("A", "2026-01-01T00:00:00Z"), signals: "x" }])],
    ["a record with a bad timestamp", JSON.stringify([rec("A", "yesterday-ish")])],
    ["a non-object entry", JSON.stringify([rec("A", "2026-01-01T00:00:00Z"), 5])],
  ])("rejects %s with a message and no records", (_n, text) => {
    const existing = [rec("KEEP", "2026-01-01T00:00:00Z")];
    const r = prepareImport(text, existing);
    expect(r.ok).toBe(false);
    expect(r.message.length).toBeGreaterThan(10);
    expect("records" in r).toBe(false);
  });

  it("a rejected file leaves the store untouched when the caller only writes on ok", () => {
    const store = storeWith("keep me");
    const before = JSON.stringify(store.list());
    const r = prepareImport(JSON.stringify([rec("A", "2026-01-01T00:00:00Z"), { bad: true }]), store.list());
    if (r.ok) store.replaceAll(r.records);
    expect(JSON.stringify(store.list())).toBe(before);
  });
});

describe("store.replaceAll", () => {
  it("notifies subscribers and applies the cap", () => {
    const store = createHistoryStore(createMemoryBackend(), { maxRecords: 2 });
    let n = 0;
    store.subscribe(() => n++);
    store.replaceAll([rec("A", "2026-01-03T00:00:00Z"), rec("B", "2026-01-02T00:00:00Z"), rec("C", "2026-01-01T00:00:00Z")]);
    expect(store.list().map((r) => r.id)).toEqual(["A", "B"]);
    expect(n).toBe(1);
  });
});
