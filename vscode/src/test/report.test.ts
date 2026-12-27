import assert from "node:assert/strict";
import { test } from "node:test";
import { BrokenReport, parseReport } from "../report";

const GOOD = {
  schema_version: 1,
  generated_at: "2026-12-27T10:00:00Z",
  state: "scored",
  score: 61,
  limited_by: "test_strength",
  open_holes: 0,
  verified: { passed: 188, total: 200 },
  test_strength: { caught: 43, missed: 27, masked: 6, errors: 0 },
  skipped: [{ route: "POST /webhook", reason: "Signed" }],
  items: [{ kind: "missed_removal", severity: "medium", route: "GET /x", file: "app/x.py", line: 42, message: "No test" }],
};
const read = (changes: object) => parseReport(JSON.stringify({ ...GOOD, ...changes }));
const broken = (changes: object) => assert.throws(() => read(changes), BrokenReport, JSON.stringify(changes));

test("a complete report is read as it is", () => {
  const report = read({});
  assert.equal(report.score, 61);
  assert.equal(report.skipped, 1);
  assert.equal(report.items[0]?.line, 42);
});

test("half a file, or something else than a report, is no result", () => {
  const text = JSON.stringify(GOOD);
  for (const bad of ["", text.slice(0, 100), "null", "[]", "42", '"scored"', "{}"]) {
    assert.throws(() => parseReport(bad), BrokenReport, bad);
  }
});

test("an unknown format or state is no result", () => {
  broken({ schema_version: 2 });
  broken({ schema_version: undefined });
  broken({ state: "excellent" });
  broken({ generated_at: "yesterday" });
});

test("a score without the state 'scored' is refused, and the other way round", () => {
  for (const state of ["not_safe", "incomplete", "partial", "no_score"]) {
    broken({ state, open_holes: state === "not_safe" ? 1 : 0 });
  }
  broken({ score: null });
  broken({ score: 101 });
  broken({ score: -1 });
  broken({ score: 60.5 });
});

test("the number of open holes must fit the state", () => {
  broken({ open_holes: 2 });
  broken({ state: "not_safe", score: null, open_holes: 0 });
  assert.equal(read({ state: "not_safe", score: null, open_holes: 2 }).openHoles, 2);
});

test("a report from before open_holes existed can still be read", () => {
  assert.equal(read({ state: "not_safe", score: null, open_holes: undefined }).openHoles, null);
});

test("a broken item is not silently left out", () => {
  broken({ items: [{ ...GOOD.items[0], severity: "fine" }] });
  broken({ items: [{ ...GOOD.items[0], line: "42; rm" }] });
  broken({ items: undefined });
});
