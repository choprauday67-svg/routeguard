import assert from "node:assert/strict";
import * as path from "node:path";
import { test } from "node:test";
import { STATES, type Item, type Report } from "../report";
import { details, fileInside, groups, isInside, isOutdated, isProblem, statusText, type Result } from "../view";

const REPORT: Report = {
  generatedAt: new Date("2026-12-27T10:00:00Z"),
  state: "partial",
  score: null,
  limitedBy: null,
  openHoles: 0,
  verified: { passed: 50, total: 52 },
  testStrength: null,
  skipped: 0,
  items: [],
};
const shown = (changes: Partial<Report>, outdated = false): Result => ({
  kind: "report",
  report: { ...REPORT, ...changes },
  outdated,
});
const item = (kind: string, severity: Item["severity"], route = "GET /x"): Item => ({
  kind, severity, route, file: "x.py", line: 1, message: "m",
});

test("the status bar for every state", () => {
  assert.equal(statusText(shown({ state: "scored", score: 61 })), "Access 61");
  assert.equal(statusText(shown({ state: "not_safe", openHoles: 2 })), "NOT SAFE: 2");
  assert.equal(statusText(shown({ state: "not_safe", openHoles: null })), "NOT SAFE");
  assert.equal(statusText(shown({ state: "incomplete" })), "INCOMPLETE");
  assert.equal(statusText(shown({ state: "partial" })), "PARTIAL");
  assert.equal(statusText(shown({ state: "no_score" })), "NO SCORE");
  assert.equal(statusText({ kind: "none", reason: "x" }), "RouteGuard: no result");
});

test("no state except 'scored' ever shows a score", () => {
  for (const state of STATES.filter((name) => name !== "scored")) {
    assert.doesNotMatch(statusText(shown({ state, score: 99, openHoles: 1 })), /99|Access/);
  }
});

test("an old result says so everywhere", () => {
  assert.equal(statusText(shown({ state: "scored", score: 61 }, true)), "Access 61 (out of date)");
  assert.match(details(shown({}, true)), /^Out of date/);
});

test("the details show what was not tested", () => {
  const text = details(shown({ skipped: 3 }));
  assert.match(text, /50 of 52/);
  assert.match(text, /Test strength: unknown/);
  assert.match(text, /not tested: 3/);
});

test("the list starts with open holes and leaves nothing out", () => {
  const items = [
    item("masked_removal", "low"), item("something_new", "high"), item("missed_removal", "medium"),
    item("finding", "low"), item("inconclusive", "medium"), item("finding", "high"), item("unruled", "high"),
  ];
  const result = groups(items);
  assert.equal(result[0]?.title, "Access that should be refused");
  assert.equal(result.at(-1)?.title, "Other: something_new");
  assert.equal(result.flatMap((group) => group.items).length, items.length);
});

test("only findings and missed removals are problems", () => {
  const kinds = ["finding", "missed_removal", "unruled", "inconclusive", "masked_removal", "error_removal"];
  assert.deepEqual(kinds.filter((kind) => isProblem(item(kind, "high"))), ["finding", "missed_removal"]);
});

test("a report can't point to a file outside the workspace", () => {
  const workspace = path.resolve("work");
  const app = path.join(workspace, "backend");
  assert.equal(fileInside(workspace, app, "app/x.py"), path.join(app, "app", "x.py"));
  assert.equal(fileInside(workspace, app, "../shared/x.py"), path.join(workspace, "shared", "x.py"));
  assert.equal(fileInside(workspace, app, "../../secret.txt"), null);
  assert.equal(fileInside(workspace, app, path.resolve("other", "x.py")), null);
  assert.equal(isInside(workspace, `${workspace}-other`), false);
  assert.equal(isInside(workspace, workspace), true);
  assert.equal(isInside(workspace, path.join(workspace, "..hidden")), true);
});

test("one newer file is enough to be out of date", () => {
  const time = REPORT.generatedAt.getTime();
  assert.equal(isOutdated(REPORT.generatedAt, [0, time - 1, time]), false);
  assert.equal(isOutdated(REPORT.generatedAt, [0, time + 1]), true);
});
