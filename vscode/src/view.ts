/** Turns a report into what is shown. No VS Code in here, so that it can be tested on its own. */

import * as path from "node:path";
import { SEVERITIES, type Item, type Report } from "./report";

/** What the extension knows right now. */
export type Result =
  | { kind: "none"; reason: string }
  | { kind: "report"; report: Report; outdated: boolean };

export interface Group {
  title: string;
  items: Item[];
}

const TITLES: Record<string, string> = {
  "finding/high": "Access that should be refused",
  "unruled/high": "Routes without a rule",
  "finding/low": "Refused, but should be allowed",
  "missed_removal/medium": "Checks that no test would miss",
  "inconclusive/medium": "Inconclusive, so nothing is proven",
  "error_removal/medium": "Checks that could not be tried",
  "masked_removal/low": "Checks hidden behind a second check",
};

export function statusText(result: Result): string {
  if (result.kind === "none") {
    return "RouteGuard: no result";
  }
  return stateText(result.report) + (result.outdated ? " (out of date)" : "");
}

function stateText(report: Report): string {
  switch (report.state) {
    case "scored":
      return `Access ${report.score}`;
    case "not_safe":
      return report.openHoles === null ? "NOT SAFE" : `NOT SAFE: ${report.openHoles}`;
    case "incomplete":
      return "INCOMPLETE";
    case "partial":
      return "PARTIAL";
    case "no_score":
      return "NO SCORE";
  }
}

/** Only numbers that are in the report. */
export function details(result: Result): string {
  if (result.kind === "none") {
    return result.reason;
  }
  const { report, outdated } = result;
  const lines = [];
  if (outdated) {
    lines.push("Out of date: the code or the policy changed after this run.");
  }
  if (report.verified) {
    lines.push(`Verified: ${report.verified.passed} of ${report.verified.total} boundaries`);
  }
  if (report.testStrength) {
    const { caught, missed, masked, errors } = report.testStrength;
    lines.push(`Removed checks: ${caught} caught, ${missed} missed, ${masked} masked, ${errors} errors`);
  } else {
    lines.push("Test strength: unknown");
  }
  if (report.limitedBy) {
    lines.push(`Limited by: ${report.limitedBy.replaceAll("_", " ")}`);
  }
  if (report.skipped) {
    lines.push(`Skipped routes, not tested: ${report.skipped}`);
  }
  lines.push(`Last run: ${report.generatedAt.toLocaleString()}`);
  return lines.join("\n");
}

/** The "Fix next" list, worst first. A kind this version doesn't know is still shown. */
export function groups(items: Item[]): Group[] {
  const order = Object.keys(TITLES);
  const found = new Map<string, Item[]>();
  for (const item of items) {
    const key = `${item.kind}/${item.severity}`;
    found.set(key, [...(found.get(key) ?? []), item]);
  }
  const rank = (key: string) => {
    const known = order.indexOf(key);
    return known >= 0 ? known : order.length + SEVERITIES.findIndex((severity) => key.endsWith(`/${severity}`));
  };
  return [...found]
    .sort(([a], [b]) => rank(a) - rank(b))
    .map(([key, list]) => ({ title: TITLES[key] ?? `Other: ${list[0]?.kind}`, items: list }));
}

/** The Problems panel shows findings and missed removals. Everything else is only in the list. */
export function isProblem(item: Item): boolean {
  return item.kind === "finding" || item.kind === "missed_removal";
}

/** The full path of a file named in the report, or null if it lies outside the workspace. */
export function fileInside(workspace: string, folder: string, file: string): string | null {
  const full = path.resolve(folder, file);
  return isInside(workspace, full) ? full : null;
}

export function isInside(parent: string, child: string): boolean {
  const relative = path.relative(parent, child);
  return relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}

export function isOutdated(generatedAt: Date, changes: number[]): boolean {
  return changes.some((time) => time > generatedAt.getTime());
}
