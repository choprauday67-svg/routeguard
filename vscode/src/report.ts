/** Reads report.json. Anything that isn't exactly as expected counts as no result, never as a good one. */

export const STATES = ["scored", "not_safe", "incomplete", "partial", "no_score"] as const;
export const SEVERITIES = ["high", "medium", "low"] as const;

export type State = (typeof STATES)[number];
export type Severity = (typeof SEVERITIES)[number];

export interface Item {
  kind: string;
  severity: Severity;
  route: string;
  file: string | null;
  line: number | null;
  message: string;
}

export interface Report {
  generatedAt: Date;
  state: State;
  score: number | null;
  limitedBy: string | null;
  /** Missing in reports from before this field existed, and unknown when nothing was tested. */
  openHoles: number | null;
  verified: { passed: number; total: number } | null;
  testStrength: { caught: number; missed: number; masked: number; errors: number } | null;
  skipped: number;
  items: Item[];
}

export class BrokenReport extends Error {}

export function parseReport(text: string): Report {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new BrokenReport("report.json is not valid JSON");
  }
  const report = object(data, "the report");
  if (report.schema_version !== 1) {
    throw new BrokenReport("report.json was written by a RouteGuard version that this extension does not know");
  }
  const generatedAt = new Date(string(report.generated_at, "generated_at"));
  check(!Number.isNaN(generatedAt.getTime()), "generated_at");

  const state = oneOf(STATES, report.state, "state");
  const score = report.score === null ? null : count(report.score, "score");
  // A number next to an open hole would be the worst mistake this extension could make.
  check((state === "scored") === (score !== null) && (score ?? 0) <= 100, "score");
  const openHoles = report.open_holes == null ? null : count(report.open_holes, "open_holes");
  check(openHoles === null || (state === "not_safe") === openHoles > 0, "open_holes");

  return {
    generatedAt,
    state,
    score,
    limitedBy: report.limited_by === null ? null : string(report.limited_by, "limited_by"),
    openHoles,
    verified: report.verified === null ? null : counts(report.verified, ["passed", "total"], "verified"),
    testStrength:
      report.test_strength === null
        ? null
        : counts(report.test_strength, ["caught", "missed", "masked", "errors"], "test_strength"),
    skipped: array(report.skipped, "skipped").length,
    items: array(report.items, "items").map(item),
  };
}

function item(value: unknown): Item {
  const entry = object(value, "items");
  const line = entry.line == null ? null : count(entry.line, "line");
  return {
    kind: string(entry.kind, "kind"),
    severity: oneOf(SEVERITIES, entry.severity, "severity"),
    route: string(entry.route, "route"),
    file: entry.file == null ? null : string(entry.file, "file"),
    line: line === 0 ? null : line,
    message: string(entry.message, "message"),
  };
}

function check(condition: boolean, name: string): asserts condition {
  if (!condition) {
    throw new BrokenReport(`report.json has an unexpected value for ${name}`);
  }
}

function object(value: unknown, name: string): Record<string, unknown> {
  check(typeof value === "object" && value !== null && !Array.isArray(value), name);
  return value as Record<string, unknown>;
}

function array(value: unknown, name: string): unknown[] {
  check(Array.isArray(value), name);
  return value;
}

function string(value: unknown, name: string): string {
  check(typeof value === "string", name);
  return value;
}

function count(value: unknown, name: string): number {
  check(Number.isSafeInteger(value) && (value as number) >= 0, name);
  return value as number;
}

function counts<K extends string>(value: unknown, names: readonly K[], name: string): Record<K, number> {
  const entry = object(value, name);
  return Object.fromEntries(names.map((key) => [key, count(entry[key], `${name}.${key}`)])) as Record<K, number>;
}

function oneOf<T extends string>(allowed: readonly T[], value: unknown, name: string): T {
  const found = allowed.find((option) => option === value);
  check(found !== undefined, name);
  return found;
}
