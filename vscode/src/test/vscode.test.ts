/**
 * The whole way in a real VS Code: command, RouteGuard, report, screen. Uses the demo shop.
 *
 * `npm run test:vscode` runs this file in Node, which copies the demo to a new folder and opens VS Code with it, once
 * trusted and once not. VS Code then loads the same file and calls run(). It uses its own profile, so your settings
 * and extensions play no part. ROUTEGUARD_PYTHON and VSCODE_EXE can name other programs than the ones it looks for.
 */

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";
import { setTimeout as wait } from "node:timers/promises";
import type * as Vscode from "vscode";
import type { Shown } from "../extension";

const ROOT = path.resolve(__dirname, "..", "..", "..");
const { publisher, name, version } = require(path.join(ROOT, "vscode", "package.json"));
const ID = `${publisher}.${name}`;
const WINDOWS = process.platform === "win32";

// --- Inside VS Code ---

export async function run(): Promise<void> {
  const log = process.env.ROUTEGUARD_TEST_LOG!;
  const lines: string[] = [];
  try {
    const vscode: typeof Vscode = require("vscode");
    const steps = process.env.ROUTEGUARD_TEST_TRUSTED === "yes" ? trusted(vscode) : untrusted(vscode);
    for await (const step of steps) {
      lines.push(`ok    ${step}`);
    }
    lines.push("finished");
  } catch (error) {
    lines.push(`FAIL  ${error instanceof Error ? error.stack : error}`);
    throw error;
  } finally {
    writeFileSync(log, lines.join("\n"));
  }
}

async function until(what: string, condition: () => boolean, seconds = 20): Promise<void> {
  for (let left = seconds * 10; left > 0; left--) {
    if (condition()) {
      return;
    }
    await wait(100);
  }
  throw new Error(`Did not happen: ${what}`);
}

async function* untrusted(vscode: typeof Vscode): AsyncGenerator<string> {
  assert.equal(vscode.workspace.isTrusted, false);
  await wait(3000);
  assert.notEqual(vscode.extensions.getExtension(ID)?.isActive, true);
  yield "the extension is not active in an untrusted workspace";
  assert.ok(!(await vscode.commands.getCommands()).includes("routeguard.scan"));
  await assert.rejects(async () => vscode.commands.executeCommand("routeguard.scan"));
  assert.ok(!existsSync(path.join(vscode.workspace.workspaceFolders![0]!.uri.fsPath, ".routeguard")));
  yield "a scan can't be started there";
}

async function* trusted(vscode: typeof Vscode): AsyncGenerator<string> {
  const folder = vscode.workspace.workspaceFolders![0]!.uri.fsPath;
  const report = path.join(folder, ".routeguard", "report.json");
  const shown = (await vscode.extensions.getExtension(ID)!.activate()) as Shown;
  const problems = () =>
    vscode.languages.getDiagnostics().flatMap(([file, list]) =>
      list.filter((one) => one.source?.startsWith("RouteGuard")).map((one) => ({ file, one })),
    );
  const listed = () => shown.list.getChildren().flatMap((group) => shown.list.getChildren(group));

  await until("no result at the start", () => shown.bar.text === "RouteGuard: no result");
  yield "without a report there is no result";

  await vscode.commands.executeCommand("routeguard.scan");
  assert.equal(shown.bar.text, "PARTIAL");
  assert.equal(problems().length, 0);
  yield "a clean scan is PARTIAL, without problems";

  process.env.DEMO_BUGS = "unfiltered_order_list";
  await vscode.commands.executeCommand("routeguard.scan");
  delete process.env.DEMO_BUGS;
  assert.equal(shown.bar.text, "NOT SAFE: 1");
  assert.equal(problems().length, 2);
  assert.equal(listed().length, 2);
  yield "one hole with two findings is NOT SAFE: 1, with two problems";

  const command = shown.list.getTreeItem(listed()[0]!).command!;
  await vscode.commands.executeCommand(command.command, ...command.arguments!);
  const editor = vscode.window.activeTextEditor!;
  const around = editor.document.getText(new vscode.Range(editor.selection.start.line, 0, editor.selection.start.line + 2, 0));
  assert.match(editor.document.fileName, /demo[\\/]main\.py$/);
  assert.match(around, /@app\.get\("\/orders"|def list_orders/);
  assert.equal(problems()[0]!.one.range.start.line, editor.selection.start.line);
  yield "a click on a finding opens the route's line";

  await vscode.commands.executeCommand("routeguard.fullCheck");
  assert.equal(shown.bar.text, "Access 20");
  assert.equal(problems().length, 4);
  yield "a full check shows the score and the 4 missed removals";

  const source = path.join(folder, "demo", "auth.py"); // not a file that any item names
  writeFileSync(source, `${readFileSync(source, "utf8")}\n`);
  await until("out of date", () => shown.bar.text === "Access 20 (out of date)");
  assert.equal(problems()[0]!.one.source, "RouteGuard, out of date");
  yield "a change in any Python file marks the result as out of date";

  const python = vscode.workspace.getConfiguration("routeguard").get<string>("python")!;
  execFileSync(python, ["-m", "routeguard", "scan"], { cwd: folder });
  await until("the result of a run in a terminal", () => shown.bar.text === "PARTIAL");
  yield "a run outside the extension appears too";

  writeFileSync(source, `${readFileSync(source, "utf8")}\n`);
  await until("out of date", () => shown.bar.text === "PARTIAL (out of date)");
  yield "a clean result goes out of date as well, although it names no file";

  const good = readFileSync(report, "utf8");
  writeFileSync(report, good.slice(0, 80));
  await until("no result for half a file", () => shown.bar.text === "RouteGuard: no result");
  yield "a broken report is no result";

  const run = vscode.commands.executeCommand("routeguard.scan");
  assert.equal(shown.running(), true);
  await vscode.commands.executeCommand("routeguard.scan"); // returns at once
  assert.equal(shown.running(), true);
  await run;
  assert.equal(shown.bar.text, "PARTIAL");
  yield "a second run can't start while one is running";

  rmSync(path.join(folder, "routeguard.yaml"));
  await vscode.commands.executeCommand("routeguard.scan");
  assert.equal(shown.bar.text, "RouteGuard: no result");
  yield "a run that fails leaves no old result";
}

// --- In Node ---

function findVscode(): string {
  if (process.env.VSCODE_EXE) {
    return process.env.VSCODE_EXE;
  }
  const command = execFileSync(WINDOWS ? "where" : "which", ["code"], { encoding: "utf8" }).split(/\r?\n/)[0]!;
  return WINDOWS ? path.join(path.dirname(command), "..", "Code.exe") : command;
}

async function openVscode(isTrusted: boolean): Promise<string> {
  const base = mkdtempSync(path.join(tmpdir(), "rg-"));
  const workspace = path.join(base, "shop");
  const profile = path.join(base, "profile");
  cpSync(path.join(ROOT, "demo"), path.join(workspace, "demo"), { recursive: true });
  cpSync(path.join(ROOT, "demo", "routeguard.yaml"), path.join(workspace, "routeguard.yaml"));
  const python = process.env.ROUTEGUARD_PYTHON ?? path.join(ROOT, ".venv", WINDOWS ? "Scripts/python.exe" : "bin/python");
  mkdirSync(path.join(workspace, ".vscode"));
  const settings = { "routeguard.python": python, "routeguard.testCommand": "pytest demo/tests" };
  writeFileSync(path.join(workspace, ".vscode", "settings.json"), JSON.stringify(settings));
  mkdirSync(path.join(profile, "User"), { recursive: true });
  const quiet = { "security.workspace.trust.startupPrompt": "never", "telemetry.telemetryLevel": "off", "update.mode": "none" };
  writeFileSync(path.join(profile, "User", "settings.json"), JSON.stringify(quiet));

  // Installed like any extension. One that is loaded for development is switched on even in an untrusted workspace,
  // so an empty extension takes that place, which VS Code needs in order to run tests.
  const installed = path.join(base, "extensions", `${ID}-${version}`);
  for (const part of ["package.json", "media", "out"]) {
    cpSync(path.join(ROOT, "vscode", part), path.join(installed, part), { recursive: true });
  }
  const empty = path.join(base, "empty");
  mkdirSync(empty);
  writeFileSync(
    path.join(empty, "package.json"),
    JSON.stringify({
      name: "empty", publisher: "test", version: "0.0.1", engines: { vscode: "*" },
      capabilities: { untrustedWorkspaces: { supported: true } },
    }),
  );

  const log = path.join(base, "log.txt");
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ROUTEGUARD_TEST_LOG: log,
    ROUTEGUARD_TEST_TRUSTED: isTrusted ? "yes" : "no",
    ROUTEGUARD_DB_URL: "sqlite:///demo_test.db",
    DEMO_DB_URL: "sqlite:///demo_test.db",
  };
  delete env.ELECTRON_RUN_AS_NODE;
  delete env.DEMO_BUGS;
  const args = [
    workspace,
    `--extensionDevelopmentPath=${empty}`,
    `--extensionTestsPath=${__filename}`,
    `--user-data-dir=${profile}`,
    `--extensions-dir=${path.join(base, "extensions")}`,
    "--new-window", "--disable-gpu", "--skip-welcome", "--skip-release-notes",
    ...(isTrusted ? ["--disable-workspace-trust"] : []),
  ];
  const child = spawn(findVscode(), args, { env, stdio: "ignore" });
  const timer = setTimeout(() => child.kill(), 240_000);
  const code = await new Promise<number | null>((resolve, reject) => {
    child.on("error", reject);
    child.on("close", resolve);
  });
  clearTimeout(timer);
  const text = existsSync(log) ? readFileSync(log, "utf8") : `VS Code ended with ${code} and no log`;
  rmSync(base, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
  return text;
}

if (process.env.ROUTEGUARD_TEST_LOG === undefined) {
  const { test }: typeof import("node:test") = require("node:test");
  for (const [name, isTrusted] of [["the demo in VS Code", true], ["an untrusted workspace", false]] as const) {
    test(name, { timeout: 300_000 }, async () => {
      const log = await openVscode(isTrusted);
      console.log(log);
      assert.match(log, /^finished$/m);
      assert.doesNotMatch(log, /FAIL/);
    });
  }
}
