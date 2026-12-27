/** Watches report.json and shows it. All security logic is in the RouteGuard command line tool. */

import { readFile } from "node:fs/promises";
import * as path from "node:path";
import * as vscode from "vscode";
import { BrokenReport, parseReport, type Item } from "./report";
import { buildArguments, start, type Command, type Run } from "./runner";
import { FixNext } from "./tree";
import { details, fileInside, groups, isInside, isOutdated, isProblem, statusText, type Result } from "./view";

const REPORT = path.join(".routeguard", "report.json");
const NOT_THE_APP = "**/{.venv,venv,env,node_modules,site-packages,__pycache__,.git}/**";
const SEVERITY = {
  high: vscode.DiagnosticSeverity.Error,
  medium: vscode.DiagnosticSeverity.Warning,
  low: vscode.DiagnosticSeverity.Information,
};

/** Returned for the tests. */
export interface Shown {
  bar: vscode.StatusBarItem;
  list: FixNext;
  running(): boolean;
}

let current: Run | undefined;

export function activate(context: vscode.ExtensionContext): Shown | undefined {
  const workspace = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
  const output = vscode.window.createOutputChannel("RouteGuard");
  const bar = vscode.window.createStatusBarItem("routeguard.status", vscode.StatusBarAlignment.Left);
  bar.name = "RouteGuard";
  bar.command = "routeguard.fixNext.focus";
  const problems = vscode.languages.createDiagnosticCollection("routeguard");
  context.subscriptions.push(output, bar, problems);
  if (!workspace) {
    return undefined;
  }

  const setting = (name: string) => vscode.workspace.getConfiguration("routeguard").get<string>(name, "").trim();
  const appFolder = () => path.resolve(workspace, setting("folder"));
  const placeOf = (item: Item): vscode.Location | null => {
    const file = item.file && fileInside(workspace, appFolder(), item.file);
    if (!file) {
      return null;
    }
    const line = Math.max((item.line ?? 1) - 1, 0);
    return new vscode.Location(vscode.Uri.file(file), new vscode.Range(line, 0, line, Number.MAX_SAFE_INTEGER));
  };
  const list = new FixNext(placeOf);
  const view = vscode.window.createTreeView("routeguard.fixNext", { treeDataProvider: list });
  context.subscriptions.push(view);

  // --- Show the newest report ---

  let deletedAt = 0; // a deleted file has no date of its own
  let latest = 0;
  let lastRun: { from: number; to: number } | undefined;

  let newest: Promise<void> = Promise.resolve();

  /** Ends when the newest result is shown. A slower, older answer never replaces a newer one. */
  function refresh(): Promise<void> {
    const turn = ++latest;
    newest = load().then((result) => (turn === latest ? show(result) : newest));
    return newest;
  }

  async function load(): Promise<Result> {
    if (!isInside(workspace!, appFolder())) {
      return { kind: "none", reason: "The setting routeguard.folder points outside the workspace." };
    }
    let text: string;
    try {
      text = await readFile(path.join(appFolder(), REPORT), "utf8");
    } catch {
      return { kind: "none", reason: "There is no report yet, or the last run did not finish." };
    }
    try {
      const report = parseReport(text);
      return { kind: "report", report, outdated: isOutdated(testedAt(report.generatedAt), await changes()) };
    } catch (error) {
      if (error instanceof BrokenReport) {
        return { kind: "none", reason: error.message };
      }
      throw error;
    }
  }

  /** A file that was saved during our own run was not tested as it is now, so the start of that run counts. */
  function testedAt(generatedAt: Date): Date {
    const time = generatedAt.getTime();
    return lastRun && time >= lastRun.from - 1000 && time <= lastRun.to ? new Date(lastRun.from) : generatedAt;
  }

  /** When each Python file of the app and the policy last changed. */
  async function changes(): Promise<number[]> {
    const files = await vscode.workspace.findFiles(new vscode.RelativePattern(appFolder(), "**/*.py"), NOT_THE_APP);
    const policy = vscode.Uri.file(path.resolve(appFolder(), setting("policy")));
    const times = [...files, policy].map(async (file) => {
      try {
        return (await vscode.workspace.fs.stat(file)).mtime;
      } catch {
        return 0;
      }
    });
    return [deletedAt, ...(await Promise.all(times))];
  }

  function show(result: Result): void {
    const items = result.kind === "report" ? result.report.items : [];
    const outdated = result.kind === "report" && result.outdated;
    bar.text = statusText(result);
    bar.tooltip = details(result);
    const unsafe = result.kind === "report" && result.report.state === "not_safe";
    bar.backgroundColor = unsafe ? new vscode.ThemeColor("statusBarItem.errorBackground") : undefined;
    bar.show();
    view.message = `${statusText(result)}\n${details(result)}`;
    list.show(groups(items));

    const byFile = new Map<string, [vscode.Uri, vscode.Diagnostic[]]>();
    for (const item of items.filter(isProblem)) {
      const place = placeOf(item);
      if (!place) {
        continue;
      }
      const problem = new vscode.Diagnostic(place.range, `${item.route}: ${item.message}`, SEVERITY[item.severity]);
      problem.source = outdated ? "RouteGuard, out of date" : "RouteGuard";
      const entry = byFile.get(place.uri.toString()) ?? [place.uri, []];
      entry[1].push(problem);
      byFile.set(place.uri.toString(), entry);
    }
    problems.clear();
    problems.set([...byFile.values()]);
  }

  // --- Notice changes, also those from a run in a terminal ---

  let timer: NodeJS.Timeout | undefined;
  const soon = () => {
    clearTimeout(timer);
    timer = setTimeout(() => void refresh(), 200);
  };
  let watchers: vscode.Disposable[] = [];
  const watch = () => {
    watchers.forEach((watcher) => watcher.dispose());
    const folder = appFolder();
    watchers = [".routeguard/report.json", "**/*.py", "**/*.{yaml,yml}"].map((pattern) => {
      const watcher = vscode.workspace.createFileSystemWatcher(new vscode.RelativePattern(folder, pattern));
      watcher.onDidChange(soon);
      watcher.onDidCreate(soon);
      watcher.onDidDelete((file) => {
        if (file.fsPath.endsWith(".py") && !/[\\/](\.?venv|env|node_modules|site-packages|\.git)[\\/]/.test(file.fsPath)) {
          deletedAt = Date.now();
        }
        soon();
      });
      return watcher;
    });
  };
  watch();
  context.subscriptions.push(
    { dispose: () => (clearTimeout(timer), watchers.forEach((watcher) => watcher.dispose())) },
    vscode.workspace.onDidChangeConfiguration((event) => {
      if (event.affectsConfiguration("routeguard")) {
        watch();
        soon();
      }
    }),
  );

  // --- The two commands ---

  async function run(command: Command): Promise<void> {
    if (current) {
      void vscode.window.showInformationMessage("RouteGuard is already running.");
      return;
    }
    if (!vscode.workspace.isTrusted) {
      // VS Code already keeps the extension off there, except while it is being developed.
      void vscode.window.showErrorMessage("RouteGuard runs the project's code, so it needs a trusted workspace.");
      return;
    }
    const settings = { python: setting("python"), policy: setting("policy"), testCommand: setting("testCommand") };
    if (!settings.python) {
      const open = "Open settings";
      const text = "Choose the Python that has your app and RouteGuard installed (routeguard.python).";
      void vscode.window.showWarningMessage(text, open).then((answer) => {
        if (answer) {
          void vscode.commands.executeCommand("workbench.action.openSettings", "routeguard.python");
        }
      });
      return;
    }
    const folder = appFolder();
    if (!isInside(workspace!, folder)) {
      void vscode.window.showErrorMessage("The setting routeguard.folder points outside the workspace.");
      return;
    }
    // A bare name such as "python" is looked up by the system. Everything else is a path.
    const python = /[\\/]/.test(settings.python) ? path.resolve(workspace!, settings.python) : settings.python;
    const args = buildArguments(command, settings);
    output.clear();
    output.appendLine(`${python} ${args.join(" ")}\n`);
    const from = Date.now();
    const running = start(python, args, folder, (text) => output.append(text));
    current = running;
    const title = command === "scan" ? "RouteGuard: scanning" : "RouteGuard: full check, this can take minutes";
    const progress = { location: vscode.ProgressLocation.Notification, title, cancellable: true };
    try {
      const code = await vscode.window.withProgress(progress, (_, token) => {
        token.onCancellationRequested(() => running.stop());
        return running.done;
      });
      if (code === null) {
        output.appendLine("\nStopped. There is no result.");
      } else if (code !== 0 && code !== 1) {
        offerOutput("RouteGuard could not prove everything, or it could not run.");
      }
    } catch (error) {
      output.appendLine(String(error));
      offerOutput("Python could not be started. Check the setting routeguard.python.");
    } finally {
      current = undefined;
      lastRun = { from, to: Date.now() };
      await refresh();
    }
  }

  function offerOutput(text: string): void {
    void vscode.window.showWarningMessage(text, "Show output").then((answer) => {
      if (answer) {
        output.show();
      }
    });
  }

  context.subscriptions.push(
    vscode.commands.registerCommand("routeguard.scan", () => run("scan")),
    vscode.commands.registerCommand("routeguard.fullCheck", () => run("fullCheck")),
  );
  show({ kind: "none", reason: "Looking for a report." });
  void refresh();
  return { bar, list, running: () => current !== undefined };
}

export function deactivate(): void {
  current?.stop();
}
