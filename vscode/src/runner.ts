/** Starts and stops RouteGuard. Never through a shell: every setting stays one plain argument. */

import { spawn, spawnSync } from "node:child_process";
import * as path from "node:path";

export type Command = "scan" | "fullCheck";

export interface Settings {
  python: string;
  policy: string;
  testCommand: string;
}

export interface Run {
  /** The exit code, or null if it was stopped. Rejects if Python could not be started. */
  done: Promise<number | null>;
  stop(): void;
}

/** `--name=value` keeps a value that starts with a dash from being read as another option. */
export function buildArguments(command: Command, settings: Settings): string[] {
  const start = ["-m", "routeguard", command === "scan" ? "scan" : "mutate", `--config=${settings.policy}`];
  return command === "scan" ? start : [...start, `--tests=${settings.testCommand}`];
}

export function start(python: string, args: string[], folder: string, output: (text: string) => void): Run {
  const windows = process.platform === "win32";
  const child = spawn(python, args, {
    cwd: folder,
    shell: false,
    windowsHide: true,
    detached: !windows, // its own process group, so that stop() also reaches the tests it started
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, PYTHONIOENCODING: "utf-8", PYTHONUNBUFFERED: "1" },
  });
  for (const stream of [child.stdout, child.stderr]) {
    stream.setEncoding("utf8");
    stream.on("data", output);
  }
  let stopped = false;
  const done = new Promise<number | null>((resolve, reject) => {
    child.on("error", reject);
    child.on("close", (code) => resolve(stopped ? null : code));
  });
  const stop = () => {
    if (stopped || child.pid === undefined || child.exitCode !== null) {
      return;
    }
    stopped = true;
    if (windows) {
      // Ending only the parent would leave the tests running.
      const taskkill = path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "taskkill.exe");
      spawnSync(taskkill, ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true });
    } else {
      try {
        process.kill(-child.pid, "SIGKILL");
      } catch {
        // It ended in the meantime.
      }
    }
  };
  return { done, stop };
}
