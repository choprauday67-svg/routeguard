import assert from "node:assert/strict";
import { existsSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";
import { test } from "node:test";
import { setTimeout as wait } from "node:timers/promises";
import { buildArguments, start } from "../runner";

const SETTINGS = { python: "python", policy: "routeguard.yaml", testCommand: "pytest tests/" };

test("the arguments of both commands", () => {
  assert.deepEqual(buildArguments("scan", SETTINGS), ["-m", "routeguard", "scan", "--config=routeguard.yaml"]);
  assert.deepEqual(buildArguments("fullCheck", SETTINGS), [
    "-m", "routeguard", "mutate", "--config=routeguard.yaml", "--tests=pytest tests/",
  ]);
});

test("settings stay one argument each and never reach a shell", async () => {
  const folder = mkdtempSync(path.join(tmpdir(), "routeguard-"));
  const nasty = ['a & echo x > made.txt', "$(touch made.txt)", "`touch made.txt`", '"; touch made.txt; "', "%PATH%", "--help", "a|b", "ü"];
  for (const value of nasty) {
    const args = buildArguments("fullCheck", { ...SETTINGS, policy: value, testCommand: value });
    // Node stands in for Python and prints exactly what it was given.
    const show = "process.stdout.write(JSON.stringify(process.argv.slice(1)))";
    let text = "";
    const code = await start(process.execPath, ["-e", show, "--", ...args], folder, (part) => (text += part)).done;
    assert.equal(code, 0);
    assert.deepEqual(JSON.parse(text), args);
  }
  assert.equal(existsSync(path.join(folder, "made.txt")), false);
});

test("a program that does not exist is an error, not a result", async () => {
  await assert.rejects(start("no-such-python", [], tmpdir(), () => {}).done);
});

test("stop also ends the processes that were started by the first one", async () => {
  const child = "console.log(process.pid); setInterval(() => {}, 1000)";
  const parent = `require("child_process").spawn(process.execPath, ["-e", ${JSON.stringify(child)}], { stdio: "inherit" }); setInterval(() => {}, 1000)`;
  let text = "";
  const run = start(process.execPath, ["-e", parent], tmpdir(), (part) => (text += part));
  while (!text.includes("\n")) {
    await wait(20);
  }
  const pid = Number(text);
  assert.doesNotThrow(() => process.kill(pid, 0));
  run.stop();
  assert.equal(await run.done, null);
  await wait(300);
  assert.throws(() => process.kill(pid, 0));
});
