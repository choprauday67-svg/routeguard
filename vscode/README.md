# RouteGuard for VS Code

Shows RouteGuard's results next to your code. It displays `.routeguard/report.json` and does no security checks of its own.

- **Status bar:** the Access Score, `NOT SAFE` with the number of open holes, `INCOMPLETE`, `PARTIAL` or `NO SCORE`.
- **Problems panel:** each finding and each missed removal, on the line of its route.
- **Fix next** (RouteGuard icon in the side bar): everything in the report, worst first. Click an entry to open the code.
- **RouteGuard: Scan** and **RouteGuard: Full check (scan and mutate)** in the command palette.

Results of a run in a terminal appear too.

## Install

Download the `.vsix` file from the [releases](https://github.com/choprauday67-svg/routeguard/releases), then run:

```
code --install-extension routeguard-0.1.0.vsix
```

RouteGuard itself must be installed in your app's Python environment too.

## Settings

| Setting | Meaning |
|---|---|
| `routeguard.python` | The Python that has your app and RouteGuard installed, such as `.venv/Scripts/python.exe` |
| `routeguard.folder` | The folder to run in, if your app is not at the top of the workspace |
| `routeguard.policy` | The policy file, `routeguard.yaml` by default |
| `routeguard.testCommand` | How the full check runs your tests, `pytest tests/` by default |

The test database's URL is not a setting. RouteGuard reads it from the environment variable named in your policy, so VS Code
must be started where that variable is set. If it isn't, run RouteGuard in a terminal instead.

## Good to know

- **It never runs by itself.** A scan empties and fills the test database, and a full check can take minutes.
- **It is off in untrusted workspaces,** because a scan runs the project's code.
- **"Out of date"** means that a Python file in the app folder or the policy changed after the run. Other files are not
  watched, and neither are Python files that VS Code is set to hide (`files.exclude`). A file changed *during* a run is noticed
  only if the run was started from here.
- **"No result"** means that there is no report, or one that can't be trusted. An older result is never shown instead.
- It uses the first folder of a workspace with several folders.

## Known limits of RouteGuard itself

The extension can only show what RouteGuard finds.

- It swaps ids in the path of a request, but not ids in the body. A route that accepts part of someone else's object in the
  body is not noticed.
- A route that answers "ok" to a forbidden request without doing anything is still reported as a hole. Findings can't be
  dismissed, so such an app stays `NOT SAFE`.

## Development

```
npm install
npm test              # no VS Code needed
npm run test:vscode   # opens VS Code twice, with its own profile and a copy of the demo shop
```

`npm run test:vscode` needs RouteGuard installed in `.venv` at the top of the repository, and the `code` command.
