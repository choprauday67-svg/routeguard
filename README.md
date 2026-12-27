# RouteGuard

**Finds missing permission checks in FastAPI apps. Then it removes the checks that do exist, one at a time, to show which
ones your tests would never miss.**

| Command | Question it answers |
|---|---|
| `routeguard scan` | Can any user see or change something the policy says they shouldn't? |
| `routeguard mutate` | If someone deleted this permission check tomorrow, would any test fail? |

You write down who may do what. RouteGuard tries every route as every kind of user, checks the answers for other people's
data, and checks the database for changes that a refused request made anyway.

## Example

The demo shop has a bug that can be switched on: it saves a change to someone else's order and *then* answers 403. Looking
only at the status code, everything seems fine.

```
$ routeguard scan --config demo/routeguard.yaml
FINDINGS: 1
  HIGH  PATCH /orders/{order_id}    buyer, someone else's order: refused, but data changed (returned 403, changed orders)
        demo/main.py:153
48 cases: 47 passed, 1 findings, 0 inconclusive
NOT SAFE: 1 open hole
```

With the bug switched off, `mutate` asks whether the shop's own tests would notice a removed check:

```
$ routeguard mutate --tests "pytest demo/tests" --config demo/routeguard.yaml
REMOVED CHECKS: 6 (1 caught, 4 missed, 1 masked, 0 error)
  MISSED  POST /orders    demo.auth:require_role: no test sends a forbidden user here
  MISSED  GET /expenses    demo.auth:require_role: a test sends a forbidden user but doesn't check the result
  CAUGHT  DELETE /expenses/{expense_id}    demo.auth:require_role: a test failed
  ...
ACCESS SCORE   20 / 100     limited by: test strength
  Verified        24 of 24 boundaries   100%
  Test strength   1 of 5 removals   20%
```

Both are shortened. The complete outputs are in
[demo-scan.txt](https://github.com/choprauday67-svg/routeguard/blob/main/eval/results/demo-scan.txt) and
[demo-mutate-tests.txt](https://github.com/choprauday67-svg/routeguard/blob/main/eval/results/demo-mutate-tests.txt).

**The Access Score** is the lower of two numbers: how many forbidden actions were proven to be blocked, and how many removed
checks your own tests noticed. While there is an open hole, there is no score.

## Try the demo

You need Python 3.11 or newer.

```
git clone https://github.com/choprauday67-svg/routeguard
cd routeguard
python -m pip install -e ".[dev]"
```

Set `ROUTEGUARD_DB_URL` and `DEMO_DB_URL` to `sqlite:///demo_test.db` and run the commands above. To switch the bug on, set
`DEMO_BUGS` to `save_before_403`.

## Use it on your app

1. **Install it** in the same environment as your app. It uses the FastAPI version that is already there.

   ```
   python -m pip install git+https://github.com/choprauday67-svg/routeguard
   ```

2. **Set `ROUTEGUARD_DB_URL`** to a local test database. RouteGuard empties it and sends real delete requests.
3. **Create a draft policy.** It lists every route and guesses nothing.

   ```
   routeguard init myapp.main:app --app-env DATABASE_URL
   ```

4. **Fill in the policy** from how the app *should* work, not from its code. A route without a rule is an error, so a new
   route can't be forgotten.

   ```yaml
   "GET /orders/{order_id}":
     resource: order
     allow: { admin: any, accountant: any, buyer: own }
   ```

5. **Write `routeguard_hooks.py`:** how to log in as a test user, reset the database and create test objects. The demo's
   [policy](https://github.com/choprauday67-svg/routeguard/blob/main/demo/routeguard.yaml) and
   [hooks](https://github.com/choprauday67-svg/routeguard/blob/main/demo/routeguard_hooks.py) are complete examples.
6. **Run** `routeguard scan`, then `routeguard mutate --tests "pytest tests/"`. Both exit with 0 if everything passed, 1 for
   a finding and 2 if something could not be proven, so they can guard a build.

There is also a [VS Code extension](https://github.com/choprauday67-svg/routeguard/tree/main/vscode) that shows the results
next to your code. The
[design document](https://github.com/choprauday67-svg/routeguard/blob/main/ROUTEGUARD_SPEC.md) explains every rule.

**Safety:** RouteGuard refuses to start unless the database is on this computer and has `test` in its name. It checks this
before importing your app and again on the URL the app really uses. While it runs, Python connections to other computers are
blocked, but database drivers written in C can bypass that block.

## Results

**20 planted flaws.** One flaw at a time was put into a fresh copy of one of two real apps, a private business app with 120
routes and ProcureGraph with 29. The list of flaws was fixed before any was run.

| | Caught | False alarms on the clean apps |
|---|---|---|
| RouteGuard | **19 of 20** | 2 |
| The apps' own tests | 5 of 20 | 0 |
| Schemathesis, access checks only | 3 of 20 | 0 |

Please read this with care:

- The same person built the tool and planted the flaws, with the same AI assistant. The numbers show what RouteGuard
  handles, not how it would do on your app.
- Schemathesis is a general API tester. Most of these flaws are outside what its two access checks look for.
- The miss: naming part of someone else's request in the *body* of a call about your own.

[How it was done, and all results](https://github.com/choprauday67-svg/routeguard/blob/main/eval/planted-flaws.md).

**Test strength.** The business app's 85 tests noticed 27 of 102 removed checks. ProcureGraph's 145 tests noticed 13 of 38.
[Details](https://github.com/choprauday67-svg/routeguard/blob/main/eval/results/README.md).

## Limits

- **Ids in a request body are not swapped.** RouteGuard swaps ids in the path only.
- **`mutate` removes FastAPI dependencies only.** A check inside a handler or a `WHERE owner_id = ...` can't be removed
  automatically. `scan` still tests what it protects, and the report lists such routes.
- **An "ok" that does nothing counts as a hole.** If a route answers 200 to a forbidden request without doing anything, it is
  reported. Both false alarms above are of this kind.
- **It is only as right as your policy.** A wrong rule gives a wrong result.
- WebSockets, mounted apps and endless responses can't be tested. They need a written reason to be skipped.
- Developed and tested on Windows with Python 3.11 and FastAPI 0.115.6, 0.165.2 and 0.168.5.

A good result means that the rules you wrote held for the cases that were tried. It does not mean that the app is secure.

## Related tools

Autorize, AuthMatrix, OWASP OFFAT, Hadrian and Heimdall also look for broken access control. mutmut and pytest-gremlins do
mutation testing for Python code in general. RouteGuard combines the two ideas for the permission checks of FastAPI routes.

## Development

```
pytest
ruff check .
python scripts/test_matrix.py    # all three FastAPI versions
```

RouteGuard was built with the help of an AI assistant (Claude).

[MIT license](https://github.com/choprauday67-svg/routeguard/blob/main/LICENSE)
