# RouteGuard: Architecture and Build Plan

This file is the source of truth for building RouteGuard with Claude. Put it in the root of a new, empty repository and commit it before writing any code.

## 1. The idea

**RouteGuard finds missing permission checks in FastAPI apps, then removes the checks that do exist, one at a time, to show which removals your tests would never notice.**

Two commands carry the project:

| Command | Question it answers |
|---|---|
| `routeguard scan` | Can any user see or change something the policy says they shouldn't? |
| `routeguard mutate` | If someone deleted this permission check tomorrow, would any test fail? |

Together they produce one **Access Score** (section 9), shown in the terminal and in a small **VS Code extension** (section 10).

`mutate` is the headline feature. Tools that do the first job already exist. `mutate` also works on an app's own existing test suite, not only on RouteGuard's checks.

### Who it is for

A developer with a FastAPI app, several roles, and a test database. They have the source code. This is not a black-box scanner for other people's sites.

### Honest positioning

- Similar scanners exist: Autorize, AuthMatrix, OWASP OFFAT, Hadrian (Praetorian) and Heimdall (FastAPI-specific).
- Mutation testing is also an established technique; mutmut and pytest-gremlins do it for general Python code.
- The combination here is route-level removal of FastAPI permission dependencies plus a policy scan. A short search on 26 Dec 2026 did not find another tool documenting it. That is not proof that none exists.
- Never write "first", "unique" or "novel" in the README or on a resume.

### Out of scope for version 1

Web dashboard, browser extension, AI features, other frameworks, GraphQL, SSRF, file-upload attacks, log detection, remote or production targets, automatic fixing. Do not add these.

## 2. Rules for Claude

1. Build **one phase at a time**. At the end of a phase, run its checks, show the real output, and stop until Uday says to continue.
2. Before coding a phase, explain the design in plain language and name the files you will create.
3. Functions marked **[UDAY WRITES]** are written by Uday. Give the signature, a docstring and failing tests, then review his attempt. Write one yourself only if he asks.
4. Never invent results. Every number in the README must come from a command whose output is saved in `eval/results/`.
5. Never report a test as passed when it was inconclusive.
6. Never point the tool at a live site or production database. Never print or commit secrets.
7. Never add a login bypass to a target app.
8. If this spec conflicts with what the code actually does, stop and say so. Do not work around it silently.
9. Keep dependencies to: `httpx`, `pyyaml`, `pydantic`, `typer`, `rich`, `sqlalchemy`, `asgi-lifespan`. Development: `pytest`, `ruff`, `fastapi` and `PyJWT` (for the demo app and the tests). At run time RouteGuard uses the FastAPI already installed with the target app and never installs or upgrades it. The extension uses TypeScript and the VS Code API only (development packages: `typescript`, `@types/vscode`, `@types/node`; none are shipped). Ask before adding more.
10. Small commits, one idea each.

## 3. Architecture

```
 routeguard.yaml            routeguard_hooks.py
 (who may do what)          (login, test data, reset)
        |                            |
        v                            v
 +-------------+   +-----------+   +-----------+
 | policy      |   | discovery |   | hooks     |
 | load, check |   | find all  |   | identities|
 | rules       |   | routes    |   | resources |
 +------+------+   +-----+-----+   +-----+-----+
        |                |               |
        +--------+-------+               |
                 v                       |
          +-------------+                |
          | planner     | routes x users |
          +------+------+                |
                 v                       |
          +-------------+<---------------+
          | runner      |  runs the app in-process, no server
          +------+------+
                 |  response + database before/after
                 v
          +-------------+        +-------------+
          | oracle      |<-------| mutate      |
          | the verdict |        | remove one  |
          +------+------+        | check, rerun|
                 v               +-------------+
          +-------------+
          | score and   |  terminal, Markdown, exit code
          | report      |
          +------+------+
                 |  report.json
                 v
          +-------------+
          | VS Code     |  display only
          | extension   |
          +-------------+
```

### Repository layout

```
routeguard/
  pyproject.toml
  ROUTEGUARD_SPEC.md
  src/routeguard/
    __main__.py       # `python -m routeguard`, used by the extension
    cli.py            # init, scan, mutate
    discovery.py      # list every route
    policy.py         # YAML models and validation
    hooks.py          # load the user's hook file
    planner.py        # build test cases
    runner.py         # send requests in-process
    oracle.py         # decide PASS / FINDING / INCONCLUSIVE
    dbstate.py        # fingerprint the test database
    safety.py         # check the database, import the app safely, block outside network calls
    mutate.py         # remove one check at a time
    pytest_plugin.py  # apply one removal inside an existing test suite
    score.py          # the Access Score
    report.py         # terminal, Markdown and report.json
  vscode/             # the extension; reads report.json, contains no security logic
  demo/               # small shop app with switchable bugs
  tests/
  eval/
    flaws/            # one patch file per planted flaw
    results/          # saved raw outputs
```

### Design decisions, and why

| Decision | Reason |
|---|---|
| Run the app in-process through `httpx.ASGITransport` | Fast, no server to start, and `mutate` can reach the app's dependencies |
| The policy is written by a person, never guessed from code | If the code is wrong, a policy copied from the code is wrong too |
| Every denied case needs a matching allowed case that succeeds | Otherwise a 404 from a wrong ID looks like good security |
| One `login_as` hook rather than tokens in YAML | No secrets in Git, no expiry problem, works with any login system |
| Remove checks with `app.dependency_overrides` | Public FastAPI API; works on old and new versions (section 8) |
| The score is calculated in the CLI, never in the extension | One implementation to test; the terminal, CI and editor can't disagree |
| Three verdicts rather than two | A 422 or 500 proves nothing about permissions |

## 4. What the user writes

### `routeguard.yaml`

```yaml
app: "myapp.main:app"
hooks: "routeguard_hooks.py"
auth_probe: "GET /auth/me"        # any route that works for every logged-in user; no {parameters}
login_page: "/login"              # optional; only for apps that redirect to a login page

users:
  admin:      { role: admin }
  accountant: { role: accountant }
  buyer_a:    { role: buyer }
  buyer_b:    { role: buyer }

rules:
  "GET /health":
    public: true

  "GET /orders/{order_id}":
    resource: order
    allow: { admin: any, accountant: any, buyer: own }

  "GET /orders":
    list_of: order                # check the contents, not only the status
    allow: { admin: any, accountant: any, buyer: own }

  "POST /orders":
    body: new_order
    allow: { buyer: any }

  "DELETE /expenses/{expense_id}":
    resource: expense
    allow: { admin: any }

  "POST /webhooks/payment":
    skip: "Signed webhook, not role based"   # a reason is required

database:
  url_env: ROUTEGUARD_DB_URL
  app_env: [DATABASE_URL]        # variables the app reads its own database URL from
  ignore_tables: [audit_log, login_attempts]

mutate:
  guards:
    - call: "myapp.auth:require_admin"
      returns: current_user      # parameter to hand back when the check is removed
      deny_status: [403]         # statuses this guard raises to refuse; default [403]
```

Create the first draft with `routeguard init`. It needs two things that would otherwise come from the policy file:

```
routeguard init myapp.main:app --app-env DATABASE_URL
```

| Argument | Meaning |
|---|---|
| `myapp.main:app` | where the FastAPI app is |
| `--app-env NAME` | a variable the app reads its database URL from; required, and may be repeated |
| `--url-env NAME` | the variable holding the test database URL; default `ROUTEGUARD_DB_URL` |
| `--config FILE` | the file to write; default `routeguard.yaml`. An existing file is never overwritten |

`init` checks the test URL and sets the variables before importing the app, exactly as `scan` does (section 7). It writes `allow: TODO` for every route and never guesses a rule. `TODO` counts as having no rule.

Meaning of `allow`:

- `any`: this role may use the route on any object.
- `own`: only on objects that user owns. The policy must have at least two test users with that role, so that there is a "someone else". On a `list_of` route it needs a `resource` hook with the same name.
- A role not listed is denied. A logged-out visitor is always denied unless `public: true`.

`deny_status` exists because not every guard refuses with 403. An ownership guard may raise 404 so that IDs can't be probed; it needs `deny_status: [404]`. Never list 401 for a guard that only checks login: removing it leaves no user to hand back.

A route with no rule is an error. That is deliberate: a new route cannot be forgotten.

- `HEAD` needs no rule of its own when the same route also answers `GET`.
- FastAPI's own `/docs`, `/redoc` and `/openapi.json` need rules too, because they reveal the API.
- WebSockets (`WEBSOCKET /path`), mounted apps (`MOUNT /path`) and routes that accept every method (`ANY /path`) can't be tested in version 1. They are still listed and need a `skip` reason.
- A rule for a route that doesn't exist is an error, since it is probably a typo.

### `routeguard_hooks.py`

```python
from routeguard import hooks

@hooks.login
def login_as(user):
    """Return request headers for this test user. For a cookie: {"Cookie": "name=value"}."""
    token = create_access_token(user_id=TEST_IDS[user.name], role=user.role)
    return {"Authorization": f"Bearer {token}"}

@hooks.resource("order")
def make_order(owner, marker):
    """Create an order owned by `owner`; put `marker` in a text field."""
    order_id = insert_test_order(owner_id=TEST_IDS[owner.name], notes=marker)
    return {"order_id": order_id}      # names match the path parameters

@hooks.body("new_order")
def new_order(user):
    return {"product_id": 1, "quantity": 2}

@hooks.reset
def reset_database():
    """Return the test database to a clean state with the test users."""

@hooks.database_url
def database_url():
    """The URL the app is really using, read from the app itself."""
    return str(engine.url)
```

`login`, `reset` and `database_url` are required. Hooks may be `async`, except `database_url`. A route with `{parameters}` needs a `resource`, because RouteGuard can't guess their values.

Returning a dictionary of path parameters means nested routes such as `/orders/{order_id}/items/{item_id}` work without extra features.

### Login recipes

Only the body of `login_as` changes:

1. **App creates the token (default).** Call the app's own token function with a test-only signing key. Also suits apps that sign in through Google, provided the app then issues its own session.
2. **Login endpoint.** Post a username and a password read from an environment variable. Watch out for login throttling.
3. **Short-lived token** from an environment variable. Last resort.

Never use a "skip login" header in the target app. It is a backdoor if it ever reaches production.

**Expiry handling:** every new login is tried on `auth_probe` before it is used, so a broken login can't make denied cases look blocked. After that, if a request returns 401 or redirects to `login_page`, call `auth_probe` with the same login. If the probe also fails, the login is dead: log in again and retry once. If it still fails, the case is INCONCLUSIVE, never PASS.

## 5. The verdict logic

This is the heart of the project. Uday must be able to explain every row.

### Step 1: classify the response

| Status | Class |
|---|---|
| 2xx | EXECUTED |
| 401, 403 | BLOCKED |
| 404 | NOT_FOUND. Step 2 treats it as BLOCKED if an allowed user succeeded on the same route, so the object is known to exist, and as UNCLEAR otherwise |
| 3xx | BLOCKED if it redirects to `login_page` from the policy file, otherwise UNCLEAR |
| anything else, such as 400, 405, 409, 422, 429, 5xx | UNCLEAR |

### Step 2: compare with the policy

| Policy says | Response | Database changed? | Verdict |
|---|---|---|---|
| allow | EXECUTED | any | PASS |
| allow | BLOCKED | any | FINDING: over-restricted (low severity) |
| deny | EXECUTED | any | FINDING: access allowed (high severity) |
| deny | BLOCKED | no | PASS, if the allowed case for this route succeeded |
| deny | BLOCKED | **yes** | FINDING: blocked but data changed (high severity) |
| deny | UNCLEAR | **yes** | FINDING: data changed (high severity) |
| any other combination | | | INCONCLUSIVE |

Step 3 can turn a PASS, an over-restricted finding or an INCONCLUSIVE into a data-leaked finding.

The allowed case is called the control. When judging an allowed case, the control is a *different* allowed case on the same route.

**Someone else's object needs a stronger control.** After user A is refused, user B, who owns that exact object, uses it. Only if B succeeds is A's refusal a PASS; otherwise it is INCONCLUSIVE, because the object may never have existed. B goes second on purpose: on a `DELETE` route, B going first would delete the object, and A would get a 404 for the wrong reason. For a mixed path, B uses their own complete path.

### Step 3: check for leaked data

Each test object gets a random marker such as `rg_7f3a9c21d04be856`, stored in one of its text fields. RouteGuard remembers in memory who owns it. The marker doesn't contain the owner's name, because a name could be escaped in JSON or HTML and then be missed.

Every response is searched, whatever its status. If it contains the marker of an object that belongs to someone else, and the user has no `any` access to the route, it is a FINDING: data leaked (high severity). Two exceptions:

- A marker that was part of the request doesn't count. The app only repeated what it was sent.
- Public routes are not searched, since everyone may see them.

**Someone else's object.** For each `own` role, a second user of that role creates an object and the first one tries to use it. The policy denies this.

**A role that may never use the route.** If the rule mentions owners, such a role is tried twice: with someone else's object and with one of its own. With someone else's, an ownership check may refuse first and hide that nothing checks the role. If the hook can't create an object for that role, the case is INCONCLUSIVE.

**Mixed paths.** If a path has several parameters, such as `/orders/{order_id}/items/{item_id}`, also try the user's own values with one *later* value swapped for the other user's. This finds routes that check only the parent. Swapping the first value is not tried: an app that then returns the user's own item has leaked nothing. If both users have the same value, the case does not apply, and the report says so.

**Lists.** For `list_of` routes with an `own` role, both users get an object and both ask for the list. Each must see their own marker and not the other's. If either can't see their own, both results are INCONCLUSIVE: the list may be empty or paginated, or the object may never have been created.

**Limits, to be stated in the README:** object IDs sent in a body or query string are not swapped; markers inside compressed files such as PDF and Excel are not seen; and a leak of fields that don't hold the marker is not noticed.

### Exit codes

`0` all passed. `1` at least one finding. `2` configuration error, a route without a rule, or inconclusive cases. Findings take priority over inconclusive cases.

## 6. Checking the database

Before and after each denied request, fingerprint every table: read all rows, turn each into a stable string, sort, and hash. Compare the two sets and report which tables changed. Logging in and creating test objects happen before the first fingerprint, so their writes don't count.

- **The same database.** RouteGuard must watch the database the app uses. It compares the test URL with the one from the `database_url` hook and stops if they differ. Watching another database would make every refusal look clean.
- **The app's own driver.** RouteGuard connects with the driver named in the app's URL, sync or async, because that one is installed. No database driver is added to its dependencies.
- **No answer is not an excuse.** If a denied request runs out of time, the database is still compared. A change is a finding.
- A name in `ignore_tables` that matches no table is an error. So is having no table left to check.
- Not seen: changes outside the database, and work that finishes in a separate thread or task after the response.
- This is suitable only for a small test database.
- Tables that change on every request, such as audit logs, go in `ignore_tables`. Print the ignored list in the report so it can't hide anything.
- Create fresh objects for every case that may write or delete, so one case can't affect another.
- Call `reset` after any case that changed data unexpectedly.

## 7. Safety

**Set the test database before importing the app.** Many apps load a `.env` file on import, and that file may name the production database. A check made after the import is too late. So, in this order:

1. Read the test URL from `url_env` and check it against the rules below.
2. Put that URL into every variable listed in `app_env`, in RouteGuard's own process only. `python-dotenv` (by default) and `pydantic-settings` both let existing environment variables win over a `.env` file.
3. Only then import the app and the hook file.
4. Check what the app really uses (rule 3 below) before sending any request.

If `app_env` is missing or empty, refuse to start. Never read, print or copy the app's `.env` file.

`scan` and `mutate` (without `--tests`) send real delete and update requests, so they refuse to start unless:

1. The database host is `localhost`, `127.0.0.1`, `::1` or a local file.
2. The database name contains `test`.
3. The URL that the **app itself** is using matches those rules too, not only RouteGuard's own setting. The hook file exposes the app's database URL for this check.

### Safety in `mutate --tests`

The app's own suite chooses its own database, often in-memory SQLite, and may set a deliberately unreachable URL so that nothing real can be touched. Checking the configured URL would wrongly refuse such a suite, so check the real connections instead:

- Before pytest starts, set every `app_env` variable to the test URL. The suite may override it.
- Listen for SQLAlchemy's `do_connect` event on the `Engine` class, which fires before each new connection. Allow in-memory SQLite, a local SQLite file, or a server that meets rules 1 and 2. Refuse anything else before it connects, and stop the run.
- Print the databases that were used in the report.

Limit: a driver used without SQLAlchemy, such as a separate `psycopg` pool, or an engine made with its own `creator` function, is not seen by this event. The environment variables set in the first step are the protection there.

While running, block outgoing Python socket connections to anything except the local machine, so a test can't send a Gmail message or call Gemini. Block both `socket.connect` and the Windows event loop's own `sock_connect`: async connections on Windows never reach the first one. The block starts before the app is imported, and the report lists what was blocked. Database drivers written in C bypass this block, which is why the database checks above exist separately. External services should also be stubbed in the hook file.

Every request has a time limit enforced with `asyncio.wait_for`. `httpx`'s own timeout has no effect on `ASGITransport`, so an endless response would hang the scan. A request that runs out of time is INCONCLUSIVE.

## 8. Break-it mode

### How it works

For each configured guard on each route:

1. Replace the guard with a wrapper through `app.dependency_overrides`.
2. The wrapper calls the real guard. If it raises an exception whose `status_code` is in the guard's `deny_status` (default 403) for the target route, the wrapper swallows it and returns the value named in `returns`. Everything else, including 401, passes through. The exception does **not** have to be FastAPI's `HTTPException`: apps often raise their own class and turn it into a response with an exception handler.
3. Run the tests for that route.
4. Restore the original override, always, in a `finally` block.

### Two modes

- `routeguard mutate`: uses RouteGuard's own policy cases.
- `routeguard mutate --tests "pytest tests/"`: runs the app's **existing** suite, using the pytest plugin. pytest also runs `unittest` tests. This is the most interesting result.

Both scan first, so that the two halves of the score come from the same moment. Both therefore need the test database.

### Watching before removing

The suite runs once with every check in place, while the plugin notes which checks refuse someone. If a test fails here, stop. Then the whole suite runs again, in a new process, for each check that refused someone. A check that never refused anyone is MISSED without another run: removing it can't change any test.

Stop with an error, and don't report MISSED, if the suite never sends a request to an app in its own process, or if it runs in parallel with `pytest-xdist`.

### Naming the checks

`call` names a function that is used as a dependency, a function that makes them (`myapp.auth:require_role` covers every `require_role(...)`), or a class whose objects are used as dependencies. One removal is one check on one route. A name that matches nothing on any route is an error. So is a check that uses `yield`: the wrapper can't see it refuse.

### Finding the app inside a test suite

`--tests` mode can't assume one shared `app` object. A suite may call `create_app()` once per test file, so changing `myapp.main:app` would have no effect on it.

The pytest plugin therefore wraps `FastAPI.__call__` once. Every request to every FastAPI app in the process passes through it, however the app was created. On each request it:

1. installs the override on that app if it isn't there yet;
2. notes whether the wrapper swallowed a denial during this request;
3. records the final response status, after the app's exception handlers and middleware.

The real `FastAPI.__call__` and all original overrides are restored in a `finally` block. `mutate` without `--tests` may use the app named in `routeguard.yaml` directly.

### Result for each removed check

| Result | Meaning | In the score? |
|---|---|---|
| CAUGHT | A test failed because the check was gone | yes |
| MISSED | The check was gone and every test still passed | yes |
| MASKED | The removal took effect, but a second check still blocked the request | no, listed |
| ERROR | The app crashed or the tests were already failing | no, listed |

Decide in this order, for one removed check:

1. The run could not be judged, or a request that was let through ended with a 5xx: **ERROR**. A crash doesn't show whether a test would notice the missing check.
2. A test that passed before now fails: **CAUGHT**, but only if the wrapper swallowed a denial. Otherwise something else made the test fail: **ERROR**.
3. The wrapper never swallowed a denial: **MISSED**, "no test sends a forbidden user here".
4. It did, and every such request still ended with 401, 403 or one of the `deny_status` values of the guards on that route: **MASKED**.
5. Otherwise, at least one forbidden request got past the check and no test noticed: **MISSED**, "a test sends a forbidden user but doesn't check the result".

Rules 4 and 5 use the final status recorded by the plugin, because passing tests alone can't tell them apart. If the `deny_status` of a guard on the route includes 404, a final 404 may only mean the object doesn't exist. Report it as MASKED and say so in the reason.

Record whether the wrapper actually swallowed a denial. If it never fired, no test tried that route as a forbidden user. In `--tests` mode that is a MISSED with the reason "no test sends a forbidden user here".

`test strength = CAUGHT / (CAUGHT + MISSED)`. Always print the MASKED and ERROR counts beside it. This feeds the Access Score in section 9.

### Known limits, to be stated in the README

- It removes checks written as FastAPI dependencies. Checks written inside a handler, or as a `WHERE owner_id = ...` clause, are not removed automatically. Those are covered by `scan` and by the hand-planted flaws in section 12. The report lists every protected route that has no removable check, so that test strength can't be mistaken for covering them.
- If the test suite clears `dependency_overrides`, the removal is lost until the next request, when the plugin puts it back. If the suite replaces the same guard with its own override, the removal can't be tested: report ERROR.
- With a complete policy, RouteGuard's own cases should catch nearly every removal. That is expected and not impressive by itself. Test strength on the **existing** test suite is the meaningful one, so only that is used in the Access Score.

### FastAPI versions to test

Every test that touches discovery or overrides runs on **0.115.6**, **0.165.2** (the version the ERP pins) and **0.168.5**.

### Already verified by experiment (26 Dec 2026, FastAPI 0.115.6 and 0.168.5; the wrapper below also on 0.165.2)

- Editing `route.dependant.dependencies` works on 0.115.6 but **silently does nothing** on 0.168.5 for included routers. Do not use it.
- `dependency_overrides` with a signature-preserving wrapper works on both versions, for sync and async guards.
- On 0.168.5, `app.routes` no longer lists included routes directly. Use `fastapi.routing.iter_route_contexts(app.routes)` when it exists, and otherwise loop over `app.routes`.
- A guard that already takes a `Request` must keep that parameter: FastAPI fills only one, so adding a second makes every request crash. The wrapper below reuses it.
- `eval_str=True` is needed for apps that use `from __future__ import annotations`. Otherwise the wrapper copies annotations as text, and a guard's own `Request` parameter isn't recognised.
- On 0.165.2 and 0.168.5, `request.scope["route"].path` leaves out the prefix of an included router (`/a/y` instead of `/r/a/y`). Never identify the target route by it. Match the method and the full path template from discovery against `request.scope["path"]`, and test routes whose templates overlap.
- A plugin removing a check for one route made an existing `unittest` test fail when run through pytest, as intended.

Working core of the wrapper:

```python
def make_wrapper(guard, returns, is_target, on_fire, deny_status=(403,)):
    # FastAPI reads the signature to resolve the guard's own dependencies.
    KW = inspect.Parameter.KEYWORD_ONLY
    original = inspect.signature(guard, eval_str=True)
    params = [p.replace(kind=KW) for p in original.parameters.values()]
    # FastAPI fills only one Request parameter, so reuse the guard's own if it has one.
    own = next((p.name for p in params if p.annotation is Request), None)
    request_name = own or "rg_request"
    if own is None:
        params.insert(0, inspect.Parameter(request_name, KW, annotation=Request))
    def split(kwargs):
        request = kwargs[request_name]
        return request, kwargs if own else {k: v for k, v in kwargs.items() if k != request_name}
    def handle(exc, request, kwargs):
        if getattr(exc, "status_code", None) in deny_status and is_target(request):
            on_fire()
            return kwargs.get(returns) if returns else None
        raise exc
    if inspect.iscoroutinefunction(guard):
        async def wrapper(**kwargs):
            request, kwargs = split(kwargs)
            try:
                return await guard(**kwargs)
            except Exception as exc:
                return handle(exc, request, kwargs)
    else:
        def wrapper(**kwargs):
            request, kwargs = split(kwargs)
            try:
                return guard(**kwargs)
            except Exception as exc:
                return handle(exc, request, kwargs)
    wrapper.__signature__ = original.replace(parameters=params)
    return wrapper
```

Guards made by a factory, such as `require_role("admin")`, are matched by the function object found on the route, not by import path alone. If the app calls the factory separately for each route, each result is a different object. Phase 5 must handle both cases.

## 9. The Access Score

### What it answers

> "Of all the things users must **not** be able to do, how many are proven blocked, and would my tests notice if that protection disappeared?"

It is a result with a definition, not a grade invented from weights.

### The unit: a permission boundary

One boundary is one thing one kind of user must not do. Examples: "a buyer deletes an expense", "Buyer A opens Buyer B's order", "a logged-out visitor lists orders". The planner creates them from the policy. Two test users with the same role and relationship count once. An `own` role on a `list_of` route is one boundary too: seeing other people's objects in the list. Both owners' cases must pass.

### The two parts

| Part | Formula |
|---|---|
| **Verified** | boundaries that PASS / all boundaries. INCONCLUSIVE counts as not verified |
| **Test strength** | CAUGHT / (CAUGHT + MISSED), from `mutate --tests` on the app's own suite |

**Access Score = the lower of the two, as a whole number from 0 to 100, rounded down.**

Why the lower one: protection is only as good as its weaker half, and an average would let one hide the other. It also needs no arbitrary weights, and it shows which part to fix.

### When no score is given

| Situation | Shown instead |
|---|---|
| Any high-severity finding | `NOT SAFE: 2 open holes` |
| A route without a rule | `INCOMPLETE: 3 routes have no rule` |
| No boundaries in the policy | `NO SCORE: nothing to check` |
| `mutate --tests` not run, or nothing countable | `PARTIAL: 94% verified, test strength unknown` |

**Low-severity findings** (an allowed user is blocked) never withhold the score or change it directly, because over-restriction is not a hole. They are always displayed beside the score and still give exit code 1. They can lower Verified indirectly: if the blocked user was the only allowed case for that route, its denied cases have no control and become INCONCLUSIVE.

If several apply, show the first one in this table. A real hole must never appear as "96/100".

### Example output

```
ACCESS SCORE   61 / 100     limited by: test strength

Verified        188 of 200 boundaries   94%
Test strength    43 of  70 removals     61%
Skipped routes    2 (reasons in report)     Masked 6   Errors 0

Fix next
  1. DELETE /expenses/{expense_id}   no test sends a forbidden user here
  2. PUT /payroll/{payroll_id}       no test sends a forbidden user here
  3. GET /reports/gst                inconclusive: returned 422
```

The numbers above are made up to show the layout. Never copy them into the README as results.

### Rules the tests must prove

1. Adding a high-severity hole removes the score completely.
2. An inconclusive boundary never raises the score.
3. Deleting a useful permission test never raises the score.
4. Skipped items, masked items and low-severity findings are always displayed, so they can't be used to hide problems.
5. The same input always gives the same score.
6. 99.9% shows as 99, never 100.

### What it does not mean

- 100 does not mean "secure". It covers access control only, measured against the policy the developer wrote. A wrong policy gives a wrong score.
- It is not for comparing different apps. Use it to follow one app over time.
- Ownership checks inside handlers or SQL count towards Verified, but not towards Test strength (section 8). Say this in the report.

## 10. VS Code extension

A thin TypeScript display for `report.json`. It holds no security logic and calculates nothing.

### Features, and nothing more

1. **Status bar:** `Access 61`, `NOT SAFE: 2`, or `PARTIAL`.
2. **Problems panel:** each finding and missed removal, linked to the route's line.
3. **Side panel list:** the "Fix next" items, grouped by reason. Clicking one opens the code.
4. **Two commands:** "RouteGuard: Scan" and "RouteGuard: Full check (scan and mutate)".

### How it works

- The CLI writes `.routeguard/report.json`. The extension watches that file, so results from a terminal run appear too.
- Commands start the CLI with an argument list and never through a shell string, using the Python interpreter chosen in settings: `python -m routeguard ...`.
- It never scans on save: scans change the test database and `mutate` is slow.
- It is disabled in untrusted workspaces, because scanning runs the project's code.
- If any Python file in the app folder, or the policy file, is newer than the report, results are marked "out of date". Looking only at the files of listed routes would not be enough: a clean report lists none, so it would never go out of date.

### `report.json` contract

```json
{
  "schema_version": 1,
  "generated_at": "2026-01-01T00:00:00Z",
  "state": "scored",
  "score": 61,
  "limited_by": "test_strength",
  "open_holes": 0,
  "verified": { "passed": 188, "total": 200 },
  "test_strength": { "caught": 43, "missed": 27, "masked": 6, "errors": 0 },
  "skipped": [{ "route": "POST /webhooks/payment", "reason": "Signed webhook" }],
  "items": [
    {
      "kind": "missed_removal",
      "severity": "medium",
      "route": "DELETE /expenses/{expense_id}",
      "file": "app/routers/expenses.py",
      "line": 42,
      "message": "No test sends a forbidden user here"
    }
  ]
}
```

`state` is one of `scored`, `not_safe`, `incomplete`, `partial`, `no_score`. `score` is `null` unless the state is `scored`. `open_holes` is the number after `NOT SAFE`; the extension can't count it from `items`, because two findings can be one hole. It is `null` when nothing was tested. `scan` writes the file too, with the state `partial`. Each command deletes the old file first, so that a crash can't leave an outdated result behind. Never put tokens, request bodies or database contents in this file, and add `.routeguard/` to `.gitignore`.

File and line come from the route's endpoint function through Python's `inspect` module, after `inspect.unwrap`.

## 11. Phases

Estimated at 12-15 hours a week: about 7-8 weeks. This is a rough guess; the ERP phase is the least certain.

### Phase 0: Setup and a look at the real apps (3-4 hours)

- Create the repository, `pyproject.toml`, linting, and one passing test.
- Open the ERP and ProcureGraph code **read-only** and write `NOTES.md`: how each creates a session, where role checks live (dependency, inside the handler, or in SQL), how the database URL is set, which routes call outside services, and how the tests run.
- **Done when:** `pytest` passes and `NOTES.md` answers every point above.
- **Stop and rethink if** most ERP role checks are not FastAPI dependencies. Phase 5 would then need changing the source code of a temporary copy instead.

### Phase 1: Demo app, route discovery and policy (week 1)

- Build `demo/`: users, orders and expenses on SQLite with admin, accountant and buyer roles. Add switches that turn on specific bugs.
- Build `discovery.py`, `policy.py` and `routeguard init`, which writes a draft policy listing every route with `allow: TODO`.
- Build the first part of `safety.py`: check the database URL, set `app_env`, then import the app. It belongs here because `init` already imports the app.
- Build the policy check in `routeguard scan`. Until Phase 2 it exits with code 2 even for a complete policy and says that no access tests ran.
- **[UDAY WRITES]** `find_unruled_routes(routes, policy)`
- **Done when:** adding a route to the demo without a rule makes the tool exit with code 2 and name that route. Discovery is tested with nested routers on all three FastAPI versions from section 8.
- **Be able to explain:** how FastAPI dependencies work; why the policy isn't generated from the code.

### Phase 2: Users, runner and role checks (week 2)

- Build hooks, login handling, `planner.py`, `runner.py`, `oracle.py`, the rest of `safety.py` (check the database the app really uses, block outside connections) and the terminal report.
- Build the `resource` hooks and let an owner open their own object. Without a test object, `DELETE /expenses/{expense_id}` can't be checked at all.
- List what later phases still have to test, and exit with 2 while anything is left: other people's objects and list contents. Say in every report that database changes are not checked until Phase 4.
- Run startup and shutdown with `asgi-lifespan`. Use `ASGITransport(app, raise_app_exceptions=False)` so a crash becomes a 500 rather than stopping the scan.
- **[UDAY WRITES]** `classify(response)` and `decide(expected, response_class, db_changed, control_ok)`
- **Done when:** every Phase 2 case on the fixed demo passes, the "missing admin check" bug is found, an expired login gives INCONCLUSIVE, and a non-test database is refused.
- **Be able to explain:** 401 versus 403; why 422 isn't a pass; what a JWT contains and how it is verified.

### Phase 3: Ownership and leaked data (week 3)

- Build markers, `own` rules against another user's object, mixed paths, and `list_of` checks.
- Keep exit code 2 until Phase 4, by listing "whether refused requests changed the database" as not tested. Otherwise a shop with the "returns 403 after saving" bug would exit with 0.
- **[UDAY WRITES]** `find_foreign_markers(body, user, objects)`
- **Done when:** three demo bugs are found: opening another buyer's order, an unfiltered list, and a nested item route that checks only the parent.
- **Be able to explain:** what IDOR/BOLA is; why random IDs don't fix it; why the allowed case matters.

### Phase 4: Database checks (week 4, first half)

- Build `dbstate.py` and add it to the verdict.
- Let the rightful owner use an object after someone else was refused it (section 5).
- With nothing left untested, a clean app now exits with 0.
- **[UDAY WRITES]** `fingerprint(connection, tables)`
- **Done when:** the demo bug "returns 403 after saving the change" is found and the changed table is named.
- **Be able to explain:** transactions, commit and rollback; how a 403 can still change data.

### Phase 5: Break-it mode (week 4, second half, and week 5)

- Build `mutate.py`, then `pytest_plugin.py` and `--tests`.
- Build `score.py` and the versioned `report.json`.
- **[UDAY WRITES]** `access_score(...)` and the CAUGHT/MISSED/MASKED decision.
- The demo gets one route with two checks and a small test suite of its own.
- Exit codes of `mutate`: `1` for a finding or a MISSED removal; otherwise `2` for an ERROR, an inconclusive case, or `--tests` without a score; otherwise `0`. MASKED removals are only listed.
- **Done when:** on the demo, one check with a good test is CAUGHT, one with only an admin test is MISSED, one with two checks is MASKED, and overrides are restored even after a crash. A guard that raises a custom exception, a guard that refuses with 404, and an app built by `create_app()` inside a test are all covered. Tested on all three FastAPI versions. All score rules in section 9 have a passing test.
- **Be able to explain:** mutation testing; closures; why the wrapper must copy the signature; why the score takes the lower number instead of an average.

### Phase 6: The ERP (week 6)

- Local PostgreSQL in Docker with fake data. Never the Neon database.
- Uday writes the policy from how the business **should** work, before reading the results.
- Run `scan`, save the raw output, confirm each finding by hand, fix real problems in the ERP with a regression test, and rerun.
- Run `mutate --tests` on the existing backend tests.
- The policy, hooks and raw results live in `private/`, which this repository ignores because they describe a real business. It has its own local git history, where the policy is committed before the first scan. `eval/summarize.py` copies only versions and counts to `eval/results/`.
- **Done when:** every route has a rule or a written skip reason, and all results are saved.

### Phase 7: ProcureGraph and evaluation (week 7)

- Run on ProcureGraph with Gmail, Gemini and Tavily stubbed. Check whether one user or guest can reach another's requests, quotes or Gmail connection.
- Do the evaluation in section 12.

### Phase 8: VS Code extension (about 1 week)

- Build section 10 in `vscode/`. Start only when `report.json` is stable and Phase 7 is finished.
- **Done when:** on the demo, the status bar shows the right state for a hole, a score and a partial score; a finding opens the right line; an old report is marked out of date; nothing runs in an untrusted workspace.
- **Be able to explain:** how the extension and CLI communicate; why the extension has no security logic; how command injection is avoided.

### Phase 9: Release (3-5 hours)

- GitHub Actions running RouteGuard on the demo. Test one deliberately broken branch to prove that it fails.
- README: the problem, a 30-second example, a short recording, results, limits and related tools.
- Package the extension as a `.vsix` file and attach it to the GitHub release. Marketplace publishing is optional.
- Publish to PyPI only if the name is still free. `routeguard` was not on PyPI on 26 Dec 2026.

**If time runs short,** cut in this order: PyPI and Marketplace, the VS Code extension, ProcureGraph, the comparison tool. Never cut Phase 5, Phase 6 or the evaluation.

## 12. Evaluation

Decide these before seeing any results, and commit the list of flaws first.

**Planted flaws.** Create 20 patch files against the copies of the ERP and ProcureGraph, each adding one realistic flaw. Both apps are used because the ERP has only three ownership checks inside handlers and one list filtered by owner:

| Type | ERP | ProcureGraph |
|---|---|---|
| Role check removed | 5 | 0 |
| Wrong role allowed | 3 | 0 |
| Ownership check removed from a handler or query | 3 | 2 |
| List not filtered by owner | 1 | 2 |
| Data changed before the 403 | 2 | 0 |
| Login check removed | 2 | 0 |

For each flaw, run on a fresh copy:

1. the app's own existing test suite
2. RouteGuard
3. one existing scanner, set up as fairly as possible, with its setup written down

**Report:**

- flaws caught out of the total, for each of the three
- false alarms on the clean version
- inconclusive cases
- the `mutate --tests` test strength of the existing suite
- the Access Score of the clean version, and whether every planted flaw that RouteGuard caught correctly withheld the score
- run time
- which flaws RouteGuard missed, and why

Publish the misses. They make the result believable and are good interview material.

**A fairness note to include:** the same person built the tool and planted the flaws, so the numbers show what it handles, not how it would do on every app.

## 13. Resume text

Fill in the brackets only from saved results. Remove any line whose work isn't finished.

> **RouteGuard: Access-Control Testing for FastAPI** | Python, FastAPI, httpx, SQLAlchemy, PostgreSQL, pytest, GitHub Actions
> - Built a CLI that tests every API route across user roles and object owners, detecting broken access control, leaked records and blocked requests that still change data
> - Designed a mutation mode that removes permission checks one at a time; showed that an ERP's existing [N]-test suite missed [X] of [Y] removals
> - Defined an access score based on verified permission boundaries and test strength, and showed it inside VS Code through a TypeScript extension
> - Evaluated on [N] planted flaws in a [R]-route ERP, catching [X] against [Z] for the existing tests, with [F] false alarms

While building, write it as "Building ..." with no numbers.

## 14. Prompts to use with Claude

**Start:**

> Read ROUTEGUARD_SPEC.md fully. Tell me in simple words what we are building, list anything unclear or risky, then propose the plan for Phase 0 only. Don't write code until I say go.

**Each phase:**

> Start Phase N from ROUTEGUARD_SPEC.md. First explain the design simply and list the files. For functions marked [UDAY WRITES], give me the signature and failing tests and let me try first. When finished, run the "Done when" checks, show me the real output, and stop.

**Before moving on:**

> Ask me the "Be able to explain" questions for this phase one at a time. Be strict, correct my mistakes, and don't start the next phase until I can answer them.

**If something breaks:**

> Explain the cause before changing anything. Don't weaken a test or change a verdict rule just to make it pass.
