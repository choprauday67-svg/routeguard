# 20 planted flaws: RouteGuard, the apps' own tests and an existing scanner

Each flaw was put into a fresh copy of one of two real apps, one at a time. The full table is in
[results/planted-flaws.txt](results/planted-flaws.txt). Route names and patches are kept privately.

| | Caught | False alarms on the clean apps | Time for all 20 |
|---|---|---|---|
| RouteGuard `scan` | **19 of 20** | 2 | 580 s |
| The apps' own tests | 5 of 20 | 0 | 218 s |
| Schemathesis 4.36.5, access checks only | 3 of 20 | 0 | 1,498 s |

| Type of flaw | Planted | RouteGuard | Own tests | Schemathesis |
|---|---|---|---|---|
| Role check removed | 5 | 5 | 1 | 0 |
| Wrong role allowed | 3 | 3 | 0 | 0 |
| Ownership check removed | 5 | 4 | 0 | 1 |
| List not filtered by owner | 3 | 3 | 3 | 0 |
| Data changed before the 403 | 2 | 2 | 0 | 0 |
| Login check removed | 2 | 2 | 1 | 2 |

## How to read this

- **The same person built the tool and planted the flaws**, with the help of the same AI assistant. The policies and test
  data already existed. The numbers show what RouteGuard handles, not how it would do on every app.
- **The comparison with Schemathesis is not like for like.** Its two access checks look for routes that work without a login
  and for users who can read each other's objects. It has no check for roles or for changes, so most of these flaws are
  outside what it is made to find. Of the four flaws within it, it caught three; the fourth returns a PDF, and the check
  compares JSON. RouteGuard needs a written policy and hooks; Schemathesis was given the same fake data and logins.
- **The apps' tests were not written to find access flaws**, and one of the 5 is luck: the test failed because its small fake
  database lacks a column that the changed query reads, not because it noticed other people's data.

## What RouteGuard missed

A user could handle part of someone else's request by naming it in the **body** of a call about their own request.
RouteGuard swaps ids in the path, but it does not know which values in a body are ids that belong to someone. The effect also
happens in background work, which the test setup does not start, and the route answers 200 either way. A separate request
confirmed that the flaw is real: the other user's item was changed, and on the clean version it was not.

## Other results

- **False alarms:** both are on one ProcureGraph route, described in [results/README.md](results/README.md).
- **Access Score:** all 16 caught flaws in the ERP withheld it. The clean ERP is at 27 of 100, held down by its tests.
  ProcureGraph's score is already withheld on the clean version because of the two false alarms, so it can't show this.
- **Test strength** (`mutate --tests`): the ERP's original 85 tests noticed 27 of 102 removed checks on the unchanged app.
  ProcureGraph's 145 tests noticed 13 of 38. The benchmark points the same way: 5 of 20.
- **Inconclusive cases:** none.

## How it was done

- The list of flaws and a prediction for each were committed before any was run. The predictions were right for 19 of 20
  in both columns; RouteGuard caught one that it was expected to miss.
- A random choice with a fixed seed picked 13 of the places. For 6 there was no choice, because the apps have no other such
  places. One was picked by hand.
- RouteGuard, the policies and the hooks were not changed after the first flaw was run.
- The scanner was adjusted on the clean versions only, with seed 1 and 20 examples per route. For 11 ERP routes it never got
  past a refusal; none of them had a missing login check. Two of them did have another planted flaw, of a type it has no
  check for.
- `access-control-testing` was considered first, but it can't be used on both apps: it needs a login route that returns a
  token and does not support nested routes. That comes from its documentation; it was not run.
