# Results on two real apps

## ERP

A private business app built with FastAPI: 120 routes, 85 tests of its own at the start. Each file holds the versions
and counts of one run, copied from the raw output by `eval/summarize.py`. The raw outputs name routes and business
rules, so they are kept privately.

- `erp-before-*`: the first policy, written and committed before the first scan, on the unchanged app.
- `erp-after-*`: after two fixes in a copy of the app, with 6 regression tests, and 17 changes to the policy. 16 of
  those follow rules that the app's documents already described; one follows from a fix. So 16 of the 18 findings
  went away because the policy changed, and 2 because the app was fixed.

## ProcureGraph

A second FastAPI app: 29 routes, 7 of them skipped with a reason, and 145 tests of its own. The policy was committed
before the first scan; its answers were suggested by Claude, who had read the code, and approved by the author.
A first run stopped before testing anything, because four documentation pages had no rule.

- `procuregraph-scan.txt`: both HIGH findings are **false alarms**, predicted in writing before the scan. One route
  answers "ok" when a user names someone else's object, but changes nothing and says the same for an object that
  doesn't exist. A status of 200 is all that RouteGuard needs to call it a hole. They still withhold the Access Score.
- `procuregraph-mutate-tests.txt`: 2 of the 25 missed removals are on routes where that check never does anything.
- `procuregraph-mutate-own-cases.txt`: 15 of the 17 missed removals come from RouteGuard's own limits. For 9, another
  check still refused with 404, which RouteGuard labels as missed instead of masked. For 6, a role that is not allowed
  at all is only tried with someone else's object, so the ownership check answers first.

What the scan can't try was checked with 26 plain requests, all as the policy says: roles with their own objects, ids in
a query or body, and an endless stream.
