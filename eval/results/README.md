# Results on a real app

A private business app built with FastAPI: 120 routes, 85 tests of its own at the start. Each file holds the versions
and counts of one run, copied from the raw output by `eval/summarize.py`. The raw outputs name routes and business
rules, so they are kept privately.

- `erp-before-*`: the first policy, written and committed before the first scan, on the unchanged app.
- `erp-after-*`: after two fixes in a copy of the app, with 6 regression tests, and 17 changes to the policy. 16 of
  those follow rules that the app's documents already described; one follows from a fix. So 16 of the 18 findings
  went away because the policy changed, and 2 because the app was fixed.
