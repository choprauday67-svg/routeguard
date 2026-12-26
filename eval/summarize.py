"""Write a public version of a private raw result: versions and counts, no routes and no rules.

    python eval/summarize.py private/erp/results/20261226-203422-scan.txt eval/results/erp-scan.txt

Only lines that match KEEP are copied, so anything unexpected is left out.
"""

import re
import sys
from collections import Counter
from pathlib import Path

NUMBER = r"\d+(?:\.\d+)?"
KEEP = re.compile(
    rf"date: [\d :-]+"
    rf"|command: routeguard (?:scan|mutate)(?: --tests pytest tests/)?"
    rf"|routeguard: commit [0-9a-f]+(?: with uncommitted changes)?"
    rf"|python {NUMBER}[\d.]*, fastapi [\d.]+, sqlalchemy [\d.]+, postgres \d+"
    rf"|exit code: \d, \d+ seconds"
    rf"|Skipped: \d+"
    rf"|\d+ cases: \d+ passed, \d+ findings, \d+ inconclusive"
    rf"|REMOVED CHECKS: \d+ \(\d+ caught, \d+ missed, \d+ masked, \d+ error\)"
    rf"|Protected, but without a check that can be removed: \d+"
    rf"|NOT SAFE: \d+ open holes?"
    rf"|ACCESS SCORE +\d+ / 100(?: +limited by: (?:verified|test strength))?"
    rf"|  Verified +\d+ of \d+ boundaries +\d+%"
    rf"|  Test strength +\d+ of \d+ removals +\d+%"
    rf"|PARTIAL: \d+% verified, test strength unknown"
    rf"|Tests that were skipped: \d+\..*"
)
FINDING = re.compile(r"  (HIGH|LOW) +\S+ \S+    [^:]+: ([a-z' ,]+) \(")


def summarize(raw: str) -> str:
    lines = raw.splitlines()
    findings = Counter(match.groups() for line in lines if (match := FINDING.match(line)))
    kinds = [
        f"  {severity:<4}  {meaning}: {count}" for (severity, meaning), count in sorted(findings.items())
    ]
    kept = [line for line in lines if KEEP.fullmatch(line)]
    note = "Raw output with route names is kept privately, because it describes a real business."
    return "\n".join([note, "", *kept, *(["Findings by kind:", *kinds] if kinds else [])]) + "\n"


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    text = summarize(Path(sys.argv[1]).read_text(encoding="utf-8"))
    Path(sys.argv[2]).write_text(text, encoding="utf-8", newline="\n")
    print(text)
