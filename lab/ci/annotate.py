#!/usr/bin/env python3
"""Prints lab results as GitHub annotations, so a run's outcome can be read
without downloading logs. annotate.py <results.json> <first> <last>: GitHub
shows ten annotations of a kind per workflow step."""
import json
import sys

try:
    with open(sys.argv[1]) as f:
        rows = json.load(f)
except OSError:
    rows = [{"step": "results", "result": "FAIL", "error": "no results file"}]
for r in rows[int(sys.argv[2]):int(sys.argv[3])]:
    detail = json.dumps({k: v for k, v in r.items() if k not in ("step", "result", "kind", "seconds")})
    text = f"{r['result']} {detail}".replace("%", "%25").replace("\r", "").replace("\n", "%0A")
    title = r["step"].replace("%", "%25").replace(",", "%2C").replace(":", "%3A")
    print(f"::{'notice' if r['result'] == 'PASS' else 'error'} title={title}::{text}")
