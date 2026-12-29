#!/usr/bin/env python3
"""Fails if CONFORMANCE.md names a case that does not exist."""
import pathlib, re, sys

here = pathlib.Path(__file__).parent
cases = {l.split("\t")[0] for l in (here / "vectors/cases.tsv").read_text().splitlines()}
rows = [l for l in (here / "CONFORMANCE.md").read_text().splitlines() if "| Case `" in l]
named = {n for r in rows for n in re.findall(r"`([^`]+)`", r.split("| Case ")[1])}
if missing := named - cases:
    sys.exit(f"not in cases.tsv: {sorted(missing)}")
print(len(named), "named cases exist, of", len(cases))
