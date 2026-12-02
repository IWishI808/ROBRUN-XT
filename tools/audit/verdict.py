#!/usr/bin/env python3
"""Acceptance verdict for a validated RR-EXT build.

Reads the JSON produced by `tools/read_diag.py --json` and decides whether the
build is publishable. Kept separate from the shell wrapper so it is testable and
so the field names live in exactly one place.

Exit 0 = PASS (safe to publish), 1 = FAIL.
"""
import json
import sys

MAX_FAIL_RATE_PCT = 2.0
REQUIRED_STAGE = 7          # WorldEntitiesModel active = in a match


def evaluate(d):
    ok_read = d["read_total"]
    bad = d["fail_total"]
    total = ok_read + bad
    rate = (bad * 100.0 / total) if total else 100.0

    checks = [
        ("chain_stage == 7",         d["chain_stage"] == REQUIRED_STAGE, f"stage={d['chain_stage']}"),
        ("camera resolved",          d["camera"] != 0,                   f"cam=0x{d['camera']:X}"),
        ("UnityEntry comp resolved", d["ue_comp"] != 0,                  f"ue_comp=0x{d['ue_comp']:X}"),
        ("UnityEntry GO resolved",   d["ue_go"] != 0,                    f"ue_go=0x{d['ue_go']:X}"),
        ("GameAssembly resolved",    d["gameassembly"] != 0,             f"ga=0x{d['gameassembly']:X}"),
        (f"read failure rate < {MAX_FAIL_RATE_PCT}%", rate < MAX_FAIL_RATE_PCT,
         f"{rate:.3f}% ({bad}/{total})"),
    ]
    ok = True
    for name, passed, detail in checks:
        print(f"  [{'PASS' if passed else 'FAIL'}] {name:28s} {detail}")
        ok &= passed
    return ok


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    d = json.load(open(sys.argv[1]))
    print(f"  verdict from payload: {d['verdict_name']}")
    ok = evaluate(d)
    print()
    print("RESULT:", "PASS - safe to publish" if ok else "FAIL - do NOT publish")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
