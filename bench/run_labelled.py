#!/usr/bin/env python3
"""Scan coral-xyz/sealevel-attacks and print which variants get findings.

usage: run_labelled.py <anchorguard-binary> <sealevel-attacks-checkout>

"rule" counts insecure variants flagged by the rule written for that bug class.
"any" also counts variants flagged for a different reason.
"""
import json
import os
import subprocess
import sys

EXPECTED = {
    "0-signer-authorization": "AG001",
    "1-account-data-matching": None,
    "2-owner-checks": "AG002",
    "3-type-cosplay": "AG002",
    "4-initialization": None,
    "5-arbitrary-cpi": "AG008",
    "6-duplicate-mutable-accounts": "AG012",
    "7-bump-seed-canonicalization": "AG006",
    "8-pda-sharing": None,
    "9-closing-accounts": "AG009",
    "10-sysvar-address-checking": "AG002",
}


def main():
    binary, root = sys.argv[1:3]
    programs = os.path.join(root, "programs")
    insecure = by_rule = any_rule = safe = safe_flagged = 0
    for name in sorted(EXPECTED, key=lambda n: int(n.split("-")[0])):
        for variant in sorted(os.listdir(os.path.join(programs, name))):
            path = os.path.join(programs, name, variant)
            if not os.path.isdir(path):
                continue
            out = subprocess.run([binary, "scan", path, "--format", "json"], capture_output=True, check=True)
            rules = sorted({f["rule_id"] for f in json.loads(out.stdout)["findings"]})
            print(f"{name}/{variant}: {' '.join(rules) or '-'}")
            if variant.startswith("insecure"):
                insecure += 1
                any_rule += bool(rules)
                by_rule += EXPECTED[name] in rules
            else:
                safe += 1
                safe_flagged += bool(rules)
    print(f"insecure: {by_rule}/{insecure} rule, {any_rule}/{insecure} any; safe variants flagged: {safe_flagged}/{safe}")


if __name__ == "__main__":
    main()
