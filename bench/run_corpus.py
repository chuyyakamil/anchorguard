#!/usr/bin/env python3
"""Scan every repository under a directory with anchorguard and emit one JSON report.

usage: run_corpus.py <anchorguard-binary> <repos-dir> <out.json> [runs]

Repositories are directories named owner__name containing a git checkout.
"""
import collections
import hashlib
import json
import os
import re
import statistics
import subprocess
import sys
import time

SKIP = {"target", ".git", "node_modules", ".anchor"}
NON_PROGRAM = re.compile(r"(^|/)(tests?|examples?|benches|fuzz|mocks?|fixtures)(/|$)|(^|/)tests?\.rs$|_tests?\.rs$")


def rust_files(root):
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP]
        for f in files:
            p = os.path.join(base, f)
            if f.lower().endswith(".rs") and not os.path.islink(p):
                yield p


def git(root, *args):
    return subprocess.check_output(["git", "-C", root, *args], text=True).strip()


def main():
    binary, repos_dir, out = sys.argv[1:4]
    runs = int(sys.argv[4]) if len(sys.argv) > 4 else 5
    rows, details = [], {}
    for d in sorted(os.listdir(repos_dir), key=str.lower):
        root = os.path.join(repos_dir, d)
        if not os.path.isdir(os.path.join(root, ".git")):
            continue
        name = d.replace("__", "/", 1)
        if subprocess.run(["git", "-C", root, "rev-parse", "-q", "--verify", "HEAD"], capture_output=True).returncode:
            print("skipped, incomplete clone:", name, file=sys.stderr)
            continue
        files = list(rust_files(root))
        lines = 0
        for p in files:
            with open(p, "rb") as fh:
                lines += sum(1 for _ in fh)
        times, raw, err = [], None, None
        for _ in range(runs):
            t = time.perf_counter()
            r = subprocess.run([binary, "scan", root, "--format", "json"], capture_output=True)
            times.append((time.perf_counter() - t) * 1000)
            if r.returncode:
                err = r.stderr.decode()[-300:]
                break
            raw = r.stdout
        if err:
            print("ERROR", name, err, file=sys.stderr)
            continue
        rep = json.loads(raw)
        rules = collections.Counter(f["rule_id"] for f in rep["findings"])
        s = rep["summary"]
        outside = [f for f in rep["findings"] if not NON_PROGRAM.search(f["file"])]
        rows.append({
            "repo": name, "commit": git(root, "rev-parse", "--short=7", "HEAD"),
            "commit_full": git(root, "rev-parse", "HEAD"),
            "rs_files": rep["files_scanned"], "rs_lines": lines,
            "median_ms": round(statistics.median(times), 1),
            "min_ms": round(min(times), 1), "max_ms": round(max(times), 1),
            "critical": s["critical"], "high": s["high"], "medium": s["medium"], "low": s["low"],
            "total": s["total"], "excluding_tests_examples": len(outside),
            "parse_errors": len(rep["parse_errors"]),
            "rules": dict(sorted(rules.items())),
        })
        details[name] = rep
        if rep["files_scanned"] != len(files):
            print("file count mismatch", name, rep["files_scanned"], len(files), file=sys.stderr)
    with open(binary, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    version = subprocess.check_output([binary, "--version"], text=True).strip()
    json.dump({"tool": version, "binary_sha256": digest, "runs_per_repo": runs, "repos": rows},
              open(out, "w"), indent=2)
    json.dump(details, open(out.replace(".json", ".findings.json"), "w"))


if __name__ == "__main__":
    main()
