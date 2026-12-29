"""Command line for gracecut."""
from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import __version__
from .core import SEVERITY, fmt_s, scan


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gracecut",
        description="Check that each container's shutdown budget adds up: grace period, preStop delay, "
                    "app drain timeout, and whether PID 1 ever passes SIGTERM on.")
    p.add_argument("paths", nargs="+", help="manifests, Compose files, Dockerfiles, or directories")
    p.add_argument("--dockerfile", action="append", default=[], metavar="IMAGE=PATH",
                   help="pair an image name (or its last path part) with a Dockerfile; repeatable")
    p.add_argument("--propagation", type=float, default=5.0, metavar="SECONDS",
                   help="how long endpoint removal takes to reach load balancers (default 5)")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--budget", action="store_true", help="also print the budget of every container (text)")
    p.add_argument("--fail-on", choices=["warn", "error", "never"], default="error",
                   help="exit 1 when a finding at this level or above exists (default error)")
    p.add_argument("--version", action="version", version=f"gracecut {__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    mapping = {}
    for item in args.dockerfile:
        if "=" not in item:
            print(f"gracecut: --dockerfile expects IMAGE=PATH, got {item!r}", file=sys.stderr)
            return 2
        k, v = item.split("=", 1)
        mapping[k] = v
    try:
        findings, budgets = scan(args.paths, mapping, args.propagation)
    except OSError as e:
        print(f"gracecut: {e}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps({"findings": [f.to_dict() for f in findings],
                          "budgets": [b.to_dict() for b in budgets]}, indent=2))
    else:
        for f in findings:
            print(f"{f.path}:{f.line}: {f.severity} [{f.rule}] {f.where}: {f.message}")
        if args.budget:
            for b in budgets:
                src = f" via {b.drain_source}" if b.drain_source else ""
                print(f"  budget {b.where}: grace {fmt_s(b.grace)}, preStop {fmt_s(b.prestop)}, "
                      f"drain {fmt_s(b.drain)}{src}, pid1 {b.pid1}")
        n_err = sum(f.severity == "error" for f in findings)
        n_warn = sum(f.severity == "warn" for f in findings)
        print(f"gracecut: {len(budgets)} container(s), {n_err} error(s), {n_warn} warning(s)")
    if args.fail_on == "never":
        return 0
    level = SEVERITY[args.fail_on]
    return 1 if any(SEVERITY[f.severity] >= level for f in findings) else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
