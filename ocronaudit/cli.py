from __future__ import annotations

from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import apply_accepted
from .accepted import load_accepted
import io
import contextlib
import argparse
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from .audit import filter_findings, run_audit
from .colours import _strip_ansi, no_color, set_no_color
from .config import CONFIG
from .cron_parse import cron_next_run, parse_cron_schedule
from .demo import run_demo
from .exporters import EXPORTERS
from .identity import __version__
from .render import list_rules_text, render_report, render_summary, render_timeline
from .rules_engine import _RULE_INDEX
from .severity import MODULES, SEVERITIES
from .ui import progress_bar

_EPILOG = """examples:
  OCronAudit --scan                           full audit of the live system
  OCronAudit --scan --root /mnt/evidence      audit an offline collected tree
  OCronAudit --crontab --systemd              only cron/at + systemd modules
  OCronAudit --scan --min-severity high       show only high & critical
  OCronAudit --scan --format sarif -o oca.sarif
  OCronAudit --scan --fail-on high            CI gate (exit 2 on high+)
  OCronAudit --timeline --root /mnt/img       mtime timeline of jobs & targets
  OCronAudit --explain "*/10 1-5 * * mon"     decode a cron schedule
  OCronAudit --list-rules
  OCronAudit --demo                           self-test on a synthetic tree

  OCronAudit --scan -o report.html --accept accepted.json
  OCronAudit --scan --baseline old.json       what is new, what was resolved
  OCronAudit --compare old.json new.json

exit codes: 0 ok · 1 error or nothing to audit · 2 --fail-on threshold hit · 3 self-test missed detections
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _cli_progress(label: str, i: int, n: int) -> None:
    if sys.stderr.isatty() and not no_color():
        sys.stderr.write("\r" + _strip_ansi(progress_bar(i, n, 24, label)) + "        ")
        sys.stderr.flush()
        if i == n:
            sys.stderr.write("\r" + " " * 70 + "\r")

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OCronAudit", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OCronAudit — Linux scheduled-task & persistence auditor (read-only)")
    parser.add_argument("--root", metavar="DIR", help="audit an offline collected tree instead of '/'")
    parser.add_argument("--scan", action="store_true", help="full audit (all modules)")
    parser.add_argument("--crontab", action="store_true", help="cron, cron.d, periodic, anacron, at")
    parser.add_argument("--systemd", action="store_true", help="systemd timers & services")
    parser.add_argument("--rc", action="store_true", help="rc.local, init.d, profile/shell hooks, autostart")
    parser.add_argument("--udev", action="store_true", help="udev RUN rules + ld.so.preload")
    parser.add_argument("--timeline", action="store_true", help="print the mtime timeline")
    parser.add_argument("--entries", action="store_true", help="also list every collected entry")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=SEVERITIES[:-1] + ["info"], metavar="SEV",
                        help="exit 2 if any finding at/above SEV (critical|high|medium|low|info)")
    parser.add_argument("--format", choices=list(EXPORTERS), help="output format (txt|md|json|csv|sarif|html)")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--recent-days", type=int, help="window for 'recently modified' rule (0=off)")
    parser.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    parser.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    parser.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    parser.add_argument("--no-homes", action="store_true", help="skip per-user home directories")
    parser.add_argument("--no-vendor", action="store_true", help="skip vendor unit dirs (/usr/lib/systemd)")
    parser.add_argument("--udev-vendor", action="store_true", help="include /usr/lib/udev/rules.d")
    parser.add_argument("--disable", metavar="IDS", help="comma-separated rule IDs to disable")
    parser.add_argument("--explain", metavar="CRON", help="explain a cron schedule and show next runs")
    parser.add_argument("--list-rules", action="store_true", help="list detection rules")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="terse finding output")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version", version=f"OCronAudit {__version__} — Professional Edition")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.recent_days is not None:
        CONFIG["recent_days"] = max(0, args.recent_days)
    if args.no_homes:
        CONFIG["scan_user_homes"] = False
    if args.no_vendor:
        CONFIG["scan_vendor_units"] = False
    if args.udev_vendor:
        CONFIG["include_udev_vendor"] = True

    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = "json" if args.json else (args.format or (by_name if by_name in EXPORTERS else ""))
    if args.compare:
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt or "txt", args.output, args.fail_on or "none", _emit)
    if args.list_rules:
        print(list_rules_text())
        return 0
    if args.demo:
        if not args.output:
            return run_demo(verbose=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_demo(verbose=True)
        return _emit(_strip_ansi(buf.getvalue()), args.output) or rc
    if args.explain:
        sched = parse_cron_schedule(args.explain)
        if not sched["ok"]:
            print(f"[ERROR] invalid schedule: {sched['error']}", file=sys.stderr)
            return 1
        print(f"{args.explain}  →  {sched['human']}  (≈{sched['per_day']:.1f} runs/day)")
        t = datetime.now()
        for _ in range(5):
            nr = cron_next_run(sched, t)
            if not nr:
                break
            print("  next: " + nr.strftime("%a %Y-%m-%d %H:%M"))
            t = nr
        return 0

    modules = [m for m, flag in (("crontab", args.crontab), ("systemd", args.systemd),
                                 ("rc", args.rc), ("udev", args.udev)) if flag]
    if args.scan or not modules:
        if not (args.scan or args.timeline or args.root or args.format or args.json or args.output
                or args.accept or args.baseline or args.fail_on or args.min_severity):
            parser.print_help()
            return 0
        modules = list(MODULES)

    root = args.root or "/"
    if not os.path.isdir(os.path.expanduser(root)):
        print(f"[ERROR] --root is not a directory: {root}", file=sys.stderr)
        return 1
    disabled = {x.strip().upper() for x in (args.disable or "").split(",") if x.strip()}
    unknown = [d for d in disabled if d not in _RULE_INDEX]
    if unknown:
        print(f"[WARN] unknown rule id(s) ignored: {', '.join(unknown)}", file=sys.stderr)
    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    rep = run_audit(root, modules, _cli_progress, disabled)
    if rep.get("errors") and not rep.get("entries") and not os.path.isdir(rep["root"]):
        print(f"[ERROR] {rep['errors'][0]}", file=sys.stderr)
        return 1

    if not rep["entries"]:
        print(f"[ERROR] nothing to audit: no scheduled job or start-up entry under {root}", file=sys.stderr)
        return 1
    if accepted:
        rep = apply_accepted(rep, accepted)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    rep["min_severity"] = min_sev
    if args.baseline:
        try:
            diff = compare_reports(read_report(args.baseline), rep)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt or "txt", args.output, args.fail_on or "none", _emit)
    rc = 0
    if fmt or args.output:
        fn, _ext = EXPORTERS[fmt or "txt"]
        rc = _emit(fn(rep, min_sev, args.timeline), args.output)
        if rc:
            return rc
    else:
        if args.timeline and not args.scan:
            render_summary(rep)
            render_timeline(rep, 100)
        else:
            render_report(rep, min_sev, args.entries, verbose=not args.quiet)
            if args.timeline:
                render_timeline(rep, 100)
    if args.fail_on:
        hits = filter_findings(rep["findings"], args.fail_on)
        if hits:
            print(f"[FAIL] {len(hits)} finding(s) at or above '{args.fail_on}'", file=sys.stderr)
            rc = 2
    return rc
