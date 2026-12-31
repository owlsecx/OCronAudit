from __future__ import annotations

from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .accepted import load_accepted
from .accepted import apply_accepted
import concurrent.futures as cf
import csv
import io
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit import build_timeline, run_audit
from .colours import C, color, no_color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .cron_parse import cron_next_run, parse_cron_schedule
from .demo import run_demo
from .exporters import offer_export
from .fs_model import fmt_ts
from .identity import __author__, __version__, __website__
from .render import render_attack_matrix, render_entries, render_findings, render_report, render_summary, render_timeline
from .rules_engine import RULES
from .save_export import offer_save
from .severity import MECHANISMS, MITRE, SEVERITIES, _SEV_COLOR
from .ui import ask, confirm, err, hint, info, ok, print_header, progress_bar, section, table

_LAST: Dict[str, Any] = {"report": None}

def _current_root() -> str:
    return CONFIG.get("root", "/") or "/"

def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(rep, min_severity=CONFIG.get("min_severity", "info"))


def _run_with_spinner(modules: Optional[List[str]] = None) -> Dict[str, Any]:
    root = _current_root()
    info(f"Auditing {'live system' if os.path.realpath(root) == '/' else 'offline tree ' + root} "
         f"(read-only) ...")
    t0 = time.time()
    state = {"label": "starting", "i": 0, "n": 1}

    def prog(label: str, i: int, n: int) -> None:
        state.update(label=label, i=i, n=n)
    with cf.ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(run_audit, root, modules, prog)
        frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
        i = 0
        while not fut.done():
            if not no_color():
                sys.stdout.write("\r" + progress_bar(state["i"], state["n"], 24, state["label"]) +
                                 f" {color(frames[i % len(frames)], C.CYAN)} "
                                 f"{color(f'{time.time()-t0:4.1f}s', C.DIM)}   ")
                sys.stdout.flush()
            i += 1
            time.sleep(0.1)
        if not no_color():
            sys.stdout.write("\r" + " " * 78 + "\r")
        rep = _without_accepted(fut.result())
    _LAST["report"] = rep
    return rep

def module_full_scan() -> None:
    print_header("Full Persistence Audit")
    rep = _run_with_spinner()
    render_report(rep, CONFIG.get("min_severity", "info"), CONFIG.get("show_entries", False))
    offer_export(rep, CONFIG.get("min_severity", "info"))

def module_scan(mod: str, title: str) -> None:
    print_header(title)
    rep = _run_with_spinner([mod])
    render_summary(rep)
    render_entries(rep)
    render_findings(rep, CONFIG.get("min_severity", "info"))
    offer_export(rep, CONFIG.get("min_severity", "info"))

def _need_report() -> Optional[Dict[str, Any]]:
    rep = _LAST.get("report")
    if rep is None:
        info("No audit in memory yet — running a full audit first.")
        rep = _run_with_spinner()
    return rep

def module_timeline() -> None:
    print_header("mtime Timeline")
    rep = _need_report()
    if rep is None:
        return
    n = ask("How many rows", "40")
    render_timeline(rep, int(n) if n.isdigit() else 40)
    if confirm("Export timeline as CSV?"):
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["modified", "kind", "mechanism", "mode", "owner", "path", "worst_severity"])
        for r in build_timeline(rep):
            w.writerow([r["time"], r["kind"], r["mechanism"], r["mode"], r["owner"], r["path"], r["severity"]])
        offer_save(buf.getvalue(), "ocronaudit-timeline-" + datetime.now().strftime("%Y%m%d-%H%M%S") + ".csv",
                   ask_first=False)

def module_attack() -> None:
    print_header("MITRE ATT&CK View")
    rep = _need_report()
    if rep is None:
        return
    render_attack_matrix(rep)
    section("Technique reference")
    for t, n in sorted(MITRE.items()):
        print(f"  │ {color(t, C.MAGENTA):<20} {n}")

def module_inspect() -> None:
    print_header("Inspect Entry")
    rep = _need_report()
    if rep is None:
        return
    render_entries(rep, limit=60)
    eid = ask("Entry ID (e.g. E0003)").upper()
    e = next((x for x in rep["entries"] if x["id"] == eid), None)
    if not e:
        err("No such entry."); return
    section(f"{e['id']}  {MECHANISMS.get(e['mechanism'], (e['mechanism'], ''))[0]}")
    print(f"  │ source   : {e['path']}" + (f":{e['line']}" if e["line"] else ""))
    print(f"  │ user     : {e['user']}  (root: {e['as_root']})")
    print(f"  │ schedule : {e['schedule']}  → {e['schedule_human']}")
    if e["meta"].get("next_run"):
        print(f"  │ next run : {e['meta']['next_run']}")
    print(f"  │ command  : {color(e['command'][:300], C.YELLOW)}")
    for t in e["targets"]:
        if t.get("exists"):
            print(f"  │ target   : {t['path']}  {t.get('mode')} {t.get('owner')}  "
                  f"mtime {fmt_ts(t.get('mtime', 0))}  sha256 {t.get('sha256', '')[:16]}")
        else:
            print(f"  │ target   : {t['path']}  {color('MISSING', C.RED)}")
    meta = {k: v for k, v in e["meta"].items() if v not in ("", None, [], {})}
    if meta:
        print(f"  │ meta     : {json.dumps(meta, default=str)[:300]}")
    ff = [f for f in rep["findings"] if f["entry_id"] == e["id"]]
    render_findings({"findings": ff}, "info")

def module_cron_explain() -> None:
    print_header("Cron Expression Explainer")
    spec = ask("Cron schedule (5 fields or @macro)", "*/15 2-4 * * mon-fri")
    sched = parse_cron_schedule(spec)
    if not sched["ok"]:
        err("Invalid: " + sched["error"]); return
    ok(sched["human"])
    t = datetime.now()
    section("Next 5 runs")
    for _ in range(5):
        nr = cron_next_run(sched, t)
        if not nr:
            break
        print(f"  │ {nr.strftime('%a %Y-%m-%d %H:%M')}")
        t = nr
    info(f"≈ {sched['per_day']:.1f} runs/day")

def module_rules() -> None:
    print_header("Detection Rules")
    rows = [[r["id"], color(r["severity"], _SEV_COLOR[r["severity"]]), r["title"],
             ",".join(r["mitre"])] for r in RULES]
    table(["ID", "Severity", "Title", "ATT&CK"], rows, max_col=58)

def module_root() -> None:
    print_header("Target Root")
    info(f"Current root: {_current_root()}")
    hint("Use '/' for the live system or point to an offline collection (mounted image, tar extract).")
    v = ask("New root directory", _current_root())
    p = Path(v).expanduser()
    if not p.is_dir():
        err(f"Not a directory: {p}"); return
    CONFIG["root"] = str(p)
    save_config(CONFIG)
    _LAST["report"] = None
    ok(f"Root set to {p}")

def module_demo() -> None:
    run_demo(verbose=True)

def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OCronAudit; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "ocronaudit-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<20} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 0 <= nv <= 100000:
                        raise ValueError("value must be 0–100000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OCronAudit")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Coverage")
    for mech, (name, tech) in MECHANISMS.items():
        print(f"  │ {name:<28} {color(tech, C.MAGENTA)}  {MITRE.get(tech, '')}")
    print()
    hint("OCronAudit is strictly read-only: it never edits, disables or deletes jobs.")
    hint("Run as root on a live host for complete spool coverage, or use --root on a collected image.")
