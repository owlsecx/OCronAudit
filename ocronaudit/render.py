from __future__ import annotations

from .accepted import accepted_text
from typing import Any, Dict, List, Optional

from .audit import build_timeline, filter_findings
from .colours import C, color
from .identity import __version__
from .rules_engine import RULES
from .severity import MECHANISMS, MITRE, _SEV_COLOR, sev_at_least, sev_label
from .ui import hint, info, ok, section, table, warn, wrap_print

def render_summary(rep: Dict[str, Any]) -> None:
    s = rep["summary"]
    section("Audit Summary")
    mode = "offline tree " + rep["root"] if rep["offline"] else "live system"
    print(f"  │ Target    : {color(rep['host'], C.CYAN)}  ({mode})")
    print(f"  │ Modules   : {', '.join(rep['modules'])}")
    print(f"  │ Entries   : {color(str(s['entries']), C.WHITE + C.BOLD)}   "
          f"Findings: {color(str(s['findings']), C.WHITE + C.BOLD)}   "
          f"Files read: {rep.get('files_read', 0)}   Time: {rep.get('duration', 0)}s")
    sev_line = "  ".join(color(f"{k}:{v}", _SEV_COLOR[k]) for k, v in s["by_severity"].items())
    print(f"  │ Severity  : {sev_line}")
    vclr = C.RED + C.BOLD if s["verdict"] == "COMPROMISE LIKELY" else (
        C.ORANGE if s["verdict"] in ("SUSPICIOUS", "NEEDS REVIEW") else C.GREEN)
    print(f"  │ Hygiene   : {score_bar(s['score'])} {s['score']}/100   Verdict: {color(s['verdict'], vclr)}")
    if rep.get("euid", 0) != 0 and not rep["offline"]:
        hint("Not running as root — some spools (/var/spool/cron/crontabs, atjobs) may be unreadable.")
    if rep.get("skipped"):
        info(f"{len(rep['skipped'])} path(s) skipped (permissions / size) — see report 'skipped'.")
    for e in rep.get("errors", [])[:5]:
        warn(e)

def score_bar(score: float, width: int = 20) -> str:
    filled = int(width * score / 100)
    clr = C.GREEN if score >= 80 else (C.ORANGE if score >= 50 else C.RED)
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_inventory(rep: Dict[str, Any]) -> None:
    section("Persistence Inventory")
    s = rep["summary"]["entries_by_mechanism"]
    rows = []
    for mech, (name, tech) in MECHANISMS.items():
        n = s.get(mech, 0)
        nf = rep["summary"]["by_mechanism"].get(mech, 0)
        if n or nf:
            rows.append([name, str(n), color(str(nf), C.ORANGE if nf else C.GREEN), tech])
    if rows:
        table(["Mechanism", "Entries", "Findings", "ATT&CK"], rows)
    else:
        info("No scheduled-execution entries found.")

def render_entries(rep: Dict[str, Any], mechs: Optional[List[str]] = None, limit: int = 200) -> None:
    section("Entries")
    rows = []
    flagged = {f["entry_id"] for f in rep["findings"] if sev_at_least(f["severity"], "medium")}
    for e in rep["entries"]:
        if mechs and e["mechanism"] not in mechs:
            continue
        mark = color("●", C.RED) if e["id"] in flagged else color("●", C.GREEN)
        where = e["path"] + (":" + str(e["line"]) if e["line"] else "")
        rows.append([mark + " " + e["id"], e["mechanism"], e["user"][:12],
                     (e["schedule_human"] or e["schedule"])[:28], where[:40], e["command"][:44]])
        if len(rows) >= limit:
            break
    if rows:
        table(["ID", "Type", "User", "Schedule", "Source", "Command"], rows, max_col=44)
        n = sum(1 for e in rep["entries"] if not mechs or e["mechanism"] in mechs)
        if n > limit:
            info(f"... {n - limit} more (export JSON for the full list)")
    else:
        info("No entries for this selection.")

def render_findings(rep: Dict[str, Any], min_sev: str = "info", mechs: Optional[List[str]] = None,
                    verbose: bool = True) -> None:
    ff = [f for f in filter_findings(rep["findings"], min_sev) if not mechs or f["mechanism"] in mechs]
    section(f"Findings ({len(ff)})  ≥ {min_sev}")
    if not ff:
        ok("No findings at this severity — nothing suspicious detected.")
        return
    for f in ff:
        loc = f["path"] + (":" + str(f["line"]) if f["line"] else "")
        print(f"  │ {sev_label(f['severity'])} {color(f['rule'], C.MAGENTA)} {color(f['title'], C.WHITE + C.BOLD)}")
        print(f"  │      {color('where', C.DIM)} {loc}  {color('[' + f['mechanism_name'] + ' · user ' + f['user'] + ']', C.DIM)}")
        print(f"  │      {color('att&ck', C.DIM)} {f['mitre']} {f['mitre_name']}"
              + (color("  +" + ",".join(f["related"]), C.DIM) if f["related"] else ""))
        if f["evidence"]:
            print(f"  │      {color('evid.', C.DIM)} {color(f['evidence'][:160], C.YELLOW)}")
        if verbose:
            wrap_print("why: " + f["explanation"], indent=9)
            wrap_print("fix: " + f["remediation"], indent=9, clr=C.GREEN)
        print("  │")

def render_attack_matrix(rep: Dict[str, Any]) -> None:
    section("MITRE ATT&CK Coverage")
    by = rep["summary"]["by_technique"]
    rel: Dict[str, int] = {}
    for f in rep["findings"]:
        for t in f["related"]:
            rel[t] = rel.get(t, 0) + 1
    if not by and not rel:
        ok("No techniques observed.")
        return
    rows = [[t, MITRE.get(t, ""), color(str(n), C.ORANGE), "primary"] for t, n in sorted(by.items())]
    rows += [[t, MITRE.get(t, ""), str(n), "related"] for t, n in sorted(rel.items()) if t not in by]
    table(["Technique", "Name", "Hits", "Role"], rows, max_col=60)

def render_timeline(rep: Dict[str, Any], limit: int = 40) -> None:
    section(f"mtime Timeline (newest first, top {limit})")
    tl = build_timeline(rep, limit)
    if not tl:
        info("No timestamps available.")
        return
    rows = []
    for r in tl:
        sv = color(r["severity"], _SEV_COLOR[r["severity"]]) if r["severity"] else ""
        rows.append([r["time"], r["kind"], r["mechanism"], r["mode"], r["owner"][:10], r["path"][:52], sv])
    table(["Modified", "Kind", "Type", "Mode", "Owner", "Path", "Worst"], rows, max_col=52)

def render_report(rep: Dict[str, Any], min_sev: str = "info", show_entries: bool = False,
                  verbose: bool = True) -> None:
    render_summary(rep)
    render_inventory(rep)
    if show_entries:
        render_entries(rep)
    render_findings(rep, min_sev, verbose=verbose)
    render_attack_matrix(rep)
    print(accepted_text(rep), end="")

def list_rules_text() -> str:
    lines = [f"OCronAudit {__version__} — {len(RULES)} rules", ""]
    for r in RULES:
        scope = ",".join(r["mechs"]) if r["mechs"] else "all"
        lines.append(f"{r['id']}  {r['severity'].upper():<8} {r['title']}")
        lines.append(f"          name={r['name']}  scope={scope}  att&ck={','.join(r['mitre']) or '-'}")
    return "\n".join(lines)
