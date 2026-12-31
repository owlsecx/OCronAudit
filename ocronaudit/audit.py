from __future__ import annotations

from .packages import LOOKS_ONLY, PackageFiles
import os
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .accounts import Accounts
from .collector import Collector
from .fs_model import FS, fmt_ts
from .identity import __version__
from .rules import rule_applies
from .rules_engine import Ctx, RULES
from .severity import MODULES, SEVERITIES, _SEV_RANK, make_finding, sev_at_least
from .ui import stamp

def run_audit(root: str = "/", modules: Optional[List[str]] = None,
              progress: Optional[Callable[[str, int, int], None]] = None,
              disabled_rules: Optional[Set[str]] = None) -> Dict[str, Any]:
    """Collect every persistence entry under *root* and evaluate all rules.
    Strictly read-only."""
    t0 = time.time()
    modules = modules or list(MODULES)
    fs = FS(root)
    rep: Dict[str, Any] = {
        "tool": "OCronAudit", "version": __version__, "root": fs.root, "offline": fs.offline,
        "host": _hostname(fs), "started": stamp(), "modules": modules,
        "entries": [], "findings": [], "skipped": [], "errors": [],
        "euid": os.geteuid() if hasattr(os, "geteuid") else -1,
    }
    if not os.path.isdir(fs.root):
        rep["errors"].append(f"root directory not found: {fs.root}")
        rep["duration"] = 0.0
        rep["files_read"] = 0
        rep["summary"] = summarize(rep)
        return rep
    acct = Accounts(fs)
    col = Collector(fs, acct)
    col.run(modules, progress)
    ctx = Ctx(fs, acct, time.time())
    disabled = disabled_rules or set()
    packages = PackageFiles(fs, col.entries)
    findings: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str, str]] = set()
    for e in col.entries:
        for r in RULES:
            if r["id"] in disabled or not rule_applies(r, e):
                continue
            try:
                hits = r["check"](ctx, e) or []
            except Exception as ex:  # a broken rule must not abort the audit
                rep["errors"].append(f"{r['id']} on {e['path']}: {type(ex).__name__}: {ex}")
                continue
            for ev, sev, extra in hits:
                key = (r["id"], e["path"], ev)
                if key in seen:
                    continue
                seen.add(key)
                if r["id"] in LOOKS_ONLY and packages.as_delivered(e):
                    sev, extra = "info", (extra + " Unchanged file of an installed Debian package.").strip()
                findings.append(make_finding(r, e, ev, sev, extra))
    findings.sort(key=lambda f: (-_SEV_RANK[f["severity"]], f["rule"], f["path"], f["line"]))
    for i, f in enumerate(findings, 1):
        f["id"] = f"F{i:04d}"
    rep["entries"] = col.entries
    rep["files"] = list(col.files_seen.values())
    rep["findings"] = findings
    rep["skipped"] = [{"path": p, "reason": r} for p, r in fs.skipped]
    rep["files_read"] = fs.files_read
    rep["duration"] = round(time.time() - t0, 2)
    rep["summary"] = summarize(rep)
    return rep

def _hostname(fs: FS) -> str:
    if fs.offline:
        h = (fs.read_text("/etc/hostname") or "").strip()
        return h or os.path.basename(os.path.normpath(fs.root)) or "offline"
    try:
        return os.uname().nodename
    except AttributeError:
        return "localhost"

def summarize(rep: Dict[str, Any]) -> Dict[str, Any]:
    by_sev = {s: 0 for s in SEVERITIES}
    by_mech: Dict[str, int] = {}
    by_tech: Dict[str, int] = {}
    for f in rep.get("findings", []):
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_mech[f["mechanism"]] = by_mech.get(f["mechanism"], 0) + 1
        by_tech[f["mitre"]] = by_tech.get(f["mitre"], 0) + 1
    ent_mech: Dict[str, int] = {}
    for e in rep.get("entries", []):
        ent_mech[e["mechanism"]] = ent_mech.get(e["mechanism"], 0) + 1
    score = 100
    for s, pen in (("critical", 30), ("high", 12), ("medium", 4), ("low", 1)):
        score -= pen * by_sev.get(s, 0)
    score = max(0, score)
    if by_sev["critical"]:
        verdict = "COMPROMISE LIKELY"
    elif by_sev["high"]:
        verdict = "SUSPICIOUS"
    elif by_sev["medium"]:
        verdict = "NEEDS REVIEW"
    else:
        verdict = "CLEAN"
    return {"by_severity": by_sev, "by_mechanism": by_mech, "by_technique": by_tech,
            "entries_by_mechanism": ent_mech, "entries": len(rep.get("entries", [])),
            "findings": len(rep.get("findings", [])), "score": score, "verdict": verdict}

def filter_findings(findings: List[Dict[str, Any]], min_sev: str) -> List[Dict[str, Any]]:
    return [f for f in findings if sev_at_least(f["severity"], min_sev)]

def build_timeline(rep: Dict[str, Any], limit: int = 0) -> List[Dict[str, Any]]:
    """Every definition file and executed target, newest first."""
    rows: Dict[str, Dict[str, Any]] = {}
    sev_by_path: Dict[str, str] = {}
    for f in rep.get("findings", []):
        cur = sev_by_path.get(f["path"])
        if cur is None or _SEV_RANK[f["severity"]] > _SEV_RANK[cur]:
            sev_by_path[f["path"]] = f["severity"]
    for e in rep.get("entries", []):
        fi = e["file"]
        if fi.get("mtime"):
            rows.setdefault(e["path"], {"mtime": fi["mtime"], "path": e["path"], "kind": "definition",
                                        "mechanism": e["mechanism"], "owner": fi.get("owner", ""),
                                        "mode": fi.get("mode", ""),
                                        "severity": sev_by_path.get(e["path"], "")})
        for t in e["targets"]:
            if t.get("mtime") and t["path"] not in rows:
                rows[t["path"]] = {"mtime": t["mtime"], "path": t["path"], "kind": "executed",
                                   "mechanism": e["mechanism"], "owner": t.get("owner", ""),
                                   "mode": t.get("mode", ""), "severity": ""}
    out = sorted(rows.values(), key=lambda r: -r["mtime"])
    for r in out:
        r["time"] = fmt_ts(r["mtime"])
    return out[:limit] if limit else out
