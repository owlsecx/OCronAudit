from __future__ import annotations

from typing import Any, Callable, Dict, List

from .audit import summarize

# ═══════════════════════════════════════════════════════════════
# ONE FORM OF THE FINDINGS FOR THE PAGE, THE COMPARISON AND THE ACCEPTED LIST
# ═══════════════════════════════════════════════════════════════


def _plain(f: Dict[str, Any]) -> Dict[str, Any]:
    return {"rule": f["rule"], "severity": f["severity"], "title": f["title"], "file": f["path"],
            "line": int(f.get("line") or 0), "target": f["mechanism_name"], "evidence": f["evidence"] or f["command"],
            "detail": f["explanation"], "fix": f["remediation"],
            "refs": "MITRE ATT&CK " + " / ".join([f["mitre"], *f["related"]])}


def findings_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_plain(f) for f in rep["findings"]]


def with_findings(rep: Dict[str, Any], keep: Callable[[Dict[str, Any]], bool]) -> Dict[str, Any]:
    """The report with only the findings that `keep` wants, scored again."""
    rep = dict(rep, findings=[f for f in rep["findings"] if keep(_plain(f))])
    return dict(rep, summary=summarize(rep))


def head_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    s = rep["summary"]
    return {"generated": rep["started"], "root": rep["root"] if rep["offline"] else "",
            "score": s["score"], "grade": s["verdict"].capitalize(),
            "targets": [[k, str(n), str(s["by_mechanism"].get(k, 0))] for k, n in s["entries_by_mechanism"].items()],
            "notes": rep["errors"] + [f"not read: {x['path']} ({x['reason']})" for x in rep["skipped"][:20]]}
