from __future__ import annotations

import stat
from typing import Any, Callable, Dict, List, Optional, Tuple
from typing import TYPE_CHECKING as _TYPE_CHECKING

from .accounts import Accounts
from .config import CONFIG
from .fs_model import FS

if _TYPE_CHECKING:
    import re

RULES: List[Dict[str, Any]] = []
_RULE_INDEX: Dict[str, Dict[str, Any]] = {}

def rule(rid: str, name: str, severity: str, title: str, explain: str, fix: str,
         mitre: Optional[List[str]] = None, mechs: Optional[List[str]] = None) -> Callable:
    def deco(fn: Callable) -> Callable:
        r = {"id": rid, "name": name, "severity": severity, "title": title, "explain": explain,
             "fix": fix, "mitre": mitre or [], "mechs": mechs, "check": fn}
        RULES.append(r)
        _RULE_INDEX[rid] = r
        return fn
    return deco

class Ctx:
    """Per-audit context passed to every rule."""
    def __init__(self, fs: FS, acct: Accounts, now: float) -> None:
        self.fs = fs
        self.acct = acct
        self.now = now
        self.recent_secs = max(0, int(CONFIG.get("recent_days", 7))) * 86400
        self._script_cache: Dict[str, str] = {}

    def script_text(self, path: str) -> str:
        if path in self._script_cache:
            return self._script_cache[path]
        txt = ""
        if not self.fs.is_binary(path):
            st = self.fs.stat(path)
            if st is not None and stat.S_ISREG(st.st_mode) and st.st_size <= 256 * 1024:
                txt = self.fs.read_text(self.fs.resolve(path)) or ""
        self._script_cache[path] = txt
        return txt

Hit = Tuple[str, Optional[str], str]   # (evidence, severity override, extra explanation)

def _texts(ctx: Ctx, e: Dict[str, Any]) -> List[Tuple[str, str]]:
    """All text that will execute: the command itself, inline -c strings and
    the bodies of referenced scripts (labelled for evidence)."""
    out: List[Tuple[str, str]] = []
    if e["command"]:
        out.append(("command", e["command"]))
    for t in e["targets"]:
        if t.get("exists") and not t.get("elf"):
            body = ctx.script_text(t["path"])
            if body:
                code = "\n".join(ln for ln in body.splitlines() if not ln.strip().startswith("#"))
                out.append(("script " + t["path"], code))
    return out

def _scan(ctx: Ctx, e: Dict[str, Any], pat: "re.Pattern[str]") -> List[Hit]:
    hits: List[Hit] = []
    for label, txt in _texts(ctx, e):
        for ln in txt.splitlines() if label != "command" else [txt]:
            m = pat.search(ln)
            if m:
                ev = ln.strip()
                hits.append(((label + ": " if label != "command" else "") + ev[:240], None,
                             "" if label == "command" else "(found inside the referenced script)"))
                break
    return hits
