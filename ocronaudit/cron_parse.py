from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple

CRON_MACROS: Dict[str, str] = {
    "@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *", "@monthly": "0 0 1 * *",
    "@weekly": "0 0 * * 0", "@daily": "0 0 * * *", "@midnight": "0 0 * * *",
    "@hourly": "0 * * * *",
}

_MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
_DOWS   = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"]

_CRON_FIELDS: List[Tuple[str, int, int, List[str]]] = [
    ("minute", 0, 59, []), ("hour", 0, 23, []), ("day-of-month", 1, 31, []),
    ("month", 1, 12, _MONTHS), ("day-of-week", 0, 7, _DOWS),
]

class CronError(ValueError):
    pass

def _cron_atom(tok: str, lo: int, hi: int, names: List[str]) -> int:
    t = tok.strip().lower()
    if names and t[:3] in names and not t.isdigit():
        idx = names.index(t[:3])
        return idx + (1 if lo == 1 else 0)
    if not t.isdigit():
        raise CronError(f"bad value '{tok}'")
    v = int(t)
    if v < lo or v > hi:
        raise CronError(f"value {v} out of range {lo}-{hi}")
    return v

def parse_cron_field(expr: str, lo: int, hi: int, names: List[str]) -> Set[int]:
    vals: Set[int] = set()
    if not expr:
        raise CronError("empty field")
    for part in expr.split(","):
        step = 1
        if "/" in part:
            part, s = part.split("/", 1)
            if not s.isdigit() or int(s) == 0:
                raise CronError(f"bad step '/{s}'")
            step = int(s)
        if part in ("*", "?", ""):
            a, b = lo, hi
        elif "-" in part:
            x, y = part.split("-", 1)
            a, b = _cron_atom(x, lo, hi, names), _cron_atom(y, lo, hi, names)
            if a > b:
                raise CronError(f"reversed range '{part}'")
        else:
            a = _cron_atom(part, lo, hi, names)
            b = hi if step > 1 else a
        vals.update(range(a, b + 1, step))
    return vals

def parse_cron_schedule(spec: str) -> Dict[str, Any]:
    """Return {'ok', 'spec', 'fields', 'error', 'reboot', 'human', 'per_day'}."""
    spec = spec.strip()
    res: Dict[str, Any] = {"ok": False, "spec": spec, "fields": None, "error": "",
                           "reboot": False, "human": "", "per_day": 0.0}
    low = spec.lower()
    if low == "@reboot":
        res.update(ok=True, reboot=True, human="at every boot (@reboot)")
        return res
    if low in CRON_MACROS:
        spec = CRON_MACROS[low]
    parts = spec.split()
    if len(parts) != 5:
        res["error"] = f"expected 5 time fields, got {len(parts)}"
        return res
    fields: List[Set[int]] = []
    try:
        for (name, lo, hi, names), expr in zip(_CRON_FIELDS, parts):
            try:
                fields.append(parse_cron_field(expr, lo, hi, names))
            except CronError as e:
                raise CronError(f"{name}: {e}")
    except CronError as e:
        res["error"] = str(e)
        return res
    if 7 in fields[4]:
        fields[4].discard(7)
        fields[4].add(0)
    res["ok"] = True
    res["fields"] = fields
    res["dom_star"] = parts[2] in ("*", "?")
    res["dow_star"] = parts[4] in ("*", "?")
    res["human"] = cron_human(parts, fields)
    days = 1.0 if (res["dom_star"] and res["dow_star"]) else 0.25
    res["per_day"] = len(fields[0]) * len(fields[1]) * days
    return res

def _list_or_every(vals: Set[int], lo: int, hi: int, unit: str) -> str:
    full = set(range(lo, hi + 1))
    if vals == full:
        return f"every {unit}"
    sv = sorted(vals)
    if len(sv) > 2:
        step = sv[1] - sv[0]
        if all(b - a == step for a, b in zip(sv, sv[1:])) and sv[0] == lo:
            return f"every {step} {unit}s"
    if len(sv) > 8:
        return f"{len(sv)} {unit} values"
    return f"{unit} " + ",".join(str(v) for v in sv)

def cron_human(parts: List[str], fields: List[Set[int]]) -> str:
    mi, hr, dom, mon, dow = fields
    if len(mi) == 1 and len(hr) == 1:
        t = f"at {next(iter(hr)):02d}:{next(iter(mi)):02d}"
    elif len(hr) == 24 and len(mi) == 1:
        t = f"hourly at :{next(iter(mi)):02d}"
    else:
        t = _list_or_every(mi, 0, 59, "minute") + ", " + _list_or_every(hr, 0, 23, "hour")
    extras: List[str] = []
    if parts[2] not in ("*", "?"):
        extras.append("day " + ",".join(str(d) for d in sorted(dom)))
    if parts[3] not in ("*", "?"):
        extras.append("in " + ",".join(_MONTHS[m - 1].title() for m in sorted(mon)))
    if parts[4] not in ("*", "?"):
        extras.append("on " + ",".join(_DOWS[d].title() for d in sorted(dow)))
    return t + (" — " + "; ".join(extras) if extras else "")

def cron_next_run(sched: Dict[str, Any], start: Optional[datetime] = None) -> Optional[datetime]:
    if not sched.get("ok") or sched.get("reboot") or not sched.get("fields"):
        return None
    mi, hr, dom, mon, dow = sched["fields"]
    t = (start or datetime.now()).replace(second=0, microsecond=0) + timedelta(minutes=1)
    hours = sorted(hr)
    mins = sorted(mi)
    for _ in range(366 * 5):
        dmatch_dom = t.day in dom
        dmatch_dow = ((t.weekday() + 1) % 7) in dow
        if sched.get("dom_star") or sched.get("dow_star"):
            day_ok = dmatch_dom and dmatch_dow
        else:
            day_ok = dmatch_dom or dmatch_dow
        if t.month in mon and day_ok:
            for h in hours:
                if h < t.hour:
                    continue
                for m in mins:
                    if h == t.hour and m < t.minute:
                        continue
                    return t.replace(hour=h, minute=m)
        t = (t + timedelta(days=1)).replace(hour=0, minute=0)
    return None
