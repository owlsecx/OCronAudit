from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

_SPAN_UNITS: Dict[str, float] = {
    "us": 1e-6, "usec": 1e-6, "ms": 1e-3, "msec": 1e-3,
    "s": 1, "sec": 1, "second": 1, "seconds": 1,
    "m": 60, "min": 60, "minute": 60, "minutes": 60,
    "h": 3600, "hr": 3600, "hour": 3600, "hours": 3600,
    "d": 86400, "day": 86400, "days": 86400,
    "w": 604800, "week": 604800, "weeks": 604800,
    "month": 2629800, "months": 2629800, "y": 31557600, "year": 31557600, "years": 31557600,
}

def parse_timespan(val: str) -> Optional[float]:
    """Parse a systemd time span ('5min 30s', '1h', '90') into seconds."""
    v = val.strip().lower()
    if not v:
        return None
    if re.fullmatch(r"\d+(\.\d+)?", v):
        return float(v)
    total = 0.0
    matched = False
    for num, unit in re.findall(r"(\d+(?:\.\d+)?)\s*([a-z]+)", v):
        if unit not in _SPAN_UNITS:
            return None
        total += float(num) * _SPAN_UNITS[unit]
        matched = True
    return total if matched else None

_CAL_SHORTHAND: Dict[str, Tuple[str, float]] = {
    "minutely": ("every minute", 1440), "hourly": ("every hour", 24),
    "daily": ("every day at 00:00", 1), "weekly": ("every Monday 00:00", 1 / 7),
    "monthly": ("1st of every month", 1 / 30), "yearly": ("every 1 Jan", 1 / 365),
    "annually": ("every 1 Jan", 1 / 365), "quarterly": ("every quarter", 1 / 91),
    "semiannually": ("twice a year", 1 / 182),
}

def describe_oncalendar(expr: str) -> Tuple[str, float]:
    """Best-effort human description + estimated runs/day for OnCalendar."""
    e = expr.strip()
    low = e.lower()
    if low in _CAL_SHORTHAND:
        return _CAL_SHORTHAND[low]
    parts = e.split()
    tpart = parts[-1] if parts else ""
    per_day = 1.0
    m = re.fullmatch(r"([\d*,/.-]+):([\d*,/.-]+)(?::([\d*,/.-]+))?", tpart)
    if m:
        hh, mm, ss = m.group(1), m.group(2), m.group(3) or "00"

        def count(fld: str, n: int) -> int:
            if fld == "*":
                return n
            if "/" in fld:
                try:
                    return max(1, n // max(1, int(fld.split("/")[1])))
                except ValueError:
                    return 1
            return max(1, len(fld.split(",")))
        per_day = float(count(hh, 24) * count(mm, 60) * (count(ss, 60) if ss != "00" else 1))
    datepart = " ".join(parts[:-1]) if m else e
    if datepart and not re.search(r"\*-\*-\*", datepart) and datepart.strip("* "):
        per_day = per_day / 7 if re.match(r"(?i)(mon|tue|wed|thu|fri|sat|sun)", datepart) else per_day / 30
    return (f"calendar '{e}'", per_day)

def describe_timer(timer: Dict[str, List[str]]) -> Tuple[str, float, bool]:
    """Return (human schedule, approx runs/day, boot_triggered)."""
    bits: List[str] = []
    per_day = 0.0
    boot = False
    for v in timer.get("OnCalendar", []):
        h, pd = describe_oncalendar(v)
        bits.append(h)
        per_day += pd
    for key in ("OnBootSec", "OnStartupSec"):
        for v in timer.get(key, []):
            boot = True
            bits.append(f"{key}={v}")
    for key in ("OnUnitActiveSec", "OnUnitInactiveSec", "OnActiveSec"):
        for v in timer.get(key, []):
            secs = parse_timespan(v)
            bits.append(f"{key}={v}")
            if secs and key != "OnActiveSec":
                per_day += 86400.0 / max(secs, 1.0)
    if timer.get("Persistent", [""])[-1].lower() in ("true", "yes", "1"):
        bits.append("persistent")
    return (", ".join(bits) or "no trigger defined", per_day, boot)
