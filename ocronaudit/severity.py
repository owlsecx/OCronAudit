from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .colours import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]

_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]", "low": "[~]", "info": "[i]",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)

MITRE: Dict[str, str] = {
    "T1053":     "Scheduled Task/Job",
    "T1053.002": "Scheduled Task/Job: At",
    "T1053.003": "Scheduled Task/Job: Cron",
    "T1053.006": "Scheduled Task/Job: Systemd Timers",
    "T1543":     "Create or Modify System Process",
    "T1543.002": "Create or Modify System Process: Systemd Service",
    "T1037":     "Boot or Logon Initialization Scripts",
    "T1037.004": "Boot or Logon Initialization Scripts: RC Scripts",
    "T1546":     "Event Triggered Execution",
    "T1546.004": "Event Triggered Execution: Unix Shell Configuration Modification",
    "T1546.017": "Event Triggered Execution: Udev Rules",
    "T1574.006": "Hijack Execution Flow: Dynamic Linker Hijacking",
    "T1547.013": "Boot or Logon Autostart Execution: XDG Autostart Entries",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1105":     "Ingress Tool Transfer",
    "T1027":     "Obfuscated Files or Information",
    "T1036.005": "Masquerading: Match Legitimate Name or Location",
    "T1070.003": "Indicator Removal: Clear Command History",
    "T1496":     "Resource Hijacking",
    "T1548.001": "Abuse Elevation Control Mechanism: Setuid and Setgid",
    "T1098.004": "Account Manipulation: SSH Authorized Keys",
    "T1574.007": "Hijack Execution Flow: Path Interception by PATH Environment Variable",
    "T1222.002": "File and Directory Permissions Modification: Linux",
    "T1571":     "Non-Standard Port",
    "T1564.001": "Hide Artifacts: Hidden Files and Directories",
}

# mechanism → (display name, primary technique)
MECHANISMS: Dict[str, Tuple[str, str]] = {
    "cron":      ("Cron (system / cron.d)",   "T1053.003"),
    "cron-user": ("Cron (user spool)",        "T1053.003"),
    "cron-dir":  ("Cron periodic directory",  "T1053.003"),
    "anacron":   ("Anacron",                  "T1053.003"),
    "at":        ("at / batch job",           "T1053.002"),
    "timer":     ("systemd timer",            "T1053.006"),
    "service":   ("systemd service",          "T1543.002"),
    "rc-local":  ("/etc/rc.local",            "T1037.004"),
    "initd":     ("SysV init.d script",       "T1037.004"),
    "shell-rc":  ("Shell rc / profile hook",  "T1546.004"),
    "udev":      ("udev rule",                "T1546.017"),
    "preload":   ("ld.so.preload",            "T1574.006"),
    "autostart": ("XDG autostart",            "T1547.013"),
}

MODULES: Dict[str, List[str]] = {
    "crontab": ["cron", "cron-user", "cron-dir", "anacron", "at"],
    "systemd": ["timer", "service"],
    "rc":      ["rc-local", "initd", "shell-rc", "autostart"],
    "udev":    ["udev", "preload"],
}

def make_finding(rule: Dict[str, Any], entry: Dict[str, Any], evidence: str = "",
                 severity: Optional[str] = None, extra: str = "") -> Dict[str, Any]:
    mech = entry.get("mechanism", "")
    tech = MECHANISMS.get(mech, ("", "T1053"))[1]
    sev = severity or rule["severity"]
    if sev not in _SEV_RANK:
        sev = "info"
    related = [t for t in rule.get("mitre", []) if t != tech]
    expl = rule["explain"] + ((" " + extra) if extra else "")
    return {
        "rule": rule["id"], "name": rule["name"], "severity": sev,
        "title": rule["title"], "mechanism": mech,
        "mechanism_name": MECHANISMS.get(mech, (mech, ""))[0],
        "mitre": tech, "mitre_name": MITRE.get(tech, ""), "related": related,
        "explanation": expl, "remediation": rule["fix"],
        "evidence": (evidence or "")[:400], "path": entry.get("path", ""),
        "line": entry.get("line", 0), "user": entry.get("user", ""),
        "command": entry.get("command", "")[:400], "entry_id": entry.get("id", ""),
    }
