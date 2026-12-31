from __future__ import annotations

from .interactive import module_compare
import os
import sys
import time

from .colours import C, clear, color, no_color, pause, terminal_width
from .identity import __website__
from .interactive import _current_root, module_about, module_attack, module_cron_explain, module_demo, module_full_scan, module_inspect, module_root, module_rules, module_scan, module_settings, module_timeline
from .ui import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Audit",          "all mechanisms, findings, ATT&CK"),
    ("2",  C.CYAN,    "Cron & At",           "crontabs, cron.d, periodic, anacron, at"),
    ("3",  C.CYAN,    "systemd",             "timers, services, user units, drop-ins"),
    ("4",  C.CYAN,    "rc / init / shell",   "rc.local, init.d, profile.d, rc hooks"),
    ("5",  C.CYAN,    "udev & preload",      "RUN+= rules, ld.so.preload"),
    ("6",  C.MAGENTA, "Timeline",            "definitions & targets by mtime"),
    ("7",  C.MAGENTA, "ATT&CK View",         "technique coverage of last audit"),
    ("8",  C.MAGENTA, "Inspect Entry",       "drill into one job"),
    ("9",  C.BLUE,    "Cron Explainer",      "decode a schedule, next runs"),
    ("10", C.BLUE,    "Rules",               "list detection rules"),
    ("11", C.BLUE,    "Target Root",         "live '/' or offline collection dir"),
    ("12", C.BLUE,    "Self-Test",           "synthetic malicious tree demo"),
    ("C",  C.BLUE,    "Compare Reports",     "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",            "severity floor, recent window ..."),
    ("A",  C.YELLOW,  "About",               "version & coverage"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_full_scan,
    "2":  lambda: module_scan("crontab", "Cron / Anacron / At"),
    "3":  lambda: module_scan("systemd", "systemd Timers & Services"),
    "4":  lambda: module_scan("rc", "rc.local / init.d / Shell Hooks / Autostart"),
    "5":  lambda: module_scan("udev", "udev Rules & Dynamic Linker Preload"),
    "6":  module_timeline,
    "7":  module_attack,
    "8":  module_inspect,
    "9":  module_cron_explain,
    "10": module_rules,
    "11": module_root,
    "12": module_demo,
    "C":  module_compare,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        root = _current_root()
        print(color(f"  Target: {'live system (/)' if os.path.realpath(root) == '/' else root}", C.DIM))
        print()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
