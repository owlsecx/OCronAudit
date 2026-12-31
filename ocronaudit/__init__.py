# OCronAudit — Scheduled-Task & Persistence Auditor
# Live-system or offline (--root DIR) audit of every Linux scheduled-execution
# and persistence point: cron / at / anacron, systemd timers & services, rc.local
# / init.d / rc?.d, profile.d and shell rc hooks, udev RUN+=/PROGRAM=, XDG
# autostart and the dynamic-linker preload. A 40+ rule engine flags pipe-to-shell,
# encoded payloads, reverse shells, masquerade and weak-permission persistence,
# with ATT&CK mapping, a timeline, and TXT/MD/JSON/CSV/SARIF export. Read-only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
