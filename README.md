<h1 align="center">🦉 OCronAudit</h1>

<p align="center"><b>Scheduled-Task & Persistence Auditor</b><br/>
cron · at · anacron · systemd timers · services · rc · init.d · profile.d · shell hooks · udev · ld.so.preload</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OForensics"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.9%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.9+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY.** Audit only systems you own or are explicitly
> permitted to assess. OCronAudit is strictly **read-only** — it collects and
> evaluates, it never modifies the system.

## 📌 Overview

OCronAudit audits **every Linux scheduled-execution and persistence point**,
live or from an offline collected tree (`--root DIR`). It covers **cron / at /
anacron**, **systemd timers & services** (OnCalendar, OnBootSec, ExecStart,
drop-ins, `*.wants` enablement, user units), **rc.local / init.d / rc?.d**,
**profile.d and shell rc hooks**, **udev** `RUN+=`/`PROGRAM=` rules, **XDG
autostart**, and the **dynamic-linker preload** (`/etc/ld.so.preload`,
`ld.so.conf.d`). A command resolver unwraps wrappers, `sh -c` and interpreters;
a **40+ rule engine** flags pipe-to-shell, encoded payloads, reverse shells,
masquerade, weak permissions and more, each mapped to **MITRE ATT&CK**. Output
includes an inventory, findings, an ATT&CK matrix and an mtime timeline, with
export to **TXT / MD / JSON / CSV / SARIF**.

## 💭 Why I built this

Persistence hides in a dozen different places — a line in `cron.d`, an
`OnCalendar=` timer, a `profile.d` snippet, a udev `RUN+=`, an `ld.so.preload`
entry — and checking them all by hand means remembering every mechanism and
reading every file the same careful way. I wanted one read-only auditor that
walks every scheduled-execution surface on the box (or an offline copy of it),
resolves what each job actually runs, and flags the malware-dropper and
masquerade patterns with ATT&CK context and a clean report.

## ✨ Features

- **Collection** — cron/at/anacron, systemd timers & services, rc/init.d, profile.d & shell hooks, udev, XDG autostart, ld.so.preload — live or `--root DIR`
- **Command resolver** — wrappers, `sh -c`, interpreters, PATH lookup within the audited root, file metadata
- **40+ rule engine** — pipe-to-shell, downloads, encoded payloads, reverse shells, tmp execution, masquerade, weak perms, odd schedules — mapped to MITRE ATT&CK
- **Views** — inventory, findings, ATT&CK matrix, mtime timeline, cron-schedule explainer
- **Export** — TXT / MD / JSON / CSV / SARIF, severity floor, `--fail-on`
- Interactive console TUI and a full non-interactive CLI — strictly read-only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OCronAudit.git
cd OCronAudit
pip install .           # installs the `OCronAudit` command
# or: python3 -m ocronaudit
```

Pure standard library — no third-party dependencies.

## 🚀 Usage

```bash
sudo OCronAudit --scan                     # full live audit of '/'
OCronAudit --root ./collected --scan       # audit an offline collected tree
OCronAudit --scan --format sarif -o out.sarif
OCronAudit --explain '*/15 9-17 * * 1-5'   # decode a cron schedule
OCronAudit --list-rules
OCronAudit --demo                          # built-in self-test
OCronAudit                                 # interactive console
```

## 🗂️ Project layout

A Python package (`ocronaudit/`): `identity`, `colours`, `ui`, `config`,
`severity`, `fs_model`, `accounts`, `cron_parse`, `timer_parse`,
`command_resolver`, `collector`, `patterns`, `rules_engine`, `rules`, `audit`,
`render`, `exporters`, `save_export`, `demo`, `interactive`, `menu`, `cli` and
`entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OCronAudit/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
