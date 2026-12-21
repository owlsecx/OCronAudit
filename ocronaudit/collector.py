from __future__ import annotations

import os
import re
import stat
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from .accounts import Accounts
from .command_resolver import CRON_DEFAULT_PATH, DEFAULT_PATH, resolve_command, safe_split, target_meta
from .config import CONFIG
from .cron_parse import cron_next_run, parse_cron_schedule
from .fs_model import FS, mode_str
from .timer_parse import describe_timer

class Collector:
    """Walks the audited root and produces normalized persistence entries."""

    def __init__(self, fs: FS, acct: Accounts) -> None:
        self.fs = fs
        self.acct = acct
        self.entries: List[Dict[str, Any]] = []
        self.files_seen: Dict[str, Dict[str, Any]] = {}
        self._n = 0

    # ── helpers ──
    def _file_info(self, path: str, mechanism: str) -> Dict[str, Any]:
        if path in self.files_seen:
            return self.files_seen[path]
        st = self.fs.lstat(path)
        info_d: Dict[str, Any] = {"path": path, "mechanism": mechanism, "exists": st is not None}
        if st is not None:
            tst = self.fs.stat(path) or st
            info_d.update({
                "mode": mode_str(tst), "owner": self.acct.owner(tst.st_uid),
                "trusted_owner": self.fs.is_trusted_owner(tst),
                "world_writable": self.fs.writable_by_others(tst),
                "group_writable": self.fs.group_writable(tst),
                "mtime": tst.st_mtime, "ctime": tst.st_ctime, "size": tst.st_size,
                "symlink": self.fs.readlink(path) if stat.S_ISLNK(st.st_mode) else "",
            })
        self.files_seen[path] = info_d
        return info_d

    def add(self, mechanism: str, path: str, command: str, user: str = "root",
            line: int = 0, schedule: str = "", human: str = "", per_day: float = 0.0,
            env: Optional[Dict[str, str]] = None, resolve_bare: bool = True,
            extra: Optional[Dict[str, Any]] = None, raw: str = "") -> Dict[str, Any]:
        self._n += 1
        env = env or {}
        path_var = env.get("PATH") or (CRON_DEFAULT_PATH if mechanism.startswith("cron") else DEFAULT_PATH)
        res = resolve_command(self.fs, command, path_var, resolve_bare)
        targets = [target_meta(self.fs, self.acct, p) for p in res["targets"]]
        for m in res["missing"]:
            targets.append(target_meta(self.fs, self.acct, m))
        e: Dict[str, Any] = {
            "id": f"E{self._n:04d}", "mechanism": mechanism, "path": path, "line": line,
            "user": user or "root", "as_root": self.acct.is_root(user or "root"),
            "schedule": schedule, "schedule_human": human, "per_day": per_day,
            "command": command.strip(), "env": env, "resolution": res,
            "targets": targets, "file": self._file_info(path, mechanism),
            "raw": (raw or command)[:600], "meta": extra or {},
        }
        self.entries.append(e)
        return e

    def _logical_lines(self, text: str) -> Iterable[Tuple[int, str]]:
        buf = ""
        start = 0
        for i, ln in enumerate(text.splitlines(), 1):
            if not buf:
                start = i
            if ln.endswith("\\") and not ln.endswith("\\\\"):
                buf += ln[:-1] + " "
                continue
            buf += ln
            yield start, buf
            buf = ""
        if buf:
            yield start, buf

    # ═══════════════ CRON ═══════════════
    @staticmethod
    def _cron_command(raw: str) -> str:
        """Cron treats an unescaped % as newline; everything after is stdin."""
        out = []
        i = 0
        while i < len(raw):
            ch = raw[i]
            if ch == "\\" and i + 1 < len(raw) and raw[i + 1] == "%":
                out.append("%"); i += 2; continue
            if ch == "%":
                break
            out.append(ch); i += 1
        return "".join(out).strip()

    def parse_crontab(self, path: str, text: str, mechanism: str, fixed_user: Optional[str]) -> int:
        env: Dict[str, str] = {}
        count = 0
        for lineno, ln in enumerate(text.splitlines(), 1):
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", s)
            if m and not re.match(r"^[@\d*]", s):
                env[m.group(1)] = m.group(2).strip().strip("'\"")
                continue
            toks = s.split()
            if s.startswith("@"):
                spec, rest = toks[0], toks[1:]
            else:
                spec, rest = " ".join(toks[:5]), toks[5:]
            user = fixed_user
            if fixed_user is None:
                if not rest:
                    self.add(mechanism, path, "", "root", lineno, spec, "",
                             extra={"parse_error": "missing user/command field"}, raw=s)
                    count += 1
                    continue
                user, rest = rest[0], rest[1:]
            sched = parse_cron_schedule(spec)
            # rebuild the command preserving original spacing after the fields
            cmd_raw = s
            for _ in range((1 if s.startswith("@") else 5) + (0 if fixed_user else 1)):
                parts = cmd_raw.split(None, 1)
                cmd_raw = parts[1] if len(parts) > 1 else ""
            cmd = self._cron_command(cmd_raw)
            extra: Dict[str, Any] = {"reboot": sched.get("reboot", False)}
            if not sched["ok"]:
                extra["parse_error"] = sched["error"]
            if not cmd:
                extra["parse_error"] = extra.get("parse_error") or "empty command"
            nr = cron_next_run(sched)
            if nr:
                extra["next_run"] = nr.strftime("%Y-%m-%d %H:%M")
            if user and user not in self.acct.by_name and not user.isdigit():
                extra["unknown_user"] = True
            self.add(mechanism, path, cmd, user or "root", lineno, spec,
                     sched.get("human", ""), sched.get("per_day", 0.0), dict(env),
                     extra=extra, raw=s)
            count += 1
        return count

    def collect_cron(self) -> None:
        fs = self.fs
        for p in ["/etc/crontab"] + fs.listdir("/etc/cron.d"):
            if p.endswith(("~", ".dpkg-old", ".dpkg-dist", ".rpmsave", ".swp")) and p != "/etc/crontab":
                continue
            txt = fs.read_text(p)
            if txt is None:
                continue
            self._file_info(p, "cron")
            self.parse_crontab(p, txt, "cron", None)
        # user spools (Debian, RHEL, SUSE layouts)
        spool_dirs = ["/var/spool/cron/crontabs", "/var/spool/cron/tabs", "/var/spool/cron"]
        skip = {"atjobs", "atspool", "crontabs", "tabs", "lastrun", "deny", "allow"}
        for d in spool_dirs:
            for p in fs.listdir(d):
                name = os.path.basename(p)
                if name in skip or name.startswith(".") and name.endswith(".swp") or fs.is_dir(p):
                    continue
                txt = fs.read_text(p)
                if txt is None:
                    continue
                self._file_info(p, "cron-user")
                self.parse_crontab(p, txt, "cron-user", name)
        # periodic directories
        periods = {"hourly": ("hourly via run-parts", 24.0), "daily": ("daily via run-parts", 1.0),
                   "weekly": ("weekly via run-parts", 1 / 7), "monthly": ("monthly via run-parts", 1 / 30),
                   "yearly": ("yearly via run-parts", 1 / 365)}
        for per, (human, pd) in periods.items():
            d = "/etc/cron." + per
            for p in fs.listdir(d):
                name = os.path.basename(p)
                if name in (".placeholder",) or fs.is_dir(p):
                    continue
                st = fs.stat(p)
                executable = bool(st and st.st_mode & 0o111)
                ignored = not re.fullmatch(r"[A-Za-z0-9_-]+", name)
                self.add("cron-dir", p, p, "root", 0, "@" + per, human, pd,
                         extra={"executable": executable, "runparts_ignored": ignored})
        # anacron
        txt = fs.read_text("/etc/anacrontab")
        if txt is not None:
            env: Dict[str, str] = {}
            for lineno, ln in enumerate(txt.splitlines(), 1):
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", s)
                if m:
                    env[m.group(1)] = m.group(2).strip()
                    continue
                parts = s.split(None, 3)
                if len(parts) < 4:
                    self.add("anacron", "/etc/anacrontab", "", "root", lineno,
                             extra={"parse_error": "expected: period delay job-id command"}, raw=s)
                    continue
                period, delay, jobid, cmd = parts
                pd = 1.0
                if period.isdigit():
                    pd = 1.0 / max(1, int(period))
                self.add("anacron", "/etc/anacrontab", cmd, "root", lineno, period,
                         f"every {period} day(s), delay {delay}m, job {jobid}", pd, dict(env),
                         extra={"job_id": jobid}, raw=s)

    # ═══════════════ AT ═══════════════
    def collect_at(self) -> None:
        for d in ("/var/spool/cron/atjobs", "/var/spool/at", "/var/spool/atjobs"):
            for p in self.fs.listdir(d):
                name = os.path.basename(p)
                if name.startswith(".") or name == "spool" or self.fs.is_dir(p):
                    continue
                txt = self.fs.read_text(p)
                if txt is None:
                    continue
                user = "root"
                m = re.search(r"^#\s*atrun uid=(\d+)", txt, re.M)
                if m:
                    user = self.acct.owner(int(m.group(1)))
                m2 = re.search(r"^#\s*mail\s+(\S+)", txt, re.M)
                if m2 and not m:
                    user = m2.group(1)
                when = ""
                mt = re.match(r"^[a-zA-Z=]([0-9a-f]{5})([0-9a-f]{8})$", name)
                if mt:
                    try:
                        when = datetime.fromtimestamp(int(mt.group(2), 16) * 60).strftime("%Y-%m-%d %H:%M")
                    except (OverflowError, OSError, ValueError):
                        when = ""
                body = txt
                idx = body.rfind("|| {")
                if idx >= 0:
                    close = body.find("}", idx)
                    body = body[close + 1:] if close >= 0 else body
                cmds = []
                for ln in body.splitlines():
                    s = ln.strip()
                    if not s or s.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=.*;\s*export\s", s) \
                            or s.startswith("export ") or s.startswith("umask "):
                        continue
                    cmds.append(s)
                cmd = "; ".join(cmds)[:2000]
                self.add("at", p, cmd, user, 0, when or "one-shot",
                         ("one-shot at " + when) if when else "one-shot (at/batch)", 0.0,
                         extra={"queue": name[:1], "at_time": when}, raw=cmd)

    # ═══════════════ SYSTEMD ═══════════════
    SYSTEM_UNIT_DIRS = ["/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
                        "/usr/lib/systemd/system", "/lib/systemd/system"]
    USER_UNIT_DIRS = ["/etc/systemd/user", "/usr/lib/systemd/user", "/lib/systemd/user"]

    @staticmethod
    def parse_unit(text: str) -> Dict[str, Dict[str, List[str]]]:
        """Tolerant systemd INI parser: sections, repeated keys, empty-reset,
        line continuations, ';' and '#' comments. Never raises."""
        data: Dict[str, Dict[str, List[str]]] = {}
        sec = ""
        buf = ""
        for raw in text.splitlines():
            ln = raw.rstrip()
            if buf:
                ln = buf + " " + ln.lstrip()
                buf = ""
            if ln.endswith("\\"):
                buf = ln[:-1]
                continue
            s = ln.strip()
            if not s or s[0] in "#;":
                continue
            if s.startswith("[") and s.endswith("]"):
                sec = s[1:-1].strip()
                data.setdefault(sec, {})
                continue
            if "=" not in s:
                continue
            k, v = s.split("=", 1)
            k, v = k.strip(), v.strip()
            d = data.setdefault(sec, {})
            if v == "":
                d[k] = []
            else:
                d.setdefault(k, []).append(v)
        if buf:
            s = buf.strip()
            if "=" in s:
                k, v = s.split("=", 1)
                data.setdefault(sec, {}).setdefault(k.strip(), []).append(v.strip())
        return data

    @staticmethod
    def _merge_units(base: Dict[str, Dict[str, List[str]]],
                     over: Dict[str, Dict[str, List[str]]]) -> None:
        for sec, kv in over.items():
            tgt = base.setdefault(sec, {})
            for k, vals in kv.items():
                if not vals:
                    tgt[k] = []
                elif k.startswith("Exec") or k in ("Environment", "OnCalendar", "EnvironmentFile"):
                    tgt.setdefault(k, []).extend(vals)
                else:
                    tgt[k] = list(vals)

    def _load_units(self, dirs: List[str], scope: str, owner: str) -> Dict[str, Dict[str, Any]]:
        units: Dict[str, Dict[str, Any]] = {}
        enabled: Set[str] = set()
        for d in dirs:
            for p in self.fs.listdir(d):
                name = os.path.basename(p)
                if name.endswith((".wants", ".requires", ".upholds")) and self.fs.is_dir(p):
                    for w in self.fs.listdir(p):
                        enabled.add(os.path.basename(w))
                    continue
                if not name.endswith((".timer", ".service")) or name in units:
                    continue
                st = self.fs.lstat(p)
                masked = False
                if st is not None and stat.S_ISLNK(st.st_mode):
                    if (self.fs.readlink(p) or "") == "/dev/null":
                        masked = True
                txt = "" if masked else (self.fs.read_text(p) or "")
                parsed = self.parse_unit(txt)
                dropins: List[str] = []
                for dd in dirs:
                    for dp in self.fs.listdir(dd + "/" + name + ".d"):
                        if dp.endswith(".conf"):
                            dt = self.fs.read_text(dp)
                            if dt is not None:
                                self._merge_units(parsed, self.parse_unit(dt))
                                dropins.append(dp)
                                self._file_info(dp, "service")
                vendor = d.startswith(("/usr/lib", "/lib", "/usr/local/lib"))
                units[name] = {"name": name, "path": p, "data": parsed, "masked": masked,
                               "vendor": vendor, "scope": scope, "owner": owner,
                               "dropins": dropins, "text": txt}
        for u in units.values():
            u["enabled"] = u["name"] in enabled
        return units

    @staticmethod
    def _g(unit: Dict[str, Any], sec: str, key: str, default: str = "") -> str:
        vals = unit["data"].get(sec, {}).get(key, [])
        return vals[-1] if vals else default

    @staticmethod
    def _strip_exec_prefix(cmd: str) -> str:
        return re.sub(r"^[-@:+!|]+", "", cmd.strip())

    def _service_env(self, svc: Dict[str, Any]) -> Dict[str, str]:
        env: Dict[str, str] = {}
        for v in svc["data"].get("Service", {}).get("Environment", []):
            for tok in safe_split(v):
                if "=" in tok:
                    k, val = tok.split("=", 1)
                    env[k] = val
        return env

    def _emit_unit(self, mech: str, unit: Dict[str, Any], svc: Optional[Dict[str, Any]],
                   schedule: str, human: str, per_day: float, extra: Dict[str, Any]) -> None:
        commands: List[str] = []
        user = "root" if unit["scope"] == "system" else unit["owner"]
        env: Dict[str, str] = {}
        hardening: Dict[str, str] = {}
        if svc is not None:
            sd = svc["data"].get("Service", {})
            for key in ("ExecStartPre", "ExecStart", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost"):
                for v in sd.get(key, []):
                    commands.append(self._strip_exec_prefix(v))
            if unit["scope"] == "system":
                user = self._g(svc, "Service", "User", "root") or "root"
            env = self._service_env(svc)
            for hk in ("NoNewPrivileges", "ProtectSystem", "ProtectHome", "PrivateTmp",
                       "CapabilityBoundingSet", "DynamicUser", "Restart", "Type"):
                v = self._g(svc, "Service", hk)
                if v:
                    hardening[hk] = v
            extra["service"] = svc["name"]
            extra["service_path"] = svc["path"]
            extra["service_vendor"] = svc["vendor"]
            extra["wanted_by"] = ",".join(svc["data"].get("Install", {}).get("WantedBy", []))
            self._file_info(svc["path"], "service")
        else:
            extra["service_missing"] = True
        extra.update({"unit": unit["name"], "vendor": unit["vendor"], "enabled": unit["enabled"],
                      "masked": unit["masked"], "scope": unit["scope"], "hardening": hardening,
                      "dropins": unit["dropins"], "description": self._g(unit, "Unit", "Description")})
        cmd = " ; ".join(commands)
        self.add(mech, unit["path"], cmd, user, 0, schedule, human, per_day, env,
                 extra=extra, raw=cmd)

    def collect_systemd(self) -> None:
        scopes: List[Tuple[List[str], str, str]] = [(self.SYSTEM_UNIT_DIRS, "system", "root")]
        user_dirs = list(self.USER_UNIT_DIRS)
        scopes.append((user_dirs, "user", "any-user"))
        if CONFIG.get("scan_user_homes", True):
            for name, home in self.acct.homes():
                scopes.append(([home.rstrip("/") + "/.config/systemd/user"], "user", name))
        for dirs, scope, owner in scopes:
            if not CONFIG.get("scan_vendor_units", True):
                dirs = [d for d in dirs if not d.startswith(("/usr/lib", "/lib"))]
            units = self._load_units(dirs, scope, owner)
            used_services: Set[str] = set()
            for name, u in sorted(units.items()):
                if not name.endswith(".timer"):
                    continue
                tsec = u["data"].get("Timer", {})
                svc_name = self._g(u, "Timer", "Unit") or name[:-6] + ".service"
                used_services.add(svc_name)
                human, per_day, boot = describe_timer(tsec)
                sched = "; ".join(f"{k}={v}" for k, vs in tsec.items() for v in vs if k.startswith("On")) or "none"
                self._emit_unit("timer", u, units.get(svc_name), sched, human, per_day,
                                {"boot": boot, "persistent": self._g(u, "Timer", "Persistent"),
                                 "accuracy": self._g(u, "Timer", "AccuracySec")})
            for name, u in sorted(units.items()):
                if not name.endswith(".service") or name in used_services or u["masked"]:
                    continue
                if "@" in name and name.endswith("@.service") and not u["enabled"]:
                    continue
                wanted = ",".join(u["data"].get("Install", {}).get("WantedBy", []))
                human = ("enabled — " if u["enabled"] else "") + (("WantedBy=" + wanted) if wanted else "on demand")
                self._emit_unit("service", u, u, "boot/start" if u["enabled"] else "static", human, 0.0,
                                {"boot": u["enabled"]})

    # ═══════════════ RC / INIT / SHELL HOOKS ═══════════════
    def collect_rc(self) -> None:
        fs = self.fs
        for p in ("/etc/rc.local", "/etc/rc.d/rc.local", "/etc/boot.local", "/etc/init.d/rc.local.d"):
            txt = fs.read_text(p)
            if txt is None:
                continue
            st = fs.stat(p)
            exe = bool(st and st.st_mode & 0o111)
            n = 0
            for lineno, s in self._logical_lines(txt):
                s = s.strip()
                if not s or s.startswith("#") or re.fullmatch(r"exit\s+0;?", s):
                    continue
                n += 1
                self.add("rc-local", p, s, "root", lineno, "boot", "at boot (rc.local)",
                         extra={"executable": exe})
            if n == 0:
                self._file_info(p, "rc-local")
        enabled_init: Dict[str, List[str]] = {}
        for lvl in ["0", "1", "2", "3", "4", "5", "6", "S"]:
            for d in ("/etc/rc" + lvl + ".d", "/etc/rc.d/rc" + lvl + ".d"):
                for p in fs.listdir(d):
                    nm = os.path.basename(p)
                    if nm.startswith("S"):
                        tgt = fs.readlink(p) or ""
                        enabled_init.setdefault(os.path.basename(tgt) or nm[3:], []).append(lvl)
                    elif not nm.startswith(("K", "README")) and fs.is_file(p):
                        self.add("initd", p, p, "root", 0, "runlevel " + lvl,
                                 "non-standard file in rc" + lvl + ".d", extra={"odd_rc_file": True})
        for d in ("/etc/init.d", "/etc/rc.d/init.d"):
            for p in fs.listdir(d):
                nm = os.path.basename(p)
                if nm.startswith(".") and nm in (".depend.boot", ".depend.start", ".depend.stop", ".legacy-bootordering"):
                    continue
                if fs.is_dir(p) or nm in ("README", "skeleton", "functions"):
                    continue
                lv = enabled_init.get(nm, [])
                self.add("initd", p, p, "root", 0, "runlevels " + ",".join(lv) if lv else "not linked",
                         "SysV init script" + (" (enabled)" if lv else ""),
                         extra={"enabled": bool(lv), "runlevels": lv})
        self.collect_shell_hooks()
        self.collect_autostart()

    SYSTEM_RC_FILES = ["/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/zsh/zshrc",
                       "/etc/zsh/zprofile", "/etc/zsh/zshenv", "/etc/zshrc", "/etc/zprofile",
                       "/etc/zshenv", "/etc/environment", "/etc/csh.cshrc", "/etc/csh.login",
                       "/etc/bash.bash_logout", "/etc/fish/config.fish"]
    USER_RC_FILES = [".bashrc", ".bash_profile", ".bash_login", ".profile", ".bash_logout",
                     ".zshrc", ".zprofile", ".zlogin", ".zshenv", ".zlogout", ".cshrc", ".tcshrc",
                     ".config/fish/config.fish", ".xprofile", ".xinitrc", ".xsessionrc"]

    _RC_INTERESTING = re.compile(
        r"(curl|wget|nc\b|ncat|socat|/dev/tcp|/dev/udp|base64|openssl|python|perl|ruby|php|"
        r"nohup|setsid|disown|/tmp/|/dev/shm|/var/tmp|LD_PRELOAD|LD_LIBRARY_PATH|PROMPT_COMMAND|"
        r"trap\s|alias\s+(sudo|su|ssh|ls|cd|passwd)=|\bPATH=|xmrig|stratum|mkfifo|chmod|"
        r"&\s*$|\beval\b|\bsource\b|^\.\s|exec\s|/\.)", re.I)

    def _scan_rc_file(self, p: str, user: str) -> None:
        txt = self.fs.read_text(p)
        if txt is None:
            return
        self._file_info(p, "shell-rc")
        for lineno, s in self._logical_lines(txt):
            s = s.strip()
            if not s or s.startswith("#"):
                continue
            if not self._RC_INTERESTING.search(s):
                continue
            # skip the classic distro boilerplate
            if re.match(r"^(\.|source)\s+(/etc/bash_completion|/usr/share/bash-completion|~/.bash_aliases|\"?\$HOME/\.bashrc\"?|/etc/bashrc|~/.bashrc)", s):
                continue
            if re.match(r'^(if|for|elif)\s.*(PS1|debian_chroot|\$i|lesspipe|dircolors)', s):
                continue
            self.add("shell-rc", p, s, user, lineno, "on login/shell start",
                     "loaded by shell for " + user, resolve_bare=False)

    def collect_shell_hooks(self) -> None:
        fs = self.fs
        for p in self.SYSTEM_RC_FILES:
            self._scan_rc_file(p, "all users")
        for p in fs.listdir("/etc/profile.d"):
            if p.endswith((".sh", ".csh", ".zsh", ".local")) or "." not in os.path.basename(p):
                self._scan_rc_file(p, "all users")
        if CONFIG.get("scan_user_homes", True):
            for name, home in self.acct.homes():
                for rel in self.USER_RC_FILES:
                    self._scan_rc_file(home.rstrip("/") + "/" + rel, name)

    def collect_autostart(self) -> None:
        dirs: List[Tuple[str, str]] = [("/etc/xdg/autostart", "all users")]
        if CONFIG.get("scan_user_homes", True):
            for name, home in self.acct.homes():
                dirs.append((home.rstrip("/") + "/.config/autostart", name))
        for d, user in dirs:
            for p in self.fs.listdir(d):
                if not p.endswith(".desktop"):
                    continue
                txt = self.fs.read_text(p) or ""
                data = self.parse_unit(txt).get("Desktop Entry", {})
                ex = (data.get("Exec") or [""])[-1]
                hidden = (data.get("Hidden") or ["false"])[-1].lower() == "true"
                ex = re.sub(r"\s%[fFuUdDnNickvm]", "", ex)
                self.add("autostart", p, ex, user, 0, "on desktop login", "XDG autostart",
                         extra={"hidden": hidden, "name": (data.get("Name") or [""])[-1]})

    # ═══════════════ UDEV / PRELOAD ═══════════════
    _UDEV_RUN = re.compile(r'\b(RUN|PROGRAM|IMPORT\{program\})\s*(\+?=|:=)\s*"([^"]*)"')

    def collect_udev(self) -> None:
        dirs = ["/etc/udev/rules.d", "/run/udev/rules.d"]
        if CONFIG.get("include_udev_vendor", False):
            dirs += ["/usr/lib/udev/rules.d", "/lib/udev/rules.d"]
        for d in dirs:
            for p in self.fs.listdir(d):
                if not p.endswith(".rules"):
                    continue
                txt = self.fs.read_text(p)
                if txt is None:
                    continue
                self._file_info(p, "udev")
                for lineno, s in self._logical_lines(txt):
                    s = s.strip()
                    if not s or s.startswith("#"):
                        continue
                    for m in self._UDEV_RUN.finditer(s):
                        key, val = m.group(1), m.group(3)
                        if key == "RUN" and re.match(r"^\{?builtin", val):
                            continue
                        cmd = re.sub(r"%[kpnNbMmcsrSE]|\$\w+|\$\{[^}]*\}", "X", val)
                        udev_path = "/usr/lib/udev:/lib/udev:" + DEFAULT_PATH
                        e = self.add("udev", p, cmd, "root", lineno, "device event",
                                     key + " on matching device event", env={"PATH": udev_path},
                                     extra={"key": key, "match": s[:200]}, raw=s)
                        e["meta"]["vendor"] = p.startswith(("/usr/lib", "/lib"))

    def collect_preload(self) -> None:
        txt = self.fs.read_text("/etc/ld.so.preload")
        if txt is not None:
            self._file_info("/etc/ld.so.preload", "preload")
            for lineno, s in enumerate(txt.splitlines(), 1):
                s = s.split("#", 1)[0].strip()
                if not s:
                    continue
                for lib in s.replace(":", " ").split():
                    e = self.add("preload", "/etc/ld.so.preload", lib, "root", lineno, "every exec",
                                 "loaded into every dynamically-linked process", resolve_bare=False)
                    e["meta"]["library"] = lib
        conf_files = ["/etc/ld.so.conf"] + self.fs.listdir("/etc/ld.so.conf.d")
        for p in conf_files:
            t = self.fs.read_text(p)
            if t is None:
                continue
            for lineno, s in enumerate(t.splitlines(), 1):
                s = s.split("#", 1)[0].strip()
                if not s or s.startswith("include"):
                    continue
                if s.startswith("/") and re.search(r"^/(tmp|var/tmp|dev/shm|home)|/\.", s):
                    e = self.add("preload", p, s, "root", lineno, "linker search path",
                                 "ld.so.conf library directory", resolve_bare=False)
                    e["meta"]["libdir"] = s

    # ═══════════════ DRIVER ═══════════════
    def run(self, modules: List[str], progress: Optional[Callable[[str, int, int], None]] = None) -> None:
        plan: List[Tuple[str, Callable[[], None]]] = []
        if "crontab" in modules:
            plan += [("cron", self.collect_cron), ("at", self.collect_at)]
        if "systemd" in modules:
            plan.append(("systemd", self.collect_systemd))
        if "rc" in modules:
            plan.append(("rc/init/shell", self.collect_rc))
        if "udev" in modules:
            plan += [("udev", self.collect_udev), ("ld.so.preload", self.collect_preload)]
        for i, (label, fn) in enumerate(plan, 1):
            if progress:
                progress(label, i, len(plan))
            try:
                fn()
            except Exception as e:  # a collector must never kill the audit
                self.fs._note(label, f"collector error: {type(e).__name__}: {e}")
