from __future__ import annotations

import os
import re
from typing import Any, Dict, List

from .fs_model import fmt_ts
from .patterns import P_ALIAS_HIJACK, P_ANTIFORENSIC, P_B64, P_B64_BLOB, P_DETACH, P_DL_URL, P_DOWNLOAD, P_EVAL_VAR, P_FUNC_OVERRIDE, P_HIDDEN, P_INLINE_INTERP, P_LDHOOK, P_MINER, P_NETTOOLS, P_NONSTD_PORT, P_PASTE_SITES, P_PIPE_SHELL, P_PRIVMOD, P_RAW_IP_URL, P_REVSHELL, P_TMP_EXEC, P_TMP_RUN, P_TRAP_HOOK, masquerade_reason
from .rules_engine import Ctx, Hit, _scan, _texts, rule

@rule("OCA-001", "pipe-to-shell", "critical", "Remote content piped straight into a shell",
      "The job downloads code (curl/wget) and pipes it into an interpreter. Whoever controls the "
      "URL — or can tamper with DNS / the network path — gets code execution at every run. This is "
      "the single most common cron-based malware dropper pattern.",
      "Remove the job. If remote code is genuinely needed, download to a root-owned file, verify a "
      "signature/hash, then execute the verified local copy.",
      ["T1105", "T1059.004"])
def r_pipe_shell(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    return _scan(ctx, e, P_PIPE_SHELL)

@rule("OCA-002", "download-exec", "high", "Job downloads files from the network",
      "The scheduled command fetches remote content to disk. Combined with later execution this "
      "is a staged dropper; on its own it is still ingress of untrusted data on a schedule.",
      "Confirm the URL and purpose with the system owner. Pin to HTTPS with integrity checks.",
      ["T1105"])
def r_download(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    if P_PIPE_SHELL.search(e["command"]):
        return []
    hits = _scan(ctx, e, P_DOWNLOAD) or _scan(ctx, e, P_DL_URL)
    out: List[Hit] = []
    for ev, _s, ex in hits:
        sev = "high" if (P_RAW_IP_URL.search(ev) or P_PASTE_SITES.search(ev) or P_TMP_EXEC.search(ev)) else "medium"
        out.append((ev, sev, ex))
    return out

@rule("OCA-003", "encoded-payload", "high", "Encoded / obfuscated payload",
      "The command decodes base64, hex or otherwise obfuscated data before running it. Legitimate "
      "maintenance jobs almost never need to hide what they execute.",
      "Decode the payload in a sandbox to understand it, then remove the job and hunt for the "
      "origin of the implant.",
      ["T1027"])
def r_encoded(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    hits = [(ev, ("medium" if ex and not re.search(r"\|\s*(ba|da|z)?sh\b|\beval\b|\|\s*python|exec\(", ev) else None), ex)
            for ev, _s, ex in _scan(ctx, e, P_B64)]
    if not hits and P_B64_BLOB.search(e["command"]) and e["mechanism"] != "preload":
        hits = [("long base64-like blob: " + P_B64_BLOB.search(e["command"]).group(0)[:60] + "…", "medium", "")]
    return hits

@rule("OCA-004", "reverse-shell", "critical", "Reverse-shell / bind-shell pattern",
      "The command opens an interactive shell over a network socket (/dev/tcp, nc -e, socat exec, "
      "python pty, mkfifo relay…). A scheduled reverse shell is a textbook persistence beacon.",
      "Treat the host as compromised: isolate it, capture memory/disk, block the remote endpoint, "
      "remove the job and rotate credentials.",
      ["T1059.004", "T1571"])
def r_revshell(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    hits = _scan(ctx, e, P_REVSHELL)
    return [(ev, None, ex + (" Uses a classic non-standard C2 port." if P_NONSTD_PORT.search(ev) else ""))
            for ev, _s, ex in hits]

@rule("OCA-005", "tmp-exec", "high", "Executes from /tmp, /var/tmp or /dev/shm",
      "World-writable scratch locations are where droppers stage payloads; anything there can be "
      "replaced by any local user, and /dev/shm lives only in RAM (anti-forensic).",
      "Move legitimate tooling to a root-owned directory such as /usr/local/sbin; remove the job "
      "if nobody can account for it.",
      ["T1059.004"])
def r_tmp(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    if e["mechanism"] == "shell-rc" and not re.search(r"(^|[;&|]\s*)(/tmp|/var/tmp|/dev/shm)/\S+|"
                                                      r"(sh|bash|python[\d.]*|perl)\s+(/tmp|/var/tmp|/dev/shm)/",
                                                      e["command"]):
        return []
    hits: List[Hit] = []
    for label, txt in _texts(ctx, e):
        pat = P_TMP_EXEC if label == "command" else P_TMP_RUN
        for ln in (txt.splitlines() if label != "command" else [txt]):
            if pat.search(ln):
                hits.append(((label + ": " if label != "command" else "") + ln.strip()[:240], None,
                             "" if label == "command" else "(found inside the referenced script)"))
                break
    for t in e["targets"]:
        if re.match(r"^/(tmp|var/tmp|dev/shm|run/shm)/", t["path"]) and not hits:
            hits.append(("target " + t["path"], None, ""))
    return [(ev, "critical" if e["as_root"] and "/dev/shm" in ev else None, ex) for ev, _s, ex in hits]

@rule("OCA-006", "hidden-path", "medium", "Hidden file or directory in execution path",
      "A dot-prefixed path component (e.g. /var/lib/.cache/.x) is used to keep a payload out of "
      "casual `ls` output.",
      "Inspect the hidden file, compare against package ownership (dpkg -S / rpm -qf) and remove "
      "it if unowned.",
      ["T1564.001"])
def r_hidden(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    out: List[Hit] = []
    benign = re.compile(r"/\.(config|local|cache|profile|bashrc|bash_aliases|cargo|rustup|nvm|pyenv|"
                        r"rbenv|sdkman|npm|deno|bun|dotnet|ghcup|asdf|volta|fzf|oh-my-zsh|zsh|"
                        r"zshrc|bash_completion|venv|virtualenvs|poetry|kube|krew|linuxbrew|"
                        r"git|ssh|gnupg|bash_profile|acme\.sh)\b")
    src = e["command"]
    for m in P_HIDDEN.finditer(src):
        frag = m.group(0).strip(" ;|&(=\"'`")
        if benign.search(frag) or re.search(r"\$HOME/\.|~/\.", frag):
            continue
        sev = "high" if e["as_root"] else None
        out.append((frag[:200], sev, ""))
        break
    return out

@rule("OCA-007", "missing-target", "medium", "Referenced program or script does not exist",
      "The job points at a file that is missing. Either it is stale (noise) or the payload was "
      "deleted after launch — and if the parent directory is writable, an attacker can drop a "
      "file there and inherit the job's privileges.",
      "Remove stale entries. If the job is needed, restore the script from a trusted source.",
      ["T1574.007"])
def r_missing(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    out: List[Hit] = []
    if e["mechanism"] in ("shell-rc",):
        return out
    for t in e["targets"]:
        if t.get("exists"):
            continue
        weak = t.get("weak_dirs") or []
        nearest = ""
        d = os.path.dirname(t["path"])
        while d and d != "/" and not ctx.fs.exists(d):
            d = os.path.dirname(d)
        nearest = d
        hijack = nearest in weak or any(nearest == w for w in weak) or re.match(r"^/(tmp|var/tmp|dev/shm)\b", t["path"])
        sev = "high" if (hijack and e["as_root"]) else None
        extra = ("The nearest existing directory (" + nearest + ") is writable by non-root users, so "
                 "the path can be hijacked.") if hijack else ""
        out.append(("missing: " + t["path"], sev, extra))
    return out

@rule("OCA-008", "world-writable-target", "critical", "World-writable script/binary executed by the job",
      "Any local user can modify a file that this job executes. When the job runs as root this is "
      "an instant local privilege escalation and a favourite persistence implant.",
      "chown root:root the file and chmod 0755 (or 0700); verify its content against a known-good "
      "copy before trusting it again.",
      ["T1222.002", "T1548.001"])
def r_ww_target(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    out: List[Hit] = []
    for t in e["targets"]:
        if t.get("exists") and t.get("world_writable") and not t["path"].startswith("/dev/"):
            sev = None if e["as_root"] else "high"
            out.append((t["path"] + " " + t.get("mode", "") + " owner=" + str(t.get("owner")), sev, ""))
    return out

@rule("OCA-009", "untrusted-owner-target", "high", "Root job runs a file owned/writable by a non-root user",
      "The executed file is owned by, or group-writable for, a non-root account. Compromise of that "
      "account becomes root on the next run.",
      "Make the file root-owned and not group/world writable, or run the job as the owning user.",
      ["T1548.001"])
def r_owner(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    out: List[Hit] = []
    if not e["as_root"]:
        return out
    for t in e["targets"]:
        if not t.get("exists") or t.get("world_writable"):
            continue
        if not t.get("trusted_owner"):
            out.append((t["path"] + " owner=" + str(t.get("owner")) + " " + t.get("mode", ""), None, ""))
        elif t.get("group_writable"):
            out.append((t["path"] + " group-writable " + t.get("mode", ""), "medium", ""))
    return out

@rule("OCA-010", "weak-parent-dir", "high", "Writable parent directory of a root-executed file",
      "A directory on the path to the executed file can be written by non-root users, so the file "
      "can be renamed/replaced even though the file itself looks safe.",
      "Ensure every directory from / to the script is root-owned and not group/world writable.",
      ["T1574.007"])
def r_weakdir(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    out: List[Hit] = []
    if not e["as_root"]:
        return out
    for t in e["targets"]:
        weak = [w for w in (t.get("weak_dirs") or []) if not re.match(r"^/(tmp|var/tmp|dev/shm)$", w)]
        if t.get("exists") and weak:
            out.append((t["path"] + " ← writable dir " + weak[0], None, ""))
    return out

@rule("OCA-011", "path-hijack", "medium", "Suspicious PATH ordering for the job",
      "The PATH used to resolve bare command names starts with (or includes before system "
      "directories) a writable, relative or temporary location; a planted binary with a common "
      "name would run instead of the real one.",
      "Set an explicit PATH of root-owned system directories (e.g. "
      "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin) and use absolute paths.",
      ["T1574.007"])
def r_path(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    pv = e["env"].get("PATH", "")
    src = pv
    if e["mechanism"] == "shell-rc":
        m = re.search(r"\bPATH=([^\s;]+)", e["command"])
        if not m:
            return []
        src = m.group(1).strip("'\"")
    if not src:
        return []
    out: List[Hit] = []
    parts = src.split(":")
    sys_idx = min([i for i, d in enumerate(parts) if d in ("/usr/bin", "/bin", "/usr/sbin", "/sbin")] or [len(parts)])
    for i, d in enumerate(parts):
        if i >= sys_idx:
            break
        bad = ""
        if d in ("", ".") or (not d.startswith("/") and not d.startswith("$")):
            bad = "relative/empty entry '" + d + "'"
        elif re.match(r"^/(tmp|var/tmp|dev/shm)", d):
            bad = "temporary dir " + d
        elif d.startswith("$HOME") or d.startswith("~") or d.startswith("/home/"):
            if e["mechanism"] == "shell-rc" and e["user"] not in ("all users", "root"):
                continue
            bad = "user-controlled dir " + d
        elif d.startswith("/"):
            st = ctx.fs.stat(d)
            if st is not None and (ctx.fs.writable_by_others(st) or not ctx.fs.is_trusted_owner(st)):
                bad = "writable dir " + d
        if bad:
            sev = "high" if e["as_root"] and e["mechanism"] != "shell-rc" else None
            out.append(("PATH=" + src[:160] + " (" + bad + " precedes system dirs)", sev, ""))
            break
    return out

@rule("OCA-012", "root-timer-permissive", "medium", "Non-vendor root timer/service without sandboxing",
      "A locally-added systemd timer (or enabled service) runs as root with no hardening "
      "(NoNewPrivileges, ProtectSystem, DynamicUser, CapabilityBoundingSet). Combined with frequent "
      "or boot-time triggers this is an ideal persistence vehicle and gives any bug full root.",
      "Run the unit as a dedicated user (User= or DynamicUser=yes), add NoNewPrivileges=yes, "
      "ProtectSystem=strict, PrivateTmp=yes, and reduce the trigger frequency.",
      ["T1543.002"], ["timer", "service"])
def r_root_timer(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    m = e["meta"]
    if m.get("vendor") or not e["as_root"] or m.get("scope") != "system" or m.get("masked"):
        return []
    if e["mechanism"] == "service" and not m.get("enabled"):
        return []
    hard = m.get("hardening", {})
    sandboxed = any(k in hard for k in ("NoNewPrivileges", "ProtectSystem", "DynamicUser", "CapabilityBoundingSet"))
    if sandboxed:
        return []
    why = []
    if e["per_day"] >= 96:
        why.append("fires ~" + str(int(e["per_day"])) + "×/day")
    if m.get("boot"):
        why.append("starts at boot")
    if hard.get("Restart") in ("always", "on-failure"):
        why.append("Restart=" + hard["Restart"])
    sev = "high" if e["per_day"] >= 288 else None
    ev = m.get("unit", "") + " runs as root, unsandboxed" + ((" — " + ", ".join(why)) if why else "")
    return [(ev, sev, "")]

@rule("OCA-013", "recently-modified", "low", "Persistence file modified recently",
      "The job definition or the program it runs changed within the configured recent window. "
      "Fresh changes to scheduled tasks are a strong triage signal during incident response.",
      "Correlate the timestamp with change-management records, package updates and login history.",
      ["T1053"])
def r_recent(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    if ctx.recent_secs <= 0:
        return []
    out: List[Hit] = []
    f = e["file"]
    cands = [(e["path"], f.get("mtime"))] + [(t["path"], t.get("mtime")) for t in e["targets"] if t.get("exists")]
    for p, mt in cands:
        if mt and ctx.now - mt <= ctx.recent_secs and mt <= ctx.now + 86400:
            age_h = (ctx.now - mt) / 3600
            sev = "medium" if (e["mechanism"] in ("timer", "service", "preload", "udev") and not e["meta"].get("vendor")) else None
            out.append((p + " modified " + fmt_ts(mt) + " (" + str(round(max(age_h, 0), 1)) + "h ago)", sev, ""))
            break
    if not out and f.get("ctime") and ctx.now - f["ctime"] <= ctx.recent_secs and f.get("mtime") \
            and f["ctime"] - f["mtime"] > 30 * 86400 and not e["path"].startswith(("/usr/", "/lib/")) \
            and e["mechanism"] not in ("initd", "shell-rc") and not e["meta"].get("vendor"):
        out.append((e["path"] + " ctime " + fmt_ts(f["ctime"]) + " ≫ mtime " + fmt_ts(f["mtime"]) +
                    " (metadata changed long after content — package install or timestomping)", "info", ""))
    return out

@rule("OCA-014", "masquerading", "medium", "Name masquerades as a legitimate system component",
      "The unit, script or executable name imitates a core component (typosquat, kernel-thread "
      "style, homoglyphs or generic 'systemd-helper' style names) to blend into listings.",
      "Verify package ownership (dpkg -S / rpm -qf) and vendor documentation; unowned look-alikes "
      "should be investigated as implants.",
      ["T1036.005"])
def r_masq(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    m = e["meta"]
    names: List[str] = []
    if m.get("unit"):
        names.append(m["unit"])
    if m.get("vendor"):
        return []
    if e["mechanism"] in ("cron-dir", "initd"):
        names.append(os.path.basename(e["path"]))
    elif e["mechanism"] in ("cron", "cron-user") and e["path"].startswith("/etc/cron.d/"):
        names.append(os.path.basename(e["path"]))
    for t in e["targets"]:
        names.append(os.path.basename(t["path"]))
    for prog in e["resolution"].get("programs", []):
        names.append(prog)
    for n in dict.fromkeys(names):
        why = masquerade_reason(n)
        if why:
            return [("'" + n + "' — " + why, None, "")]
    return []

@rule("OCA-015", "ld-preload", "high", "Global dynamic-linker preload configured",
      "/etc/ld.so.preload forces a library into every dynamically-linked process, including "
      "sshd, sudo and login. It is the classic userland-rootkit hook (Azazel, Jynx, libprocesshider).",
      "Unless a documented security product requires it, empty /etc/ld.so.preload, inspect the "
      "library, and reboot from known-good media if a rootkit is suspected.",
      ["T1574.006"], ["preload"])
def r_preload(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    lib = e["meta"].get("library") or e["meta"].get("libdir") or e["command"]
    sev = None
    extra = ""
    st = ctx.fs.stat(lib)
    if re.match(r"^/(tmp|var/tmp|dev/shm|home)/", lib) or "/." in lib:
        sev, extra = "critical", "The library lives in a user-writable or hidden location."
    elif st is None:
        extra = "The configured library does not exist (stale entry or deleted rootkit)."
    elif not ctx.fs.is_trusted_owner(st) or ctx.fs.writable_by_others(st):
        sev, extra = "critical", "The library is writable/owned by a non-root user."
    if e["meta"].get("libdir"):
        sev = sev or "medium"
        extra = (extra + " Linker search dir added via ld.so.conf.").strip()
    return [(e["path"] + ": " + lib, sev, extra)]

@rule("OCA-016", "udev-run", "low", "udev rule executes a program on device events",
      "RUN+= / PROGRAM= hooks execute as root whenever a matching device appears; attackers use "
      "them for event-triggered persistence that survives reboots and is rarely reviewed.",
      "Confirm the rule belongs to an installed package; remove unknown rules from "
      "/etc/udev/rules.d and reload with `udevadm control --reload` after review.",
      ["T1546.017"], ["udev"])
def r_udev(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    cmd = e["command"]
    sev = None
    extra = ""
    std = re.match(r"^(/usr/lib/udev/|/lib/udev/|/usr/bin/systemctl|/bin/systemctl|/sbin/modprobe|"
                   r"/usr/sbin/modprobe|/bin/chmod|/bin/chgrp|/usr/bin/chgrp|/usr/bin/chmod|"
                   r"/sbin/ifup|/usr/sbin/alsactl|/sbin/hdparm|/usr/lib/systemd/)", cmd)
    if not std:
        sev = "medium"
        extra = "The program lives outside the standard udev helper locations."
    if re.search(r"\b(sh|bash|dash)\s+-c\b", cmd) or P_DETACH.search(cmd):
        sev, extra = "high", "Runs a shell one-liner or detaches a background process from udev."
    if e["meta"].get("vendor") and not sev:
        return []
    return [(e["meta"].get("match", cmd)[:200], sev, extra)]

@rule("OCA-017", "shell-hook", "medium", "Shell startup file hooks execution",
      "Shell rc/profile files run for every login or interactive shell. Aliases that shadow sudo/ssh, "
      "DEBUG/EXIT traps, PROMPT_COMMAND, LD_PRELOAD exports and function overrides are used to "
      "steal credentials or re-launch implants.",
      "Review the line in context; restore the file from /etc/skel or the package version and audit "
      "who changed it.",
      ["T1546.004"], ["shell-rc"])
def r_shellhook(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    c = e["command"]
    if P_LDHOOK.search(c):
        return [(c[:200], "high", "Exports a dynamic-linker hijack variable for every shell.")]
    if P_ALIAS_HIJACK.search(c):
        sev = "high" if re.search(r"alias\s+(sudo|su|ssh|passwd)\s*=", c) else None
        if re.search(r"alias\s+ls\s*=\s*['\"]?ls\s+--color", c) or re.search(r"alias\s+\w+\s*=\s*['\"]?(\w+)\s+-[a-zA-Z-]+['\"]?$", c):
            return []
        return [(c[:200], sev, "Alias shadows a security-sensitive command.")]
    if P_FUNC_OVERRIDE.search(c):
        return [(c[:200], "high", "Shell function overrides a security-sensitive command.")]
    if P_TRAP_HOOK.search(c):
        if re.search(r"PROMPT_COMMAND\s*=\s*['\"]?(history\s+-a|__vte|__vsc|_direnv|printf|echo -ne ['\"]\\\\033)", c):
            return []
        return [(c[:200], None, "Command executes on every prompt / signal.")]
    if P_DETACH.search(c) and re.search(r"(/tmp|/dev/shm|/var/tmp|curl|wget|nc\b|python|perl|/\.)", c):
        return [(c[:200], "high", "Launches a detached background process from a shell startup file.")]
    if P_EVAL_VAR.search(c) and re.search(r"(curl|wget|base64|\\x)", c):
        return [(c[:200], "high", "Evaluates dynamically generated code.")]
    return []

@rule("OCA-018", "reboot-cron", "low", "@reboot cron entry",
      "@reboot entries execute once at every boot under cron — outside systemd's visibility — and "
      "are a popular low-effort persistence technique.",
      "Convert legitimate boot tasks to a proper systemd unit; remove unexplained @reboot lines.",
      ["T1053.003"], ["cron", "cron-user"])
def r_reboot(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    if e["meta"].get("reboot"):
        sev = "medium" if e["mechanism"] == "cron-user" else None
        return [(e["raw"][:200], sev, "")]
    return []

@rule("OCA-019", "at-job", "low", "Pending at/batch job",
      "One-shot at jobs are rarely used by modern administration and are an easy way to schedule "
      "delayed execution that does not show up in crontab -l.",
      "Inspect with `at -c <job>`; remove unknown jobs with atrm after evidence collection.",
      ["T1053.002"], ["at"])
def r_at(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    return [("job " + os.path.basename(e["path"]) + " user=" + e["user"] +
             ((" at " + e["meta"]["at_time"]) if e["meta"].get("at_time") else "") +
             " cmd: " + e["command"][:160], None, "")]

@rule("OCA-020", "rc-local", "low", "Commands in rc.local / boot.local",
      "rc.local executes at the end of boot as root. It is deprecated on systemd distributions and "
      "frequently abused because few admins look at it.",
      "Move needed commands to a systemd unit; keep rc.local empty or absent.",
      ["T1037.004"], ["rc-local"])
def r_rclocal(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    sev = None if e["meta"].get("executable", True) else "info"
    return [(e["path"] + ":" + str(e["line"]) + " " + e["command"][:180], sev,
             "" if e["meta"].get("executable", True) else "File is not executable, so it is likely inert.")]

@rule("OCA-021", "unknown-user", "medium", "Cron job for an account that does not exist",
      "A cron.d / crontab line names a user (or a spool file is named after a user) not present in "
      "/etc/passwd. This indicates tampering, a deleted account with lingering jobs, or a parser trick.",
      "Remove the orphan entry and investigate how it was created.",
      ["T1053.003"], ["cron", "cron-user"])
def r_unknown_user(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    if e["meta"].get("unknown_user"):
        return [("user '" + e["user"] + "'", None, "")]
    if e["mechanism"] == "cron-user" and e["user"] not in ctx.acct.by_name:
        return [("spool file for '" + e["user"] + "'", None, "")]
    return []

@rule("OCA-022", "network-tool", "medium", "Tunnelling / network tool scheduled",
      "The job launches a tunnelling or relay tool (nc, socat, ssh -R, ngrok, chisel, frp…). "
      "Scheduled tunnels are a common way to keep remote access alive.",
      "Confirm the business purpose; prefer managed VPN/bastion access and remove ad-hoc tunnels.",
      ["T1571"])
def r_nettools(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    if P_REVSHELL.search(e["command"]):
        return []
    return _scan(ctx, e, P_NETTOOLS)

@rule("OCA-023", "cryptominer", "critical", "Crypto-miner indicators",
      "Miner binaries, stratum pool URLs or miner flags were found. Cron and timers are the main "
      "persistence channel of Kinsing, WatchDog, TeamTNT and similar campaigns.",
      "Isolate the host, kill the miner, remove all associated jobs/keys and patch the entry vector.",
      ["T1496"])
def r_miner(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    return _scan(ctx, e, P_MINER)

@rule("OCA-024", "detached-silent", "low", "Job detaches and silences all output",
      "The command backgrounds itself (nohup/setsid/&) and discards output, which keeps a long-lived "
      "process running independent of cron/systemd and hides errors.",
      "Let the scheduler supervise the process (systemd Type=simple) and log its output.",
      ["T1059.004"])
def r_detach(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    c = e["command"]
    if e["mechanism"] in ("shell-rc", "udev"):
        return []
    if re.search(r"(nohup|setsid|disown)\b", c) or (re.search(r"&\s*$", c) and "/dev/null" in c):
        return [(c[:200], None, "")]
    return []

@rule("OCA-025", "weak-definition-perms", "high", "Job definition file is writable by non-root",
      "The crontab / unit / rc file that defines the job can be modified by a non-root user, letting "
      "them inject commands that run with the job's privileges.",
      "chown root:root and chmod 0644 (cron.d, units) or 0600 (spool crontabs).",
      ["T1222.002"])
def r_defperms(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    f = e["file"]
    if not f.get("exists"):
        return []
    if e["mechanism"] == "cron-user" and f.get("owner") == e["user"] and not f.get("world_writable"):
        return []
    if e["mechanism"] == "shell-rc" and e["user"] not in ("all users", "root"):
        if f.get("world_writable"):
            return [(e["path"] + " " + str(f.get("mode")), "high", "")]
        return []
    if e["mechanism"] == "autostart" and e["user"] != "all users":
        return []
    if f.get("world_writable"):
        return [(e["path"] + " " + str(f.get("mode")) + " owner=" + str(f.get("owner")), "critical", "")]
    if not f.get("trusted_owner") and e["as_root"]:
        return [(e["path"] + " owner=" + str(f.get("owner")), None, "")]
    if f.get("group_writable") and e["as_root"]:
        return [(e["path"] + " group-writable " + str(f.get("mode")), "medium", "")]
    return []

@rule("OCA-026", "anti-forensics", "high", "Anti-forensic / defence-evasion command",
      "The job clears history or logs, timestomps files, sets immutable bits, disables auditing or "
      "flushes the firewall — behaviour typical of an intruder covering tracks.",
      "Preserve evidence immediately (logs may already be gone), then remove the job.",
      ["T1070.003"])
def r_antiforensic(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    hits = _scan(ctx, e, P_ANTIFORENSIC)
    if e["mechanism"] in ("cron-dir", "service", "timer") and e["meta"].get("vendor", False):
        return []
    return [(ev, "medium" if re.search(r"journalctl|shred|touch", ev) else None, ex) for ev, _s, ex in hits]

@rule("OCA-027", "privilege-modification", "high", "Job modifies accounts, SUID bits or SSH keys",
      "The command creates users, edits sudoers/passwd, sets SUID bits or writes authorized_keys — "
      "classic ways to re-establish access if other footholds are removed.",
      "Audit the affected accounts/keys/files and remove the job.",
      ["T1548.001", "T1098.004"])
def r_privmod(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    if e["meta"].get("vendor") or e["meta"].get("service_vendor"):
        return []
    return _scan(ctx, e, P_PRIVMOD)

@rule("OCA-028", "home-exec-as-root", "high", "Root job executes from a user's home directory",
      "A root-privileged job runs a program located under /home or another user's directory; the "
      "user (or anyone who compromises them) controls what root executes.",
      "Move the program to a root-owned location or run the job as that user.",
      ["T1548.001"])
def r_home_exec(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    if not e["as_root"]:
        return []
    for t in e["targets"]:
        if re.match(r"^/home/[^/]+/", t["path"]):
            return [(t["path"], None, "")]
    return []

@rule("OCA-029", "malformed-entry", "info", "Malformed or unparsable entry",
      "The entry could not be parsed (bad schedule field, missing user/command). Cron silently "
      "ignores some malformed lines but others hide payloads from naive parsers.",
      "Fix or remove the line; validate with `crontab -T` (cronie) or `systemd-analyze verify`.",
      ["T1053"])
def r_malformed(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    pe = e["meta"].get("parse_error")
    if pe:
        return [(e["raw"][:200] + "  ⇒ " + pe, None, "")]
    if e["mechanism"] == "timer" and e["schedule"] == "none":
        return [(e["meta"].get("unit", "") + " has no On* trigger", None, "")]
    return []

@rule("OCA-030", "autostart-entry", "low", "XDG autostart entry launches a program",
      "Desktop autostart entries run at every graphical login. Malware drops .desktop files into "
      "~/.config/autostart to persist without root.",
      "Verify the entry belongs to installed software; remove unknown .desktop files.",
      ["T1547.013"], ["autostart"])
def r_autostart(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    if e["user"] == "all users" and not e["file"].get("world_writable") and \
            not re.search(r"(/tmp|/dev/shm|/home/|/\.|curl|wget|sh\s+-c)", e["command"]):
        return []
    sev = "medium" if re.search(r"(/tmp|/dev/shm|/\.|curl|wget|sh\s+-c|python|perl)", e["command"]) else None
    return [(os.path.basename(e["path"]) + ": Exec=" + e["command"][:180], sev,
             "Entry is marked Hidden=true." if e["meta"].get("hidden") else "")]

@rule("OCA-031", "inline-interpreter", "medium", "Inline interpreter one-liner",
      "python -c / perl -e / php -r / ruby -e one-liners embed code directly in the scheduler "
      "entry, which is a common way to ship droppers without touching disk.",
      "Replace with a reviewed, root-owned script file; remove if unexplained.",
      ["T1059.004"])
def r_inline(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    if P_REVSHELL.search(e["command"]) or P_PIPE_SHELL.search(e["command"]):
        return []
    if e["meta"].get("vendor") or e["meta"].get("service_vendor"):
        return []
    m = P_INLINE_INTERP.search(e["command"])
    return [(e["command"][:200], None, "")] if m else []

@rule("OCA-032", "relative-path", "medium", "Job uses a relative program path",
      "The program is referenced by a relative path (./x, bin/x); what actually runs depends on "
      "the working directory, which an attacker may control.",
      "Always use absolute paths in scheduled jobs.",
      ["T1574.007"])
def r_relative(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    if e["mechanism"] in ("shell-rc", "udev"):
        return []
    rel = e["resolution"].get("relative") or []
    return [("relative: " + rel[0], "high" if e["as_root"] else None, "")] if rel else []

@rule("OCA-033", "nonexec-runparts", "info", "Periodic cron file skipped by run-parts",
      "Files in /etc/cron.{hourly,daily,…} only run if executable and (on Debian) the name has no "
      "dots. Inert files are noise — or a payload waiting for a chmod.",
      "Remove leftover files from the periodic directories.",
      ["T1053.003"], ["cron-dir"])
def r_runparts(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    m = e["meta"]
    if not m.get("executable", True):
        return [(e["path"] + " not executable", None, "")]
    if m.get("runparts_ignored"):
        return [(e["path"] + " name ignored by Debian run-parts", None, "")]
    return []

@rule("OCA-034", "user-unit-persist", "medium", "User-level systemd unit enabled",
      "A per-user systemd unit (~/.config/systemd/user) is enabled; with lingering enabled it runs "
      "even when the user is logged out, giving non-root persistence invisible to system listings.",
      "Review with `systemctl --user list-unit-files`; remove unknown units.",
      ["T1543.002"], ["timer", "service"])
def r_user_unit(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    m = e["meta"]
    if m.get("scope") != "user" or m.get("vendor"):
        return []
    if e["mechanism"] == "service" and not m.get("enabled"):
        return []
    return [(e["path"] + " (" + e["user"] + ")", None, "")]

@rule("OCA-035", "high-frequency", "low", "Very high-frequency schedule (beaconing)",
      "The job fires every minute or more often. Legitimate jobs rarely need this; C2 beacons and "
      "miner watchdogs commonly use `* * * * *` or OnUnitActiveSec=30s.",
      "Confirm the frequency is required; reduce it or convert to an event-driven service.",
      ["T1053"])
def r_freq(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    if e["per_day"] >= 1440 and e["mechanism"] in ("cron", "cron-user", "timer"):
        if e["meta"].get("vendor"):
            return []
        return [((e["schedule"] or "")[:80] + " ≈ " + str(int(e["per_day"])) + " runs/day", None, "")]
    return []

@rule("OCA-036", "unit-exec-missing-service", "medium", "Timer triggers a missing or masked service",
      "The timer references a service unit that does not exist; anyone who can create that unit "
      "(e.g. via a writable /etc/systemd/system) gets scheduled execution for free.",
      "Remove the orphan timer or install the expected service.",
      ["T1053.006"], ["timer"])
def r_orphan_timer(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    if e["meta"].get("service_missing") and not e["meta"].get("masked"):
        return [(e["meta"].get("unit", "") + " → " + e["meta"].get("unit", "")[:-6] + ".service (missing)", None, "")]
    return []

@rule("OCA-037", "odd-rc-file", "medium", "Unexpected file in an rc?.d runlevel directory",
      "Runlevel directories should only contain S##/K## symlinks to /etc/init.d. A regular file "
      "there is either a mistake or a hidden boot script.",
      "Inspect and remove the file.",
      ["T1037.004"], ["initd"])
def r_odd_rc(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    return [(e["path"], None, "")] if e["meta"].get("odd_rc_file") else []

@rule("OCA-038", "unpackaged-initd", "low", "Enabled SysV init script on a systemd host",
      "A legacy init script is linked into the runlevel directories. On modern distributions few "
      "packages still ship these, so locally-added ones deserve review.",
      "Verify package ownership; convert to a hardened systemd unit or remove.",
      ["T1037.004"], ["initd"])
def r_initd(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    if not e["meta"].get("enabled"):
        return []
    f = e["file"]
    if ctx.recent_secs and f.get("mtime") and ctx.now - f["mtime"] <= ctx.recent_secs * 4:
        return [(e["path"] + " runlevels " + ",".join(e["meta"].get("runlevels", [])), "medium",
                 "The script was modified recently.")]
    return []

@rule("OCA-039", "raw-ip-url", "medium", "Job contacts a raw IP or paste/tunnel service",
      "Endpoints such as raw IPv4 URLs, pastebin, transfer.sh or ngrok are typical attacker "
      "infrastructure; legitimate automation normally uses named, owned hosts.",
      "Identify the endpoint owner, block it if unknown, and remove the job.",
      ["T1105"])
def r_rawip(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    if P_PIPE_SHELL.search(e["command"]):
        return []
    hits = _scan(ctx, e, P_RAW_IP_URL) or _scan(ctx, e, P_PASTE_SITES)
    return hits

@rule("OCA-040", "eval-dynamic", "medium", "Dynamic code evaluation",
      "eval of variables/command substitutions makes the executed code invisible to static review.",
      "Replace eval with explicit commands.",
      ["T1027"])
def r_eval(ctx: Ctx, e: Dict[str, Any]) -> List[Hit]:
    if e["mechanism"] == "shell-rc":
        return []
    if re.search(r"eval\s+\"?\$\((ssh-agent|dircolors|lesspipe|keychain|direnv|pyenv|rbenv|brew)", e["command"]):
        return []
    out: List[Hit] = []
    for ev, _s, ex in _scan(ctx, e, P_EVAL_VAR):
        if re.search(r"eval\s+\$\(\s*\"?\$?\{?(apt-config|APT_CONFIG)", ev):
            continue
        out.append((ev, "low" if ex else None, ex))
    return out

def rule_applies(r: Dict[str, Any], e: Dict[str, Any]) -> bool:
    return r["mechs"] is None or e["mechanism"] in r["mechs"]
