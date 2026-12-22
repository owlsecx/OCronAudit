from __future__ import annotations

import os
import re
import shlex
import stat
from typing import Any, Dict, List, Optional, Set, Tuple
from typing import TYPE_CHECKING as _TYPE_CHECKING

from .config import CONFIG
from .fs_model import FS, mode_str

if _TYPE_CHECKING:
    from .accounts import Accounts

DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
CRON_DEFAULT_PATH = "/usr/bin:/bin"

_WRAPPERS: Dict[str, int] = {
    # wrapper → number of positional args it consumes before the real command
    "nohup": 0, "exec": 0, "command": 0, "builtin": 0, "setsid": 0, "nice": 0,
    "ionice": 0, "chronic": 0, "time": 0, "env": 0, "sudo": 0, "doas": 0,
    "timeout": 1, "flock": 1, "chrt": 1, "taskset": 1, "stdbuf": 0, "cpulimit": 0,
    "runuser": 0, "cronic": 0, "unbuffer": 0, "xargs": 0,
}
_WRAPPER_OPTS_WITH_ARG: Dict[str, Set[str]] = {
    "sudo": {"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U"},
    "nice": {"-n"}, "ionice": {"-c", "-n", "-p"}, "runuser": {"-u", "-g", "-l"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"}, "flock": {"-w", "-E", "--timeout"},
    "env": {"-u", "-C", "-S"}, "stdbuf": {"-i", "-o", "-e"}, "doas": {"-u", "-C"},
    "cpulimit": {"-l", "-p", "-e"},
}
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash", "busybox", "fish", "mksh"}
INTERPRETERS = {"python", "python2", "python3", "perl", "ruby", "php", "node", "nodejs",
                "lua", "tclsh", "awk", "gawk", "pwsh", "java"}
_SEP_RE = re.compile(r"\|\||&&|;|\||\n|`|\$\(|\)")
_REDIR_RE = re.compile(r"^(\d?>>?|<|\d?>&\d?|&>>?|\d?<&)")
_ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

def safe_split(cmd: str) -> List[str]:
    try:
        return shlex.split(cmd, comments=False, posix=True)
    except ValueError:
        return cmd.replace('"', " ").replace("'", " ").split()

def _base(tok: str) -> str:
    b = os.path.basename(tok)
    return re.sub(r"^(python|perl|ruby|php|lua)[\d.]+$", r"\1", b)

def split_segments(cmd: str) -> List[str]:
    return [s.strip() for s in _SEP_RE.split(cmd) if s and s.strip()]

def segment_program(tokens: List[str]) -> Tuple[Optional[str], List[str]]:
    """Strip env assignments, redirections and wrappers; return (program, args)."""
    toks = [t for t in tokens if t]
    i = 0
    while i < len(toks):
        t = toks[i]
        if _ENV_RE.match(t) or _REDIR_RE.match(t) or t in ("{", "}", "(", "!", "then", "do", "else"):
            i += 1
            continue
        if t in ("if", "while", "until", "for", "case", "elif"):
            i += 1
            continue
        b = _base(t)
        if b in _WRAPPERS:
            i += 1
            with_arg = _WRAPPER_OPTS_WITH_ARG.get(b, set())
            while i < len(toks) and (toks[i].startswith("-") or (b == "env" and _ENV_RE.match(toks[i]))):
                if toks[i] in with_arg:
                    i += 1
                i += 1
            i += _WRAPPERS[b]
            continue
        return t, toks[i + 1:]
    return None, []

def which_in(fs: FS, name: str, path_var: str) -> Optional[str]:
    for d in path_var.split(":"):
        if not d or not d.startswith("/"):
            continue
        cand = d.rstrip("/") + "/" + name
        if fs.exists(cand):
            return cand
    return None

def resolve_command(fs: FS, cmd: str, path_var: str, resolve_bare: bool = True,
                    depth: int = 0) -> Dict[str, Any]:
    """Return {'programs': [...], 'targets': [logical paths], 'missing': [...],
    'relative': [...], 'inline': [...]}."""
    out: Dict[str, Any] = {"programs": [], "targets": [], "missing": [], "relative": [],
                           "inline": [], "unresolved": []}
    if depth > 3 or not cmd.strip():
        return out

    def add_target(p: str) -> None:
        p = os.path.normpath(p)
        if p in out["targets"] or p in out["missing"]:
            return
        if fs.exists(p):
            out["targets"].append(p)
        else:
            out["missing"].append(p)

    for seg in split_segments(cmd):
        prog, args = segment_program(safe_split(seg))
        if not prog:
            continue
        b = _base(prog)
        out["programs"].append(b)
        if prog.startswith("/"):
            add_target(prog)
        elif "/" in prog:
            out["relative"].append(prog)
        elif resolve_bare and re.fullmatch(r"[A-Za-z0-9_.+-]+", prog):
            found = which_in(fs, prog, path_var)
            if found and found not in out["targets"]:
                out["targets"].append(found)
            elif b not in SHELL_BUILTINS:
                out["unresolved"].append(prog)
        if b in SHELLS or b in INTERPRETERS:
            j = 0
            while j < len(args):
                a = args[j]
                if a in ("-c", "-e", "-E", "-r") and j + 1 < len(args):
                    out["inline"].append(args[j + 1])
                    if b in SHELLS:
                        sub = resolve_command(fs, args[j + 1], path_var, resolve_bare, depth + 1)
                        for k in out:
                            for v in sub[k]:
                                if v not in out[k]:
                                    out[k].append(v)
                    break
                if a.startswith("-"):
                    j += 1
                    continue
                if a.startswith("/"):
                    add_target(a)
                elif "/" in a and not a.startswith(("http:", "https:")):
                    out["relative"].append(a)
                break
        elif b == "run-parts":
            for a in args:
                if a.startswith("/") and not a.startswith("--"):
                    out["inline"].append("run-parts " + a)
    return out

SHELL_BUILTINS = {
    "cd", "echo", "test", "[", "[[", "true", "false", "export", "set", "unset", "read",
    "source", ".", "eval", "exit", "return", "printf", "trap", "umask", "ulimit", "alias",
    "shift", "wait", "kill", "local", "declare", "typeset", "fi", "done", "esac", "then",
    "else", "elif", "do", "if", "for", "while", "case", "in", "function", "type", "hash",
    "readonly", "let", "pwd", "getopts", "shopt", "complete", "bind", "history", "fc",
    "jobs", "fg", "bg", "disown", "suspend", "logout", "enable", "help", "mapfile",
}

def target_meta(fs: FS, acct: "Accounts", p: str) -> Dict[str, Any]:
    real = fs.resolve(p)
    st = fs.stat(p)
    meta: Dict[str, Any] = {"path": p, "resolved": real if real != p else "", "exists": st is not None}
    if st is None:
        meta["weak_dirs"] = fs.weak_ancestors(p)
        return meta
    meta.update({
        "mode": mode_str(st), "octal": oct(stat.S_IMODE(st.st_mode)),
        "uid": st.st_uid, "owner": acct.owner(st.st_uid),
        "trusted_owner": fs.is_trusted_owner(st),
        "world_writable": fs.writable_by_others(st),
        "group_writable": fs.group_writable(st),
        "mtime": st.st_mtime, "size": st.st_size,
        "weak_dirs": fs.weak_ancestors(real),
        "elf": fs.is_binary(p),
    })
    if CONFIG.get("hash_targets", True) and stat.S_ISREG(st.st_mode) and st.st_size <= 64 * 1024 * 1024:
        meta["sha256"] = fs.sha256(p)
    return meta
