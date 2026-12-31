from __future__ import annotations

from typing import Any, Dict, List, Set, Tuple

from .fs_model import FS

class Accounts:
    def __init__(self, fs: FS) -> None:
        self.by_name: Dict[str, Dict[str, Any]] = {}
        self.by_uid: Dict[int, str] = {}
        txt = fs.read_text("/etc/passwd") or ""
        for ln in txt.splitlines():
            parts = ln.strip().split(":")
            if len(parts) < 7 or parts[0].startswith("#"):
                continue
            try:
                uid = int(parts[2])
            except ValueError:
                continue
            rec = {"name": parts[0], "uid": uid, "home": parts[5] or "/", "shell": parts[6]}
            self.by_name[parts[0]] = rec
            self.by_uid.setdefault(uid, parts[0])
        if not self.by_name and not fs.offline:
            try:
                import pwd
                for p in pwd.getpwall():
                    self.by_name[p.pw_name] = {"name": p.pw_name, "uid": p.pw_uid,
                                               "home": p.pw_dir, "shell": p.pw_shell}
                    self.by_uid.setdefault(p.pw_uid, p.pw_name)
            except Exception:
                pass
        if "root" not in self.by_name:
            self.by_name["root"] = {"name": "root", "uid": 0, "home": "/root", "shell": "/bin/sh"}
            self.by_uid.setdefault(0, "root")

    def owner(self, uid: int) -> str:
        return self.by_uid.get(uid, str(uid))

    def homes(self) -> List[Tuple[str, str]]:
        out: List[Tuple[str, str]] = []
        seen: Set[str] = set()
        for rec in self.by_name.values():
            h = rec["home"]
            login = not rec["shell"].endswith(("nologin", "false", "sync"))
            if h in seen or h in ("/", "/nonexistent", "/dev/null"):
                continue
            if rec["uid"] == 0 or (rec["uid"] >= 1000 and login) or h.startswith("/home/"):
                seen.add(h)
                out.append((rec["name"], h))
        return out

    def is_root(self, user: str) -> bool:
        rec = self.by_name.get(user)
        return user in ("root", "", "0") or bool(rec and rec["uid"] == 0)
