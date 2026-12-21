from __future__ import annotations

import hashlib
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .config import CONFIG
import stat

class FS:
    """All file access goes through here so --root works transparently.
    Logical paths are absolute paths *inside* the audited system."""

    def __init__(self, root: str = "/") -> None:
        self.root = str(Path(root or "/").expanduser())
        self.offline = os.path.realpath(self.root) != "/"
        self.skipped: List[Tuple[str, str]] = []
        self.files_read = 0
        self.max_bytes = int(CONFIG.get("max_file_kb", 512)) * 1024
        self.trusted_uids: Set[int] = {0}
        if self.offline:
            try:
                self.trusted_uids.add(os.stat(self.root).st_uid)
            except OSError:
                pass
        self._stat_cache: Dict[str, Optional[os.stat_result]] = {}

    # ── path mapping ──
    def real(self, logical: str) -> str:
        if not self.offline:
            return logical
        rel = logical.lstrip("/")
        return os.path.join(self.root, rel)

    def logical(self, real_path: str) -> str:
        if not self.offline:
            return real_path
        rp = os.path.normpath(real_path)
        rt = os.path.normpath(self.root)
        if rp == rt:
            return "/"
        if rp.startswith(rt + os.sep):
            return "/" + rp[len(rt) + 1:].replace(os.sep, "/")
        return rp

    def _note(self, path: str, why: str) -> None:
        if len(self.skipped) < 500:
            self.skipped.append((path, why))

    # ── metadata ──
    def lstat(self, logical: str) -> Optional[os.stat_result]:
        if logical in self._stat_cache:
            return self._stat_cache[logical]
        try:
            st: Optional[os.stat_result] = os.lstat(self.real(logical))
        except OSError:
            st = None
        self._stat_cache[logical] = st
        return st

    def stat(self, logical: str, depth: int = 0) -> Optional[os.stat_result]:
        st = self.lstat(logical)
        if st is None or not stat.S_ISLNK(st.st_mode) or depth > 8:
            return st
        tgt = self.readlink(logical)
        if tgt is None:
            return None
        if not tgt.startswith("/"):
            tgt = os.path.normpath(os.path.join(os.path.dirname(logical), tgt))
        return self.stat(tgt, depth + 1)

    def readlink(self, logical: str) -> Optional[str]:
        try:
            return os.readlink(self.real(logical))
        except OSError:
            return None

    def resolve(self, logical: str) -> str:
        """Follow symlinks *inside* the audited root."""
        cur = logical
        for _ in range(10):
            st = self.lstat(cur)
            if st is None or not stat.S_ISLNK(st.st_mode):
                return cur
            tgt = self.readlink(cur)
            if not tgt:
                return cur
            cur = tgt if tgt.startswith("/") else os.path.normpath(
                os.path.join(os.path.dirname(cur), tgt))
        return cur

    def exists(self, logical: str) -> bool:
        return self.stat(logical) is not None

    def is_dir(self, logical: str) -> bool:
        st = self.stat(logical)
        return bool(st and stat.S_ISDIR(st.st_mode))

    def is_file(self, logical: str) -> bool:
        st = self.stat(logical)
        return bool(st and stat.S_ISREG(st.st_mode))

    def listdir(self, logical: str) -> List[str]:
        try:
            names = sorted(os.listdir(self.real(logical)))
        except FileNotFoundError:
            return []
        except NotADirectoryError:
            return []
        except PermissionError:
            self._note(logical, "permission denied (listdir)")
            return []
        except OSError as e:
            self._note(logical, f"listdir error: {e.strerror or e}")
            return []
        return [os.path.join(logical, n) if logical != "/" else "/" + n for n in names]

    def read_text(self, logical: str) -> Optional[str]:
        real = self.real(logical)
        try:
            st = os.stat(real)
            if not stat.S_ISREG(st.st_mode):
                return None
            with open(real, "rb") as fh:
                data = fh.read(self.max_bytes + 1)
        except FileNotFoundError:
            return None
        except PermissionError:
            self._note(logical, "permission denied (read)")
            return None
        except OSError as e:
            self._note(logical, f"read error: {e.strerror or e}")
            return None
        self.files_read += 1
        if len(data) > self.max_bytes:
            self._note(logical, f"truncated at {self.max_bytes // 1024} KB")
            data = data[: self.max_bytes]
        return data.decode("utf-8", errors="replace")

    def sha256(self, logical: str) -> str:
        try:
            h = hashlib.sha256()
            with open(self.real(self.resolve(logical)), "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except OSError:
            return ""

    def is_binary(self, logical: str) -> bool:
        try:
            with open(self.real(self.resolve(logical)), "rb") as fh:
                head = fh.read(4)
            return head.startswith(b"\x7fELF")
        except OSError:
            return False

    # ── trust helpers ──
    def is_trusted_owner(self, st: os.stat_result) -> bool:
        return st.st_uid in self.trusted_uids

    def writable_by_others(self, st: os.stat_result) -> bool:
        return bool(st.st_mode & stat.S_IWOTH)

    def group_writable(self, st: os.stat_result) -> bool:
        return bool(st.st_mode & stat.S_IWGRP) and st.st_gid != 0 and \
            not (self.offline and st.st_gid == os.getgid())

    def weak_ancestors(self, logical: str) -> List[str]:
        """Directories in the path that a non-root user could write to
        (world-writable without sticky bit, or owned by an untrusted uid)."""
        weak: List[str] = []
        cur = os.path.dirname(logical)
        seen = 0
        while cur and seen < 32:
            seen += 1
            st = self.stat(cur)
            if st is not None:
                ww = bool(st.st_mode & stat.S_IWOTH) and not bool(st.st_mode & stat.S_ISVTX)
                if ww or not self.is_trusted_owner(st):
                    weak.append(cur)
            if cur == "/":
                break
            cur = os.path.dirname(cur)
        return weak

def mode_str(st: Optional[os.stat_result]) -> str:
    if st is None:
        return "----------"
    return stat.filemode(st.st_mode)

def fmt_ts(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return "?"
