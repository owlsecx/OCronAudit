from __future__ import annotations

import hashlib
import os
import re
from typing import Any, Dict, Iterable, List, Set

from .fs_model import FS

# ═══════════════════════════════════════════════════════════════
# FILES OF INSTALLED DEBIAN PACKAGES
# ═══════════════════════════════════════════════════════════════

# Rules about how something looks. In a file that is exactly as its package
# delivered it they describe Debian, not an intruder, so they are only noted.
# Rules about owners, permissions and contacted hosts always keep their weight.
LOOKS_ONLY = {"OCA-003", "OCA-006", "OCA-007", "OCA-012", "OCA-014", "OCA-017", "OCA-022",
              "OCA-030", "OCA-031", "OCA-032", "OCA-038", "OCA-040"}
_INFO = "/var/lib/dpkg/info"
_CONFFILE = re.compile(r"^ (/\S.*?) ([0-9a-f]{32})(?: obsolete)?$", re.M)


def _canon(path: str) -> str:
    """/lib and /usr/lib are the same directory on a merged system."""
    return re.sub(r"^/usr/(?=(?:bin|sbin|lib\w*)/)", "/", path)


class PackageFiles:
    """Says whether a file is unchanged since its package was installed."""

    def __init__(self, fs: FS, entries: Iterable[Dict[str, Any]]) -> None:
        self._fs = fs
        self._known: Dict[str, Set[str]] = {}
        self._result: Dict[str, bool] = {}
        wanted = {_canon(fs.resolve(p)) for e in entries for p in self._paths(e)}
        try:
            with open(fs.real("/var/lib/dpkg/status"), encoding="utf-8", errors="replace") as fh:
                for path, digest in _CONFFILE.findall(fh.read()):
                    if _canon(path) in wanted:
                        self._known.setdefault(_canon(path), set()).add(digest)
            names = [n for n in os.listdir(fs.real(_INFO)) if n.endswith(".md5sums")]
        except OSError:
            return
        for name in names:
            try:
                with open(os.path.join(fs.real(_INFO), name), encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        path = _canon("/" + line[34:].rstrip("\n"))
                        if path in wanted:
                            self._known.setdefault(path, set()).add(line[:32])
            except OSError:
                continue

    @staticmethod
    def _paths(entry: Dict[str, Any]) -> List[str]:
        return [entry["path"], *(t["path"] for t in entry["targets"] if t.get("exists"))]

    def _unchanged(self, path: str) -> bool:
        real = self._fs.resolve(path)
        if real not in self._result:
            digests = self._known.get(_canon(real), set())
            try:
                with open(self._fs.real(real), "rb") as fh:
                    self._result[real] = bool(digests) and hashlib.md5(fh.read()).hexdigest() in digests
            except OSError:
                self._result[real] = False
        return self._result[real]

    def as_delivered(self, entry: Dict[str, Any]) -> bool:
        """The definition and every program it runs are unchanged package files."""
        return all(self._unchanged(p) for p in self._paths(entry))
