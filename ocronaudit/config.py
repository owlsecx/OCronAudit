from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .ui import err

_APP_DIR     = Path.home() / "OCronAudit"
_CONFIG_FILE = _APP_DIR / "config.json"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "accept_file":      "",
    "root":             "/",
    "min_severity":     "info",
    "recent_days":      7,
    "scan_user_homes":  True,
    "scan_vendor_units": True,
    "include_udev_vendor": False,
    "max_file_kb":      512,
    "hash_targets":     True,
    "show_entries":     False,
    "save_dir":         str(_APP_DIR),
    "clipboard":        True,
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    if cfg.get("min_severity") not in ("critical", "high", "medium", "low", "info"):
        cfg["min_severity"] = "info"
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
