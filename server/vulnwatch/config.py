"""Runtime configuration for the Vulnwatch server."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional

VALID_AUTO_MODES = ("off", "critical", "all")


def _env_int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)) or default)
    except (TypeError, ValueError):
        value = default
    return max(low, min(value, high))


def _env_float(name: str, default: float, low: float, high: float) -> float:
    try:
        value = float(os.environ.get(name, str(default)) or default)
    except (TypeError, ValueError):
        value = default
    return max(low, min(value, high))


@dataclass
class Config:
    host: str = "127.0.0.1"
    port: int = 8787
    data_dir: str = field(default_factory=lambda: os.path.expanduser("~/.local/share/vulnwatch"))
    static_dir: Optional[str] = None
    token: str = ""
    interval: int = 21600
    scan_on_start: bool = True
    auto_patch: str = "critical"
    osv_enabled: bool = True
    osv_url: str = "https://api.osv.dev"
    max_osv_details: int = 400
    intel_enabled: bool = False
    intel_ttl: int = 1800
    nvd_api_key: str = ""
    nvd_days: int = 3
    intel_kev_days: int = 45
    intel_news_days: int = 14
    health_check: bool = True
    health_timeout: float = 30.0
    auto_loop: bool = True
    background: bool = True

    @classmethod
    def from_env(cls, **overrides: object) -> "Config":
        def flag(name: str, default: bool) -> bool:
            raw = os.environ.get(name)
            if raw is None:
                return default
            return raw.strip().lower() not in ("0", "false", "no", "off", "")

        auto_patch = os.environ.get("VULNWATCH_AUTO_PATCH", "critical").strip().lower()
        if auto_patch not in VALID_AUTO_MODES:
            auto_patch = "critical"
        data_dir = os.environ.get("VULNWATCH_DATA_DIR") or os.path.expanduser("~/.local/share/vulnwatch")
        interval = _env_int("VULNWATCH_INTERVAL", 21600, 60, 7 * 86400)
        port = _env_int("VULNWATCH_PORT", 8787, 1, 65535)
        max_details = _env_int("VULNWATCH_MAX_OSV_DETAILS", 400, 10, 5000)
        config = cls(
            host=os.environ.get("VULNWATCH_HOST", "127.0.0.1"),
            port=port,
            data_dir=data_dir,
            static_dir=os.environ.get("VULNWATCH_STATIC") or None,
            token=os.environ.get("VULNWATCH_TOKEN", ""),
            interval=interval,
            scan_on_start=flag("VULNWATCH_SCAN_ON_START", True),
            auto_patch=auto_patch,
            osv_enabled=flag("VULNWATCH_OSV", True),
            osv_url=os.environ.get("VULNWATCH_OSV_URL", "https://api.osv.dev"),
            max_osv_details=max_details,
            intel_enabled=flag("VULNWATCH_INTEL", True),
            intel_ttl=_env_int("VULNWATCH_INTEL_TTL", 1800, 60, 86400),
            nvd_api_key=os.environ.get("VULNWATCH_NVD_API_KEY", ""),
            nvd_days=_env_int("VULNWATCH_NVD_DAYS", 3, 1, 30),
            intel_kev_days=_env_int("VULNWATCH_KEV_DAYS", 45, 1, 365),
            intel_news_days=_env_int("VULNWATCH_NEWS_DAYS", 14, 1, 60),
            health_check=flag("VULNWATCH_HEALTH_CHECK", True),
            health_timeout=_env_float("VULNWATCH_HEALTH_TIMEOUT", 30.0, 5.0, 600.0),
            auto_loop=flag("VULNWATCH_AUTO_LOOP", True),
        )
        for key, value in overrides.items():
            if value is not None and hasattr(config, key):
                setattr(config, key, value)
        if config.auto_patch not in VALID_AUTO_MODES:
            config.auto_patch = "critical"
        return config
