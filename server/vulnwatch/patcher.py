"""Package patch execution.

Patching only upgrades packages that are already installed, using the host's
package manager. Package names are validated and passed as separate argv
items, never through a shell. Running as root is required; when the service
is not root, a non-interactive sudo check is made first.
"""

from __future__ import annotations

import logging
import os
import re
import selectors
import shutil
import subprocess
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

LOG = logging.getLogger("vulnwatch.patcher")
Progress = Callable[[float, str], None]

PACKAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:~-]*\Z")
MAX_PACKAGES = 300
DEFAULT_TIMEOUT = 900


def _noop(_fraction: float, _message: str) -> None:
    pass


class PatchError(RuntimeError):
    pass


class SubprocessRunner:
    """Run a command, streaming output lines to a callback."""

    def run(
        self,
        argv: Sequence[str],
        env: Optional[Dict[str, str]] = None,
        timeout: float = DEFAULT_TIMEOUT,
        on_line: Optional[Callable[[str], None]] = None,
    ) -> Tuple[int, str]:
        full_env = os.environ.copy()
        full_env.setdefault("LC_ALL", "C")
        full_env.setdefault("LANG", "C")
        full_env["DEBIAN_FRONTEND"] = "noninteractive"
        full_env["NEEDRESTART_MODE"] = "a"
        full_env["APT_LISTCHANGES_FRONTEND"] = "none"
        if env:
            full_env.update(env)
        try:
            proc = subprocess.Popen(
                list(argv),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                errors="replace",
                env=full_env,
                bufsize=1,
            )
        except OSError as exc:
            return 126, str(exc)

        lines: List[str] = []
        selector = selectors.DefaultSelector()
        if proc.stdout is not None:
            selector.register(proc.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + timeout
        timed_out = False
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    proc.kill()
                    break
                events = selector.select(min(0.5, remaining))
                if not events:
                    if proc.poll() is not None:
                        break
                    continue
                line = proc.stdout.readline()  # type: ignore[union-attr]
                if not line:
                    if proc.poll() is not None:
                        break
                    continue
                clean = line.rstrip("\r\n")
                lines.append(clean)
                if on_line:
                    on_line(clean)
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except OSError:
                pass
            raise
        finally:
            selector.close()
            if proc.stdout is not None:
                proc.stdout.close()
        if timed_out:
            lines.append(f"Command timed out after {int(timeout)} seconds.")
            return 124, "\n".join(lines)
        return int(proc.returncode or 0), "\n".join(lines)


def validate_packages(packages: Any) -> List[str]:
    if not isinstance(packages, list) or not packages:
        raise PatchError("The patch plan has no packages.")
    clean: List[str] = []
    for name in packages:
        if not isinstance(name, str) or not PACKAGE_RE.match(name) or len(name) > 128:
            raise PatchError(f"Unsafe package name in patch plan: {name!r}")
        if name not in clean:
            clean.append(name)
    if len(clean) > MAX_PACKAGES:
        raise PatchError(f"Too many packages in one patch plan ({len(clean)} > {MAX_PACKAGES}).")
    return clean


def detect_runtime_manager() -> Optional[str]:
    if shutil.which("apt-get") and shutil.which("dpkg-query"):
        return "apt"
    if (shutil.which("dnf") or shutil.which("yum")) and shutil.which("rpm"):
        return "dnf"
    if shutil.which("apk"):
        return "apk"
    return None


class Patcher:
    def __init__(
        self,
        manager: Optional[str] = None,
        runner: Any = None,
        euid: Optional[int] = None,
    ):
        self.manager = manager if manager is not None else detect_runtime_manager()
        self.runner = runner or SubprocessRunner()
        self.euid = os.geteuid() if euid is None else euid
        self._sudo_ok: Optional[bool] = None

    def _prefix(self) -> List[str]:
        if self.euid == 0:
            return []
        if self._sudo_ok is None:
            rc, output = self.runner.run(["sudo", "-n", "true"], timeout=10)
            self._sudo_ok = rc == 0
            if not self._sudo_ok:
                LOG.warning("Non-interactive sudo check failed: %s", output[-200:])
        if not self._sudo_ok:
            raise PatchError(
                "Patching needs root. Run the Vulnwatch service as root, or give its user passwordless sudo for the package manager. No changes were made."
            )
        return ["sudo", "-n"]

    def _commands(self, manager: str, packages: List[str]) -> List[Tuple[str, List[str]]]:
        if manager == "apt":
            return [
                ("Refreshing package lists", ["apt-get", "update", "-qq"]),
                (
                    f"Upgrading {len(packages)} package(s)",
                    [
                        "apt-get",
                        "install",
                        "-y",
                        "--only-upgrade",
                        "-o",
                        "Dpkg::Options::=--force-confdef",
                        "-o",
                        "Dpkg::Options::=--force-confold",
                    ]
                    + packages,
                ),
            ]
        if manager == "dnf":
            return [
                ("Refreshing package metadata", ["dnf", "-y", "makecache", "--quiet"]),
                (f"Upgrading {len(packages)} package(s)", ["dnf", "-y", "upgrade"] + packages),
            ]
        if manager == "apk":
            return [
                ("Refreshing package lists", ["apk", "update"]),
                (f"Upgrading {len(packages)} package(s)", ["apk", "upgrade"] + packages),
            ]
        raise PatchError(f"Unsupported package manager: {manager}")

    def apply(
        self,
        plan: Dict[str, Any],
        progress: Optional[Progress] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """Apply a patch plan. Returns {ok, message, output, packages, manager, dryRun}."""
        progress = progress or _noop
        if not isinstance(plan, dict):
            return {"ok": False, "manual": True, "message": "Invalid patch plan.", "output": "", "packages": [], "manager": None}
        if plan.get("kind") == "manual":
            reason = plan.get("reason") or "This issue needs a manual fix."
            return {"ok": False, "manual": True, "message": reason, "output": "", "packages": [], "manager": None}
        if plan.get("kind") != "package":
            return {"ok": False, "manual": True, "message": "Unknown patch plan kind.", "output": "", "packages": [], "manager": None}
        try:
            packages = validate_packages(plan.get("packages"))
        except PatchError as exc:
            return {"ok": False, "message": str(exc), "output": "", "packages": [], "manager": plan.get("manager")}
        manager = plan.get("manager")
        if manager not in ("apt", "dnf", "apk"):
            return {"ok": False, "message": f"Unsupported package manager in patch plan: {manager!r}", "output": "", "packages": packages, "manager": manager}
        if not self.manager:
            return {
                "ok": False,
                "message": "No supported package manager (apt, dnf or apk) was found on this host. No changes were made.",
                "output": "",
                "packages": packages,
                "manager": manager,
            }
        if manager != self.manager:
            return {
                "ok": False,
                "message": f"Patch plan is for {manager}, but this host uses {self.manager}. No changes were made.",
                "output": "",
                "packages": packages,
                "manager": manager,
            }
        commands = self._commands(manager, packages)
        if dry_run:
            preview = [" ".join(command) for _, command in commands]
            return {
                "ok": True,
                "dryRun": True,
                "message": "Dry run. Commands: " + " ; ".join(preview),
                "output": "",
                "packages": packages,
                "manager": manager,
                "commands": preview,
            }
        try:
            prefix = self._prefix()
        except PatchError as exc:
            return {"ok": False, "message": str(exc), "output": "", "packages": packages, "manager": manager}

        output_parts: List[str] = []
        last_lines: List[str] = []
        total = max(1, len(commands))
        for index, (label, command) in enumerate(commands):
            full_command = prefix + command
            base = 5 + 85 * index / total
            span = 85 / total
            progress(base, f"Running: {label}")

            def on_line(line: str, _base: float = base, _span: float = span) -> None:
                nonlocal last_lines
                if not line.strip():
                    return
                output_parts.append(line)
                last_lines.append(line.strip())
                last_lines = last_lines[-3:]
                fraction = min(0.92, (_base + _span * 0.5) / 100.0)
                progress(fraction, f"{label}: {line.strip()[:120]}")

            LOG.info("Running: %s", " ".join(full_command[:6]) + (" ..." if len(full_command) > 6 else ""))
            try:
                rc, output = self.runner.run(full_command, timeout=DEFAULT_TIMEOUT, on_line=on_line)
            except Exception as exc:
                return {"ok": False, "message": f"Patch command failed to start: {exc}", "output": "\n".join(output_parts)[-4000:], "packages": packages, "manager": manager}
            if output:
                output_parts.append(output)
            if rc != 0:
                tail = "\n".join(output_parts[-20:])[-1200:]
                return {
                    "ok": False,
                    "message": f"{label} failed with exit code {rc}. No package changes may have been applied. Output: {tail}",
                    "output": "\n".join(output_parts)[-4000:],
                    "packages": packages,
                    "manager": manager,
                    "returncode": rc,
                }
        progress(1.0, "Package upgrade finished")
        message = f"Upgraded {len(packages)} package(s) with {manager}: {', '.join(packages[:8])}" + (" ..." if len(packages) > 8 else "")
        return {"ok": True, "message": message, "output": "\n".join(output_parts)[-4000:], "packages": packages, "manager": manager}
