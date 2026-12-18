"""Service layer: background scans, patches, progress and scheduling."""

from __future__ import annotations

import collections
import logging
import os
import threading
import time
import traceback
from typing import Any, Deque, Dict, List, Optional, Tuple

from .advisories import PRIORITY_SEVERITY
from .config import Config, VALID_AUTO_MODES
from .intel import IntelCache, IntelClient
from .patcher import MAX_PACKAGES, Patcher
from .reconcile import CLOSED, merge_ui_state, open_counts, reconcile
from .scanner import Host, OSVClient, OsvCache, scan_host
from .security import collect_security, empty_security
from .store import Store
from .sysinfo import capture_health_checked, collect_inventory, preflight_patch, reboot_required, verify_health

LOG = logging.getLogger("vulnwatch.service")


class BusyError(RuntimeError):
    pass


class ServiceError(RuntimeError):
    pass


def _now_ms() -> int:
    return int(time.time() * 1000)


def split_patch_batches(targets: List[Dict[str, Any]], max_packages: int = MAX_PACKAGES) -> List[List[Dict[str, Any]]]:
    """Group patch targets so each batch has at most max_packages unique packages."""
    batches: List[List[Dict[str, Any]]] = []
    current: List[Dict[str, Any]] = []
    current_pkgs: set = set()
    for issue in targets:
        plan = issue.get("patch") or {}
        packages = [str(p) for p in plan.get("packages", []) if isinstance(p, str)]
        fresh = [p for p in packages if p not in current_pkgs]
        if current and len(current_pkgs) + len(fresh) > max_packages:
            batches.append(current)
            current = []
            current_pkgs = set()
            fresh = [p for p in packages if p not in current_pkgs]
        if len(fresh) > max_packages:
            raise ServiceError(
                f"Issue #{issue.get('number')} needs {len(fresh)} packages, more than one patch batch allows ({max_packages})."
            )
        current.append(issue)
        current_pkgs.update(fresh)
    if current:
        batches.append(current)
    return batches


class Service:
    def __init__(
        self,
        config: Optional[Config] = None,
        store: Optional[Store] = None,
        host: Optional[Host] = None,
        osv: Any = None,
        patcher: Any = None,
        intel: Any = None,
    ):
        self.config = config or Config()
        self.host = host or Host()
        self.store = store or Store(os.path.join(self.config.data_dir, "vulnwatch.sqlite3"), getattr(self.host, "hostname", "server"))
        self.cache = OsvCache(self.config.data_dir)
        if osv is not None:
            self.osv = osv
        elif self.config.osv_enabled and self.config.osv_url:
            self.osv = OSVClient(self.config.osv_url)
        else:
            self.osv = None
        if intel is not None:
            self.intel = intel
        elif self.config.intel_enabled:
            self.intel = IntelClient(
                nvd_days=int(getattr(self.config, "nvd_days", 3)),
                kev_days=int(getattr(self.config, "intel_kev_days", 45)),
                news_days=int(getattr(self.config, "intel_news_days", 14)),
                nvd_api_key=str(getattr(self.config, "nvd_api_key", "")),
            )
        else:
            self.intel = None
        self.intel_cache = IntelCache(self.config.data_dir, ttl_seconds=int(getattr(self.config, "intel_ttl", 1800))) if self.intel is not None else None
        self.patcher = patcher if patcher is not None else Patcher()
        self._op_lock = threading.Lock()
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._auto_thread: Optional[threading.Thread] = None
        self._activity_lock = threading.RLock()
        self._logs: Deque[Dict[str, Any]] = collections.deque(maxlen=250)
        self._activity: Dict[str, Any] = {
            "running": False,
            "kind": None,
            "percent": 0.0,
            "message": "Idle. Press s in the TUI or POST /api/scan to scan.",
            "success": None,
            "error": None,
            "startedAt": None,
            "finishedAt": None,
        }

    # ------------------------------------------------------------------
    # Activity and logs
    # ------------------------------------------------------------------

    def _add_log(self, text: str, level: str = "info") -> None:
        clean = " ".join(str(text).replace("\r", " ").split())[:500]
        if not clean:
            return
        with self._activity_lock:
            self._logs.append({"ts": _now_ms(), "level": level, "text": clean})
        if level == "error":
            LOG.error("%s", clean)
        elif level == "warn":
            LOG.warning("%s", clean)
        else:
            LOG.info("%s", clean)

    def _log_snapshot(self, limit: int = 80) -> List[Dict[str, Any]]:
        with self._activity_lock:
            return list(self._logs)[-limit:]

    def _log_text(self) -> str:
        with self._activity_lock:
            lines = []
            for entry in self._logs:
                stamp = time.strftime("%H:%M:%S", time.localtime(entry["ts"] / 1000))
                lines.append(f"[{stamp}] {entry['level'].upper()} {entry['text']}")
            return "\n".join(lines)

    def _activity_start(self, kind: str, message: str) -> None:
        with self._activity_lock:
            self._logs.clear()
            self._activity = {
                "running": True,
                "kind": kind,
                "percent": 0.0,
                "message": message,
                "success": None,
                "error": None,
                "startedAt": _now_ms(),
                "finishedAt": None,
            }

    def _activity_update(self, percent: Optional[float] = None, message: Optional[str] = None, kind: Optional[str] = None) -> None:
        with self._activity_lock:
            if percent is not None:
                self._activity["percent"] = round(max(0.0, min(100.0, float(percent))), 1)
            if message is not None:
                clean = " ".join(str(message).split())[:300]
                if clean and clean != self._activity.get("message"):
                    self._activity["message"] = clean
                    self._logs.append({"ts": _now_ms(), "level": "info", "text": clean})
            if kind is not None:
                self._activity["kind"] = kind

    def _activity_finish(self, success: bool, message: str, error: Optional[str] = None) -> None:
        with self._activity_lock:
            self._activity["running"] = False
            self._activity["success"] = bool(success)
            self._activity["error"] = error
            self._activity["message"] = " ".join(str(message).split())[:400]
            self._activity["finishedAt"] = _now_ms()
            if success:
                self._activity["percent"] = 100.0
            self._logs.append({"ts": _now_ms(), "level": "info" if success else "error", "text": self._activity["message"]})

    def activity_snapshot(self) -> Dict[str, Any]:
        with self._activity_lock:
            activity = dict(self._activity)
            activity["logs"] = list(self._logs)[-60:]
        state = self.store.get_state()
        activity["counts"] = open_counts(state)
        activity["autoMode"] = self.auto_mode()
        activity["interval"] = self.interval()
        activity["lastScanAt"] = self.store.get_setting("last_scan_at", None)
        activity["lastScanSummary"] = self.store.get_setting("last_scan_summary", None)
        return activity

    # ------------------------------------------------------------------
    # Settings
    # ------------------------------------------------------------------

    def auto_mode(self) -> str:
        mode = self.store.get_setting("auto_mode", self.config.auto_patch)
        return mode if mode in VALID_AUTO_MODES else "critical"

    def interval(self) -> int:
        raw = self.store.get_setting("interval", self.config.interval)
        try:
            value = int(raw)
        except (TypeError, ValueError):
            value = int(self.config.interval)
        return max(60, min(value, 7 * 86400))

    def get_settings(self) -> Dict[str, Any]:
        return {
            "autoMode": self.auto_mode(),
            "interval": self.interval(),
            "osvEnabled": bool(self.config.osv_enabled),
            "intelEnabled": bool(self.intel is not None),
            "healthCheck": bool(getattr(self.config, "health_check", True)),
            "hostname": getattr(self.host, "hostname", "server"),
            "scanOnStart": bool(self.config.scan_on_start),
        }

    def update_settings(self, payload: Any) -> Dict[str, Any]:
        if not isinstance(payload, dict):
            raise ServiceError("Settings body must be a JSON object.")
        changed = []
        if "autoMode" in payload:
            mode = payload.get("autoMode")
            if mode not in VALID_AUTO_MODES:
                raise ServiceError("autoMode must be one of: off, critical, all.")
            self.store.set_setting("auto_mode", mode)
            changed.append(f"auto-patch={mode}")
        if "interval" in payload:
            try:
                value = int(payload.get("interval"))
            except (TypeError, ValueError):
                raise ServiceError("interval must be a number of seconds.")
            if value < 60 or value > 7 * 86400:
                raise ServiceError("interval must be between 60 and 604800 seconds.")
            self.store.set_setting("interval", value)
            changed.append(f"interval={value}s")
        if changed:
            self._add_log("Settings changed: " + ", ".join(changed))
            self._wake.set()
        return self.get_settings()

    # ------------------------------------------------------------------
    # Operation plumbing
    # ------------------------------------------------------------------

    def _launch_locked(self, target: Any, *args: Any) -> None:
        """Run an operation while the caller holds _op_lock. Releases it after."""
        if not getattr(self.config, "background", True):
            self._wrapped(target, args)
            return
        thread = threading.Thread(target=self._wrapped, args=(target, args), name="vulnwatch-op", daemon=True)
        thread.start()

    def _wrapped(self, target: Any, args: Tuple[Any, ...]) -> None:
        try:
            target(*args)
        except Exception as exc:  # keep the server alive and show the failure in the TUI
            LOG.error("Operation failed: %s\n%s", exc, traceback.format_exc())
            with self._activity_lock:
                running = bool(self._activity.get("running"))
            if running:
                self._activity_finish(False, f"Operation failed: {exc}", error=str(exc))
            else:
                self._add_log(f"Operation failed: {exc}", "error")
        finally:
            if self._op_lock.locked():
                try:
                    self._op_lock.release()
                except RuntimeError:
                    pass

    def is_busy(self) -> bool:
        return self._op_lock.locked()

    # ------------------------------------------------------------------
    # Scanning
    # ------------------------------------------------------------------

    def start_scan(self, trigger: str = "manual") -> None:
        if not self._op_lock.acquire(blocking=False):
            raise BusyError("A scan or patch is already running.")
        try:
            # Mark the operation as running before the worker thread starts so
            # an immediate activity poll never sees the previous idle state.
            self._activity_start("scan", f"Starting scan ({trigger})")
            self._launch_locked(self._scan_operation, trigger)
        except Exception:
            self._activity_finish(False, "Scan could not start.", error="Scan could not start.")
            if self._op_lock.locked():
                self._op_lock.release()
            raise

    def _scan_step(self, trigger: str, start_pct: float, end_pct: float) -> Dict[str, Any]:
        self._activity_update(kind="scan", percent=start_pct, message=f"Scanning this host ({trigger})")

        def progress(fraction: float, message: str) -> None:
            self._activity_update(start_pct + (end_pct - start_pct) * max(0.0, min(1.0, fraction)), message, kind="scan")

        watch: Dict[str, Any] = {}
        result = scan_host(
            self.host,
            self.config,
            progress=progress,
            osv=self.osv,
            cache=self.cache,
            intel=self.intel,
            intel_cache=self.intel_cache,
            watch_out=watch,
        )
        findings = result["findings"]
        sources = result["sources"]
        completed = [name for name, info in sources.items() if info.get("ok")]
        state = self.store.get_state()
        new_state, stats = reconcile(state, findings, completed, now_ms=_now_ms())
        self.store.save_state(new_state)
        watch_snapshot = result.get("watch") or watch
        if isinstance(watch_snapshot, dict) and watch_snapshot.get("updatedAt"):
            self.store.set_setting("watch_snapshot", watch_snapshot)
        # Run the read-only protection audit before any auto-patch step, so a
        # failed patch still leaves a fresh security posture report.
        try:
            security_snapshot = collect_security(self.config, self.host, auto_mode=self.auto_mode())
            self.store.set_setting("security_snapshot", security_snapshot)
            sec_summary = security_snapshot.get("summary") or {}
            if security_snapshot.get("score") is not None:
                sec_level = "warn" if (sec_summary.get("fail") or sec_summary.get("warn")) else "info"
                self._add_log(
                    "Security audit: score "
                    f"{security_snapshot.get('score')}/100 ({security_snapshot.get('headline')}); "
                    f"{sec_summary.get('pass', 0)} pass, {sec_summary.get('warn', 0)} warn, "
                    f"{sec_summary.get('fail', 0)} fail, {sec_summary.get('unknown', 0)} unknown.",
                    sec_level,
                )
        except Exception as exc:
            LOG.exception("Security audit failed")
            self._add_log(f"Security audit failed (host checks skipped): {exc}", "warn")
        self.store.set_setting("last_scan_at", _now_ms())
        self.store.set_setting(
            "last_scan_summary",
            {
                "trigger": trigger,
                "findings": len(findings),
                "completedSources": completed,
                "stats": stats,
                "sources": sources,
            },
        )
        for name, info in sources.items():
            self._add_log(f"{name}: {info.get('note', '')}", "info" if info.get("ok") else "warn")
        counts = open_counts(new_state)
        self._add_log(
            "Reconcile: "
            f"{stats['new']} new, {stats['updated']} updated, {stats['reopened']} reopened, {stats['resolved']} resolved; "
            f"{counts['open']} open ({counts['critical']} critical, {counts['high']} high)."
        )
        return {"findings": len(findings), "sources": sources, "stats": stats, "counts": counts}

    def _auto_candidates(self, state: Dict[str, Any], mode: str) -> List[int]:
        numbers: List[int] = []
        for issue in state.get("issues", []):
            if not isinstance(issue, dict) or issue.get("status") in CLOSED:
                continue
            patch = issue.get("patch") or {}
            if not isinstance(patch, dict) or patch.get("kind") != "package" or not patch.get("packages"):
                continue
            priority = issue.get("priority")
            if mode == "critical" and priority != 1:
                continue
            numbers.append(int(issue["number"]))
        return sorted(numbers)

    def _scan_operation(self, trigger: str) -> None:
        run_id = self.store.add_run("scan", trigger)
        self._activity_start("scan", f"Starting scan ({trigger})")
        try:
            result = self._scan_step(trigger, 0.0, 100.0)
            counts = result["counts"]
            summary = f"{counts['open']} open ({counts['critical']} critical, {counts['high']} high); {result['stats'].get('new', 0)} new, {result['stats'].get('resolved', 0)} resolved"
            mode = self.auto_mode()
            if mode != "off" and trigger != "verify":
                candidates = self._auto_candidates(self.store.get_state(), mode)
                if candidates:
                    self._add_log(f"Auto-patch ({mode}) selected {len(candidates)} issue(s).")
                    outcome = self._patch_step(candidates, dry_run=False, trigger=f"auto:{mode}", start_pct=0.0, end_pct=85.0, verify=True)
                    if not outcome["ok"]:
                        raise ServiceError("Auto-patch failed: " + outcome["message"])
                    summary += f"; auto-patch: {outcome['message']}"
            self._activity_finish(True, "Scan complete: " + summary)
            self.store.finish_run(run_id, "ok", summary, self._log_text())
        except Exception as exc:
            self._activity_finish(False, f"Scan failed: {exc}", error=str(exc))
            self.store.finish_run(run_id, "error", str(exc), self._log_text())

    # ------------------------------------------------------------------
    # Patching
    # ------------------------------------------------------------------

    def _resolve_patch_numbers(self, numbers: Any, all_issues: bool) -> Tuple[List[int], List[int]]:
        state = self.store.get_state()
        open_issues = {
            int(i["number"]): i
            for i in state.get("issues", [])
            if isinstance(i, dict) and i.get("status") not in CLOSED
        }
        if all_issues:
            nums = [n for n, issue in sorted(open_issues.items()) if self._patchable(issue)]
            return nums, []
        if not isinstance(numbers, list) or not numbers:
            raise ServiceError("Provide a list of issue numbers, or set all to true.")
        selected: List[int] = []
        for raw in numbers[:300]:
            if isinstance(raw, bool) or not isinstance(raw, int):
                raise ServiceError("Issue numbers must be integers.")
            if raw in open_issues and raw not in selected:
                selected.append(raw)
        if not selected:
            raise ServiceError("No open issues were selected. Closed, ignored or unknown issues cannot be patched.")
        patchable = [n for n in selected if self._patchable(open_issues[n])]
        manual = [n for n in selected if not self._patchable(open_issues[n])]
        if not patchable and manual:
            reason = ""
            for n in manual[:1]:
                patch = open_issues[n].get("patch") or {}
                reason = patch.get("reason") or "This issue needs a manual fix."
            raise ServiceError(f"Manual action needed: {reason}")
        return patchable, manual

    @staticmethod
    def _patchable(issue: Dict[str, Any]) -> bool:
        patch = issue.get("patch") or {}
        return isinstance(patch, dict) and patch.get("kind") == "package" and bool(patch.get("packages"))

    def start_patch(self, numbers: Any = None, all_issues: bool = False, dry_run: bool = False) -> None:
        if not self._op_lock.acquire(blocking=False):
            raise BusyError("A scan or patch is already running.")
        try:
            resolved, manual = self._resolve_patch_numbers(numbers, all_issues)
            if not resolved:
                raise ServiceError("No open issues with an automatic patch are available.")
            self._activity_start("patch", "Starting patch...")
            self._launch_locked(self._patch_operation, resolved, bool(dry_run), manual, "all" if all_issues else "manual")
        except Exception:
            if self._op_lock.locked():
                self._op_lock.release()
            raise

    def _append_audit_comment(self, numbers: List[int], body: str) -> None:
        now_ms = _now_ms()
        state = self.store.get_state()
        wanted = set(numbers)
        for issue in state.get("issues", []):
            if isinstance(issue, dict) and int(issue.get("number", 0)) in wanted:
                comments = list(issue.get("comments", []))
                comments.append(
                    {
                        "id": f"vw-patch-{now_ms}-{issue['number']}"[:64],
                        "authorId": "scanner",
                        "body": body[:4000],
                        "createdAt": now_ms,
                    }
                )
                issue["comments"] = comments[-200:]
                issue["updatedAt"] = now_ms
        self.store.save_state(state)

    def _patch_step(
        self,
        numbers: List[int],
        dry_run: bool,
        trigger: str,
        start_pct: float,
        end_pct: float,
        verify: bool,
    ) -> Dict[str, Any]:
        """Patch targets in safe batches, then verify once at the end."""
        state = self.store.get_state()
        by_number = {int(i["number"]): i for i in state.get("issues", []) if isinstance(i, dict)}
        targets = [by_number[n] for n in numbers if n in by_number and by_number[n].get("status") not in CLOSED]
        if not targets:
            return {"ok": True, "message": "No open patchable issues remain.", "packages": [], "dryRun": dry_run}
        managers = {(t.get("patch") or {}).get("manager") for t in targets}
        if len(managers) != 1:
            return {"ok": False, "message": "Selected issues do not share one package manager patch plan.", "packages": [], "dryRun": dry_run}
        try:
            batches = split_patch_batches(targets, MAX_PACKAGES)
        except ServiceError as exc:
            message = str(exc)
            self._add_log(message, "error")
            return {"ok": False, "message": message, "packages": [], "dryRun": dry_run}
        if len(batches) <= 1:
            return self._patch_batch_step(numbers, dry_run, trigger, start_pct, end_pct, verify)

        batch_count = len(batches)
        manager = next(iter(managers))
        patch_end = end_pct - (15.0 if verify else 0.0)
        span = (patch_end - start_pct) / max(1, batch_count)
        all_packages: List[str] = []
        all_skipped: List[str] = []
        dry_messages: List[str] = []
        for idx, batch in enumerate(batches):
            batch_numbers = [int(t["number"]) for t in batch]
            batch_packages = {str(p) for t in batch for p in (t.get("patch") or {}).get("packages", []) if isinstance(p, str)}
            self._add_log(f"Patch batch {idx + 1}/{batch_count}: {len(batch)} issue(s), {len(batch_packages)} package(s).")
            b_start = start_pct + span * idx
            b_end = start_pct + span * (idx + 1)
            outcome = self._patch_batch_step(batch_numbers, dry_run, trigger, b_start, b_end, False)
            if not outcome.get("ok"):
                if not dry_run:
                    outcome = dict(outcome)
                    outcome["message"] = f"Batch {idx + 1}/{batch_count} failed: {outcome.get('message', '')}"
                return outcome
            all_packages.extend(str(p) for p in (outcome.get("packages") or []))
            all_skipped.extend(str(p) for p in (outcome.get("skippedPackages") or []))
            if dry_run and outcome.get("message"):
                dry_messages.append(str(outcome.get("message")))
        merged_packages = sorted(set(all_packages))
        if dry_run:
            detail = " | ".join(dry_messages) if dry_messages else f"{batch_count} dry-run batches"
            return {
                "ok": True,
                "dryRun": True,
                "manager": manager,
                "packages": merged_packages,
                "batches": batch_count,
                "message": f"Dry run: {batch_count} batches. {detail}",
            }
        pkg_text = ", ".join(merged_packages[:8]) + (" ..." if len(merged_packages) > 8 else "")
        outcome = {
            "ok": True,
            "dryRun": False,
            "manager": manager,
            "packages": merged_packages,
            "batches": batch_count,
            "message": f"Upgraded {len(merged_packages)} package(s) with {manager} in {batch_count} batches: {pkg_text}",
        }
        skipped_unique: List[str] = []
        for pkg in all_skipped:
            if pkg not in skipped_unique:
                skipped_unique.append(pkg)
        if skipped_unique:
            outcome["skippedPackages"] = skipped_unique
            skip_text = ", ".join(skipped_unique[:10]) + (" ..." if len(skipped_unique) > 10 else "")
            outcome["message"] += f" Skipped package(s) with no apt install candidate: {skip_text}. Check them by hand."
        self._add_log("Patch result: " + outcome["message"])
        if verify and outcome.get("ok"):
            self._activity_update(kind="scan", percent=patch_end, message="Verifying patch with a new scan")
            self._scan_step("verify", patch_end, end_pct)
            fresh = self.store.get_state()
            still_open = [
                int(i["number"])
                for i in fresh.get("issues", [])
                if isinstance(i, dict) and int(i.get("number", 0)) in set(numbers) and i.get("status") not in CLOSED
            ]
            if still_open:
                note = (
                    f"Rescan still detects {len(still_open)} patched issue(s) (#{', #'.join(str(n) for n in still_open[:8])}). "
                    "The package may already be at the newest version in this repository, a reboot/service restart may be needed, or a manual upgrade is required."
                )
                outcome["message"] = outcome.get("message", "") + " " + note
                outcome["stillOpen"] = still_open
                self._add_log(note, "warn")
                self._append_audit_comment(still_open, "[Vulnwatch] " + note)
        return outcome

    def _patch_batch_step(
        self,
        numbers: List[int],
        dry_run: bool,
        trigger: str,
        start_pct: float,
        end_pct: float,
        verify: bool,
    ) -> Dict[str, Any]:
        state = self.store.get_state()
        by_number = {int(i["number"]): i for i in state.get("issues", []) if isinstance(i, dict)}
        targets = [by_number[n] for n in numbers if n in by_number and by_number[n].get("status") not in CLOSED]
        if not targets:
            return {"ok": True, "message": "No open patchable issues remain.", "packages": [], "dryRun": dry_run}
        packages: List[str] = []
        managers = set()
        for issue in targets:
            plan = issue.get("patch") or {}
            managers.add(plan.get("manager"))
            for pkg in plan.get("packages", []):
                if isinstance(pkg, str) and pkg not in packages:
                    packages.append(pkg)
        if len(managers) != 1 or not packages:
            return {"ok": False, "message": "Selected issues do not share one package manager patch plan.", "packages": packages, "dryRun": dry_run}
        manager = next(iter(managers))
        plan = {"kind": "package", "manager": manager, "packages": sorted(packages)}
        patch_end = end_pct - (15.0 if verify else 0.0)
        safety = bool(getattr(self.config, "health_check", True))
        self._activity_update(kind="patch", percent=start_pct, message=f"Preparing patch for {len(targets)} issue(s) with {manager}")

        def progress(fraction: float, message: str) -> None:
            self._activity_update(start_pct + (patch_end - start_pct) * max(0.0, min(1.0, fraction)), message, kind="patch")

        # Preflight: never start a package transaction that apt says would
        # remove packages, or when the disk is almost full.
        pre = preflight_patch(self.host, plan) if safety else {"ok": True, "message": "Safety checks disabled."}
        if not pre.get("ok"):
            message = "Preflight failed: " + str(pre.get("message", ""))
            self._add_log(message, "error")
            return {"ok": False, "message": message, "packages": packages, "dryRun": dry_run, "preflight": pre}
        if pre.get("warnings"):
            for warning in pre["warnings"]:
                self._add_log("Preflight: " + str(warning), "warn")
        applied_packages = [str(p) for p in (pre.get("packages") if isinstance(pre.get("packages"), list) else packages)]
        skipped_packages = [str(p) for p in (pre.get("skippedPackages") or [])]
        if not applied_packages:
            message = "Preflight failed: no selected packages can be upgraded by apt."
            self._add_log(message, "error")
            return {"ok": False, "message": message, "packages": packages, "dryRun": dry_run, "preflight": pre, "skippedPackages": skipped_packages}
        plan = {"kind": "package", "manager": manager, "packages": sorted(applied_packages)}

        inventory: Dict[str, Any] = {}
        baseline: Optional[Dict[str, Any]] = None
        if safety and not dry_run:
            try:
                inventory = collect_inventory(self.host)
                baseline = capture_health_checked(self.host, inventory, lambda f, m: progress(0.02 + 0.03 * f, m))
                self._add_log("Health baseline before patch: " + baseline.get("summary", ""))
            except Exception as exc:
                self._add_log(f"Could not record full health baseline before patch: {exc}", "warn")
                inventory, baseline = {}, None

        outcome = self.patcher.apply(plan, lambda f, m: progress(0.05 + 0.80 * f, m), dry_run=dry_run)
        if dry_run:
            self._add_log("Dry run: " + outcome.get("message", ""))
            return outcome

        # Verify services, containers and hosted sites after the package manager
        # finishes. If something regressed, try one restart and wait for it.
        health_result: Optional[Dict[str, Any]] = None
        if baseline is not None:
            try:
                health_result = verify_health(
                    self.host,
                    inventory,
                    baseline,
                    timeout=float(getattr(self.config, "health_timeout", 30.0)),
                    recover=True,
                    progress=lambda f, m: progress(0.85 + 0.15 * f, m),
                )
            except Exception as exc:
                health_result = {"ok": False, "failures": [f"health check error: {exc}"], "failedUnits": [], "failedContainers": [], "failedSites": [], "recoveredUnits": [], "recoveredContainers": []}
            outcome["health"] = health_result
            recovered = list(health_result.get("recoveredUnits") or []) + list(health_result.get("recoveredContainers") or [])
            if recovered:
                self._add_log("Recovered after patch by restarting: " + ", ".join(recovered), "warn")
            if health_result.get("ok"):
                self._add_log("Health check passed after patch: " + baseline.get("summary", ""))
            else:
                failures = list(health_result.get("failures") or [])
                detail_parts = []
                if health_result.get("failedUnits"):
                    detail_parts.append("services not active: " + ", ".join(health_result["failedUnits"][:8]))
                if health_result.get("failedContainers"):
                    detail_parts.append("containers not running: " + ", ".join(health_result["failedContainers"][:8]))
                for site in health_result.get("failedSites") or []:
                    detail_parts.append(f"website {site.get('url', site.get('label', '?'))} returned {site.get('status') or 'no response'}")
                detail = "; ".join(detail_parts) or ", ".join(str(x) for x in failures[:8]) or "unknown health failure"
                note = "Health check failed after patching: " + detail + ". Packages may have been upgraded; the affected services need attention before this issue is closed."
                outcome["ok"] = False
                outcome["message"] = (str(outcome.get("message", "")) + " " + note).strip()
                self._add_log(note, "error")

        if outcome.get("ok") and safety and reboot_required(self.host):
            note = "A reboot is required to finish applying all updates. Vulnwatch does not reboot automatically so hosted services stay online."
            outcome["rebootRequired"] = True
            outcome["message"] = (str(outcome.get("message", "")) + " " + note).strip()
            self._add_log(note, "warn")

        if skipped_packages and outcome.get("ok"):
            outcome["skippedPackages"] = skipped_packages
            skip_text = ", ".join(skipped_packages[:10]) + (" ..." if len(skipped_packages) > 10 else "")
            note = f"Skipped package(s) with no apt install candidate: {skip_text}. Check them by hand."
            outcome["message"] = (str(outcome.get("message", "")) + " " + note).strip()

        pkg_text = ", ".join(applied_packages[:10]) + (" ..." if len(applied_packages) > 10 else "")
        if outcome.get("ok"):
            body = f"[Vulnwatch] Patch command succeeded ({trigger}): upgraded {pkg_text}. {outcome.get('message', '')}"
        else:
            body = f"[Vulnwatch] Patch not fully successful ({trigger}) for {pkg_text}: {outcome.get('message', 'Unknown error')}"
        self._append_audit_comment([int(t["number"]) for t in targets], body)
        self._add_log("Patch result: " + outcome.get("message", ""), "info" if outcome.get("ok") else "error")
        if not outcome.get("ok"):
            return outcome

        if verify:
            self._activity_update(kind="scan", percent=patch_end, message="Verifying patch with a new scan")
            self._scan_step("verify", patch_end, end_pct)
            fresh = self.store.get_state()
            still_open = [
                int(i["number"])
                for i in fresh.get("issues", [])
                if isinstance(i, dict) and int(i.get("number", 0)) in set(numbers) and i.get("status") not in CLOSED
            ]
            if still_open:
                note = (
                    f"Rescan still detects {len(still_open)} patched issue(s) (#{', #'.join(str(n) for n in still_open[:8])}). "
                    "The package may already be at the newest version in this repository, a reboot/service restart may be needed, or a manual upgrade is required."
                )
                outcome["message"] = outcome.get("message", "") + " " + note
                outcome["stillOpen"] = still_open
                self._add_log(note, "warn")
                self._append_audit_comment(still_open, "[Vulnwatch] " + note)
        return outcome

    def _patch_operation(self, numbers: List[int], dry_run: bool, manual: List[int], trigger: str) -> None:
        run_id = self.store.add_run("patch", trigger)
        self._activity_start("patch", f"Starting patch ({trigger})")
        try:
            if manual:
                self._add_log(f"Skipped {len(manual)} issue(s) that need a manual fix (#{', #'.join(str(n) for n in manual[:8])}).", "warn")
            outcome = self._patch_step(numbers, dry_run, trigger, 0.0, 100.0, verify=not dry_run)
            if not outcome.get("ok"):
                self._activity_finish(False, "Patch failed: " + outcome.get("message", "Unknown error"), error=outcome.get("message", "Unknown error"))
                self.store.finish_run(run_id, "error", outcome.get("message", "Unknown error"), self._log_text())
                return
            message = ("Dry run: " if dry_run else "") + outcome.get("message", "Patch finished.")
            self._activity_finish(True, message)
            self.store.finish_run(run_id, "ok", message, self._log_text())
        except Exception as exc:
            self._activity_finish(False, f"Patch failed: {exc}", error=str(exc))
            self.store.finish_run(run_id, "error", str(exc), self._log_text())

    # ------------------------------------------------------------------
    # State access and auto loop
    # ------------------------------------------------------------------

    def get_state(self) -> Dict[str, Any]:
        return self.store.get_state()

    def merge_state(self, incoming: Any) -> Dict[str, Any]:
        def apply(existing: Dict[str, Any]) -> Dict[str, Any]:
            return merge_ui_state(existing, incoming, now_ms=_now_ms())

        return self.store.update_state(apply)

    def get_security(self) -> Dict[str, Any]:
        snapshot = self.store.get_setting("security_snapshot", None)
        default = empty_security(getattr(self.host, "hostname", "server"))
        if not isinstance(snapshot, dict):
            return default
        out = dict(snapshot)
        for key in ("checks", "topActions", "publicPorts"):
            if not isinstance(out.get(key), list):
                out[key] = []
        if not isinstance(out.get("summary"), dict):
            out["summary"] = {"pass": 0, "warn": 0, "fail": 0, "unknown": 0}
        for key, value in default.items():
            out.setdefault(key, value)
        return out

    def get_watch(self) -> Dict[str, Any]:
        snapshot = self.store.get_setting("watch_snapshot", None)
        if not isinstance(snapshot, dict):
            return {"updatedAt": None, "kev": [], "nvd": [], "news": [], "sources": {}}
        out = dict(snapshot)
        for key in ("kev", "nvd", "news"):
            if not isinstance(out.get(key), list):
                out[key] = []
        if not isinstance(out.get("sources"), dict):
            out["sources"] = {}
        return out

    def get_runs(self, limit: int = 20) -> List[Dict[str, Any]]:
        return self.store.list_runs(limit)

    def start_auto_loop(self) -> None:
        if self._auto_thread and self._auto_thread.is_alive():
            return
        self._stop.clear()
        self._auto_started_at = _now_ms()
        self._auto_thread = threading.Thread(target=self._auto_loop, name="vulnwatch-scheduler", daemon=True)
        self._auto_thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._auto_thread and self._auto_thread.is_alive():
            self._auto_thread.join(timeout=2)

    def _auto_loop(self) -> None:
        if self.config.scan_on_start:
            if self._stop.wait(2.0):
                return
            try:
                self.start_scan("startup")
            except BusyError:
                pass
            except Exception as exc:
                self._add_log(f"Startup scan could not start: {exc}", "warn")
        while not self._stop.is_set():
            self._wake.wait(5.0)
            self._wake.clear()
            if self._stop.is_set():
                break
            now_ms = _now_ms()
            last = self.store.get_setting("last_scan_at", 0) or 0
            interval_ms = self.interval() * 1000
            if last:
                if now_ms - int(last) < interval_ms:
                    continue
            elif now_ms - getattr(self, "_auto_started_at", now_ms) < interval_ms:
                # Startup scans are disabled (or still running): wait one full
                # interval from daemon start before the first scheduled scan.
                continue
            try:
                self.start_scan("schedule")
            except BusyError:
                pass
            except Exception as exc:
                self._add_log(f"Scheduled scan could not start: {exc}", "warn")
