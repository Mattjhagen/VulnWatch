"""Tests for the Vulnwatch server, scanner, reconciler, patcher, API and TUI text."""

from __future__ import annotations

import copy
import json
import os
import tempfile
import threading
import time
import unittest
from typing import Any, Dict, List, Optional, Tuple

from vulnwatch.advisories import (
    PHP_ADVISORIES,
    SEVERITY_PRIORITY,
    parse_php_output,
    parse_version,
    php_fixed_version,
    php_is_affected,
)
from vulnwatch.client import ApiError, Client
from vulnwatch.config import Config
from vulnwatch.patcher import Patcher
from vulnwatch.reconcile import initial_state, merge_ui_state, open_counts, reconcile
from vulnwatch.scanner import (
    Host,
    Result,
    _osv_ecosystem,
    cvss3_base_score,
    scan_host,
    scan_packages_osv,
)
from vulnwatch.service import BusyError, Service, ServiceError
from vulnwatch import tui

ALL_PHP_CVES = [a["id"] for a in PHP_ADVISORIES]


class FakeHost:
    hostname = "r510-test"
    platform = "linux"

    def __init__(self, available: Optional[List[str]] = None, commands: Optional[Dict[str, Result]] = None, files: Optional[Dict[str, str]] = None, os_release: Optional[Dict[str, str]] = None):
        self.available = set(available or [])
        self.commands = dict(commands or {})
        self.files = dict(files or {})
        self.os_release = dict(os_release or {"ID": "debian", "VERSION_ID": "13"})
        self.docker_ps = ""
        self.docker_exec: Dict[str, str] = {}

    def which(self, name: str, extras: Tuple[str, ...] = ()) -> Optional[str]:
        return name if name in self.available else None

    def try_run(self, argv, timeout: float = 30, env=None) -> Result:
        tokens = [str(a) for a in argv]
        if tokens[0] == "docker" and len(tokens) > 2 and tokens[1] == "ps":
            return Result(0, self.docker_ps, "")
        if tokens[0] == "docker" and len(tokens) > 3 and tokens[1] == "exec":
            return Result(0, self.docker_exec.get(tokens[2], ""), "" if tokens[2] in self.docker_exec else "not found")
        if tokens[0] in self.commands:
            return self.commands[tokens[0]]
        return Result(127, "", f"{tokens[0]}: not found")

    def read_text(self, path: str, max_bytes: int = 2_000_000) -> Optional[str]:
        return self.files.get(path)

    def read_os_release(self) -> Dict[str, str]:
        return dict(self.os_release)


def make_dpkg(php_version: str) -> str:
    pkg_version = f"{php_version}-1+deb13u1"
    rows = [
        f"php8.4-cli\t{pkg_version}\tphp8.4\t{pkg_version}",
        f"php8.4-fpm\t{pkg_version}\tphp8.4\t{pkg_version}",
        f"php8.4-common\t{pkg_version}\tphp8.4\t{pkg_version}",
        f"libapache2-mod-php8.4\t{pkg_version}\tphp8.4\t{pkg_version}",
        "openssl\t3.0.15-1~deb13u1\topenssl\t3.0.15-1~deb13u1",
        "libssl3\t3.0.15-1~deb13u1\topenssl\t3.0.15-1~deb13u1",
        "zlib1g\t1:1.2.13.dfsg-1\tzlib\t1:1.2.13.dfsg-1",
    ]
    return "\n".join(rows) + "\n"


def make_php_host(php_version: str = "8.4.28", with_apache: bool = True, os_release: Optional[Dict[str, str]] = None) -> FakeHost:
    available = ["apt-get", "php", "php-fpm8.4", "dpkg-query"]
    commands = {
        "php": Result(0, f"PHP {php_version} (cli) (built: Dec 17 2026 10:00:00)\n", ""),
        "php-fpm8.4": Result(0, f"PHP {php_version} (fpm-fcgi) (built: Dec 17 2026 10:00:00)\n", ""),
        "dpkg-query": Result(0, make_dpkg(php_version), ""),
    }
    if with_apache:
        available.append("apache2ctl")
        commands["apache2ctl"] = Result(0, "Loaded Modules:\n php_module (shared)\n", "")
    return FakeHost(available=available, commands=commands, os_release=os_release)


def set_host_php_version(host: FakeHost, php_version: str) -> None:
    host.commands["php"] = Result(0, f"PHP {php_version} (cli) (built: Dec 18 2026 10:00:00)\n", "")
    host.commands["php-fpm8.4"] = Result(0, f"PHP {php_version} (fpm-fcgi) (built: Dec 18 2026 10:00:00)\n", "")
    host.commands["dpkg-query"] = Result(0, make_dpkg(php_version), "")


def osv_vuln(vid: str, cve: str, package: str, vector: str, fixed: str, summary: str, ecosystem: str = "Debian:13") -> Dict[str, Any]:
    return {
        "id": vid,
        "aliases": [cve],
        "summary": summary,
        "details": summary,
        "severity": [{"type": "CVSS_V3", "score": vector}],
        "database_specific": {},
        "affected": [
            {
                "package": {"name": package, "ecosystem": ecosystem},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}],
            }
        ],
    }


class FakeOSV:
    def __init__(self, grouped: Optional[Dict[str, List[str]]] = None, vulns: Optional[Dict[str, Dict[str, Any]]] = None, fail_on_query: bool = False):
        self.grouped = grouped or {}
        self.vulns = vulns or {}
        self.fail_on_query = fail_on_query
        self.queries: List[Dict[str, Any]] = []
        self.detail_calls: List[str] = []

    def query_batch(self, queries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        self.queries.extend(queries)
        if self.fail_on_query:
            raise RuntimeError("network down")
        results = []
        for query in queries:
            ids = self.grouped.get(query["package"]["name"], [])
            results.append({"vulns": [{"id": vid} for vid in ids]} if ids else {})
        return results

    def get_vuln(self, vid: str) -> Optional[Dict[str, Any]]:
        self.detail_calls.append(vid)
        return self.vulns.get(vid)


class FakePatcher:
    def __init__(self, on_success=None):
        self.calls: List[Tuple[Dict[str, Any], bool]] = []
        self.on_success = on_success

    def apply(self, plan: Dict[str, Any], progress=None, dry_run: bool = False) -> Dict[str, Any]:
        self.calls.append((copy.deepcopy(plan), bool(dry_run)))
        if progress:
            progress(0.5, "Fake upgrade running")
        if dry_run:
            return {"ok": True, "dryRun": True, "message": "Dry run: fake commands", "packages": plan["packages"], "manager": plan["manager"], "output": ""}
        if self.on_success:
            self.on_success(plan)
        if progress:
            progress(1.0, "Fake upgrade finished")
        return {"ok": True, "message": "Upgraded " + ", ".join(plan["packages"]), "packages": plan["packages"], "manager": plan["manager"], "output": "fake output"}


def fake_finding(fp: str, source: str, priority: int = 1, package: str = "php") -> Dict[str, Any]:
    severity = {1: "critical", 2: "high", 3: "medium", 4: "low"}.get(priority, "low")
    patch = {"kind": "package", "manager": "apt", "packages": ["php8.4-cli"]} if source == "php" else {"kind": "package", "manager": "apt", "packages": [package]}
    return {
        "fingerprint": fp,
        "source": source,
        "title": f"{fp} title",
        "description": f"{fp} description",
        "priority": priority,
        "severity": severity,
        "cve": fp.split(":")[-1] if fp.startswith("php:") else None,
        "package": package,
        "fixedVersion": "8.4.29",
        "patch": patch,
        "labelKeys": ["security", source] + (["critical"] if priority == 1 else []),
    }


class AdvisoryTests(unittest.TestCase):
    def test_advisory_catalogue_complete(self) -> None:
        self.assertEqual(len(PHP_ADVISORIES), 15)
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for advisory in PHP_ADVISORIES:
            counts[advisory["severity"]] += 1
            self.assertTrue(advisory["id"].startswith("CVE-"))
            self.assertTrue(advisory["summary"])
            self.assertIn(advisory["severity"], SEVERITY_PRIORITY)
        self.assertEqual(counts, {"critical": 5, "high": 3, "medium": 7, "low": 0})
        self.assertIn("CVE-2026-151070", ALL_PHP_CVES)
        self.assertIn("CVE-2026-128988", ALL_PHP_CVES)

    def test_php_version_rules(self) -> None:
        affected = ["8.2.36", "8.3.37", "8.4.28", "8.5.13", "8.6.0", "8.1.31", "7.4.33", "8.4.29RC1"]
        safe = ["8.2.37", "8.3.38", "8.4.29", "8.5.14", "8.6.1", "8.6.2", "8.7.0", "8.4.29-1+deb13u1"]
        for version in affected:
            self.assertTrue(php_is_affected(version), version)
        for version in safe:
            self.assertFalse(php_is_affected(version), version)
        self.assertEqual(php_fixed_version("8.4.28"), "8.4.29")
        self.assertEqual(php_fixed_version("8.3.37"), "8.3.38")
        self.assertIsNone(php_fixed_version("8.1.31"))
        self.assertEqual(parse_php_output("PHP 8.4.28 (cli) (built: Dec 17 2026)\n"), "8.4.28")
        self.assertEqual(parse_php_output("PHP 8.3.38-1+deb12u1 (fpm-fcgi)"), "8.3.38-1+deb12u1")
        self.assertIsNone(parse_php_output("not php"))
        self.assertLess(parse_version("8.4.29RC1"), parse_version("8.4.29"))
        self.assertIsNone(parse_version("unknown"))

    def test_cvss3_scores(self) -> None:
        self.assertEqual(cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"), 7.5)
        self.assertEqual(cvss3_base_score("not-a-vector"), None)
        self.assertEqual(cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0)

    def test_ecosystem_mapping(self) -> None:
        self.assertEqual(_osv_ecosystem({"ID": "debian", "VERSION_ID": "12"}), ("Debian:12", "apt"))
        self.assertEqual(_osv_ecosystem({"ID": "ubuntu", "VERSION_ID": "22.04"}), ("Ubuntu:22.04:LTS", "apt"))
        self.assertEqual(_osv_ecosystem({"ID": "ubuntu", "VERSION_ID": "24.10"}), ("Ubuntu:24.10", "apt"))
        self.assertEqual(_osv_ecosystem({"ID": "alpine", "VERSION_ID": "3.20"}), ("Alpine:v3.20", "apk"))
        self.assertIsNone(_osv_ecosystem({"ID": "rocky", "VERSION_ID": "9.4"}))


class ScannerTests(unittest.TestCase):
    def test_scan_php_debian_with_cli_fpm_and_mod_php(self) -> None:
        host = make_php_host("8.4.28")
        events: List[str] = []
        result = scan_host(host, config=Config(osv_enabled=False), progress=lambda f, m: events.append(m), installed=None)
        self.assertTrue(result["sources"]["php"]["ok"])
        self.assertFalse(result["sources"]["osv"]["ok"])
        php_findings = [f for f in result["findings"] if f["source"] == "php"]
        self.assertEqual(len(php_findings), 15)
        self.assertEqual(sorted(f["priority"] for f in php_findings), sorted([1] * 5 + [2] * 3 + [3] * 7))
        top = next(f for f in php_findings if f["cve"] == "CVE-2026-151070")
        self.assertIn("PHP 8.4.28", top["title"])
        self.assertEqual(top["severity"], "critical")
        self.assertEqual(top["patch"]["kind"], "package")
        self.assertEqual(top["patch"]["manager"], "apt")
        self.assertIn("php8.4-cli", top["patch"]["packages"])
        self.assertIn("libapache2-mod-php8.4", top["patch"]["packages"])
        self.assertEqual(len(top["affected"]), 3)
        self.assertIn("mod_php", [a["kind"] for a in top["affected"]])
        self.assertIn("fpm", [a["kind"] for a in top["affected"]])
        self.assertIn("Precondition:", top["description"])
        self.assertTrue(any("Checking Apache mod_php" in e for e in events))
        self.assertIn("15 advisories apply", result["sources"]["php"]["note"])

    def test_scan_php_changelog_marks_distro_backports(self) -> None:
        host = make_php_host("8.4.28")
        host.files["/usr/share/doc/php8.4-common/changelog.Debian.gz"] = "\n".join(f"  * Fixed {cve} in php8.4" for cve in ALL_PHP_CVES)
        result = scan_host(host, config=Config(osv_enabled=False))
        php_findings = [f for f in result["findings"] if f["source"] == "php"]
        self.assertEqual(php_findings, [])
        self.assertIn("Skipped 15 CVE(s)", result["sources"]["php"]["note"])

    def test_scan_php_fixed_version_not_affected(self) -> None:
        host = make_php_host("8.4.29")
        result = scan_host(host, config=Config(osv_enabled=False))
        self.assertEqual(result["findings"], [])
        self.assertTrue(result["sources"]["php"]["ok"])
        self.assertIn("not affected", result["sources"]["php"]["note"])

    def test_scan_no_php_and_manual_install(self) -> None:
        host = FakeHost(available=["dpkg-query"], commands={"dpkg-query": Result(0, "openssl\t3.0.15\topenssl\t3.0.15\n", "")})
        result = scan_host(host, config=Config(osv_enabled=False))
        self.assertEqual(result["findings"], [])
        self.assertIn("No PHP runtime found", result["sources"]["php"]["note"])

        # A PHP binary with no package manager is found, but needs manual patching.
        host2 = FakeHost(available=["php"], commands={"php": Result(0, "PHP 8.4.28 (cli)\n", "")})
        result2 = scan_host(host2, config=Config(osv_enabled=False))
        php_findings = result2["findings"]
        self.assertEqual(len(php_findings), 15)
        self.assertEqual(php_findings[0]["patch"]["kind"], "manual")
        self.assertIn("not found in the supported package manager", php_findings[0]["patch"]["reason"])

    def test_docker_php_container_is_manual_target(self) -> None:
        host = make_php_host("8.4.29", with_apache=False)
        set_host_php_version(host, "8.4.29")
        # Make host binaries safe, add one old container.
        host.available.add("docker")
        host.docker_ps = "webapp\tphp:8.4-fpm\nworker\tmyapp:latest\n"
        host.docker_exec = {"webapp": "8.4.28", "worker": "not-php"}
        result = scan_host(host, config=Config(osv_enabled=False))
        php_findings = [f for f in result["findings"] if f["source"] == "php"]
        self.assertEqual(len(php_findings), 15)
        top = php_findings[0]
        self.assertEqual(top["affected"][0]["kind"], "docker")
        self.assertIn("container webapp", top["affected"][0]["name"])
        self.assertIn("Manual follow-up needed for containers", top["description"])
        self.assertTrue(top.get("manualTargets"))
        # The managed apt packages are still a valid automatic patch plan.
        self.assertEqual(top["patch"]["kind"], "package")

    def test_osv_package_scan_aggregates_and_uses_real_severity(self) -> None:
        host = make_php_host("8.4.29")
        installed = [
            {"binary": "openssl", "version": "3.0.15-1~deb13u1", "source": "openssl", "source_version": "3.0.15-1~deb13u1", "pm": "apt"},
            {"binary": "libssl3", "version": "3.0.15-1~deb13u1", "source": "openssl", "source_version": "3.0.15-1~deb13u1", "pm": "apt"},
            {"binary": "zlib1g", "version": "1:1.2.13.dfsg-1", "source": "zlib", "source_version": "1:1.2.13.dfsg-1", "pm": "apt"},
        ]
        vulns = {
            "DEBIAN-CVE-2026-100001": osv_vuln("DEBIAN-CVE-2026-100001", "CVE-2026-100001", "openssl", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "3.0.15-1~deb13u2", "Critical OpenSSL bug"),
            "DEBIAN-CVE-2026-100002": osv_vuln("DEBIAN-CVE-2026-100002", "CVE-2026-100002", "openssl", "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", "3.0.15-1~deb13u3", "Low OpenSSL bug"),
        }
        osv = FakeOSV({"openssl": ["DEBIAN-CVE-2026-100002", "DEBIAN-CVE-2026-100001"]}, vulns)
        findings, ok, note = scan_packages_osv(
            host,
            "apt",
            installed,
            osv,
            "Debian:13",
            progress=lambda f, m: None,
            cache=None,
        )
        self.assertTrue(ok)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["fingerprint"], "osv:Debian:13:openssl")
        self.assertEqual(finding["priority"], 1)
        self.assertEqual(finding["severity"], "critical")
        self.assertIsNone(finding["cve"])
        self.assertIn("2 known vulnerabilities", finding["title"])
        self.assertEqual(finding["patch"]["packages"], ["libssl3", "openssl"])
        self.assertIn("3.0.15-1~deb13u2", finding["fixedVersion"])
        self.assertIn("CVE-2026-100001", finding["description"])
        self.assertIn("CVE-2026-100002", finding["description"])
        # Only source packages are queried: openssl once, zlib once, not libssl3 separately.
        self.assertEqual(sorted(q["package"]["name"] for q in osv.queries), ["openssl", "zlib"])
        self.assertEqual(len(osv.detail_calls), 2)

    def test_osv_failure_is_reported_as_incomplete(self) -> None:
        installed = [{"binary": "openssl", "version": "3.0.15", "source": "openssl", "source_version": "3.0.15", "pm": "apt"}]
        osv = FakeOSV(fail_on_query=True)
        findings, ok, note = scan_packages_osv(FakeHost(), "apt", installed, osv, "Debian:13")
        self.assertEqual(findings, [])
        self.assertFalse(ok)
        self.assertIn("OSV query failed", note)

    def test_unsupported_os_skips_osv(self) -> None:
        result = scan_host(FakeHost(available=[], os_release={"ID": "rocky", "VERSION_ID": "9.4"}), config=Config(osv_enabled=True), osv=FakeOSV())
        self.assertFalse(result["sources"]["osv"]["ok"])
        self.assertIn("not supported", result["sources"]["osv"]["note"])


class ReconcileTests(unittest.TestCase):
    def test_new_reopen_ignore_and_resolve(self) -> None:
        state = initial_state("r510")
        finding = fake_finding("php:CVE-2026-151070", "php", 1)
        state, stats = reconcile(state, [finding], ["php"], now_ms=1000)
        self.assertEqual(stats["new"], 1)
        self.assertEqual(len(state["issues"]), 1)
        issue = state["issues"][0]
        self.assertEqual(issue["number"], 1)
        self.assertEqual(issue["status"], "todo")
        self.assertEqual(issue["priority"], 1)
        self.assertEqual(state["nextNumber"], 2)
        self.assertIn("l-php", issue["labelIds"])
        self.assertIn("l-critical", issue["labelIds"])
        self.assertTrue(any(n["issueNumber"] == 1 for n in state["notices"]))

        # User resolves manually, but the next scan still sees it: reopen.
        state["issues"][0]["status"] = "done"
        state["issues"][0]["completedAt"] = 2000
        state, stats = reconcile(state, [finding], ["php"], now_ms=3000)
        self.assertEqual(stats["reopened"], 1)
        self.assertEqual(state["issues"][0]["status"], "todo")
        self.assertIsNone(state["issues"][0]["completedAt"])
        self.assertIn("Reopened", state["issues"][0]["comments"][-1]["body"])

        # Canceled means ignored: the scanner must not reopen it.
        state["issues"][0]["status"] = "canceled"
        state, stats = reconcile(state, [finding], ["php"], now_ms=4000)
        self.assertEqual(state["issues"][0]["status"], "canceled")
        self.assertEqual(stats["reopened"], 0)

        # A canceled issue is still marked done when it disappears? No: ignored stays ignored.
        state, stats = reconcile(state, [], ["php"], now_ms=5000)
        self.assertEqual(state["issues"][0]["status"], "canceled")

    def test_incomplete_scan_does_not_resolve_missing_sources(self) -> None:
        state = initial_state("r510")
        php = fake_finding("php:CVE-2026-151070", "php", 1)
        pkg = fake_finding("osv:Debian:13:openssl", "osv", 2, package="openssl")
        state, stats = reconcile(state, [php, pkg], ["php", "osv"], now_ms=1000)
        self.assertEqual(stats["new"], 2)
        # OSV failed on the next scan: its issue must remain open.
        state, stats = reconcile(state, [php], ["php"], now_ms=2000)
        self.assertEqual(stats["resolved"], 0)
        statuses = {i["fingerprint"]: i["status"] for i in state["issues"]}
        self.assertEqual(statuses["osv:Debian:13:openssl"], "todo")
        # Both sources completed and found nothing: both resolve.
        state, stats = reconcile(state, [], ["php", "osv"], now_ms=3000)
        self.assertEqual(stats["resolved"], 2)
        self.assertEqual(open_counts(state)["open"], 0)
        self.assertEqual(open_counts(state)["resolved"], 2)
        self.assertIn("Resolved automatically", state["issues"][0]["comments"][-1]["body"])
        # Still absent: no duplicate resolve.
        state, stats = reconcile(state, [], ["php", "osv"], now_ms=4000)
        self.assertEqual(stats["resolved"], 0)

    def test_priority_override_survives_when_scanner_priority_changes(self) -> None:
        state = initial_state("r510")
        state, _ = reconcile(state, [fake_finding("php:CVE-1", "php", 1)], ["php"], now_ms=1000)
        state["issues"][0]["priority"] = 5  # user override
        state, _ = reconcile(state, [fake_finding("php:CVE-1", "php", 2)], ["php"], now_ms=2000)
        self.assertEqual(state["issues"][0]["priority"], 5)
        self.assertEqual(state["issues"][0]["scannerPriority"], 2)
        # Without an override, the scanner updates priority.
        state["issues"][0]["priority"] = 2
        state, _ = reconcile(state, [fake_finding("php:CVE-1", "php", 3)], ["php"], now_ms=3000)
        self.assertEqual(state["issues"][0]["priority"], 3)
        self.assertEqual(state["issues"][0]["scannerPriority"], 3)


class MergeTests(unittest.TestCase):
    def _existing(self) -> Dict[str, Any]:
        state = initial_state("r510")
        php = fake_finding("php:CVE-2026-151070", "php", 1)
        pkg = fake_finding("osv:Debian:13:openssl", "osv", 2, package="openssl")
        state, _ = reconcile(state, [php, pkg], ["php", "osv"], now_ms=1000)
        return state

    def test_browser_edits_scanner_issue_but_cannot_forge_or_replace_alert_fields(self) -> None:
        existing = self._existing()
        incoming = copy.deepcopy(existing)
        # The browser edits the PHP issue and tries to overwrite server fields.
        issue = next(i for i in incoming["issues"] if i["number"] == 1)
        issue.update(
            {
                "status": "in_progress",
                "priority": 4,
                "title": "hacked title",
                "description": "hacked description",
                "patch": {"kind": "manual", "reason": "hacked"},
                "fingerprint": "forged",
                "source": "manual",
                "assigneeId": "m1",
                "due": "2026-12-31",
                "comments": [{"id": "c1", "authorId": "m1", "body": "Looking at this now.", "createdAt": 1500}],
            }
        )
        # A forged scanner issue must not become a real one.
        incoming["issues"].append({"number": 99, "title": "forged scanner", "status": "todo", "priority": 1, "source": "osv", "fingerprint": "osv:fake"})
        # Add a manual issue and remove all cycles/labels except one to test defaults.
        incoming["issues"].append(
            {
                "number": 50,
                "title": "Check backup job",
                "description": "Not security related",
                "status": "todo",
                "priority": 3,
                "assigneeId": "m1",
                "labelIds": [],
                "cycleId": None,
                "due": None,
                "createdAt": 2000,
                "updatedAt": 2000,
                "completedAt": None,
                "comments": [],
            }
        )
        incoming["nextNumber"] = 100
        incoming["labels"] = [{"id": "l-custom", "name": "Ops", "color": "#22c55e"}]
        incoming["workspace"] = "R510 Basement Lab"

        merged = merge_ui_state(existing, incoming, now_ms=5000)
        php = next(i for i in merged["issues"] if i.get("fingerprint") == "php:CVE-2026-151070")
        self.assertEqual(php["source"], "php")
        self.assertEqual(php["title"], "php:CVE-2026-151070 title")
        self.assertNotIn("hacked", php["description"])
        self.assertEqual(php["patch"]["kind"], "package")
        self.assertEqual(php["status"], "in_progress")
        self.assertEqual(php["priority"], 4)
        self.assertEqual(php["assigneeId"], "m1")
        self.assertEqual(php["due"], "2026-12-31")
        self.assertEqual(php["comments"][0]["body"], "Looking at this now.")

        osv_issue = next(i for i in merged["issues"] if i.get("fingerprint") == "osv:Debian:13:openssl")
        self.assertEqual(osv_issue["source"], "osv")
        self.assertEqual(osv_issue["status"], "todo")

        self.assertFalse(any(i.get("fingerprint") == "osv:fake" for i in merged["issues"]))
        manual = next(i for i in merged["issues"] if i["number"] == 50)
        self.assertEqual(manual["title"], "Check backup job")
        self.assertEqual(manual["source"], "manual")
        self.assertEqual(manual["labelIds"], [])
        self.assertEqual(merged["workspace"], "R510 Basement Lab")
        # Required server labels are restored even when the browser drops them.
        label_ids = {l["id"] for l in merged["labels"]}
        self.assertTrue({"l-security", "l-php", "l-package", "l-critical", "l-custom"} <= label_ids)
        self.assertEqual(merged["nextNumber"], 100)
        self.assertTrue(any(m["id"] == "scanner" for m in merged["members"]))

    def test_deleting_scanner_issue_marks_it_ignored_and_manual_removal_works(self) -> None:
        existing = self._existing()
        incoming = copy.deepcopy(existing)
        # Remove the OSV scanner issue and add a manual one.
        incoming["issues"] = [i for i in incoming["issues"] if i["number"] != 2]
        incoming["issues"].append(
            {
                "number": 7,
                "title": "Manual task",
                "description": "",
                "status": "todo",
                "priority": 0,
                "assigneeId": None,
                "labelIds": [],
                "cycleId": None,
                "due": None,
                "createdAt": 100,
                "updatedAt": 100,
                "completedAt": None,
                "comments": [],
            }
        )
        merged = merge_ui_state(existing, incoming, now_ms=5000)
        osv_issue = next(i for i in merged["issues"] if i["number"] == 2)
        self.assertEqual(osv_issue["status"], "canceled")
        self.assertIsNotNone(osv_issue["completedAt"])
        # Next PUT includes the canceled issue again (the server returned it), so no repeated work.
        again = merge_ui_state(merged, merged, now_ms=6000)
        self.assertEqual(next(i for i in again["issues"] if i["number"] == 2)["status"], "canceled")
        # A manual issue can be deleted by omitting it from the next PUT.
        incoming2 = copy.deepcopy(merged)
        incoming2["issues"] = [i for i in incoming2["issues"] if i["number"] != 7]
        merged2 = merge_ui_state(merged, incoming2, now_ms=7000)
        self.assertFalse(any(i["number"] == 7 for i in merged2["issues"]))

    def test_merge_rejects_malformed_bodies(self) -> None:
        existing = self._existing()
        for bad in (None, [], {}, {"version": 2, "issues": []}, {"version": 1, "issues": "no"}):
            with self.assertRaises(ValueError):
                merge_ui_state(existing, bad)

    def test_manual_number_collision_gets_new_number(self) -> None:
        existing = self._existing()
        incoming = copy.deepcopy(existing)
        # A manual issue (no scanner fields) that reuses an existing scanner number.
        incoming["issues"].append({"number": 1, "title": "Collision", "status": "todo", "priority": 0})
        merged = merge_ui_state(existing, incoming, now_ms=5000)
        scanner_one = [i for i in merged["issues"] if i["number"] == 1]
        self.assertEqual(len(scanner_one), 1)
        self.assertEqual(scanner_one[0]["fingerprint"], "php:CVE-2026-151070")
        collision = next(i for i in merged["issues"] if i.get("title") == "Collision")
        self.assertNotEqual(collision["number"], 1)


class PatcherTests(unittest.TestCase):
    class Runner:
        def __init__(self, rc: int = 0, sudo_rc: int = 0):
            self.calls: List[List[str]] = []
            self.rc = rc
            self.sudo_rc = sudo_rc

        def run(self, argv, env=None, timeout=900, on_line=None):
            self.calls.append(list(argv))
            if argv[:2] == ["sudo", "-n"] and argv[2:] == ["true"]:
                return self.sudo_rc, "sudo ok" if self.sudo_rc == 0 else "sudo needs a password"
            if on_line:
                on_line("Reading package lists...")
                on_line("Setting up php8.4-cli (8.4.29-1+deb13u1) ...")
            return self.rc, "fake output"

    def test_apt_patch_commands_and_dry_run(self) -> None:
        runner = self.Runner()
        patcher = Patcher(manager="apt", runner=runner, euid=0)
        plan = {"kind": "package", "manager": "apt", "packages": ["php8.4-cli", "libapache2-mod-php8.4", "php8.4-cli"]}
        dry = patcher.apply(plan, dry_run=True)
        self.assertTrue(dry["ok"])
        self.assertTrue(dry["dryRun"])
        self.assertEqual(runner.calls, [])
        self.assertIn("apt-get update -qq", dry["commands"][0])
        self.assertIn("--only-upgrade", dry["commands"][1])

        progress: List[str] = []
        out = patcher.apply(plan, progress=lambda f, m: progress.append(m))
        self.assertTrue(out["ok"])
        self.assertEqual(len(runner.calls), 2)
        self.assertEqual(runner.calls[0], ["apt-get", "update", "-qq"])
        upgrade = runner.calls[1]
        self.assertEqual(upgrade[:3], ["apt-get", "install", "-y"])
        self.assertIn("--only-upgrade", upgrade)
        self.assertIn("Dpkg::Options::=--force-confdef", upgrade)
        self.assertIn("Dpkg::Options::=--force-confold", upgrade)
        self.assertEqual(upgrade[-2:], ["php8.4-cli", "libapache2-mod-php8.4"])
        self.assertEqual(out["packages"], ["php8.4-cli", "libapache2-mod-php8.4"])
        self.assertTrue(any("Upgrading 2 package(s)" in m for m in progress))

    def test_patch_rejects_unsafe_package_names_and_wrong_manager(self) -> None:
        runner = self.Runner()
        patcher = Patcher(manager="apt", runner=runner, euid=0)
        for bad in ("php8.4-cli; rm -rf /", "-y", "foo bar", "", None, "pkg\n", "$(id)"):
            outcome = patcher.apply({"kind": "package", "manager": "apt", "packages": [bad]})
            self.assertFalse(outcome["ok"], repr(bad))
        self.assertEqual(runner.calls, [])
        empty = patcher.apply({"kind": "package", "manager": "apt", "packages": []})
        self.assertFalse(empty["ok"])
        mismatch = patcher.apply({"kind": "package", "manager": "dnf", "packages": ["openssl"]})
        self.assertFalse(mismatch["ok"])
        self.assertIn("uses apt", mismatch["message"])
        manual = patcher.apply({"kind": "manual", "reason": "Rebuild the container."})
        self.assertFalse(manual["ok"])
        self.assertTrue(manual["manual"])
        self.assertEqual(manual["message"], "Rebuild the container.")
        self.assertEqual(runner.calls, [])

    def test_sudo_and_failure_handling(self) -> None:
        denied_runner = self.Runner(sudo_rc=1)
        denied = Patcher(manager="apt", runner=denied_runner, euid=1000).apply({"kind": "package", "manager": "apt", "packages": ["openssl"]})
        self.assertFalse(denied["ok"])
        self.assertIn("needs root", denied["message"])
        self.assertEqual(denied_runner.calls, [["sudo", "-n", "true"]])

        ok_runner = self.Runner(sudo_rc=0)
        ok = Patcher(manager="apt", runner=ok_runner, euid=1000).apply({"kind": "package", "manager": "apt", "packages": ["openssl"]})
        self.assertTrue(ok["ok"])
        self.assertEqual(ok_runner.calls[0], ["sudo", "-n", "true"])
        self.assertEqual(ok_runner.calls[1][:4], ["sudo", "-n", "apt-get", "update"])

        fail_runner = self.Runner(rc=100)
        fail = Patcher(manager="apt", runner=fail_runner, euid=0).apply({"kind": "package", "manager": "apt", "packages": ["openssl"]})
        self.assertFalse(fail["ok"])
        self.assertIn("exit code 100", fail["message"])

    def test_dnf_and_apk_commands(self) -> None:
        runner = self.Runner()
        dnf = Patcher(manager="dnf", runner=runner, euid=0).apply({"kind": "package", "manager": "dnf", "packages": ["php-cli"]})
        self.assertTrue(dnf["ok"])
        self.assertEqual(runner.calls[1], ["dnf", "-y", "upgrade", "php-cli"])
        runner2 = self.Runner()
        apk = Patcher(manager="apk", runner=runner2, euid=0).apply({"kind": "package", "manager": "apk", "packages": ["php84"]})
        self.assertTrue(apk["ok"])
        self.assertEqual(runner2.calls[0], ["apk", "update"])
        self.assertEqual(runner2.calls[1], ["apk", "upgrade", "php84"])


class ServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _config(self, **overrides: Any) -> Config:
        values = dict(data_dir=self.tmp.name, osv_enabled=True, background=False, auto_loop=False, scan_on_start=False, auto_patch="critical", osv_url="https://api.osv.dev")
        values.update(overrides)
        return Config(**values)

    def _fake_osv(self) -> FakeOSV:
        vulns = {
            "DEBIAN-CVE-2026-100001": osv_vuln("DEBIAN-CVE-2026-100001", "CVE-2026-100001", "openssl", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "3.0.15-1~deb13u2", "Critical OpenSSL bug"),
            "DEBIAN-CVE-2026-100002": osv_vuln("DEBIAN-CVE-2026-100002", "CVE-2026-100002", "openssl", "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", "3.0.15-1~deb13u3", "Low OpenSSL bug"),
        }
        return FakeOSV({"openssl": ["DEBIAN-CVE-2026-100001", "DEBIAN-CVE-2026-100002"]}, vulns)

    def test_scan_auto_patches_critical_and_verifies(self) -> None:
        host = make_php_host("8.4.28")
        patcher = FakePatcher(on_success=lambda plan: set_host_php_version(host, "8.4.29"))
        service = Service(self._config(auto_patch="critical"), host=host, osv=self._fake_osv(), patcher=patcher)
        service.start_scan("test")
        activity = service.activity_snapshot()
        state = service.get_state()
        self.assertTrue(activity["success"])
        self.assertFalse(activity["running"])
        self.assertEqual(activity["percent"], 100.0)
        self.assertEqual(len(patcher.calls), 1)
        plan, dry_run = patcher.calls[0]
        self.assertFalse(dry_run)
        self.assertEqual(plan["manager"], "apt")
        self.assertIn("php8.4-cli", plan["packages"])
        self.assertIn("openssl", plan["packages"])
        # Auto mode selected the 5 critical PHP issues and the critical OSV package group.
        # The fake upgrade fixes PHP (15 issues) but the fake OSV still reports openssl as vulnerable.
        self.assertEqual(len(state["issues"]), 16)
        self.assertEqual(open_counts(state)["open"], 1)
        self.assertEqual(open_counts(state)["resolved"], 15)
        audit_comments = [c["body"] for i in state["issues"] for c in i["comments"] if "Patch command succeeded" in c["body"]]
        self.assertEqual(len(audit_comments), 6)  # one per selected critical issue, not per resolved issue
        self.assertTrue(any("Auto-patch (critical) selected 6 issue(s)" in e["text"] for e in activity["logs"]))
        self.assertTrue(any("Rescan still detects 1 patched issue(s)" in e["text"] for e in activity["logs"]))
        runs = service.get_runs(10)
        self.assertEqual(runs[0]["status"], "ok")
        self.assertIn("auto-patch", runs[0]["summary"])
        self.assertEqual(service.auto_mode(), "critical")

    def test_manual_dry_run_then_patch_and_manual_issue_rejected(self) -> None:
        host = make_php_host("8.4.28")
        patcher = FakePatcher(on_success=lambda plan: set_host_php_version(host, "8.4.29"))
        service = Service(self._config(auto_patch="off"), host=host, osv=self._fake_osv(), patcher=patcher)
        service.start_scan("test")
        state = service.get_state()
        self.assertEqual(open_counts(state)["open"], 16)  # 15 PHP + 1 OSV openssl package group
        # Recompute: find the critical PHP issue number.
        critical = next(i for i in state["issues"] if i.get("source") == "php" and i.get("priority") == 1)
        num = critical["number"]

        service.start_patch([num], dry_run=True)
        self.assertTrue(service.activity_snapshot()["success"])
        self.assertTrue(patcher.calls[-1][1])
        still = next(i for i in service.get_state()["issues"] if i.get("fingerprint") == critical["fingerprint"])
        self.assertEqual(still["status"], "todo")
        self.assertEqual(service.get_runs(1)[0]["kind"], "patch")

        service.start_patch([num])
        activity = service.activity_snapshot()
        self.assertTrue(activity["success"], activity.get("message"))
        state = service.get_state()
        self.assertEqual(open_counts(state)["open"], 1)  # only the OSV openssl group remains
        self.assertEqual(open_counts(state)["resolved"], 15)
        self.assertFalse(patcher.calls[-1][1])
        done_php = next(i for i in state["issues"] if i.get("fingerprint") == critical["fingerprint"])
        self.assertEqual(done_php["status"], "done")
        self.assertTrue(any("Patch command succeeded" in c["body"] for c in done_php["comments"]))

        # Add a manual issue without an automatic patch plan, then try to patch it.
        snapshot = copy.deepcopy(state)
        snapshot["issues"].append(
            {
                "number": 500,
                "title": "Rotate an API key by hand",
                "description": "",
                "status": "todo",
                "priority": 2,
                "assigneeId": None,
                "labelIds": [],
                "cycleId": None,
                "due": None,
                "createdAt": 100,
                "updatedAt": 100,
                "completedAt": None,
                "comments": [],
            }
        )
        service.merge_state(snapshot)
        with self.assertRaises(ServiceError) as ctx:
            service.start_patch([500])
        self.assertIn("Manual action needed", str(ctx.exception))
        with self.assertRaises(ServiceError):
            service.start_patch([99999])
        with self.assertRaises(ServiceError):
            service.start_patch(["not-a-number"])

    def test_busy_lock(self) -> None:
        service = Service(self._config(auto_patch="off"), host=make_php_host("8.4.29"), osv=self._fake_osv(), patcher=FakePatcher())
        self.assertTrue(service._op_lock.acquire(blocking=False))
        try:
            with self.assertRaises(BusyError):
                service.start_scan("test")
            with self.assertRaises(BusyError):
                service.start_patch([1])
        finally:
            service._op_lock.release()

    def test_settings_validation_and_persistence(self) -> None:
        service = Service(self._config(), host=make_php_host("8.4.29"), osv=self._fake_osv(), patcher=FakePatcher())
        self.assertEqual(service.get_settings()["autoMode"], "critical")
        self.assertEqual(service.update_settings({"autoMode": "all", "interval": 600})["autoMode"], "all")
        self.assertEqual(service.interval(), 600)
        with self.assertRaises(ServiceError):
            service.update_settings({"autoMode": "sometimes"})
        with self.assertRaises(ServiceError):
            service.update_settings({"interval": 1})
        # Persisted in SQLite, so a new service instance sees the change.
        service2 = Service(self._config(), host=make_php_host("8.4.29"), osv=self._fake_osv(), patcher=FakePatcher())
        self.assertEqual(service2.auto_mode(), "all")
        self.assertEqual(service2.interval(), 600)

    def test_osv_outage_keeps_previous_osv_findings(self) -> None:
        host = make_php_host("8.4.29")
        failing = FakeOSV(fail_on_query=True)
        service = Service(self._config(auto_patch="off"), host=host, osv=self._fake_osv(), patcher=FakePatcher())
        service.start_scan("first")
        before = open_counts(service.get_state())
        self.assertEqual(before["open"], 1)  # openssl package group from OSV
        # Swap in a failing OSV client and scan again; the existing package issue must survive.
        service.osv = failing
        service.start_scan("second")
        state = service.get_state()
        osv_issue = next(i for i in state["issues"] if i.get("source") == "osv")
        self.assertEqual(osv_issue["status"], "todo")
        self.assertIn("OSV query failed", " ".join(service.activity_snapshot()["logs"][i]["text"] for i in range(len(service.activity_snapshot()["logs"]))))


class ApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.static = os.path.join(self.tmp.name, "static")
        os.makedirs(os.path.join(self.static, "assets"))
        with open(os.path.join(self.static, "index.html"), "w", encoding="utf-8") as fh:
            fh.write("<!doctype html><title>Vulnwatch test UI</title><div id=root></div>")
        with open(os.path.join(self.static, "assets", "app.js"), "w", encoding="utf-8") as fh:
            fh.write("console.log('test asset');")
        self.servers: List[Any] = []
        self.threads: List[threading.Thread] = []

    def tearDown(self) -> None:
        for server in self.servers:
            server.shutdown()
            server.server_close()
            server.service.store.close()
        for thread in self.threads:
            thread.join(timeout=3)

    def _start(self, host: FakeHost, patcher: FakePatcher, token: str = "", auto_patch: str = "off") -> Tuple[Any, Client]:
        from vulnwatch.api import create_server

        config = Config(
            host="127.0.0.1",
            port=0,
            data_dir=os.path.join(self.tmp.name, f"data-{len(self.servers)}"),
            static_dir=self.static,
            token=token,
            background=True,
            auto_loop=False,
            scan_on_start=False,
            auto_patch=auto_patch,
            osv_enabled=True,
        )
        vulns = {
            "DEBIAN-CVE-2026-100001": osv_vuln("DEBIAN-CVE-2026-100001", "CVE-2026-100001", "openssl", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "3.0.15-1~deb13u2", "Critical OpenSSL bug"),
        }
        osv = FakeOSV({"openssl": ["DEBIAN-CVE-2026-100001"]}, vulns)
        service = Service(config, host=host, osv=osv, patcher=patcher)
        server = create_server(config, service)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.servers.append(server)
        self.threads.append(thread)
        client = Client(base_url=f"http://127.0.0.1:{server.server_address[1]}", token=token, timeout=5)
        return server, client

    @staticmethod
    def _wait_idle(client: Client, timeout: float = 10.0) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            activity = client.activity()
            if not activity.get("running"):
                return activity
            time.sleep(0.04)
        raise AssertionError("Operation did not finish in time")

    def test_full_api_scan_patch_state_and_static(self) -> None:
        host = make_php_host("8.4.28")
        patcher = FakePatcher(on_success=lambda plan: set_host_php_version(host, "8.4.29"))
        server, client = self._start(host, patcher, auto_patch="off")
        base = client.base_url

        health = client.health()
        self.assertTrue(health["ok"])
        self.assertEqual(health["name"], "vulnwatch")
        watch = client.watch()
        self.assertEqual(watch["kev"], [])
        self.assertEqual(watch["nvd"], [])
        self.assertEqual(watch["news"], [])
        security_before = client.security()
        self.assertIsNone(security_before["updatedAt"])
        self.assertEqual(security_before["checks"], [])
        state = client.state()
        self.assertEqual(state["issues"], [])
        self.assertEqual(state["workspace"], "r510-test Security")

        # Scan and wait for the background operation.
        start = client.start_scan()
        self.assertTrue(start["started"])
        activity = self._wait_idle(client)
        self.assertTrue(activity["success"], activity.get("message"))
        self.assertEqual(activity["percent"], 100.0)
        self.assertEqual(activity["counts"]["open"], 16)  # 15 PHP + 1 OSV package group
        self.assertEqual(activity["counts"]["critical"], 6)  # 5 critical PHP CVEs + the critical openssl OSV group
        self.assertTrue(activity["logs"])
        state = client.state()
        self.assertEqual(len(state["issues"]), 16)
        security = client.security()
        self.assertIsNotNone(security["updatedAt"])
        self.assertTrue(security["checks"])
        self.assertIn(security["grade"], "ABCDF")
        self.assertGreaterEqual(security["score"], 0)
        self.assertEqual(sum(security["summary"].values()), len(security["checks"]))
        php_issue = next(i for i in state["issues"] if i.get("source") == "php" and i.get("priority") == 1)
        osv_issue = next(i for i in state["issues"] if i.get("source") == "osv")

        # Dry run does not change state or the host.
        client.start_patch([php_issue["number"]], dry_run=True)
        dry_activity = self._wait_idle(client)
        self.assertTrue(dry_activity["success"])
        self.assertTrue(patcher.calls[-1][1])
        self.assertEqual(open_counts(client.state())["open"], 16)

        # Real patch updates the fake host, then the automatic rescan resolves the PHP findings.
        client.start_patch([php_issue["number"]])
        patch_activity = self._wait_idle(client)
        self.assertTrue(patch_activity["success"], patch_activity.get("message"))
        state_after = client.state()
        self.assertEqual(open_counts(state_after)["open"], 1)  # openssl group still open (OSV not refreshed by the fake upgrade)
        done_php = next(i for i in state_after["issues"] if i["number"] == php_issue["number"])
        self.assertEqual(done_php["status"], "done")
        self.assertTrue(any("Patch command succeeded" in c["body"] for c in done_php["comments"]))
        self.assertEqual(osv_issue["fingerprint"], "osv:Debian:13:openssl")
        self.assertEqual(len(patcher.calls), 2)
        self.assertFalse(patcher.calls[-1][1])

        # Patching a manual issue without a patch plan returns a clear 400.
        incoming = copy.deepcopy(state_after)
        incoming["issues"].append(
            {
                "number": 900,
                "title": "Manual only",
                "description": "No package plan",
                "status": "todo",
                "priority": 2,
                "assigneeId": "m1",
                "labelIds": [],
                "cycleId": None,
                "due": None,
                "createdAt": 100,
                "updatedAt": 100,
                "completedAt": None,
                "comments": [],
            }
        )
        merged = client.put_state(incoming)
        manual = next(i for i in merged["issues"] if i["number"] == 900)
        with self.assertRaises(ApiError) as ctx:
            client.start_patch([900])
        self.assertEqual(ctx.exception.status, 400)
        self.assertIn("Manual action needed", str(ctx.exception))
        # User edits are visible in the next GET.
        manual["status"] = "in_progress"
        merged = client.put_state(merged)
        self.assertEqual(next(i for i in client.state()["issues"] if i["number"] == 900)["status"], "in_progress")

        # A busy operation returns 409 rather than starting a second one.
        service = server.service
        self.assertTrue(service._op_lock.acquire(blocking=False))
        try:
            with self.assertRaises(ApiError) as busy:
                client.start_scan()
            self.assertEqual(busy.exception.status, 409)
        finally:
            service._op_lock.release()

        # Static UI, SPA fallback and JSON 404.
        import urllib.error
        import urllib.request

        with urllib.request.urlopen(base + "/app", timeout=5) as response:
            self.assertIn("Vulnwatch test UI", response.read().decode())
            self.assertIn("no-store", response.headers.get("Cache-Control", ""))
        with urllib.request.urlopen(base + "/assets/app.js", timeout=5) as response:
            self.assertIn("test asset", response.read().decode())
            self.assertIn("immutable", response.headers.get("Cache-Control", ""))
        with self.assertRaises(urllib.error.HTTPError) as missing:
            urllib.request.urlopen(base + "/api/nope", timeout=5)
        self.assertEqual(missing.exception.code, 404)
        self.assertIn("error", json.loads(missing.exception.read().decode()))
        # Malformed state and oversized bodies are rejected with JSON.
        request = urllib.request.Request(base + "/api/state", data=b'{"version":1,"issues":"bad"}', headers={"Content-Type": "application/json"}, method="PUT")
        with self.assertRaises(urllib.error.HTTPError) as bad_state:
            urllib.request.urlopen(request, timeout=5)
        self.assertEqual(bad_state.exception.code, 400)
        request = urllib.request.Request(base + "/api/patch", data=b"x" * (2 * 1024 * 1024 + 5), headers={"Content-Type": "application/json"}, method="POST")
        with self.assertRaises(urllib.error.HTTPError) as too_big:
            urllib.request.urlopen(request, timeout=5)
        self.assertEqual(too_big.exception.code, 413)

    def test_api_token_protects_state_but_health_stays_open(self) -> None:
        host = make_php_host("8.4.29")
        server, auth_client = self._start(host, FakePatcher(), token="secret-token")
        base = auth_client.base_url
        self.assertTrue(auth_client.health()["ok"])
        self.assertEqual(len(auth_client.state()["issues"]), 0)
        anon = Client(base_url=base, token="", timeout=5)
        for call in (anon.state, anon.activity, lambda: anon.start_scan()):
            with self.assertRaises(ApiError) as ctx:
                call()
            self.assertEqual(ctx.exception.status, 401)
        wrong = Client(base_url=base, token="wrong", timeout=5)
        with self.assertRaises(ApiError) as ctx:
            wrong.state()
        self.assertEqual(ctx.exception.status, 401)

    def test_scheduled_loop_is_optional_and_stops(self) -> None:
        # auto_loop=False means no scheduler thread is started by create_server; the service itself
        # can still be started and stopped when the config enables it.
        host = make_php_host("8.4.29")
        config = Config(data_dir=os.path.join(self.tmp.name, "loop"), background=False, auto_loop=True, scan_on_start=False, osv_enabled=False, auto_patch="off")
        service = Service(config, host=host, osv=FakeOSV(), patcher=FakePatcher())
        service.start_auto_loop()
        self.assertIsNotNone(service._auto_thread)
        service.stop()
        self.assertFalse(service._auto_thread.is_alive())  # type: ignore[union-attr]


class TuiTests(unittest.TestCase):
    def _state(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        state = initial_state("r510")
        state["issues"] = [
            {
                "number": 4,
                "title": "CVE-2026-151070: PHP 8.4.28 affected (SQL injection via gb18030 escaping)",
                "description": "Long description",
                "status": "todo",
                "priority": 1,
                "assigneeId": None,
                "labelIds": ["l-security", "l-php"],
                "cycleId": None,
                "due": None,
                "createdAt": 1000,
                "updatedAt": 1000,
                "completedAt": None,
                "comments": [],
                "source": "php",
                "fingerprint": "php:CVE-2026-151070",
                "cve": "CVE-2026-151070",
                "package": "php",
                "fixedVersion": "8.4.29",
                "severity": "critical",
                "patch": {"kind": "package", "manager": "apt", "packages": ["php8.4-cli", "php8.4-fpm"]},
            },
            {
                "number": 3,
                "title": "openssl: 2 known vulnerabilities in installed 3.0.15",
                "status": "in_progress",
                "priority": 2,
                "assigneeId": None,
                "labelIds": ["l-package"],
                "cycleId": None,
                "due": None,
                "createdAt": 900,
                "updatedAt": 900,
                "completedAt": None,
                "comments": [],
                "source": "osv",
                "fingerprint": "osv:Debian:13:openssl",
                "package": "openssl",
                "severity": "high",
                "patch": {"kind": "package", "manager": "apt", "packages": ["openssl", "libssl3"]},
            },
            {
                "number": 2,
                "title": "Container webapp runs old PHP",
                "status": "todo",
                "priority": 2,
                "assigneeId": None,
                "labelIds": [],
                "cycleId": None,
                "due": None,
                "createdAt": 800,
                "updatedAt": 800,
                "completedAt": None,
                "comments": [],
                "source": "php",
                "fingerprint": "php:CVE-1",
                "package": "php",
                "severity": "high",
                "patch": {"kind": "manual", "reason": "Rebuild the image with php:8.4.29-fpm."},
            },
            {
                "number": 1,
                "title": "Resolved package issue",
                "status": "done",
                "priority": 3,
                "assigneeId": None,
                "labelIds": [],
                "cycleId": None,
                "due": None,
                "createdAt": 700,
                "updatedAt": 700,
                "completedAt": 750,
                "comments": [],
                "source": "osv",
                "fingerprint": "osv:old",
                "package": "zlib1g",
                "patch": {"kind": "package", "manager": "apt", "packages": ["zlib1g"]},
            },
        ]
        activity = {
            "running": True,
            "kind": "scan",
            "percent": 50.0,
            "message": "Querying OSV.dev for 120 source packages",
            "success": None,
            "error": None,
            "startedAt": 1000,
            "finishedAt": None,
            "autoMode": "critical",
            "hostname": "r510",
            "counts": {},
            "logs": [{"ts": 1000, "level": "info", "text": "Checking PHP runtimes"}],
            "lastScanAt": 500,
        }
        return state, activity

    def test_progress_and_snapshot_rendering(self) -> None:
        state, activity = self._state()
        self.assertEqual(tui.progress_bar(50, 24), "[############------------]")
        pl = tui.progress_line(activity, 100)
        self.assertIn("SCAN", pl)
        self.assertIn("50.0%", pl)
        self.assertIn("Querying OSV.dev", pl)
        counts = tui.counts_from_state(state)
        self.assertEqual(counts["open"], 3)
        self.assertEqual(counts["critical"], 1)
        self.assertEqual(counts["high"], 2)
        self.assertEqual(counts["patchable"], 2)
        self.assertEqual(counts["done"], 1)
        self.assertIn("AUTO-PATCH critical", tui.summary_line(activity, counts))
        snap = tui.render_snapshot_text(state, activity, width=110)
        for expected in ("VULNWATCH", "r510", "CRIT 1", "OPEN ISSUES (3)", "CVE-2026-151070", "php8.4-cli", "Querying OSV.dev"):
            self.assertIn(expected, snap)
        self.assertNotIn("Resolved package issue", snap)
        snap_all = tui.render_snapshot_text(state, activity, width=110, show_all=True)
        self.assertIn("Resolved package issue", snap_all)
        self.assertIn("ALL ISSUES (4)", snap_all)

    def test_ordering_and_detail_lines(self) -> None:
        state, _ = self._state()
        items = tui.visible_issues(state)
        self.assertEqual([i["number"] for i in items], [4, 3, 2])
        self.assertIn("PATCH (apt): upgrade php8.4-cli, php8.4-fpm", tui.patch_summary(items[0]))
        self.assertIn("MANUAL: Rebuild", tui.patch_summary(items[2]))
        self.assertEqual(tui.target_name(items[1]), "openssl")
        detail = tui.detail_lines(items[0], 100, 8)
        self.assertIn("#4", detail[0])
        self.assertIn("CRITICAL", detail[0])
        self.assertTrue(any("Fixed in: 8.4.29" in line for line in detail))
        self.assertTrue(any("PATCH (apt)" in line for line in detail))
        manual_detail = tui.detail_lines(items[2], 100, 8)
        self.assertTrue(any("MANUAL:" in line for line in manual_detail))
        self.assertEqual(tui.detail_lines(None, 100), ["No issue selected."])

    def test_watch_center_helpers_navigation_and_mouse(self) -> None:
        import curses

        watch = {
            "updatedAt": 5000,
            "kev": [
                {
                    "id": "kev:CVE-2026-40001",
                    "kind": "kev",
                    "title": "KEV: PHP remote code execution",
                    "cve": "CVE-2026-40001",
                    "severity": "critical",
                    "vendor": "PHP Group",
                    "product": "PHP",
                    "description": "Known exploited PHP flaw.",
                    "action": "Apply vendor updates.",
                    "dueDate": "2027-01-07",
                    "ransomware": "Known",
                    "published": "2026-12-17",
                    "publishedAt": 2000,
                    "matched": True,
                    "matchedKeywords": ["php"],
                    "matchedPackages": ["php8.4-cli"],
                    "link": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                },
                {
                    "id": "kev:CVE-2026-40002",
                    "kind": "kev",
                    "title": "KEV: Unrelated appliance flaw",
                    "cve": "CVE-2026-40002",
                    "severity": "critical",
                    "vendor": "Other",
                    "product": "Appliance",
                    "description": "A flaw in an appliance this host does not run.",
                    "published": "2026-12-15",
                    "publishedAt": 500,
                    "matched": False,
                    "link": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                },
            ],
            "nvd": [
                {
                    "id": "nvd:CVE-2026-40003",
                    "kind": "nvd",
                    "title": "CVE-2026-40003: Recent critical CVE",
                    "cve": "CVE-2026-40003",
                    "severity": "critical",
                    "description": "A recent critical CVE in some product.",
                    "published": "2026-12-18T09:00:00.000",
                    "publishedAt": 1500,
                    "matched": False,
                    "link": "https://nvd.nist.gov/vuln/detail/CVE-2026-40003",
                }
            ],
            "news": [
                {
                    "id": "news:abc123",
                    "kind": "news",
                    "title": "Attackers exploit nginx flaw",
                    "feed": "The Hacker News",
                    "summary": "Security teams report active attacks against nginx.",
                    "cves": ["CVE-2026-40004"],
                    "cve": "CVE-2026-40004",
                    "severity": "high",
                    "published": "2026-12-18T10:00:00+00:00",
                    "publishedAt": 3000,
                    "matched": True,
                    "matchedKeywords": ["nginx"],
                    "link": "https://example.com/nginx",
                }
            ],
            "sources": {},
        }
        all_items = tui.watch_items(watch, "all")
        self.assertEqual([i["id"] for i in all_items], ["news:abc123", "kev:CVE-2026-40001", "nvd:CVE-2026-40003", "kev:CVE-2026-40002"])
        self.assertEqual([i["id"] for i in tui.watch_items(watch, "kev")], ["kev:CVE-2026-40001", "kev:CVE-2026-40002"])
        self.assertEqual(len(tui.watch_items(watch, "nvd")), 1)
        self.assertEqual(len(tui.watch_items(watch, "news")), 1)
        self.assertEqual(tui.watch_counts(watch), {"all": 4, "kev": 2, "nvd": 1, "news": 1, "matched": 2})

        kev_detail = "\n".join(tui.watch_detail_lines(tui.watch_items(watch, "kev")[0], 70))
        for expected in (
            "CISA Known Exploited Vulnerability",
            "CVE: CVE-2026-40001",
            "Vendor: PHP Group",
            "Product: PHP",
            "Known ransomware use: Known",
            "Required action: Apply vendor updates.",
            "Matches this host: YES",
            "php8.4-cli",
            "DESCRIPTION",
            "Known exploited PHP flaw.",
            "CVE record: https://www.cve.org/CVERecord?id=CVE-2026-40001",
        ):
            self.assertIn(expected, kev_detail)
        news_detail = "\n".join(tui.watch_detail_lines(tui.watch_items(watch, "news")[0], 70))
        self.assertIn("SUMMARY", news_detail)
        self.assertIn("Feed: The Hacker News", news_detail)
        self.assertIn("https://example.com/nginx", news_detail)
        self.assertIn("Matches this host: YES", news_detail)
        unmatched = "\n".join(tui.watch_detail_lines(tui.watch_items(watch, "nvd")[0], 70))
        self.assertIn("Matches this host: no", unmatched)
        self.assertEqual(tui.watch_detail_lines(None), ["No watch item selected."])

        class Screen:
            def getmaxyx(self):
                return (30, 100)

        state, _ = self._state()
        app = object.__new__(tui.TuiApp)
        app.stdscr = Screen()
        app.state = state
        app.show_all = False
        app.selected = 4
        app.offset = 0
        app.dialog = None
        app.notice = None
        app.notice_until = 0.0
        app.activity = {}
        app.view = "watch"
        app.watch = watch
        app.watch_filter = "all"
        app.watch_selected = None
        app.watch_offset = 0
        app.watch_error = None
        app.fix_watch_selection()
        self.assertEqual(app.watch_selected, "news:abc123")
        app.handle_key(ord("2"))
        self.assertEqual(app.watch_filter, "kev")
        self.assertEqual(app.watch_selected, "kev:CVE-2026-40001")
        app.handle_key(ord("j"))
        self.assertEqual(app.watch_selected, "kev:CVE-2026-40002")
        app.handle_key(ord("g"))
        self.assertEqual(app.watch_selected, "kev:CVE-2026-40001")
        app.handle_key(10)  # Enter opens watch details
        self.assertEqual(app.dialog["kind"], "watch_detail")
        self.assertEqual(app.dialog["item"]["id"], "kev:CVE-2026-40001")
        app.handle_key(ord("q"))
        self.assertIsNone(app.dialog)

        app.handle_key(ord("1"))
        self.assertEqual(app.watch_filter, "all")
        click = getattr(curses, "BUTTON1_CLICKED", 0)
        if click:
            app.watch_offset = 0
            app.handle_mouse((0, 5, 6, 0, click))  # second row = kev:CVE-2026-40001
            self.assertEqual(app.watch_selected, "kev:CVE-2026-40001")
            self.assertIsNone(app.dialog)
            app.handle_mouse((0, 5, 6, 0, click))
            self.assertEqual(app.dialog["kind"], "watch_detail")
            self.assertEqual(app.dialog["item"]["id"], "kev:CVE-2026-40001")

        app.dialog = None
        app.handle_key(ord("w"))  # back to tracker issues
        self.assertEqual(app.view, "issues")
        self.assertEqual(app.selected, 4)

    def test_full_details_dialog_scroll_and_mouse_clicks(self) -> None:
        import curses

        state, _ = self._state()
        issue = state["issues"][0]
        issue["description"] = (
            "First line of the CVE description.\n\n"
            + "This is a long sentence about the vulnerability. " * 80
        )
        issue["intelLink"] = "https://example.com/advisory"
        issue["matchedKeywords"] = ["php"]
        issue["matchedPackages"] = ["php8.4-cli"]
        issue["comments"] = [
            {"id": "c1", "authorId": "scanner", "body": "Patch audit: upgraded php8.4-cli.", "createdAt": 5000}
        ]
        lines = tui.full_detail_lines(issue, 70)
        text = "\n".join(lines)
        self.assertIn("CVE: CVE-2026-151070", text)
        self.assertIn("DESCRIPTION", text)
        self.assertIn("First line of the CVE description.", text)
        self.assertIn("This is a long sentence about the vulnerability.", text)
        self.assertIn("https://example.com/advisory", text)
        self.assertIn("Matched keywords: php", text)
        self.assertIn("Matched packages: php8.4-cli", text)
        self.assertIn("COMMENTS (1)", text)
        self.assertIn("Patch audit: upgraded php8.4-cli.", text)
        self.assertIn("CVE record: https://www.cve.org/CVERecord?id=CVE-2026-151070", text)
        self.assertTrue(all(len(line) <= 70 for line in lines))
        self.assertEqual(tui.full_detail_lines(None), ["No issue selected."])

        class Screen:
            def getmaxyx(self):
                return (30, 100)

        app = object.__new__(tui.TuiApp)
        app.stdscr = Screen()
        app.state = state
        app.show_all = False
        app.selected = 4
        app.offset = 0
        app.dialog = None
        app.notice = None
        app.notice_until = 0.0
        app.open_detail()
        self.assertEqual(app.dialog["kind"], "detail")
        self.assertEqual(app.dialog["number"], 4)
        page = app.detail_view_rows()
        self.assertEqual(page, 25)
        total = len(app.detail_dialog_lines(app.dialog))
        self.assertGreater(total, page)
        app.handle_key(curses.KEY_NPAGE)
        self.assertEqual(app.dialog["scroll"], min(total - page, page))
        app.handle_key(curses.KEY_END)
        self.assertEqual(app.dialog["scroll"], total - page)
        app.handle_key(ord("q"))
        self.assertIsNone(app.dialog)

        click = getattr(curses, "BUTTON1_CLICKED", 0)
        if click:
            # Row 6 is the second visible issue (#3).
            app.handle_mouse((0, 5, 6, 0, click))
            self.assertEqual(app.selected, 3)
            self.assertIsNone(app.dialog)
            # Clicking the already-selected row opens the full detail view.
            app.handle_mouse((0, 5, 6, 0, click))
            self.assertEqual(app.dialog["kind"], "detail")
            self.assertEqual(app.dialog["number"], 3)

    def test_completed_and_error_progress_lines(self) -> None:
        state, activity = self._state()
        done = dict(activity, running=False, success=True, finishedAt=5000, message="Scan complete: 1 open (1 critical, 0 high)")
        self.assertIn("Scan complete", tui.progress_line(done, 100))
        self.assertEqual(tui.progress_bar(0, 10), "[----------]")
        self.assertEqual(tui.progress_bar(100, 10), "[##########]")
        failed = dict(activity, running=False, success=False, message="Patch failed: needs root")
        self.assertIn("LAST ERROR: Patch failed: needs root", tui.progress_line(failed, 100))
        idle = dict(activity, running=False, success=None, lastScanAt=500, message="Idle")
        self.assertIn("Idle.", tui.progress_line(idle, 100))


if __name__ == "__main__":
    unittest.main()
