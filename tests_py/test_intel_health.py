"""Tests for threat-intel matching, host inventory, health checks and safe patching."""

from __future__ import annotations

import copy
import json
import os
import tempfile
import time
import unittest
from datetime import date, datetime, timedelta, timezone
from email.utils import format_datetime
from typing import Any, Dict, List, Optional
from unittest import mock

try:
    from test_vulnwatch import FakeHost, FakeOSV, FakePatcher, Result, osv_vuln
except ImportError:  # run as tests_py.test_intel_health from the project root
    from tests_py.test_vulnwatch import FakeHost, FakeOSV, FakePatcher, Result, osv_vuln

from vulnwatch.config import Config
from vulnwatch.intel import (
    KEV_URL,
    NVD_URL,
    IntelCache,
    IntelClient,
    IntelError,
    NEWS_FEEDS,
    parse_feed,
    scan_intel,
)
from vulnwatch.reconcile import initial_state, open_counts, reconcile
from vulnwatch.scanner import _parse_installed, detect_package_manager, scan_host
from vulnwatch.service import Service
from vulnwatch.sysinfo import (
    capture_health_checked,
    collect_inventory,
    match_keywords,
    packages_for_keywords,
    preflight_patch,
    reboot_required,
    verify_health,
)

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)

NGINX_CONFIG = """
server {
    listen 80;
    listen 443 ssl;
    server_name blog.example.com www.blog.example.com;
    root /var/www/blog;
}
server {
    listen 80;
    server_name _;
}
"""

DPKG_ROWS = [
    "php8.2-cli\t8.2.37-1+deb12u1\tphp8.2\t8.2.37-1+deb12u1",
    "php8.2-fpm\t8.2.37-1+deb12u1\tphp8.2\t8.2.37-1+deb12u1",
    "php8.2-common\t8.2.37-1+deb12u1\tphp8.2\t8.2.37-1+deb12u1",
    "nginx\t1.24.0-1\tnginx\t1.24.0-1",
    "openssl\t3.0.15-1\topenssl\t3.0.15-1",
    "postgresql-16\t16.4-1\tpostgresql-16\t16.4-1",
    "openssh-server\t1:9.7p1-1\topenssh\t1:9.7p1-1",
]


class RichHost(FakeHost):
    """Fake Debian host with nginx, PHP-FPM, PostgreSQL, SSH and two containers."""

    def __init__(self, heal: bool = True):
        files = {
            "/etc/nginx/sites-enabled/blog": NGINX_CONFIG,
            "/usr/share/doc/php8.2-common/changelog.Debian.gz": "php8.2 (8.2.37-1) stable; urgency=medium\n",
        }
        super().__init__(
            available=["apt-get", "dpkg", "dpkg-query", "systemctl", "ss", "docker", "php", "php-fpm8.2"],
            files=files,
        )
        self.dirs = {"/etc/nginx/sites-enabled": ["blog"]}
        self.active_units = {"nginx.service", "php8.2-fpm.service", "postgresql.service", "ssh.service"}
        self.units_out = (
            "nginx.service loaded active running A high performance web server\n"
            "php8.2-fpm.service loaded active running PHP FastCGI Process Manager\n"
            "postgresql.service loaded active running PostgreSQL RDBMS\n"
            "ssh.service loaded active running OpenBSD Secure Shell server\n"
        )
        self.ss_out = (
            "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
            'LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=100,fd=6))\n'
            'LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=100,fd=7))\n'
            'LISTEN 0 128 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=200,fd=5))\n'
            'LISTEN 0 4096 127.0.0.1:9000 0.0.0.0:* users:(("php-fpm8.2",pid=300,fd=7))\n'
        )
        self.running_containers = {"nextcloud", "db"}
        self.container_rows = {
            "nextcloud": "nextcloud\tnextcloud:29-apache\t80/tcp",
            "db": "db\tpostgres:16\t5432/tcp",
        }
        self.http_statuses: Dict[str, int] = {}
        self.heal = heal
        self.restarts: List[str] = []
        self.starts: List[str] = []
        self.apt_sim = "Inst nginx [1.24.0-1] (1.25.0-1 Debian:13/stable [amd64])\nConf nginx (1.25.0-1 Debian:13/stable [amd64])\n"
        self.apt_sim_rc = 0
        self.apt_sim_fn = None
        self.dpkg_audit = ""
        self.free_bytes = 5 * 1024 ** 3
        self.commands.update(
            {
                "systemctl": self._systemctl,
                "docker": self._docker,
                "ss": lambda tokens: Result(0, self.ss_out, ""),
                "dpkg": lambda tokens: Result(0, self.dpkg_audit, ""),
                "dpkg-query": lambda tokens: Result(0, "\n".join(DPKG_ROWS) + "\n", ""),
                "apt-get": self._apt_get,
                "php": lambda tokens: Result(0, "PHP 8.2.37 (cli) (built: Dec 17 2026 10:00:00)\n", ""),
                "php-fpm8.2": lambda tokens: Result(0, "PHP 8.2.37 (fpm-fcgi) (built: Dec 17 2026 10:00:00)\n", ""),
            }
        )

    def try_run(self, argv, timeout: float = 30, env=None) -> Result:
        tokens = [str(a) for a in argv]
        handler = self.commands.get(tokens[0])
        if callable(handler):
            return handler(tokens)
        if handler is not None:
            return handler
        return Result(127, "", f"{tokens[0]}: not found")

    def list_dir(self, path: str) -> List[str]:
        return list(self.dirs.get(path, []))

    def path_exists(self, path: str) -> bool:
        return path in self.files or path in self.dirs

    def disk_free(self, path: str = "/") -> Optional[int]:
        return self.free_bytes

    def http_status(self, site: Dict[str, Any], timeout: float = 5.0) -> Optional[int]:
        return self.http_statuses.get(site["key"], 200)

    def _systemctl(self, tokens: List[str]) -> Result:
        action = tokens[1] if len(tokens) > 1 else ""
        if action == "list-units":
            return Result(0, self.units_out, "")
        if action == "is-active":
            unit = tokens[2] if len(tokens) > 2 else ""
            return Result(0, "active\n" if unit in self.active_units else "inactive\n", "")
        if action == "restart":
            unit = tokens[2] if len(tokens) > 2 else ""
            self.restarts.append(unit)
            if self.heal:
                self.active_units.add(unit)
                if unit == "nginx.service":
                    self.http_statuses.clear()
            return Result(0, "", "")
        return Result(1, "", "unsupported systemctl action")

    def _docker(self, tokens: List[str]) -> Result:
        action = tokens[1] if len(tokens) > 1 else ""
        if action == "ps":
            if any("{{.Names}}" == t for t in tokens):
                return Result(0, "\n".join(sorted(self.running_containers)) + "\n", "")
            lines = [self.container_rows[n] for n in sorted(self.running_containers) if n in self.container_rows]
            return Result(0, "\n".join(lines) + "\n", "")
        if action == "start":
            name = tokens[2] if len(tokens) > 2 else ""
            self.starts.append(name)
            if self.heal:
                self.running_containers.add(name)
            return Result(0, "", "")
        return Result(1, "", "unsupported docker action")

    def _apt_get(self, tokens: List[str]) -> Result:
        if "-s" in tokens:
            if self.apt_sim_fn is not None:
                return self.apt_sim_fn(tokens)
            return Result(self.apt_sim_rc, self.apt_sim if self.apt_sim_rc == 0 else "", "" if self.apt_sim_rc == 0 else "simulation error")
        return Result(0, "", "")


def rich_inventory(host: Optional[RichHost] = None) -> Dict[str, Any]:
    host = host or RichHost()
    pm = detect_package_manager(host)
    installed = _parse_installed(host, pm) if pm else []
    return collect_inventory(host, installed, pm)


class FakeIntel:
    feeds = [("CISA News", "https://example.invalid/cisa"), ("The Hacker News", "https://example.invalid/thn")]

    def __init__(
        self,
        kev: Optional[List[Dict[str, Any]]] = None,
        nvd: Optional[List[Dict[str, Any]]] = None,
        news: Optional[List[Dict[str, Any]]] = None,
        failed_feeds: Optional[List[str]] = None,
        fail_kev: bool = False,
        fail_nvd: bool = False,
        fail_news: bool = False,
    ):
        self.kev = list(kev or [])
        self.nvd = list(nvd or [])
        self.news = list(news or [])
        self.failed_feeds = list(failed_feeds or [])
        self.fail_kev = fail_kev
        self.fail_nvd = fail_nvd
        self.fail_news = fail_news
        self.calls = {"kev": 0, "nvd": 0, "news": 0}

    def fetch_kev(self) -> List[Dict[str, Any]]:
        self.calls["kev"] += 1
        if self.fail_kev:
            raise IntelError("KEV down")
        return copy.deepcopy(self.kev)

    def fetch_nvd(self) -> List[Dict[str, Any]]:
        self.calls["nvd"] += 1
        if self.fail_nvd:
            raise IntelError("NVD down")
        return copy.deepcopy(self.nvd)

    def fetch_news(self):
        self.calls["news"] += 1
        if self.fail_news:
            raise IntelError("all news down")
        return copy.deepcopy(self.news), list(self.failed_feeds)


def kev_item(cve: str, vendor: str, product: str, name: str, description: str, added: str = "2026-12-17") -> Dict[str, Any]:
    return {
        "cve": cve,
        "vendor": vendor,
        "product": product,
        "name": name,
        "description": description,
        "action": "Apply vendor updates.",
        "dueDate": "2027-01-07",
        "ransomware": "Known",
        "dateAdded": added,
    }


def news_item(title: str, summary: str, link: str, feed: str = "The Hacker News") -> Dict[str, Any]:
    return {
        "feed": feed,
        "title": title,
        "link": link,
        "summary": summary,
        "published": "2026-12-18T08:00:00+00:00",
        "publishedAt": int(NOW.timestamp() * 1000),
    }


def sample_intel() -> FakeIntel:
    return FakeIntel(
        kev=[
            kev_item(
                "CVE-2026-20001",
                "PHP Group",
                "PHP",
                "PHP Remote Code Execution Vulnerability",
                "A critical flaw in PHP allows remote code execution.",
            ),
            kev_item(
                "CVE-2026-20002",
                "Barracuda Networks",
                "Email Security Gateway",
                "Barracuda OS Command Injection Vulnerability",
                "An unrelated appliance flaw.",
            ),
        ],
        nvd=[
            {
                "cve": "CVE-2026-20001",
                "description": "PHP duplicate that KEV already covers.",
                "score": 9.8,
                "severity": "critical",
                "published": "2026-12-17T10:00:00.000",
            },
            {
                "cve": "CVE-2026-20003",
                "description": "Heap overflow in the nginx HTTP/2 module allows remote code execution.",
                "score": 9.8,
                "severity": "critical",
                "published": "2026-12-17T11:00:00.000",
            },
            {
                "cve": "CVE-2026-20004",
                "description": "A critical bug in FooWidget, which this server does not run.",
                "score": 9.1,
                "severity": "critical",
                "published": "2026-12-17T12:00:00.000",
            },
        ],
        news=[
            news_item(
                "Critical nginx flaw CVE-2026-20003 under active attack",
                "Attackers exploit the nginx bug.",
                "https://example.com/nginx",
            ),
            news_item(
                "New OpenSSL vulnerability lets attackers crash TLS services (CVE-2026-20005)",
                "A security flaw in OpenSSL can be exploited for denial of service.",
                "https://example.com/openssl",
                feed="BleepingComputer",
            ),
            news_item(
                "New OpenSSL vulnerability lets attackers crash TLS services (CVE-2026-20005)",
                "Duplicate story from another feed.",
                "https://example.com/openssl-copy",
                feed="SANS ISC",
            ),
            news_item(
                "Rust-based backdoor used in ClickFix attacks",
                "A new malware campaign spreads a backdoor.",
                "https://example.com/rust",
            ),
            news_item(
                "Critical PHP RCE CVE-2026-20001 actively exploited",
                "The PHP flaw is already in KEV.",
                "https://example.com/php-dupe",
            ),
        ],
    )


class StubIntelClient(IntelClient):
    def __init__(self, payloads: Dict[str, bytes], **kwargs: Any):
        super().__init__(feeds=kwargs.pop("feeds", []), now=kwargs.pop("now", lambda: NOW), **kwargs)
        self.payloads = payloads
        self.get_calls: List[Any] = []

    def _get(self, url: str, headers: Optional[Dict[str, str]] = None) -> bytes:
        self.get_calls.append((url, headers))
        for key, value in self.payloads.items():
            if url == key or url.startswith(key):
                if isinstance(value, Exception):
                    raise value
                return value
        raise IntelError("unexpected url " + url)


class InventoryTests(unittest.TestCase):
    def test_inventory_finds_services_sites_containers_and_keyword_packages(self) -> None:
        host = RichHost()
        pm = detect_package_manager(host)
        self.assertEqual(pm, "apt")
        installed = _parse_installed(host, pm)
        inv = collect_inventory(host, installed, pm)

        self.assertEqual(inv["package_manager"], "apt")
        self.assertEqual(len(inv["systemd_units"]), 4)
        self.assertIn("nginx.service", inv["systemd_units"])
        self.assertIn("nginx", inv["web_servers"])
        self.assertTrue(any(s.startswith("php") for s in inv["web_servers"]))
        self.assertEqual([c["name"] for c in inv["containers"]], ["db", "nextcloud"])

        keys = {s["key"] for s in inv["sites"]}
        expected = {
            "http://blog.example.com:80",
            "https://blog.example.com:443",
            "http://www.blog.example.com:80",
            "https://www.blog.example.com:443",
            "http://localhost:80",
        }
        self.assertEqual(keys, expected)
        blog80 = next(s for s in inv["sites"] if s["key"] == "http://blog.example.com:80")
        self.assertEqual(blog80["label"], "blog.example.com")
        self.assertEqual(blog80["server"], "nginx")
        self.assertEqual(blog80["source"], "/etc/nginx/sites-enabled/blog")

        self.assertIn("nginx", inv["keywords"])
        self.assertIn("php", inv["keywords"])
        self.assertIn("openssl", inv["keywords"])
        self.assertIn("postgresql", inv["keywords"])
        self.assertIn("nextcloud", inv["keywords"])

        matched = match_keywords("Critical nginx flaw and a PHP RCE; PostgreSQL too", inv)
        self.assertIn("nginx", matched)
        self.assertIn("php", matched)
        self.assertIn("postgresql", matched)
        self.assertEqual(match_keywords("Barracuda Email Security Gateway", inv), [])
        self.assertEqual(packages_for_keywords(["nginx"], inv), ["nginx"])
        php_packages = packages_for_keywords(["php"], inv)
        self.assertIn("php8.2-cli", php_packages)
        self.assertIn("php8.2-fpm", php_packages)
        self.assertEqual(packages_for_keywords(["nextcloud"], inv), [])

    def test_dpkg_parse_skips_removed_and_residual_config_packages(self) -> None:
        rows = "\n".join(
            [
                "openssl\t3.0.15-1\topenssl\t3.0.15-1\tinstall ok installed",
                "nginx\t1.24.0-1\tnginx\t1.24.0-1\tinstall ok installed",
                "linux-modules-6.8.0-147-generic\t6.8.0-147.147\tlinux\t6.8.0-147.147\tdeinstall ok config-files",
                "docker.io\t24.0.5-1\tdocker.io\t24.0.5-1\tdeinstall ok config-files",
                "linux-image-fb-generic\tunknown\tlinux-meta\tunknown\tunknown ok not-installed",
            ]
        ) + "\n"
        host = FakeHost(
            available=["apt-get", "dpkg-query"],
            commands={"dpkg-query": Result(0, rows, "")},
        )
        installed = _parse_installed(host, "apt")
        self.assertEqual([p["binary"] for p in installed], ["openssl", "nginx"])
        self.assertEqual(installed[0]["source"], "openssl")
        self.assertEqual(installed[1]["source_version"], "1.24.0-1")

    def test_atom_and_rss_parsing_with_age_and_html_filtering(self) -> None:
        now = datetime.now(timezone.utc)
        recent_rss = format_datetime(now - timedelta(days=1))
        old_rss = format_datetime(now - timedelta(days=60))
        rss = f"""<?xml version="1.0"?>
<rss version="2.0"><channel>
<item><title>Critical nginx flaw CVE-2026-12345</title><link>https://example.com/a#comments</link>
<pubDate>{recent_rss}</pubDate><description>&lt;p&gt;nginx &amp;amp; PHP RCE&lt;/p&gt;</description></item>
<item><title>Old nginx news</title><link>https://example.com/old</link><pubDate>{old_rss}</pubDate><description>old</description></item>
<item><title>No date item</title><link>https://example.com/undated</link><description>still fresh enough</description></item>
</channel></rss>""".encode()
        items = parse_feed(rss, "Test RSS", max_age_days=14)
        self.assertEqual([i["title"] for i in items], ["Critical nginx flaw CVE-2026-12345", "No date item"])
        self.assertEqual(items[0]["link"], "https://example.com/a")
        self.assertEqual(items[0]["summary"], "nginx & PHP RCE")
        self.assertGreater(items[0]["publishedAt"], 0)

        updated = (now - timedelta(days=2)).isoformat()
        atom = f"""<?xml version="1.0"?>
<feed xmlns="http://www.w3.org/2005/Atom">
<entry><title>OpenSSL security release</title><link rel="alternate" href="https://example.com/atom#frag"/>
<updated>{updated}</updated><summary type="html">&lt;b&gt;OpenSSL&lt;/b&gt; fixes a flaw</summary></entry>
</feed>""".encode()
        atom_items = parse_feed(atom, "Test Atom", max_age_days=14)
        self.assertEqual(len(atom_items), 1)
        self.assertEqual(atom_items[0]["feed"], "Test Atom")
        self.assertEqual(atom_items[0]["link"], "https://example.com/atom")
        self.assertEqual(atom_items[0]["summary"], "OpenSSL fixes a flaw")

    def test_intel_client_kev_nvd_and_news_parsing(self) -> None:
        kev_payload = {
            "vulnerabilities": [
                {
                    "cveID": "CVE-2026-30001",
                    "vendorProject": "PHP Group",
                    "product": "PHP",
                    "vulnerabilityName": "PHP RCE",
                    "shortDescription": "PHP flaw.",
                    "requiredAction": "Update PHP.",
                    "dueDate": "2027-01-01",
                    "knownRansomwareCampaignUse": "Known",
                    "dateAdded": "2026-12-16",
                },
                {
                    "cveID": "CVE-2020-0001",
                    "vendorProject": "Old",
                    "product": "Old",
                    "dateAdded": "2020-01-01",
                },
            ]
        }
        nvd_payload = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2026-30002",
                        "published": "2026-12-17T10:00:00.000",
                        "descriptions": [{"lang": "en", "value": "Critical nginx HTTP/2 bug."}],
                        "metrics": {
                            "cvssMetricV31": [
                                {"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
                            ]
                        },
                    }
                },
                {
                    "cve": {
                        "id": "CVE-2026-30003",
                        "published": "2026-12-17T11:00:00.000",
                        "descriptions": [{"lang": "en", "value": "Low bug."}],
                        "metrics": {
                            "cvssMetricV31": [
                                {"cvssData": {"baseScore": 3.1, "baseSeverity": "LOW"}}
                            ]
                        },
                    }
                },
            ]
        }
        client = StubIntelClient({KEV_URL: json.dumps(kev_payload).encode(), NVD_URL: json.dumps(nvd_payload).encode()})
        kev = client.fetch_kev()
        self.assertEqual([i["cve"] for i in kev], ["CVE-2026-30001"])
        self.assertEqual(kev[0]["vendor"], "PHP Group")
        self.assertEqual(kev[0]["dateAdded"], "2026-12-16")
        self.assertEqual(kev[0]["ransomware"], "Known")
        nvd = client.fetch_nvd()
        self.assertEqual(len(nvd), 1)
        self.assertEqual(nvd[0]["cve"], "CVE-2026-30002")
        self.assertEqual(nvd[0]["severity"], "critical")
        self.assertEqual(nvd[0]["score"], 9.8)
        self.assertIn("nginx", nvd[0]["description"])
        self.assertIn("cvssV3Severity=CRITICAL", client.get_calls[-1][0])
        self.assertIsNone(client.get_calls[-1][1])

        keyed = StubIntelClient(
            {KEV_URL: json.dumps(kev_payload).encode(), NVD_URL: json.dumps(nvd_payload).encode()},
            nvd_api_key="my-key",
        )
        keyed.fetch_nvd()
        self.assertEqual(keyed.get_calls[-1][1], {"apiKey": "my-key"})

    def test_intel_client_news_partial_failure(self) -> None:
        now = datetime.now(timezone.utc)
        rss = f"""<rss version="2.0"><channel><item><title>nginx flaw</title><link>https://example.com/n</link>
<pubDate>{format_datetime(now - timedelta(days=1))}</pubDate><description>nginx RCE</description></item></channel></rss>""".encode()
        client = StubIntelClient(
            {"https://good.example/feed": rss, "https://bad.example/feed": IntelError("timeout")},
            feeds=[("Good Feed", "https://good.example/feed"), ("Bad Feed", "https://bad.example/feed")],
        )
        items, failed = client.fetch_news()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["feed"], "Good Feed")
        self.assertEqual(failed, ["Bad Feed"])


class IntelScanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.inv = rich_inventory(RichHost())

    def test_intel_matches_only_host_software_and_builds_patch_plans(self) -> None:
        findings, sources = scan_intel(self.inv, sample_intel(), cache=None, progress=lambda f, m: None)
        self.assertTrue(sources["intel:kev"]["ok"])
        self.assertTrue(sources["intel:nvd"]["ok"])
        self.assertTrue(sources["intel:news"]["ok"])
        by_source = {f["source"]: f for f in findings}
        self.assertEqual(set(by_source), {"intel:kev", "intel:nvd", "intel:news"})
        self.assertEqual(len(findings), 3)

        kev = by_source["intel:kev"]
        self.assertEqual(kev["cve"], "CVE-2026-20001")
        self.assertEqual(kev["priority"], 1)
        self.assertEqual(kev["severity"], "critical")
        self.assertEqual(kev["fingerprint"], "intel:kev:CVE-2026-20001")
        self.assertEqual(kev["patch"]["kind"], "package")
        self.assertEqual(kev["patch"]["manager"], "apt")
        self.assertIn("php8.2-cli", kev["patch"]["packages"])
        self.assertEqual(kev["labelKeys"], ["security", "intel", "critical"])
        self.assertIn("Known Exploited Vulnerabilities", kev["description"])
        self.assertIn("CVE-2026-20001", kev["title"])
        self.assertNotIn("Barracuda", kev["title"])

        nvd = by_source["intel:nvd"]
        self.assertEqual(nvd["cve"], "CVE-2026-20003")
        self.assertEqual(nvd["priority"], 1)
        self.assertEqual(nvd["patch"]["packages"], ["nginx"])
        self.assertEqual(nvd["fingerprint"], "intel:nvd:CVE-2026-20003")
        self.assertIn("CVSS base score: 9.8", nvd["description"])
        self.assertIn("NVD", nvd["description"])

        news = by_source["intel:news"]
        self.assertEqual(news["severity"], "high")
        self.assertEqual(news["priority"], 2)
        self.assertEqual(news["patch"]["packages"], ["openssl"])
        self.assertEqual(news["intelLink"], "https://example.com/openssl")
        self.assertIn("News:", news["title"])
        self.assertIn("CVE-2026-20005", news["description"])
        self.assertIn("1 matched this host", sources["intel:kev"]["note"])
        self.assertIn("1 matched this host", sources["intel:nvd"]["note"])
        self.assertIn("1 matched this host", sources["intel:news"]["note"])
        # News items for CVEs already in KEV/NVD, duplicates and unrelated stories are skipped.
        self.assertEqual(len([f for f in findings if f["source"] == "intel:news"]), 1)
        self.assertFalse(any("FooWidget" in f["title"] for f in findings))

    def test_watch_snapshot_keeps_all_fetched_items_matched_or_not(self) -> None:
        watch: Dict[str, Any] = {}
        findings, sources = scan_intel(self.inv, sample_intel(), cache=None, watch=watch)
        self.assertEqual(len(findings), 3)
        self.assertEqual(len(watch["kev"]), 2)
        self.assertEqual(len(watch["nvd"]), 3)
        self.assertEqual(len(watch["news"]), 4)
        self.assertGreater(watch["updatedAt"], 0)
        self.assertIn("intel:kev", watch["sources"])
        barracuda = next(i for i in watch["kev"] if i["vendor"] == "Barracuda Networks")
        self.assertFalse(barracuda["matched"])
        self.assertEqual(barracuda["kind"], "kev")
        foom = next(i for i in watch["nvd"] if i["cve"] == "CVE-2026-20004")
        self.assertFalse(foom["matched"])
        self.assertEqual(foom["kind"], "nvd")
        php_dup = next(i for i in watch["nvd"] if i["cve"] == "CVE-2026-20001")
        self.assertTrue(php_dup["inKev"])
        nginx_news = next(i for i in watch["news"] if "nginx" in i["title"].lower())
        self.assertTrue(nginx_news["matched"])
        self.assertIn("nginx", nginx_news["matchedKeywords"])
        self.assertEqual(len({i["id"] for i in watch["news"]}), len(watch["news"]))
        for bucket in ("kev", "nvd", "news"):
            for item in watch[bucket]:
                self.assertTrue(item["id"])
                self.assertIsInstance(item["publishedAt"], int)
                self.assertIsInstance(item["matched"], bool)

    def test_intel_adds_label_and_failed_sources_preserve_old_issues(self) -> None:
        findings, sources = scan_intel(self.inv, sample_intel(), cache=None)
        completed = [k for k, v in sources.items() if v["ok"]]
        state, stats = reconcile(initial_state("r510-test"), findings, completed, now_ms=1000)
        self.assertEqual(stats["new"], 3)
        label_ids = {l["id"] for l in state["labels"]}
        self.assertIn("l-intel", label_ids)
        kev_issue = next(i for i in state["issues"] if i["source"] == "intel:kev")
        self.assertIn("l-intel", kev_issue["labelIds"])
        self.assertIn("l-critical", kev_issue["labelIds"])
        manual_count = sum(1 for i in state["issues"] if i["source"] == "intel:news" and i["patch"]["kind"] == "package")
        self.assertEqual(manual_count, 1)

        # A failed feed keeps its old issues open; completed sources can still resolve.
        failing = FakeIntel(fail_kev=True, fail_nvd=True, fail_news=True)
        findings2, sources2 = scan_intel(self.inv, failing, cache=None)
        self.assertEqual(findings2, [])
        self.assertTrue(all(not s["ok"] for s in sources2.values()))
        completed2 = [k for k, v in sources2.items() if v["ok"]]
        state2, stats2 = reconcile(state, findings2, completed2, now_ms=2000)
        self.assertEqual(stats2["resolved"], 0)
        self.assertEqual(open_counts(state2)["open"], 3)

        # Partial news failure records the failing feed and keeps the news source incomplete.
        partial = FakeIntel(
            news=[news_item("OpenSSL vulnerability under attack", "OpenSSL security flaw", "https://example.com/o")],
            failed_feeds=["SANS ISC"],
        )
        findings3, sources3 = scan_intel(self.inv, partial, cache=None)
        self.assertFalse(sources3["intel:news"]["ok"])
        self.assertIn("SANS ISC", sources3["intel:news"]["note"])
        self.assertEqual(len([f for f in findings3 if f["source"] == "intel:news"]), 1)
        state3, _ = reconcile(state, findings3, ["intel:kev", "intel:nvd"], now_ms=3000)
        # The completed KEV/NVD sources resolve; the failed news source keeps its old issue and adds the new one.
        self.assertEqual(open_counts(state3)["open"], 2)
        self.assertEqual(open_counts(state3)["resolved"], 2)
        self.assertEqual(len(state3["issues"]), 4)
        news_statuses = sorted(i["status"] for i in state3["issues"] if i["source"] == "intel:news")
        self.assertEqual(news_statuses, ["todo", "todo"])

    def test_intel_cache_fresh_avoids_refresh_and_stale_cache_is_marked_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache = IntelCache(tmp, ttl_seconds=1800)
            fake = sample_intel()
            findings, sources = scan_intel(self.inv, fake, cache=cache)
            self.assertEqual(len(findings), 3)
            self.assertEqual(fake.calls, {"kev": 1, "nvd": 1, "news": 1})
            self.assertTrue(os.path.exists(cache.path))

            # Fresh cache on disk: no network calls are made.
            fresh = IntelCache(tmp, ttl_seconds=1800)
            fresh_fake = FakeIntel(fail_kev=True, fail_nvd=True, fail_news=True)
            findings2, sources2 = scan_intel(self.inv, fresh_fake, cache=fresh)
            self.assertEqual(len(findings2), 3)
            self.assertEqual(fresh_fake.calls, {"kev": 0, "nvd": 0, "news": 0})
            self.assertIn("using cached data", sources2["intel:kev"]["note"])
            self.assertTrue(sources2["intel:kev"]["ok"])

            # Stale cache plus failed fetch: cached findings are kept, but the source is incomplete.
            stale = IntelCache(tmp, ttl_seconds=1)
            for key in ("kev", "nvd", "news"):
                stale._data[key]["fetchedAt"] = time.time() - 60
            stale._dirty = True
            stale.save()
            stale = IntelCache(tmp, ttl_seconds=1)
            failing = FakeIntel(fail_kev=True, fail_nvd=True, fail_news=True)
            findings3, sources3 = scan_intel(self.inv, failing, cache=stale)
            self.assertEqual(len(findings3), 3)
            self.assertFalse(sources3["intel:kev"]["ok"])
            self.assertIn("refresh failed", sources3["intel:kev"]["note"])
            self.assertIn("cached data", sources3["intel:kev"]["note"])
            self.assertFalse(sources3["intel:nvd"]["ok"])
            self.assertFalse(sources3["intel:news"]["ok"])

    def test_no_inventory_marks_all_intel_sources_incomplete(self) -> None:
        findings, sources = scan_intel({}, sample_intel(), cache=None)
        self.assertEqual(findings, [])
        for key in ("intel:kev", "intel:nvd", "intel:news"):
            self.assertFalse(sources[key]["ok"])
            self.assertIn("no host inventory", sources[key]["note"])

    def test_scanner_runs_intel_with_host_inventory(self) -> None:
        host = RichHost()
        events: List[str] = []
        cache = IntelCache(None)
        result = scan_host(
            host,
            config=Config(osv_enabled=False, intel_enabled=True),
            progress=lambda f, m: events.append(m),
            intel=sample_intel(),
            intel_cache=cache,
        )
        self.assertTrue(result["sources"]["php"]["ok"])
        self.assertEqual(len(result["watch"]["kev"]), 2)
        self.assertEqual(len(result["watch"]["nvd"]), 3)
        self.assertEqual(len(result["watch"]["news"]), 4)
        self.assertFalse(result["sources"]["osv"]["ok"])
        self.assertTrue(result["sources"]["intel:kev"]["ok"])
        self.assertTrue(result["sources"]["intel:nvd"]["ok"])
        self.assertTrue(result["sources"]["intel:news"]["ok"])
        sources = {f["source"] for f in result["findings"]}
        self.assertTrue({"intel:kev", "intel:nvd", "intel:news"} <= sources)
        self.assertTrue(any("Fetching CISA Known Exploited Vulnerabilities" in e for e in events))
        self.assertEqual(events[-1], "Scan complete")


class SysinfoHealthTests(unittest.TestCase):
    def test_baseline_and_recovery_of_services_containers_and_sites(self) -> None:
        host = RichHost(heal=True)
        inv = rich_inventory(host)
        baseline = capture_health_checked(host, inv)
        self.assertEqual(baseline["summary"], "4/4 services active, 5/5 websites responding, 2/2 containers running")
        self.assertTrue(all(v for v in baseline["units"].values()))
        self.assertTrue(all(v["healthy"] for v in baseline["sites"].values()))

        host.active_units.discard("nginx.service")
        host.running_containers.discard("nextcloud")
        host.http_statuses = {s["key"]: 502 for s in inv["sites"]}
        result = verify_health(host, inv, baseline, timeout=0.5, recover=True, progress=lambda f, m: None)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["failedUnits"], [])
        self.assertEqual(result["failedContainers"], [])
        self.assertEqual(result["failedSites"], [])
        self.assertEqual(result["recoveredUnits"], ["nginx.service"])
        self.assertEqual(result["recoveredContainers"], ["nextcloud"])
        self.assertEqual(host.restarts, ["nginx.service"])
        self.assertEqual(host.starts, ["nextcloud"])
        self.assertIn("nginx.service", host.active_units)
        self.assertIn("nextcloud", host.running_containers)

    def test_persistent_regression_fails_health_check(self) -> None:
        host = RichHost(heal=False)
        inv = rich_inventory(host)
        baseline = capture_health_checked(host, inv)
        host.active_units.discard("nginx.service")
        host.running_containers.discard("nextcloud")
        host.http_statuses = {s["key"]: 502 for s in inv["sites"]}
        result = verify_health(host, inv, baseline, timeout=0.15, recover=True)
        self.assertFalse(result["ok"])
        self.assertIn("nginx.service", result["failedUnits"])
        self.assertIn("nextcloud", result["failedContainers"])
        self.assertTrue(result["failedSites"])
        self.assertEqual(len(host.restarts), 1)  # one restart attempt, not a loop
        self.assertEqual(len(host.starts), 1)
        self.assertTrue(any("nginx" in f for f in result["failures"]))

    def test_health_ignores_items_that_were_already_down(self) -> None:
        host = RichHost()
        host.active_units.discard("postgresql.service")
        inv = rich_inventory(host)
        baseline = capture_health_checked(host, inv)
        self.assertEqual(baseline["units"]["postgresql.service"], False)
        self.assertEqual(baseline["summary"], "3/4 services active, 5/5 websites responding, 2/2 containers running")
        result = verify_health(host, inv, baseline, timeout=0.1, recover=True)
        self.assertTrue(result["ok"])
        self.assertEqual(host.restarts, [])

    def test_preflight_blocks_removals_broken_dpkg_low_disk_and_failed_simulation(self) -> None:
        host = RichHost()
        plan = {"kind": "package", "manager": "apt", "packages": ["nginx"]}
        ok = preflight_patch(host, plan)
        self.assertTrue(ok["ok"], ok)
        self.assertIn("Preflight passed", ok["message"])

        host.apt_sim = "Remv nginx [1.24.0-1] [php8.2-cli]\n"
        removals = preflight_patch(host, plan)
        self.assertFalse(removals["ok"])
        self.assertIn("remove installed packages", removals["message"])
        self.assertIn("Remv nginx", removals["message"])

        host.apt_sim = ""
        host.apt_sim_rc = 100
        failed_sim = preflight_patch(host, plan)
        self.assertFalse(failed_sim["ok"])
        self.assertIn("simulation failed", failed_sim["message"])

        host.apt_sim_rc = 0
        host.apt_sim = "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
        unchanged = preflight_patch(host, plan)
        self.assertTrue(unchanged["ok"])
        self.assertTrue(unchanged["warnings"])
        self.assertIn("no packages would change", unchanged["warnings"][0])

        host.dpkg_audit = "packages with missing files\n"
        broken = preflight_patch(host, plan)
        self.assertFalse(broken["ok"])
        self.assertIn("dpkg reports", broken["message"])

        host.dpkg_audit = ""
        host.free_bytes = 100 * 1024 * 1024
        low = preflight_patch(host, plan)
        self.assertFalse(low["ok"])
        self.assertIn("free disk space", low["message"])

    def test_preflight_skips_packages_with_no_installation_candidate_and_keeps_rest(self) -> None:
        host = RichHost()
        plan = {"kind": "package", "manager": "apt", "packages": ["linux-modules-6.8.0-147-generic", "nginx"]}

        def simulate(tokens: List[str]) -> Result:
            if "linux-modules-6.8.0-147-generic" in tokens:
                return Result(
                    100,
                    "",
                    "E: Package 'linux-modules-6.8.0-147-generic' has no installation candidate\n",
                )
            return Result(0, "Inst nginx [1.24.0-1] (1.25.0-1 Debian:13/stable [amd64])\nConf nginx ...\n", "")

        host.apt_sim_fn = simulate
        result = preflight_patch(host, plan)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["packages"], ["nginx"])
        self.assertEqual(result["skippedPackages"], ["linux-modules-6.8.0-147-generic"])
        self.assertTrue(any("no apt install candidate" in w for w in result["warnings"]))

        # If apt cannot install any selected package, preflight still stops safely.
        only_missing = preflight_patch(host, {"kind": "package", "manager": "apt", "packages": ["linux-modules-6.8.0-147-generic"]})
        self.assertFalse(only_missing["ok"])
        self.assertIn("no installation candidate for any selected package", only_missing["message"])

        # A real simulation error that is not about missing packages still blocks.
        host.apt_sim_fn = lambda tokens: Result(100, "E: Broken packages held\n", "")
        blocked = preflight_patch(host, {"kind": "package", "manager": "apt", "packages": ["nginx"]})
        self.assertFalse(blocked["ok"])
        self.assertIn("apt simulation failed", blocked["message"])

    def test_reboot_required_detection(self) -> None:
        host = RichHost()
        self.assertFalse(reboot_required(host))
        host.files["/var/run/reboot-required"] = "*** System restart required ***\n"
        self.assertTrue(reboot_required(host))


class ServiceHealthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _config(self, **overrides: Any) -> Config:
        values = dict(
            data_dir=self.tmp.name,
            osv_enabled=True,
            background=False,
            auto_loop=False,
            scan_on_start=False,
            auto_patch="off",
            health_check=True,
            health_timeout=0.4,
            intel_enabled=False,
        )
        values.update(overrides)
        return Config(**values)

    def _openssl_osv(self) -> FakeOSV:
        vulns = {
            "DEBIAN-CVE-2026-100001": osv_vuln(
                "DEBIAN-CVE-2026-100001",
                "CVE-2026-100001",
                "openssl",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "3.0.15-2",
                "Critical OpenSSL bug",
            )
        }
        return FakeOSV({"openssl": ["DEBIAN-CVE-2026-100001"]}, vulns)

    @staticmethod
    def _log_text(activity: Dict[str, Any]) -> str:
        return " | ".join(e["text"] for e in activity["logs"])

    def test_patch_recovers_regressed_service_and_container_and_notes_reboot(self) -> None:
        host = RichHost(heal=True)
        osv = self._openssl_osv()
        inv = rich_inventory(host)

        def on_success(plan: Dict[str, Any]) -> None:
            osv.grouped.clear()
            host.active_units.discard("nginx.service")
            host.running_containers.discard("nextcloud")
            host.http_statuses = {s["key"]: 502 for s in inv["sites"]}
            host.files["/var/run/reboot-required"] = "*** System restart required ***\n"

        patcher = FakePatcher(on_success=on_success)
        service = Service(self._config(), host=host, osv=osv, patcher=patcher)
        service.start_scan("test")
        state = service.get_state()
        self.assertEqual(open_counts(state)["open"], 1)
        issue = next(i for i in state["issues"] if i.get("source") == "osv")
        self.assertEqual(issue["patch"]["packages"], ["openssl"])

        service.start_patch([issue["number"]])
        activity = service.activity_snapshot()
        self.assertTrue(activity["success"], activity.get("message"))
        self.assertIn("does not reboot automatically", activity["message"])
        logs = self._log_text(activity)
        self.assertIn("Health baseline before patch: 4/4 services active, 5/5 websites responding, 2/2 containers running", logs)
        self.assertIn("Recovered after patch by restarting: nginx.service, nextcloud", logs)
        self.assertIn("Health check passed after patch", logs)
        self.assertEqual(host.restarts, ["nginx.service"])
        self.assertEqual(host.starts, ["nextcloud"])
        self.assertEqual(host.restarts.count("nginx.service"), 1)

        fresh = service.get_state()
        done = next(i for i in fresh["issues"] if i["number"] == issue["number"])
        self.assertEqual(done["status"], "done")
        comment_bodies = [c["body"] for c in done["comments"]]
        self.assertTrue(any("Patch command succeeded" in b for b in comment_bodies))
        self.assertTrue(any("does not reboot automatically" in b for b in comment_bodies))

    def test_persistent_health_failure_marks_patch_failed_and_keeps_issue_open(self) -> None:
        host = RichHost(heal=False)
        osv = self._openssl_osv()
        inv = rich_inventory(host)

        def on_success(plan: Dict[str, Any]) -> None:
            osv.grouped.clear()
            host.active_units.discard("nginx.service")
            host.http_statuses = {s["key"]: 502 for s in inv["sites"]}

        patcher = FakePatcher(on_success=on_success)
        service = Service(self._config(health_timeout=0.15), host=host, osv=osv, patcher=patcher)
        service.start_scan("test")
        issue = next(i for i in service.get_state()["issues"] if i.get("source") == "osv")
        service.start_patch([issue["number"]])
        activity = service.activity_snapshot()
        self.assertFalse(activity["success"])
        self.assertIn("Patch failed:", activity["message"])
        self.assertIn("Health check failed after patching", activity["message"])
        self.assertIn("services not active: nginx.service", activity["message"])
        logs = self._log_text(activity)
        self.assertIn("Health check failed after patching", logs)
        self.assertIn("nginx.service", logs)
        self.assertEqual(host.restarts, ["nginx.service"])
        state = service.get_state()
        still = next(i for i in state["issues"] if i["number"] == issue["number"])
        self.assertEqual(still["status"], "todo")  # verification scan was skipped
        self.assertTrue(any("Health check failed after patching" in c["body"] for c in still["comments"]))
        self.assertTrue(any("Patch not fully successful" in c["body"] for c in still["comments"]))
        self.assertEqual(service.get_runs(1)[0]["status"], "error")

    def test_preflight_failure_stops_before_patcher_and_health_baseline(self) -> None:
        host = RichHost()
        host.apt_sim = "Remv nginx [1.24.0-1] [php8.2-cli]\n"
        osv = self._openssl_osv()
        patcher = FakePatcher()
        service = Service(self._config(), host=host, osv=osv, patcher=patcher)
        service.start_scan("test")
        issue = next(i for i in service.get_state()["issues"] if i.get("source") == "osv")
        service.start_patch([issue["number"]])
        activity = service.activity_snapshot()
        self.assertFalse(activity["success"])
        self.assertIn("Preflight failed", activity["message"])
        self.assertIn("remove installed packages", activity["message"])
        self.assertEqual(patcher.calls, [])
        logs = self._log_text(activity)
        self.assertIn("Preflight failed", logs)
        self.assertNotIn("Health baseline before patch", logs)
        self.assertEqual(host.restarts, [])
        still = next(i for i in service.get_state()["issues"] if i["number"] == issue["number"])
        self.assertEqual(still["status"], "todo")

    def test_patch_skips_unavailable_package_and_upgrades_the_rest(self) -> None:
        host = RichHost(heal=True)

        def simulate(tokens: List[str]) -> Result:
            if "linux-modules-6.8.0-147-generic" in tokens:
                return Result(100, "", "E: Package 'linux-modules-6.8.0-147-generic' has no installation candidate\n")
            return Result(0, "Inst openssl [3.0.15-1] (3.0.15-2 Debian:13/stable [amd64])\nConf openssl ...\n", "")

        host.apt_sim_fn = simulate
        # Add an installed package to the same OSV group as openssl so one issue
        # carries both an unavailable package and a normal package.
        rows = DPKG_ROWS + ["linux-modules-6.8.0-147-generic\t6.8.0-147.147\topenssl\t3.0.15-1"]
        host.commands["dpkg-query"] = lambda tokens: Result(0, "\n".join(rows) + "\n", "")
        osv = self._openssl_osv()
        patcher = FakePatcher(on_success=lambda plan: osv.grouped.clear())
        service = Service(self._config(), host=host, osv=osv, patcher=patcher)
        service.start_scan("test")
        issue = next(i for i in service.get_state()["issues"] if i.get("source") == "osv")
        self.assertEqual(issue["patch"]["packages"], ["linux-modules-6.8.0-147-generic", "openssl"])

        service.start_patch([issue["number"]])
        activity = service.activity_snapshot()
        self.assertTrue(activity["success"], activity.get("message"))
        self.assertEqual(len(patcher.calls), 1)
        plan, dry_run = patcher.calls[0]
        self.assertFalse(dry_run)
        self.assertEqual(plan["packages"], ["openssl"])
        logs = self._log_text(activity)
        self.assertIn("Skipped package(s) with no apt install candidate: linux-modules-6.8.0-147-generic", logs)
        self.assertNotIn("Preflight failed", logs)
        self.assertEqual(host.restarts, [])
        issue = next(i for i in service.get_state()["issues"] if i["number"] == issue["number"])
        self.assertEqual(issue["status"], "done")
        self.assertTrue(any("Skipped package(s) with no apt install candidate" in c["body"] for c in issue["comments"]))

    def test_auto_patch_critical_includes_kev_package_findings(self) -> None:
        host = RichHost(heal=True)
        fake_intel = FakeIntel(
            kev=[
                kev_item(
                    "CVE-2026-20001",
                    "PHP Group",
                    "PHP",
                    "PHP Remote Code Execution Vulnerability",
                    "A critical flaw in PHP allows remote code execution.",
                )
            ],
            nvd=[],
            news=[],
        )
        auto_patcher = FakePatcher()
        service = Service(
            self._config(auto_patch="critical", health_timeout=0.3, intel_enabled=True),
            host=host,
            osv=FakeOSV(),
            patcher=auto_patcher,
            intel=fake_intel,
        )
        service.start_scan("test")
        activity = service.activity_snapshot()
        self.assertTrue(activity["success"], activity.get("message"))
        self.assertEqual(len(auto_patcher.calls), 1)
        plan, dry_run = auto_patcher.calls[0]
        self.assertFalse(dry_run)
        self.assertEqual(plan["manager"], "apt")
        self.assertIn("php8.2-cli", plan["packages"])
        self.assertTrue(any("Auto-patch (critical) selected 1 issue(s)" in e["text"] for e in activity["logs"]))
        state = service.get_state()
        kev_issue = next(i for i in state["issues"] if i.get("source") == "intel:kev")
        self.assertTrue(any("Patch command succeeded (auto:critical)" in c["body"] for c in kev_issue["comments"]))
        self.assertEqual(open_counts(state)["open"], 1)  # KEV item stays open until the fake intel feed drops it
        # Health checks also ran for the automatic patch.
        logs = self._log_text(activity)
        self.assertIn("Health baseline before patch", logs)
        self.assertIn("Health check passed after patch", logs)
        # The watch snapshot is saved for the TUI Security Watch Center.
        watch = service.get_watch()
        self.assertEqual(len(watch["kev"]), 1)
        self.assertEqual(watch["kev"][0]["cve"], "CVE-2026-20001")
        self.assertTrue(watch["kev"][0]["matched"])
        self.assertGreater(watch["updatedAt"], 0)


class ConfigTests(unittest.TestCase):
    def test_intel_and_health_defaults_and_env_parsing(self) -> None:
        direct = Config()
        self.assertFalse(direct.intel_enabled)
        self.assertTrue(direct.health_check)
        self.assertEqual(direct.intel_ttl, 1800)
        self.assertEqual(direct.health_timeout, 30.0)

        with mock.patch.dict(os.environ, {}, clear=True):
            env_default = Config.from_env()
        self.assertTrue(env_default.intel_enabled)
        self.assertTrue(env_default.health_check)
        self.assertEqual(env_default.health_timeout, 30.0)
        self.assertEqual(env_default.nvd_days, 3)
        self.assertEqual(env_default.intel_kev_days, 45)

        with mock.patch.dict(
            os.environ,
            {
                "VULNWATCH_INTEL": "0",
                "VULNWATCH_HEALTH_CHECK": "false",
                "VULNWATCH_HEALTH_TIMEOUT": "not-a-number",
                "VULNWATCH_INTEL_TTL": "99999999",
                "VULNWATCH_NVD_API_KEY": "secret-key",
                "VULNWATCH_NVD_DAYS": "7",
                "VULNWATCH_KEV_DAYS": "30",
                "VULNWATCH_NEWS_DAYS": "10",
            },
            clear=True,
        ):
            custom = Config.from_env()
        self.assertFalse(custom.intel_enabled)
        self.assertFalse(custom.health_check)
        self.assertEqual(custom.health_timeout, 30.0)
        self.assertEqual(custom.intel_ttl, 86400)
        self.assertEqual(custom.nvd_api_key, "secret-key")
        self.assertEqual(custom.nvd_days, 7)
        self.assertEqual(custom.intel_kev_days, 30)
        self.assertEqual(custom.intel_news_days, 10)


if __name__ == "__main__":
    unittest.main()
