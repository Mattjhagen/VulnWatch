"""Tests for the read-only Server Protection audit."""

from __future__ import annotations

import unittest
from typing import Any, Dict, List

try:
    from test_vulnwatch import FakeHost, Result
except ImportError:
    from tests_py.test_vulnwatch import FakeHost, Result

from vulnwatch.config import Config
from vulnwatch.security import (
    CHECK_WEIGHTS,
    collect_security,
    empty_security,
    evaluate_security,
    host_is_loopback,
    parse_auto_upgrades,
    parse_ss_listeners,
    parse_sshd_text,
    parse_sudoers_nopasswd,
)
from vulnwatch import tui


def good_facts() -> Dict[str, Any]:
    return {
        "hostname": "r510",
        "apiHost": "127.0.0.1",
        "apiPort": 8787,
        "tokenSet": False,
        "autoMode": "critical",
        "healthCheck": True,
        "systemdAvailable": True,
        "sshPresent": True,
        "sshActive": True,
        "sshd": {
            "permitrootlogin": "no",
            "passwordauthentication": "no",
            "permitemptypasswords": "no",
        },
        "firewallName": "ufw",
        "intrusionName": "fail2ban",
        "autoUpdates": {"enabled": True, "source": "/etc/apt/apt.conf.d/20auto-upgrades"},
        "listeners": [{"address": "127.0.0.1", "port": 8787, "process": "python3", "public": False}],
        "permissions": {
            "/etc/shadow": 0o640,
            "/etc/passwd": 0o644,
            "/etc/ssh/sshd_config": 0o644,
            "/etc/sudoers": 0o440,
            "/etc/crontab": 0o644,
        },
        "sudoNopasswd": 0,
        "sysctl": {"randomize_va_space": 2, "tcp_syncookies": 1},
        "timeSyncActive": True,
        "timeSyncName": "systemd-timesyncd",
    }


class SecurityParserTests(unittest.TestCase):
    def test_loopback_detection(self) -> None:
        for value in ("127.0.0.1", "127.0.1.1", "localhost", "::1", "::ffff:127.0.0.1", ""):
            self.assertTrue(host_is_loopback(value), value)
        for value in ("0.0.0.0", "::", "192.168.1.20", "100.66.125.34", "example.com"):
            self.assertFalse(host_is_loopback(value), value)

    def test_sshd_first_value_wins_and_stops_at_match(self) -> None:
        text = """
        # PermitRootLogin yes
        Include /etc/ssh/sshd_config.d/*.conf
        PermitRootLogin no
        PermitRootLogin yes
        PasswordAuthentication "no"
        Match User backup
            PermitRootLogin yes
        """
        parsed = parse_sshd_text(text)
        self.assertEqual(parsed["permitrootlogin"], "no")
        self.assertEqual(parsed["passwordauthentication"], "no")
        self.assertNotIn("include", parsed)

    def test_ss_listener_parser_marks_public_and_loopback(self) -> None:
        text = """State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
        LISTEN 0 4096 127.0.0.1:8787 0.0.0.0:* users:(("python3",pid=11,fd=3))
        LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=12,fd=4))
        LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=13,fd=5))
        LISTEN 0 4096 [::1]:9000 [::]:* users:(("php-fpm",pid=14,fd=6))
        LISTEN 0 4096 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=12,fd=4))
        """
        listeners = parse_ss_listeners(text)
        by_key = {(item["address"], item["port"]): item for item in listeners}
        self.assertFalse(by_key[("127.0.0.1", 8787)]["public"])
        self.assertTrue(by_key[("0.0.0.0", 80)]["public"])
        self.assertEqual(by_key[("0.0.0.0", 80)]["process"], "nginx")
        self.assertTrue(by_key[("::", 22)]["public"])
        self.assertFalse(by_key[("::1", 9000)]["public"])
        self.assertEqual(len(listeners), 4)

    def test_sudoers_and_auto_upgrades(self) -> None:
        self.assertEqual(parse_sudoers_nopasswd("root ALL=(ALL) ALL\n# NOPASSWD: ALL\n%sudo ALL=(ALL:ALL) NOPASSWD: ALL\n"), 1)
        self.assertTrue(parse_auto_upgrades('APT::Periodic::Unattended-Upgrade "1";\n'))
        self.assertFalse(parse_auto_upgrades('// APT::Periodic::Unattended-Upgrade "1";\nAPT::Periodic::Unattended-Upgrade "0";\n'))
        self.assertTrue(parse_auto_upgrades("APT::Periodic::Unattended-Upgrade 7;\n"))


class SecurityEvaluationTests(unittest.TestCase):
    def test_full_strong_posture_scores_a(self) -> None:
        report = evaluate_security(good_facts(), now_ms=1234)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "A")
        self.assertEqual(report["headline"], "Well protected")
        self.assertEqual(report["updatedAt"], 1234)
        self.assertEqual(report["summary"], {"pass": len(CHECK_WEIGHTS), "warn": 0, "fail": 0, "unknown": 0})
        self.assertEqual(report["topActions"], [])
        self.assertEqual(report["publicPorts"], [])
        self.assertTrue(all(c["status"] == "pass" for c in report["checks"]))

    def test_weak_posture_fails_with_prioritised_actions(self) -> None:
        facts = good_facts()
        facts.update(
            {
                "apiHost": "0.0.0.0",
                "tokenSet": False,
                "healthCheck": False,
                "autoMode": "off",
                "sshd": {
                    "permitrootlogin": "yes",
                    "passwordauthentication": "yes",
                    "permitemptypasswords": "yes",
                },
                "firewallName": "",
                "intrusionName": "",
                "autoUpdates": {"enabled": False, "source": "/etc/apt/apt.conf.d/20auto-upgrades"},
                "listeners": [
                    {"address": "0.0.0.0", "port": 8787, "process": "python3", "public": True},
                    {"address": "0.0.0.0", "port": 3389, "process": "rdp", "public": True},
                    {"address": "127.0.0.1", "port": 9000, "process": "php-fpm", "public": False},
                ],
                "permissions": {
                    "/etc/shadow": 0o644,
                    "/etc/passwd": 0o666,
                    "/etc/ssh/sshd_config": 0o644,
                    "/etc/sudoers": 0o440,
                    "/etc/crontab": 0o644,
                },
                "sudoNopasswd": 2,
                "sysctl": {"randomize_va_space": 0, "tcp_syncookies": 0},
                "timeSyncActive": False,
                "timeSyncName": "",
            }
        )
        report = evaluate_security(facts)
        statuses = {c["id"]: c["status"] for c in report["checks"]}
        for check_id in (
            "api_bind",
            "api_token",
            "patch_safety",
            "ssh_root",
            "ssh_empty",
            "public_ports",
            "sensitive_perms",
            "kernel_hardening",
        ):
            self.assertEqual(statuses[check_id], "fail", check_id)
        for check_id in ("auto_patch", "ssh_password", "firewall", "sudo_nopasswd", "auto_updates", "time_sync", "intrusion_prevention"):
            self.assertEqual(statuses[check_id], "warn", check_id)
        self.assertLess(report["score"], 30)
        self.assertEqual(report["grade"], "F")
        self.assertEqual(report["headline"], "Critical gaps")
        self.assertEqual(len(report["topActions"]), 6)
        self.assertEqual(report["topActions"][0]["status"], "fail")
        self.assertIn(8787, [p["port"] for p in report["publicPorts"]])
        self.assertIn(3389, [p["port"] for p in report["publicPorts"]])
        self.assertNotIn(9000, [p["port"] for p in report["publicPorts"]])
        port_check = next(c for c in report["checks"] if c["id"] == "public_ports")
        self.assertIn("Vulnwatch API port is public", port_check["detail"])
        self.assertIn("RDP", port_check["detail"])

    def test_public_vulnwatch_port_without_token_is_critical(self) -> None:
        facts = good_facts()
        facts.update(
            {
                "apiHost": "0.0.0.0",
                "listeners": [{"address": "0.0.0.0", "port": 8787, "process": "python3", "public": True}],
            }
        )
        report = evaluate_security(facts)
        statuses = {c["id"]: c["status"] for c in report["checks"]}
        self.assertEqual(statuses["api_bind"], "fail")
        self.assertEqual(statuses["api_token"], "fail")
        self.assertEqual(statuses["public_ports"], "fail")

    def test_token_allows_public_api_but_bind_still_fails(self) -> None:
        facts = good_facts()
        facts.update({"apiHost": "0.0.0.0", "tokenSet": True})
        report = evaluate_security(facts)
        statuses = {c["id"]: c["status"] for c in report["checks"]}
        self.assertEqual(statuses["api_token"], "pass")
        self.assertEqual(statuses["api_bind"], "fail")

    def test_missing_data_gives_unknown_half_credit(self) -> None:
        facts = {
            "hostname": "bare",
            "apiHost": "127.0.0.1",
            "apiPort": 8787,
            "tokenSet": False,
            "autoMode": "off",
            "healthCheck": False,
            "systemdAvailable": False,
            "sshPresent": False,
            "sshd": {},
            "firewallName": "",
            "intrusionName": "",
            "autoUpdates": {"enabled": None, "source": ""},
            "listeners": None,
            "permissions": {},
            "sudoNopasswd": None,
            "sysctl": {},
            "timeSyncActive": False,
            "timeSyncName": "",
        }
        report = evaluate_security(facts)
        statuses = {c["id"]: c["status"] for c in report["checks"]}
        for check_id in ("firewall", "public_ports", "sensitive_perms", "sudo_nopasswd", "kernel_hardening", "auto_updates", "time_sync", "intrusion_prevention"):
            self.assertEqual(statuses[check_id], "unknown", check_id)
        # SSH is not present: no root/password/empty password exposure.
        for check_id in ("ssh_root", "ssh_password", "ssh_empty"):
            self.assertEqual(statuses[check_id], "pass", check_id)
        self.assertGreater(report["score"], 0)
        self.assertLess(report["score"], 70)

    def test_missing_ssh_password_default_is_warn(self) -> None:
        facts = good_facts()
        facts["sshd"] = {"permitrootlogin": "prohibit-password"}
        report = evaluate_security(facts)
        statuses = {c["id"]: c["status"] for c in report["checks"]}
        self.assertEqual(statuses["ssh_root"], "pass")
        self.assertEqual(statuses["ssh_password"], "warn")
        self.assertEqual(statuses["ssh_empty"], "pass")

    def test_sshd_match_block_cannot_hide_global_root_login(self) -> None:
        parsed = parse_sshd_text("Match User bob\nPermitRootLogin no\n")
        self.assertNotIn("permitrootlogin", parsed)

    def test_empty_snapshot_shape(self) -> None:
        empty = empty_security("r510")
        self.assertIsNone(empty["updatedAt"])
        self.assertEqual(empty["checks"], [])
        self.assertEqual(empty["headline"], "Not audited yet")


class SecurityCollectorTests(unittest.TestCase):
    def test_collect_security_reads_host_facts(self) -> None:
        host = FakeHost(
            available=["systemctl", "ss"],
            commands={
                "systemctl": Result(0, "active\n", ""),
                "stat": Result(0, "644\n", ""),
                "ss": Result(
                    0,
                    "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
                    'LISTEN 0 4096 127.0.0.1:8787 0.0.0.0:* users:(("python3",pid=1,fd=3))\n',
                    "",
                ),
                "timedatectl": Result(0, "yes\n", ""),
            },
            files={
                "/etc/ssh/sshd_config": "PermitRootLogin prohibit-password\nPasswordAuthentication no\nPermitEmptyPasswords no\n",
                "/etc/sudoers": "root ALL=(ALL:ALL) ALL\n",
                "/etc/crontab": "17 * * * * root cd / && run-parts /etc/cron.hourly\n",
                "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
                "/etc/shadow": "root:*:19000:0:99999:7:::\n",
                "/etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Unattended-Upgrade "1";\n',
                "/proc/sys/kernel/randomize_va_space": "2\n",
                "/proc/sys/net/ipv4/tcp_syncookies": "1\n",
            },
            os_release={"ID": "debian", "VERSION_ID": "13"},
        )
        base_try_run = host.try_run

        def try_run_with_modes(argv: Any, timeout: float = 30, env: Any = None) -> Result:
            tokens = [str(a) for a in argv]
            if tokens and tokens[0] == "stat":
                mode = "640\n" if tokens[-1] == "/etc/shadow" else "644\n"
                return Result(0, mode, "")
            return base_try_run(argv, timeout=timeout, env=env)

        host.try_run = try_run_with_modes  # type: ignore[method-assign]
        config = Config(host="127.0.0.1", port=8787, auto_patch="critical", health_check=True, token="")
        report = collect_security(config, host)
        self.assertEqual(report["hostname"], "r510-test")
        self.assertIsInstance(report["score"], int)
        statuses = {c["id"]: c["status"] for c in report["checks"]}
        self.assertEqual(statuses["api_bind"], "pass")
        self.assertEqual(statuses["ssh_root"], "pass")
        self.assertEqual(statuses["ssh_password"], "pass")
        self.assertEqual(statuses["ssh_empty"], "pass")
        self.assertEqual(statuses["public_ports"], "pass")
        self.assertEqual(statuses["sensitive_perms"], "pass")
        self.assertEqual(statuses["sudo_nopasswd"], "pass")
        self.assertEqual(statuses["kernel_hardening"], "pass")
        self.assertEqual(statuses["auto_updates"], "pass")
        self.assertEqual(statuses["patch_safety"], "pass")
        self.assertEqual(statuses["auto_patch"], "pass")
        for check_id in ("firewall", "intrusion_prevention", "time_sync"):
            self.assertEqual(statuses[check_id], "pass", check_id)
        self.assertEqual(report["grade"], "A")

    def test_collect_security_flags_public_api_and_bad_ssh(self) -> None:
        host = FakeHost(
            available=["ss"],
            commands={
                "stat": Result(0, "644\n", ""),
                "ss": Result(
                    0,
                    "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
                    'LISTEN 0 128 0.0.0.0:8787 0.0.0.0:* users:(("python3",pid=1,fd=3))\n'
                    'LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:(("redis",pid=2,fd=4))\n',
                    "",
                ),
            },
            files={
                "/etc/ssh/sshd_config": "PermitRootLogin yes\nPasswordAuthentication yes\nPermitEmptyPasswords yes\n",
                "/etc/sudoers": "matt ALL=(ALL) NOPASSWD: ALL\n",
                "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
                "/etc/shadow": "root:*:19000:0:99999:7:::\n",
                "/etc/crontab": "17 * * * * root cd / && run-parts /etc/cron.hourly\n",
                "/etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Unattended-Upgrade "0";\n',
                "/proc/sys/kernel/randomize_va_space": "0\n",
                "/proc/sys/net/ipv4/tcp_syncookies": "0\n",
            },
        )
        base_try_run = host.try_run

        def try_run_with_modes(argv: Any, timeout: float = 30, env: Any = None) -> Result:
            tokens = [str(a) for a in argv]
            if tokens and tokens[0] == "stat":
                mode = "640\n" if tokens[-1] == "/etc/shadow" else "644\n"
                return Result(0, mode, "")
            return base_try_run(argv, timeout=timeout, env=env)

        host.try_run = try_run_with_modes  # type: ignore[method-assign]
        config = Config(host="0.0.0.0", port=8787, auto_patch="off", health_check=False)
        report = collect_security(config, host)
        statuses = {c["id"]: c["status"] for c in report["checks"]}
        self.assertEqual(statuses["api_bind"], "fail")
        self.assertEqual(statuses["api_token"], "fail")
        self.assertEqual(statuses["patch_safety"], "fail")
        self.assertEqual(statuses["ssh_root"], "fail")
        self.assertEqual(statuses["ssh_password"], "warn")
        self.assertEqual(statuses["ssh_empty"], "fail")
        self.assertEqual(statuses["public_ports"], "fail")
        self.assertEqual(statuses["sensitive_perms"], "pass")
        self.assertEqual(statuses["sudo_nopasswd"], "warn")
        self.assertEqual(statuses["kernel_hardening"], "fail")
        self.assertEqual(statuses["auto_updates"], "warn")
        self.assertEqual(statuses["firewall"], "unknown")  # no systemd and no ufw config
        self.assertEqual(report["grade"], "F")
        self.assertIn(6379, [p["port"] for p in report["publicPorts"]])

    def test_collect_security_includes_sshd_include_files(self) -> None:
        host = FakeHost(
            files={
                "/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n",
                "/etc/ssh/sshd_config.d/50-cloud-init.conf": "PermitRootLogin no\n",
            }
        )
        def list_dir(path: str) -> List[str]:
            return ["50-cloud-init.conf"] if path == "/etc/ssh/sshd_config.d" else []
        host.list_dir = list_dir  # type: ignore[method-assign]
        config = Config(host="127.0.0.1", port=8787, auto_patch="critical", health_check=True)
        report = collect_security(config, host)
        root = next(c for c in report["checks"] if c["id"] == "ssh_root")
        self.assertEqual(root["status"], "pass")


class SecurityUiHelperTests(unittest.TestCase):
    def test_tui_security_helpers_sort_and_format(self) -> None:
        snapshot = {
            "updatedAt": 1000,
            "score": 62,
            "headline": "At risk",
            "summary": {"pass": 1, "warn": 0, "fail": 1, "unknown": 0},
            "checks": [
                {"id": "ok", "title": "Good check", "category": "SSH", "severity": "low", "status": "pass", "detail": "fine", "recommendation": "keep"},
                {"id": "bad", "title": "Bad check", "category": "SSH", "severity": "critical", "status": "fail", "detail": "root login is on", "recommendation": "turn it off"},
            ],
            "topActions": [{"id": "bad"}],
        }
        ordered = tui.security_checks(snapshot)
        self.assertEqual([c["id"] for c in ordered], ["bad", "ok"])
        lines = tui.security_detail_lines(snapshot, ordered[0], 70)
        joined = "\n".join(lines)
        self.assertIn("Score 62/100", joined)
        self.assertIn("[FAIL] Bad check", joined)
        self.assertIn("Recommendation: turn it off", joined)
        self.assertEqual(tui.security_detail_lines({"updatedAt": None, "checks": []}, None), ["SERVER PROTECTION: no audit yet. Press s to scan and build the security report."])

    def test_shortcut_footer_wraps_and_keeps_every_key_readable(self) -> None:
        expected_keys = {
            "issues": ("[s] scan", "[p] patch", "[P] patch all", "[w] watch", "[v] guard", "[h] helper", "[?] help", "[q] quit"),
            "watch": ("[w] issues", "[1] all", "[2] KEV", "[3] NVD", "[4] news", "[v] guard", "[h] helper", "[q] quit"),
            "security": ("[v] issues", "[w] watch", "[h] helper", "[s] scan", "[r] refresh", "[?] help", "[q] quit"),
        }
        for width in (80, 100, 128, 160):
            for view, keys in expected_keys.items():
                compact = tui.compact_shortcut_line(view, width)
                self.assertLessEqual(len(compact), width)
                self.assertTrue(compact.startswith("KEYS:"))
                for essential in ("s scan", "? help", "q quit"):
                    self.assertIn(essential, compact)
                lines = tui.shortcut_lines(view, width)
                self.assertTrue(lines)
                self.assertLessEqual(len(lines), 3)
                self.assertTrue(lines[0].startswith("SHORTCUTS:"))
                for line in lines:
                    self.assertLessEqual(len(line), width, (width, view, line))
                joined = "\n".join(lines)
                for key in keys:
                    self.assertIn(key, joined, (width, view, key))


if __name__ == "__main__":
    unittest.main()
