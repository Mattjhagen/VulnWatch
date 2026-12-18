"""Read-only server protection audit for Vulnwatch.

These checks inspect the local host and report a posture score. They never
change firewall rules, SSH settings, users or service files. Any fix must be
chosen by the server owner, because a wrong remote change can lock them out.

The Ops Center training simulator is completely separate from this module and
never calls it, or any other part of the live scanner.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import posixpath
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from .sysinfo import _list_dir, _read_file, _run, _safe_call

SECURITY_VERSION = 1

HIGH_RISK_PORTS: Dict[int, str] = {
    21: "FTP",
    23: "Telnet",
    135: "MSRPC",
    139: "NetBIOS",
    445: "SMB",
    3389: "RDP",
    5900: "VNC",
    5985: "WinRM",
    5986: "WinRM TLS",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

CHECK_WEIGHTS = {
    "api_bind": 15,
    "api_token": 6,
    "patch_safety": 15,
    "auto_patch": 8,
    "ssh_root": 15,
    "ssh_empty": 10,
    "ssh_password": 8,
    "firewall": 12,
    "public_ports": 12,
    "sensitive_perms": 12,
    "sudo_nopasswd": 6,
    "kernel_hardening": 6,
    "auto_updates": 8,
    "time_sync": 4,
    "intrusion_prevention": 5,
}


def _now_ms() -> int:
    return int(time.time() * 1000)


def empty_security(hostname: str = "server") -> Dict[str, Any]:
    return {
        "version": SECURITY_VERSION,
        "updatedAt": None,
        "hostname": hostname,
        "score": None,
        "grade": "?",
        "headline": "Not audited yet",
        "summary": {"pass": 0, "warn": 0, "fail": 0, "unknown": 0},
        "checks": [],
        "topActions": [],
        "publicPorts": [],
    }


def host_is_loopback(host: str) -> bool:
    value = str(host or "").strip().lower()
    if value in ("", "localhost", "::1"):
        return True
    if value.startswith("127."):
        return True
    try:
        ip = ipaddress.ip_address(value)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped.is_loopback
        return ip.is_loopback
    except ValueError:
        return False


def parse_sshd_text(text: str) -> Dict[str, str]:
    """Return global sshd directives. The first value wins, as in OpenSSH."""
    directives: Dict[str, str] = {}
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        key = parts[0].lower()
        value = parts[1].split("#", 1)[0].strip().strip('"').strip("'")
        if key == "match":
            break
        if key not in ("include",) and key not in directives:
            directives[key] = value
    return directives


def sshd_combined_text(host: Any) -> Optional[str]:
    """Read sshd_config plus Include files in order. None means no sshd config."""
    main = _read_file(host, "/etc/ssh/sshd_config")
    if main is None:
        return None
    lines: List[str] = []
    for raw in main.splitlines():
        stripped = raw.strip()
        if stripped and not stripped.startswith("#") and stripped.lower().startswith("include "):
            patterns = stripped.split(None, 1)[1].split()
            for pattern in patterns:
                folder = posixpath.dirname(pattern) or "/etc/ssh"
                mask = posixpath.basename(pattern)
                for name in _list_dir(host, folder):
                    if fnmatch.fnmatch(name, mask):
                        included = _read_file(host, posixpath.join(folder, name))
                        if included:
                            lines.append(included)
            continue
        lines.append(raw)
    return "\n".join(lines)


def _ip_is_loopback(address: str) -> bool:
    value = str(address or "").strip().strip("[]")
    zone_split = value.split("%", 1)[0].lower()
    if zone_split in ("", "*", "localhost"):
        return zone_split == "localhost"
    try:
        ip = ipaddress.ip_address(zone_split)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return ip.is_loopback


def parse_ss_listeners(text: str) -> List[Dict[str, Any]]:
    """Parse `ss -tulpn` output into listener records."""
    seen = set()
    out: List[Dict[str, Any]] = []
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line or line.lower().startswith(("netid", "state", "recv-q")):
            continue
        tokens = line.split()
        local = None
        for token in tokens:
            if re.match(r"^(\*|\[?[0-9a-fA-F:.]+(?:\]|%[^:]+)?):\d+$", token):
                local = token
                break
        if local is None:
            continue
        addr, port_text = local.rsplit(":", 1)
        try:
            port = int(port_text)
        except ValueError:
            continue
        process = ""
        match = re.search(r'users:\(\("([^"]+)"', line)
        if match:
            process = match.group(1)
        key = (addr, port, process)
        if key in seen:
            continue
        seen.add(key)
        out.append({"address": addr.strip("[]"), "port": port, "process": process, "public": not _ip_is_loopback(addr)})
    return out


def parse_sudoers_nopasswd(text: str) -> int:
    count = 0
    for raw in str(text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if re.search(r"NOPASSWD\s*:", line):
            count += 1
    return count


def parse_auto_upgrades(text: str) -> bool:
    for raw in str(text or "").splitlines():
        line = raw.split("//", 1)[0].strip()
        match = re.match(r'APT::Periodic::Unattended-Upgrade\s+"?([0-9]+)"?\s*;', line)
        if match and int(match.group(1)) > 0:
            return True
    return False


def _service_active(host: Any, names: Tuple[str, ...]) -> Tuple[bool, str]:
    if not _safe_call(host, "which", lambda *_a, **_k: None)("systemctl"):
        return False, ""
    for name in names:
        rc, out, _ = _run(host, ["systemctl", "is-active", name], 3)
        text = out.strip().lower()
        if rc == 0 and text.startswith("active"):
            return True, name
        if text == "active":
            return True, name
    return False, ""


def _service_enabled(host: Any, names: Tuple[str, ...]) -> Tuple[bool, str]:
    if not _safe_call(host, "which", lambda *_a, **_k: None)("systemctl"):
        return False, ""
    for name in names:
        rc, out, _ = _run(host, ["systemctl", "is-enabled", name], 3)
        if out.strip().lower().startswith("enabled"):
            return True, name
    return False, ""


def _file_mode(host: Any, path: str) -> Optional[int]:
    rc, out, _ = _run(host, ["stat", "-c", "%a", path], 3)
    if rc == 0:
        raw = out.strip().splitlines()[0].strip() if out.strip() else ""
        if raw and re.match(r"^[0-7]{3,4}$", raw):
            try:
                return int(raw, 8) & 0o7777
            except ValueError:
                pass
    real = getattr(host, "_path", None)
    if callable(real):
        try:
            import os

            return os.stat(real(path)).st_mode & 0o7777
        except OSError:
            return None
    return None


def _read_int(host: Any, path: str) -> Optional[int]:
    text = _read_file(host, path)
    if text is None:
        return None
    try:
        return int(text.strip().splitlines()[0])
    except (ValueError, IndexError):
        return None


def collect_facts(config: Any, host: Any, auto_mode: Optional[str] = None) -> Dict[str, Any]:
    systemd = bool(_safe_call(host, "which", lambda *_a, **_k: None)("systemctl"))
    ssh_text = sshd_combined_text(host)
    sshd = parse_sshd_text(ssh_text) if ssh_text is not None else {}
    ssh_active = _service_active(host, ("ssh", "sshd"))[0] if systemd else False

    firewall_name = ""
    if systemd:
        active, name = _service_active(host, ("ufw", "firewalld", "nftables", "iptables", "netfilter-persistent"))
        if active:
            firewall_name = name
    if not firewall_name:
        ufw_conf = _read_file(host, "/etc/ufw/ufw.conf") or ""
        if re.search(r"^\s*ENABLED\s*=\s*\"?yes\"?", ufw_conf, re.IGNORECASE | re.MULTILINE):
            firewall_name = "ufw (config)"

    intrusion_name = ""
    if systemd:
        active, name = _service_active(host, ("fail2ban", "sshguard", "crowdsec"))
        if active:
            intrusion_name = name

    listeners: Optional[List[Dict[str, Any]]] = None
    if _safe_call(host, "which", lambda *_a, **_k: None)("ss"):
        rc, out, _ = _run(host, ["ss", "-H", "-tulpn"], 8)
        if rc != 0 or not out.strip():
            rc, out, _ = _run(host, ["ss", "-tulpn"], 8)
        if rc == 0 and out.strip():
            listeners = parse_ss_listeners(out)
        elif rc == 0:
            listeners = []

    permissions: Dict[str, Optional[int]] = {}
    for path in ("/etc/shadow", "/etc/passwd", "/etc/ssh/sshd_config", "/etc/sudoers", "/etc/crontab"):
        if _read_file(host, path) is not None or getattr(host, "path_exists", lambda _p: False)(path):
            permissions[path] = _file_mode(host, path)

    sudoers_text: Optional[str] = None
    count = 0
    any_file = False
    main_sudoers = _read_file(host, "/etc/sudoers")
    if main_sudoers is not None:
        any_file = True
        count += parse_sudoers_nopasswd(main_sudoers)
    for name in _list_dir(host, "/etc/sudoers.d"):
        if name.startswith(".") or name.endswith("~") or "." in name:
            continue
        text = _read_file(host, posixpath.join("/etc/sudoers.d", name))
        if text is not None:
            any_file = True
            count += parse_sudoers_nopasswd(text)
    if any_file:
        sudoers_text = str(count)

    auto_updates: Dict[str, Any] = {"enabled": None, "source": ""}
    for path in ("/etc/apt/apt.conf.d/20auto-upgrades", "/etc/apt/apt.conf.d/10periodic"):
        text = _read_file(host, path)
        if text is not None and parse_auto_upgrades(text):
            auto_updates = {"enabled": True, "source": path}
            break
    if auto_updates["enabled"] is None and systemd:
        enabled, name = _service_enabled(host, ("unattended-upgrades", "dnf-automatic.timer", "dnf-automatic"))
        if enabled:
            auto_updates = {"enabled": True, "source": f"systemd: {name}"}
    if auto_updates["enabled"] is None:
        for path in ("/etc/apt/apt.conf.d/20auto-upgrades", "/etc/apt/apt.conf.d/10periodic"):
            text = _read_file(host, path)
            if text is not None:
                auto_updates = {"enabled": False, "source": path}
                break
    if auto_updates["enabled"] is None and systemd:
        # yum/dnf config can count as configured but disabled.
        for path in ("/etc/dnf/automatic.conf", "/etc/yum.conf"):
            text = _read_file(host, path)
            if text is not None and re.search(r"^\s*upgrade_type\s*=", text, re.MULTILINE):
                auto_updates = {"enabled": False, "source": path}
                break

    time_sync_active = False
    time_sync_name = ""
    if systemd:
        time_sync_active, time_sync_name = _service_active(host, ("systemd-timesyncd", "chrony", "chronyd", "ntp", "ntpsec", "openntpd"))
    if not time_sync_active:
        rc, out, _ = _run(host, ["timedatectl", "show", "-p", "NTPSynchronized", "--value"], 3)
        if rc == 0 and out.strip().lower() == "yes":
            time_sync_active, time_sync_name = True, "timedatectl"

    return {
        "hostname": str(getattr(host, "hostname", "server")),
        "apiHost": str(getattr(config, "host", "127.0.0.1")),
        "apiPort": int(getattr(config, "port", 8787)),
        "tokenSet": bool(str(getattr(config, "token", "") or "").strip()),
        "autoMode": str(auto_mode if auto_mode is not None else getattr(config, "auto_patch", "critical")),
        "healthCheck": bool(getattr(config, "health_check", True)),
        "systemdAvailable": systemd,
        "sshPresent": ssh_text is not None,
        "sshActive": ssh_active,
        "sshd": sshd,
        "firewallName": firewall_name,
        "intrusionName": intrusion_name,
        "autoUpdates": auto_updates,
        "listeners": listeners,
        "permissions": permissions,
        "sudoNopasswd": int(sudoers_text) if sudoers_text is not None else None,
        "sysctl": {
            "randomize_va_space": _read_int(host, "/proc/sys/kernel/randomize_va_space"),
            "tcp_syncookies": _read_int(host, "/proc/sys/net/ipv4/tcp_syncookies"),
        },
        "timeSyncActive": time_sync_active,
        "timeSyncName": time_sync_name,
    }


def _check(check_id: str, title: str, category: str, severity: str, status: str, detail: str, recommendation: str) -> Dict[str, Any]:
    return {
        "id": check_id,
        "title": title,
        "category": category,
        "severity": severity,
        "status": status,
        "detail": detail,
        "recommendation": recommendation,
        "weight": CHECK_WEIGHTS.get(check_id, 5),
    }


def evaluate_security(facts: Dict[str, Any], now_ms: Optional[int] = None) -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []
    api_host = str(facts.get("apiHost") or "127.0.0.1")
    api_port = int(facts.get("apiPort") or 8787)
    api_loopback = host_is_loopback(api_host)
    token_set = bool(facts.get("tokenSet"))

    if api_loopback:
        checks.append(_check("api_bind", "Vulnwatch API stays on loopback", "Vulnwatch", "critical", "pass", f"Web UI and API listen only on {api_host}:{api_port}. Use an SSH tunnel to reach them.", "Keep VULNWATCH_HOST on 127.0.0.1 and use an SSH tunnel or an authenticating reverse proxy."))
    else:
        checks.append(_check("api_bind", "Vulnwatch API stays on loopback", "Vulnwatch", "critical", "fail", f"Web UI and API listen on {api_host}:{api_port}, not a loopback address. Other machines may reach the tracker and its controls.", "Set VULNWATCH_HOST=127.0.0.1 and reach it through an SSH tunnel, then restart the service."))

    if token_set:
        checks.append(_check("api_token", "API requires a bearer token", "Vulnwatch", "high", "pass", "VULNWATCH_TOKEN is set, so API requests need the token.", "Keep the token private."))
    elif api_loopback:
        checks.append(_check("api_token", "API requires a bearer token", "Vulnwatch", "high", "pass", "API is loopback-only, so a token is optional while it stays local.", "Set VULNWATCH_TOKEN before you expose the API through a proxy."))
    else:
        checks.append(_check("api_token", "API requires a bearer token", "Vulnwatch", "high", "fail", "The API is reachable from other machines without a bearer token.", "Set VULNWATCH_TOKEN and keep the service on 127.0.0.1."))

    if facts.get("healthCheck", True):
        checks.append(_check("patch_safety", "Patch safety checks are enabled", "Patching", "critical", "pass", "Disk, dpkg, apt simulation and service health checks run before and after patching.", "Keep VULNWATCH_HEALTH_CHECK=1."))
    else:
        checks.append(_check("patch_safety", "Patch safety checks are enabled", "Patching", "critical", "fail", "Health checks are off. Vulnwatch will patch without checking disk space, package removals or service health.", "Set VULNWATCH_HEALTH_CHECK=1 and restart the service."))

    auto_mode = str(facts.get("autoMode") or "critical").lower()
    if auto_mode in ("critical", "all"):
        qualifier = "critical" if auto_mode == "critical" else "all eligible"
        checks.append(_check("auto_patch", "Automatic security patching is on", "Patching", "high", "pass", f"Auto-patch mode is {auto_mode}: {qualifier} package issues are patched after safety checks.", "Keep auto-patch on so critical fixes do not wait."))
    else:
        checks.append(_check("auto_patch", "Automatic security patching is on", "Patching", "high", "warn", "Auto-patch is off. Critical fixes wait for a manual action.", "Set VULNWATCH_AUTO_PATCH=critical (or use 'a' in the TUI)."))

    sshd = facts.get("sshd") if isinstance(facts.get("sshd"), dict) else {}
    ssh_present = bool(facts.get("sshPresent"))
    if not ssh_present:
        checks.append(_check("ssh_root", "SSH root login is disabled", "SSH", "critical", "pass", "OpenSSH server config not found; SSH may not be installed.", "Keep remote admin access limited to keys."))
        checks.append(_check("ssh_password", "SSH password login is disabled", "SSH", "high", "pass", "OpenSSH server config not found; no password login is exposed.", "Use SSH keys for remote admin access."))
        checks.append(_check("ssh_empty", "SSH empty passwords are disabled", "SSH", "critical", "pass", "OpenSSH server config not found.", "Keep PermitEmptyPasswords set to no if you install SSH."))
    else:
        root_value = str(sshd.get("permitrootlogin", "")).strip().lower()
        if root_value in ("no", "prohibit-password", "without-password"):
            checks.append(_check("ssh_root", "SSH root login is disabled", "SSH", "critical", "pass", f"PermitRootLogin is {root_value}.", "Use a normal user with sudo for remote admin work."))
        elif root_value == "yes":
            checks.append(_check("ssh_root", "SSH root login is disabled", "SSH", "critical", "fail", "PermitRootLogin is yes. The root account can log in over SSH.", "Set PermitRootLogin prohibit-password (or no) in sshd_config, test with a second session, then reload sshd."))
        elif not root_value:
            checks.append(_check("ssh_root", "SSH root login is disabled", "SSH", "critical", "pass", "PermitRootLogin is not set. OpenSSH defaults to prohibit-password.", "Keep PermitRootLogin no or prohibit-password."))
        else:
            checks.append(_check("ssh_root", "SSH root login is disabled", "SSH", "critical", "warn", f"PermitRootLogin is set to an unusual value: {root_value}.", "Set PermitRootLogin prohibit-password or no."))

        password_value = str(sshd.get("passwordauthentication", "")).strip().lower()
        if password_value == "no":
            checks.append(_check("ssh_password", "SSH password login is disabled", "SSH", "high", "pass", "PasswordAuthentication is no. Key login is required.", "Keep key-only SSH login and protect private keys."))
        elif password_value == "yes":
            checks.append(_check("ssh_password", "SSH password login is disabled", "SSH", "high", "warn", "PasswordAuthentication is yes. An attacker can try stolen or guessed passwords over SSH.", "Install your SSH key, set PasswordAuthentication no, test a second session, then reload sshd."))
        elif not password_value:
            checks.append(_check("ssh_password", "SSH password login is disabled", "SSH", "high", "warn", "PasswordAuthentication is not set. OpenSSH defaults to allowing password login.", "Set PasswordAuthentication no after you confirm key login works."))
        else:
            checks.append(_check("ssh_password", "SSH password login is disabled", "SSH", "high", "warn", f"PasswordAuthentication is set to {password_value}.", "Set PasswordAuthentication no."))

        empty_value = str(sshd.get("permitemptypasswords", "")).strip().lower()
        if empty_value == "yes":
            checks.append(_check("ssh_empty", "SSH empty passwords are disabled", "SSH", "critical", "fail", "PermitEmptyPasswords is yes. Accounts with an empty password can log in over SSH.", "Set PermitEmptyPasswords no and check for accounts with empty passwords."))
        else:
            checks.append(_check("ssh_empty", "SSH empty passwords are disabled", "SSH", "critical", "pass", "PermitEmptyPasswords is not enabled.", "Keep PermitEmptyPasswords set to no."))

    firewall_name = str(facts.get("firewallName") or "")
    if firewall_name:
        checks.append(_check("firewall", "Host firewall is active", "Network", "high", "pass", f"Host firewall is active ({firewall_name}).", "Keep only the ports that must be public."))
    elif facts.get("systemdAvailable"):
        checks.append(_check("firewall", "Host firewall is active", "Network", "high", "warn", "No active host firewall detected (ufw, firewalld, nftables or iptables).", "Enable a host firewall and allow only needed ports. Keep your SSH session open and test rules before you close it."))
    else:
        checks.append(_check("firewall", "Host firewall is active", "Network", "high", "unknown", "Could not check host firewall state on this system.", "Check that a host firewall is active on the server."))

    listeners = facts.get("listeners")
    public_ports: List[Dict[str, Any]] = []
    if not isinstance(listeners, list):
        checks.append(_check("public_ports", "Public listening ports are limited", "Network", "critical", "unknown", "Could not read listening ports with ss.", "Run 'ss -tulpn' on the server and review services bound to public addresses."))
    else:
        public_ports = [item for item in listeners if isinstance(item, dict) and item.get("public")]
        risky = []
        for item in public_ports:
            port = int(item.get("port") or 0)
            if port == api_port:
                risky.append({"port": port, "process": str(item.get("process") or ""), "reason": "Vulnwatch API port is public"})
            elif port in HIGH_RISK_PORTS:
                risky.append({"port": port, "process": str(item.get("process") or ""), "reason": HIGH_RISK_PORTS[port]})
        if risky:
            detail = "; ".join(f"port {r['port']} {r['reason']} {('(' + r['process'] + ')') if r['process'] else ''}".strip() for r in risky[:6])
            checks.append(_check("public_ports", "Public listening ports are limited", "Network", "critical", "fail", "Risky public listener(s): " + detail + ".", "Stop the service or bind it to 127.0.0.1. Restrict the port with a firewall if it must stay."))
        elif public_ports:
            listing = ", ".join(f"{item['port']} ({item['process'] or 'unknown'})" for item in public_ports[:10])
            checks.append(_check("public_ports", "Public listening ports are limited", "Network", "critical", "pass", "Public listeners: " + listing + ". No high-risk port was found.", "Keep only services that must face the internet and patch them quickly."))
        else:
            checks.append(_check("public_ports", "Public listening ports are limited", "Network", "critical", "pass", "No public listeners found; services bind to loopback only.", "Keep services on 127.0.0.1 unless they must be public."))

    modes = facts.get("permissions") if isinstance(facts.get("permissions"), dict) else {}
    mode_values = {k: v for k, v in modes.items() if isinstance(v, int)}
    if not mode_values:
        checks.append(_check("sensitive_perms", "System file permissions are safe", "System", "critical", "unknown", "Could not read file permissions for /etc/shadow, /etc/passwd, sshd_config or sudoers.", "Check that /etc/shadow, /etc/passwd, sshd_config and sudoers are owned by root and not writable by other users."))
    else:
        problems: List[str] = []
        shadow = mode_values.get("/etc/shadow")
        if shadow is not None and ((shadow & 0o007) != 0 or (shadow & 0o020) != 0):
            problems.append(f"/etc/shadow mode {shadow:o}")
        for path in ("/etc/passwd", "/etc/ssh/sshd_config", "/etc/sudoers", "/etc/crontab"):
            mode = mode_values.get(path)
            if mode is not None and (mode & 0o022) != 0:
                problems.append(f"{path} mode {mode:o}")
        if problems:
            checks.append(_check("sensitive_perms", "System file permissions are safe", "System", "critical", "fail", "Unsafe permissions: " + ", ".join(problems) + ".", "Set these files to root ownership with mode 640 for /etc/shadow and 644 for config files, then review who changed them."))
        else:
            checks.append(_check("sensitive_perms", "System file permissions are safe", "System", "critical", "pass", "Key system files have safe permissions (/etc/shadow, /etc/passwd, sshd_config, sudoers).", "Keep root-owned files non-writable by other users."))

    nopasswd = facts.get("sudoNopasswd")
    if nopasswd is None:
        checks.append(_check("sudo_nopasswd", "Sudo does not allow passwordless commands", "Privilege", "high", "unknown", "Could not read sudoers (the service may not have root access).", "Review /etc/sudoers and /etc/sudoers.d for NOPASSWD entries."))
    elif int(nopasswd) > 0:
        checks.append(_check("sudo_nopasswd", "Sudo does not allow passwordless commands", "Privilege", "high", "warn", f"{int(nopasswd)} sudo rule(s) allow NOPASSWD. A stolen login could run those commands without a password.", "Review /etc/sudoers and /etc/sudoers.d. Remove NOPASSWD where a password can be used."))
    else:
        checks.append(_check("sudo_nopasswd", "Sudo does not allow passwordless commands", "Privilege", "high", "pass", "No NOPASSWD rules found in sudoers.", "Keep sudo password prompts on for admin users."))

    sysctl = facts.get("sysctl") if isinstance(facts.get("sysctl"), dict) else {}
    aslr = sysctl.get("randomize_va_space")
    syncookies = sysctl.get("tcp_syncookies")
    if aslr is None and syncookies is None:
        checks.append(_check("kernel_hardening", "Kernel hardening values are on", "System", "medium", "unknown", "Could not read kernel hardening values from /proc/sys.", "Check kernel.randomize_va_space=2 and net.ipv4.tcp_syncookies=1."))
    else:
        issues: List[str] = []
        hard_fail = False
        if aslr is not None and int(aslr) < 2:
            issues.append(f"randomize_va_space is {aslr} (want 2)")
            hard_fail = int(aslr) == 0
        if syncookies is not None and int(syncookies) == 0:
            issues.append("tcp_syncookies is 0 (want 1)")
        if issues:
            checks.append(_check("kernel_hardening", "Kernel hardening values are on", "System", "medium", "fail" if hard_fail else "warn", "Weak kernel setting: " + "; ".join(issues) + ".", "Set kernel.randomize_va_space=2 and net.ipv4.tcp_syncookies=1 in sysctl, then apply them."))
        else:
            checks.append(_check("kernel_hardening", "Kernel hardening values are on", "System", "medium", "pass", "Address space randomisation (ASLR) is on and TCP SYN cookies are enabled.", "Keep kernel security defaults on."))

    auto_updates = facts.get("autoUpdates") if isinstance(facts.get("autoUpdates"), dict) else {}
    if auto_updates.get("enabled") is True:
        checks.append(_check("auto_updates", "Automatic security updates are enabled", "Updates", "medium", "pass", f"Automatic updates are enabled ({auto_updates.get('source') or 'system policy'}).", "Keep unattended security updates enabled."))
    elif auto_updates.get("enabled") is False:
        checks.append(_check("auto_updates", "Automatic security updates are enabled", "Updates", "medium", "warn", "Automatic security updates are not enabled.", "Install and enable unattended-upgrades (Debian/Ubuntu) or your distro equivalent."))
    else:
        checks.append(_check("auto_updates", "Automatic security updates are enabled", "Updates", "medium", "unknown", "Could not determine automatic update status.", "Enable unattended-upgrades or your distro equivalent."))

    if facts.get("timeSyncActive"):
        checks.append(_check("time_sync", "System clock sync is active", "System", "low", "pass", f"Time sync is active ({facts.get('timeSyncName') or 'system clock service'}). Accurate time makes logs and TLS checks reliable.", "Keep time sync active."))
    elif facts.get("systemdAvailable"):
        checks.append(_check("time_sync", "System clock sync is active", "System", "low", "warn", "No active time sync service found (systemd-timesyncd, chrony or ntp).", "Enable systemd-timesyncd or chrony."))
    else:
        checks.append(_check("time_sync", "System clock sync is active", "System", "low", "unknown", "Could not check time sync status.", "Check that a time sync service is active."))

    intrusion_name = str(facts.get("intrusionName") or "")
    if intrusion_name:
        checks.append(_check("intrusion_prevention", "Intrusion prevention is active", "Network", "medium", "pass", f"Intrusion prevention is active ({intrusion_name}).", "Keep rules updated and monitor bans."))
    elif facts.get("systemdAvailable"):
        checks.append(_check("intrusion_prevention", "Intrusion prevention is active", "Network", "medium", "warn", "No active brute-force protection service found (fail2ban, sshguard or CrowdSec).", "Consider fail2ban or CrowdSec for SSH and exposed login pages."))
    else:
        checks.append(_check("intrusion_prevention", "Intrusion prevention is active", "Network", "medium", "unknown", "Could not check intrusion prevention services.", "Check that fail2ban, sshguard or CrowdSec is active if SSH is exposed."))

    summary = {"pass": 0, "warn": 0, "fail": 0, "unknown": 0}
    earned = 0
    total = 0
    for check in checks:
        status = check["status"]
        summary[status] = summary.get(status, 0) + 1
        weight = int(check.get("weight") or 0)
        total += weight
        if status == "pass":
            earned += weight
        elif status in ("warn", "unknown"):
            earned += weight * 0.5
    score = int(round(100.0 * earned / total)) if total else 0
    if score >= 90:
        grade, headline = "A", "Well protected"
    elif score >= 80:
        grade, headline = "B", "Mostly protected"
    elif score >= 65:
        grade, headline = "C", "Needs attention"
    elif score >= 50:
        grade, headline = "D", "At risk"
    else:
        grade, headline = "F", "Critical gaps"

    bad = [c for c in checks if c["status"] in ("fail", "warn")]
    bad.sort(key=lambda c: (0 if c["status"] == "fail" else 1, SEVERITY_RANK.get(c["severity"], 9), -int(c.get("weight") or 0)))
    top_actions = [
        {
            "id": c["id"],
            "title": c["title"],
            "status": c["status"],
            "severity": c["severity"],
            "recommendation": c["recommendation"],
        }
        for c in bad[:6]
    ]
    return {
        "version": SECURITY_VERSION,
        "updatedAt": now_ms if now_ms is not None else _now_ms(),
        "hostname": str(facts.get("hostname") or "server"),
        "score": score,
        "grade": grade,
        "headline": headline,
        "summary": summary,
        "checks": checks,
        "topActions": top_actions,
        "publicPorts": public_ports,
    }


def collect_security(config: Any, host: Any, auto_mode: Optional[str] = None) -> Dict[str, Any]:
    facts = collect_facts(config, host, auto_mode=auto_mode)
    return evaluate_security(facts)


def security_detail_lines(check: Optional[Dict[str, Any]], width: int = 80) -> List[str]:
    """Short text description of one security check, for TUI/CLI use."""
    if not check:
        return ["No security check selected."]
    width = max(30, int(width))
    lines = [f"[{str(check.get('status', 'unknown')).upper()}] {check.get('title', '')}", f"Severity: {str(check.get('severity', 'info')).upper()}  Category: {check.get('category', '')}"]
    detail = str(check.get("detail") or "")
    rec = str(check.get("recommendation") or "")
    lines.append("")
    lines.append("Detail:")
    lines.extend(_wrap(detail, width))
    if rec:
        lines.append("")
        lines.append("Recommendation:")
        lines.extend(_wrap(rec, width))
    return lines


def _wrap(text: str, width: int) -> List[str]:
    words = str(text or "").split()
    if not words:
        return [""]
    out: List[str] = []
    current = ""
    for word in words:
        candidate = word if not current else current + " " + word
        if len(candidate) <= width:
            current = candidate
        else:
            if current:
                out.append(current)
            current = word
    if current:
        out.append(current)
    return out
