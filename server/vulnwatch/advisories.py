"""Built-in advisories and version rules.

The PHP rules cover the 17 December 2026 PHP security release (15 CVEs fixed
in 8.2.37, 8.3.38, 8.4.29, 8.5.14 and 8.6.1). They are local and work without
network access. OS package findings come from OSV.dev (see scanner.py).
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

SEVERITY_PRIORITY = {"critical": 1, "high": 2, "medium": 3, "low": 4}
PRIORITY_SEVERITY = {1: "critical", 2: "high", 3: "medium", 4: "low"}

# Fixed release for each supported branch in the December 2026 release.
PHP_FIXED = {
    "8.2": "8.2.37",
    "8.3": "8.3.38",
    "8.4": "8.4.29",
    "8.5": "8.5.14",
    "8.6": "8.6.1",
}

PHP_RELEASE_URL = "https://www.php.net/archive/2026.php#2026-12-17-1"

# id, GHSA (when known), component, severity, CVSS v4, short title, summary,
# precondition. All 15 are fixed by every supported branch release above.
PHP_ADVISORIES: List[Dict[str, Any]] = [
    {
        "id": "CVE-2026-151070",
        "ghsa": "GHSA-2pc2-jj6q-5rph",
        "component": "MySQLnd",
        "severity": "critical",
        "cvss": "CVSS v4 9.3",
        "title": "SQL injection via gb18030 escaping",
        "summary": "MySQL string escaping bypass when the connection uses the gb18030 character set can lead to SQL injection. Applications using mysqli_real_escape_string(), PDO::quote() or PDO_MySQL emulated prepares are exposed.",
        "precondition": "A MySQL connection using the gb18030 charset, with request data passed through escaping or emulated prepared statements. Server-side prepared statements are not affected.",
    },
    {
        "id": "CVE-2026-128988",
        "ghsa": "GHSA-8w5p-3fr7-83xp",
        "component": "Standard (shell escaping)",
        "severity": "critical",
        "cvss": "CVSS v4 9.2",
        "title": "command injection via legacy charsets",
        "summary": "Shell escaping bypass with legacy multibyte charsets can lead to command injection through escapeshellcmd() or the fifth argument of mail().",
        "precondition": "PHP or the shell uses a legacy multibyte locale (GBK, GB18030, Big5, Shift_JIS, or a Windows double-byte code page) and request data reaches escapeshellcmd() or mail()'s fifth argument. C and UTF-8 locales are not affected.",
    },
    {
        "id": "CVE-2026-151113",
        "ghsa": "GHSA-6mvj-rw88-vq2q",
        "component": "Apache module (mod_php)",
        "severity": "critical",
        "cvss": "CVSS v4 9.2",
        "title": "use-after-free during Apache internal redirects",
        "summary": "An unauthenticated remote attacker can crash the worker and possibly run code through a malformed chunked multipart request when Apache redirects inside an active PHP request.",
        "precondition": "PHP runs as the Apache module (mod_php) with a reachable internal redirect, such as a PHP-backed ErrorDocument. PHP-FPM and PHP-CGI are not affected.",
    },
    {
        "id": "CVE-2026-150630",
        "ghsa": "GHSA-q3c8-9r63-7m6r",
        "component": "Apache module (mod_php)",
        "severity": "critical",
        "cvss": "CVSS v4 9.2",
        "title": "memory corruption after an aborted include",
        "summary": "Memory corruption can occur after a PHP script included through virtual() or SSI is aborted. A worker can crash, leak memory, or possibly run code.",
        "precondition": "PHP runs as the Apache module (mod_php) and the application includes PHP through virtual() or SSI. PHP-FPM and PHP-CGI are not affected.",
    },
    {
        "id": "CVE-2026-150691",
        "ghsa": "GHSA-72xx-jh52-448m",
        "component": "OPcache JIT",
        "severity": "critical",
        "cvss": "CVSS v4 9.2",
        "title": "JIT memory corruption after a process dies mid-compile",
        "summary": "Stale pointers left in shared OPcache memory after a process is terminated during JIT compilation can corrupt memory in other workers.",
        "precondition": "OPcache JIT is enabled (it is off by default), the cache is shared by FPM or mod_php workers, and a process is killed during compilation.",
    },
    {
        "id": "CVE-2024-8928",
        "ghsa": "GHSA-626f-5vcj-8h2p",
        "component": "Core",
        "severity": "high",
        "cvss": "CVSS v4 8.7",
        "title": "temp files from aborted requests can fill the disk",
        "summary": "Temporary files left behind by aborted requests can fill the disk or inode table when PHP runs under FPM, CGI or LiteSpeed.",
        "precondition": "No special configuration is needed under PHP-FPM, CGI or LiteSpeed.",
    },
    {
        "id": "CVE-2026-150185",
        "ghsa": "GHSA-m3cg-vcm6-v2vc",
        "component": "Standard (shell escaping)",
        "severity": "high",
        "cvss": "CVSS v4 8.7",
        "title": "stale multibyte state can hang shell escaping",
        "summary": "Stale multibyte state in shell escaping can hang requests on thread-safe (ZTS) builds.",
        "precondition": "A thread-safe (ZTS) PHP build and the affected shell-escaping path.",
    },
    {
        "id": "CVE-2026-150739",
        "ghsa": "GHSA-2cjx-4p9f-p5vq",
        "component": "Date",
        "severity": "high",
        "cvss": "CVSS v4 8.2",
        "title": "unbounded loop in DateTimeZone::getTransitions()",
        "summary": "An unbounded loop in DateTimeZone::getTransitions() can lead to denial of service.",
        "precondition": "An attacker can influence the arguments passed to DateTimeZone::getTransitions().",
    },
    {
        "id": "CVE-2026-150690",
        "ghsa": "",
        "component": "OPcache",
        "severity": "medium",
        "cvss": "",
        "title": "shared cache type confusion",
        "summary": "A type confusion in the OPcache shared cache can crash workers.",
        "precondition": "OPcache is enabled.",
    },
    {
        "id": "CVE-2026-150387",
        "ghsa": "GHSA-q8fm-p8fx-h6r6",
        "component": "FPM",
        "severity": "medium",
        "cvss": "",
        "title": "XSS in the FPM sample status page",
        "summary": "The PHP-FPM sample status page is vulnerable to cross-site scripting through status values inserted as HTML.",
        "precondition": "The sample status page (status.html) is deployed with FPM and can be viewed.",
    },
    {
        "id": "CVE-2026-151083",
        "ghsa": "GHSA-588p-2r25-9crr",
        "component": "MySQLnd",
        "severity": "medium",
        "cvss": "",
        "title": "over-reads in MySQL greeting and column packets",
        "summary": "MySQLnd over-reads data in greeting and column definition packets.",
        "precondition": "A connection to a malicious or compromised MySQL server.",
    },
    {
        "id": "CVE-2026-150728",
        "ghsa": "GHSA-8mvj-9vcm-2r68",
        "component": "Session",
        "severity": "medium",
        "cvss": "",
        "title": "session files handler leaks path existence",
        "summary": "The session files handler leaks whether a path exists when strict mode is enabled.",
        "precondition": "session.use_strict_mode is enabled with the files session handler.",
    },
    {
        "id": "CVE-2026-151055",
        "ghsa": "GHSA-m3cq-rxj5-32q9",
        "component": "SOAP",
        "severity": "medium",
        "cvss": "",
        "title": "self-referencing WSDL schema attribute can crash PHP",
        "summary": "A SOAP WSDL schema attribute that refers to itself can crash PHP.",
        "precondition": "The application loads a WSDL document from an attacker-influenced source.",
    },
    {
        "id": "CVE-2026-151056",
        "ghsa": "",
        "component": "SOAP",
        "severity": "medium",
        "cvss": "",
        "title": "WSDL group references resolved without a depth limit",
        "summary": "WSDL group references resolved without a depth limit can crash PHP.",
        "precondition": "The application loads a WSDL document from an attacker-influenced source.",
    },
    {
        "id": "CVE-2026-151112",
        "ghsa": "GHSA-jh9v-8282-q3w8",
        "component": "PDO Firebird",
        "severity": "medium",
        "cvss": "",
        "title": "BLOB fetch can return uninitialised memory",
        "summary": "PDO Firebird BLOB fetch can return uninitialised memory.",
        "precondition": "PDO_Firebird is in use.",
    },
]

_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(.*)$")
_PHP_OUTPUT_RE = re.compile(r"PHP\s+(\d+\.\d+\.\d+[^\s(]*)")


def parse_version(version: str) -> Optional[Tuple[int, int, int, int]]:
    """Return a comparable tuple, or None when the text is not a version.

    A prerelease suffix (RC, beta, alpha, dev) sorts before the final release
    with the same numbers. Packaging suffixes such as -1+deb12u1 sort as final.
    """
    match = _VERSION_RE.match((version or "").strip())
    if not match:
        return None
    rest = match.group(4).lower()
    prerelease = rest.startswith(("rc", "beta", "alpha", "dev"))
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)), 0 if prerelease else 1)


def parse_php_output(output: str) -> Optional[str]:
    """Extract the PHP version from `php -v` or `php -i` output."""
    match = _PHP_OUTPUT_RE.search((output or "").splitlines()[0] if output else "")
    if not match:
        match = _PHP_OUTPUT_RE.search(output or "")
    return match.group(1) if match else None


def php_branch(version: str) -> str:
    parsed = parse_version(version)
    if not parsed:
        return ""
    return f"{parsed[0]}.{parsed[1]}"


def php_fixed_version(version: str) -> Optional[str]:
    """Fixed release for this branch, or None for end-of-life branches."""
    branch = php_branch(version)
    return PHP_FIXED.get(branch)


def php_is_affected(version: str) -> bool:
    """True when the upstream PHP version is older than its branch fix."""
    parsed = parse_version(version)
    if not parsed:
        return False
    major, minor = parsed[0], parsed[1]
    branch = f"{major}.{minor}"
    if branch in PHP_FIXED:
        fixed = parse_version(PHP_FIXED[branch])
        return bool(fixed and parsed < fixed)
    # PHP 8.1 and older, PHP 7 and PHP 5 had no upstream fix in this release.
    return major < 8 or (major == 8 and minor < 2)


def fixed_summary(version: str) -> str:
    fixed = php_fixed_version(version)
    if fixed:
        extra = " (8.2 security support ends 31 December 2026)" if php_branch(version) == "8.2" else ""
        return f"{fixed}{extra}"
    return "no upstream fix (end of life); move to 8.3.38 or later"


def php_finding(
    advisory: Dict[str, Any],
    runtimes: List[Dict[str, str]],
    hostname: str,
    patch: Dict[str, Any],
    manual_targets: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Build one finding for a PHP CVE from the affected runtimes."""
    versions = sorted({r["version"] for r in runtimes}, key=lambda v: parse_version(v) or (0, 0, 0, 0), reverse=True)
    runtime_lines = []
    for r in runtimes:
        fixed = fixed_summary(r["version"])
        label = r["kind"]
        if r.get("name") and r["name"] != label:
            label = f"{label} ({r['name']})"
        runtime_lines.append(f"- {label}: PHP {r['version']} -> fixed in {fixed}")
    fixed_values = []
    for r in runtimes:
        fixed = php_fixed_version(r["version"])
        fixed_values.append(fixed if fixed else "no upstream fix (EOL)")
    fixed_text = ", ".join(sorted(set(fixed_values)))
    manual_lines = ""
    if manual_targets:
        manual_lines = "\nManual follow-up needed for containers:\n" + "\n".join(f"- {m}" for m in manual_targets)
    lines = [
        advisory["summary"],
        "",
        f"Component: {advisory['component']}",
        f"Severity: {advisory['severity']}" + (f" ({advisory['cvss']})" if advisory.get("cvss") else ""),
        f"Precondition: {advisory['precondition']}",
        "",
        f"Detected on {hostname}:",
        *runtime_lines,
        "",
        f"Fixed upstream in: {fixed_text}",
        "Note: Linux distributions often backport fixes without changing the PHP version number. Vulnwatch also checks PHP package changelogs for this CVE and reduces the priority of OS packages when OSV reports them fixed.",
    ]
    if advisory.get("ghsa"):
        lines.append(f"Advisory: https://github.com/php/php-src/security/advisories/{advisory['ghsa']}")
    lines.append(f"Release: {PHP_RELEASE_URL}")
    lines.append(manual_lines)

    title = f"{advisory['id']}: PHP {', '.join(versions)} affected ({advisory['title']})"
    finding: Dict[str, Any] = {
        "fingerprint": f"php:{advisory['id']}",
        "source": "php",
        "title": title,
        "description": "\n".join(lines).strip(),
        "priority": SEVERITY_PRIORITY[advisory["severity"]],
        "severity": advisory["severity"],
        "cve": advisory["id"],
        "package": "php",
        "fixedVersion": fixed_text,
        "patch": patch,
        "labelKeys": ["security", "php"] + (["critical"] if advisory["severity"] == "critical" else []),
        "affected": [{"kind": r["kind"], "name": r.get("name", r["kind"]), "version": r["version"]} for r in runtimes],
    }
    if manual_targets:
        finding["manualTargets"] = manual_targets
    return finding
