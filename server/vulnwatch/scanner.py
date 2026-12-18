"""Host scanning: PHP runtimes, containers, and OS packages via OSV.dev."""

from __future__ import annotations

import concurrent.futures
import gzip
import json
import logging
import math
import os
import platform
import re
import shutil
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .advisories import (
    PHP_ADVISORIES,
    SEVERITY_PRIORITY,
    fixed_summary,
    parse_php_output,
    parse_version,
    php_finding,
    php_is_affected,
)
from .intel import IntelCache, scan_intel
from .sysinfo import collect_inventory

LOG = logging.getLogger("vulnwatch.scanner")
Progress = Callable[[float, str], None]


def _noop_progress(_fraction: float, _message: str) -> None:
    pass


@dataclass
class Result:
    returncode: int
    stdout: str = ""
    stderr: str = ""


class Host:
    """Access to the machine being scanned. Tests replace this with a fake."""

    platform = "linux"

    def __init__(self, hostname: Optional[str] = None):
        self.hostname = hostname or self._detect_hostname()
        self.platform = platform.system().lower()

    @staticmethod
    def _detect_hostname() -> str:
        try:
            return os.uname().nodename
        except Exception:
            return platform.node() or "server"

    def try_run(self, argv: Sequence[str], timeout: float = 30, env: Optional[Dict[str, str]] = None) -> Result:
        full_env = os.environ.copy()
        full_env.setdefault("LC_ALL", "C")
        full_env.setdefault("LANG", "C")
        if env:
            full_env.update(env)
        try:
            proc = subprocess.run(
                list(argv),
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
                env=full_env,
                check=False,
            )
            return Result(proc.returncode, proc.stdout or "", proc.stderr or "")
        except FileNotFoundError:
            return Result(127, "", f"{argv[0]}: not found")
        except subprocess.TimeoutExpired:
            return Result(124, "", f"{argv[0]}: timed out")
        except OSError as exc:
            return Result(126, "", str(exc))

    def which(self, name: str, extras: Sequence[str] = ()) -> Optional[str]:
        found = shutil.which(name)
        if found:
            return found
        for folder in extras:
            candidate = os.path.join(folder, name)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
        return None

    def _path(self, path: str) -> str:
        return path

    def read_text(self, path: str, max_bytes: int = 2_000_000) -> Optional[str]:
        real = self._path(path)
        try:
            if real.endswith(".gz"):
                with gzip.open(real, "rt", encoding="utf-8", errors="replace") as handle:
                    return handle.read(max_bytes)
            with open(real, "r", encoding="utf-8", errors="replace") as handle:
                return handle.read(max_bytes)
        except (OSError, EOFError, gzip.BadGzipFile):
            return None

    def read_os_release(self) -> Dict[str, str]:
        text = self.read_text("/etc/os-release") or self.read_text("/usr/lib/os-release") or ""
        data: Dict[str, str] = {}
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            data[key.strip()] = value.strip().strip('"').strip("'")
        return data

    def list_dir(self, path: str) -> List[str]:
        try:
            return sorted(os.listdir(self._path(path)))
        except OSError:
            return []

    def path_exists(self, path: str) -> bool:
        return os.path.exists(self._path(path))

    def disk_free(self, path: str = "/") -> Optional[int]:
        try:
            return int(shutil.disk_usage(self._path(path)).free)
        except OSError:
            return None

    def http_status(self, site: Dict[str, Any], timeout: float = 5.0) -> Optional[int]:
        """Probe a hosted site on localhost. Any HTTP 1xx-4xx response is treated as up."""
        host_header = str(site.get("host") or "localhost")
        port = int(site.get("port") or 80)
        scheme = str(site.get("scheme") or "http")
        challenge = ""
        curl = self.which("curl")
        if curl:
            args = [curl, "-k", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--connect-timeout", "2", "--max-time", str(max(1, int(timeout)))]
            if host_header in ("localhost", "127.0.0.1"):
                url = f"{scheme}://127.0.0.1:{port}/"
            else:
                url = f"{scheme}://{host_header}:{port}/"
                args += ["--resolve", f"{host_header}:{port}:127.0.0.1"]
            result = self.try_run(args + [url], timeout=timeout + 2)
            code = result.stdout.strip()[-3:]
            if code.isdigit() and 100 <= int(code) <= 599:
                return int(code)
            return None
        # Fallback without curl. The Host header carries the site name.
        url = f"{scheme}://127.0.0.1:{port}/"
        request = urllib.request.Request(url, headers={"Host": host_header, "User-Agent": "vulnwatch/1.1"})
        context = ssl._create_unverified_context() if scheme == "https" else None
        try:
            with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
                return int(getattr(response, "status", 0)) or None
        except urllib.error.HTTPError as exc:
            return int(exc.code)
        except Exception:
            return None


# ---------------------------------------------------------------------------
# Installed packages and package-manager helpers
# ---------------------------------------------------------------------------


def detect_package_manager(host: Host) -> Optional[str]:
    if host.which("apt-get") and host.which("dpkg-query"):
        return "apt"
    if host.which("dnf") and host.which("rpm"):
        return "dnf"
    if host.which("apk"):
        return "apk"
    if host.which("yum") and host.which("rpm"):
        return "dnf"
    return None


def _parse_installed(host: Host, pm: str) -> List[Dict[str, str]]:
    packages: List[Dict[str, str]] = []
    if pm == "apt":
        # Only keep packages with status "install ok installed". dpkg-query -W
        # also lists removed packages with leftover config files ("rc") and
        # known-but-not-installed packages; those cannot be upgraded and break
        # apt simulations.
        fmt = "${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\t${Status}\n"
        res = host.try_run(["dpkg-query", "-W", "-f=" + fmt], timeout=30)
        if res.returncode != 0 or not res.stdout.strip():
            fmt = "${Package}\t${Version}\t${Status}\n"
            res = host.try_run(["dpkg-query", "-W", "-f=" + fmt], timeout=30)
            for line in res.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) < 2 or not parts[0].strip():
                    continue
                status = parts[2].strip() if len(parts) > 2 else ""
                if status and status != "install ok installed":
                    continue
                binary = parts[0].strip()
                version = parts[1].strip()
                packages.append({"binary": binary, "version": version, "source": binary.split(":")[0], "source_version": version, "pm": "apt"})
        else:
            for line in res.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) < 2 or not parts[0].strip():
                    continue
                if len(parts) >= 5:
                    status = parts[4].strip()
                    if status and status != "install ok installed":
                        continue
                binary = parts[0].strip()
                version = parts[1].strip()
                source = parts[2].strip() if len(parts) > 2 and parts[2].strip() else binary.split(":")[0]
                source_version = parts[3].strip() if len(parts) > 3 and parts[3].strip() else version
                packages.append({"binary": binary, "version": version, "source": source, "source_version": source_version, "pm": "apt"})
    elif pm == "dnf":
        fmt = "%{NAME}\\t%{VERSION}-%{RELEASE}\\n"
        res = host.try_run(["rpm", "-qa", "--qf", fmt], timeout=30)
        for line in res.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 2 or not parts[0]:
                continue
            packages.append({"binary": parts[0].strip(), "version": parts[1].strip(), "source": parts[0].strip(), "source_version": parts[1].strip(), "pm": "dnf"})
    elif pm == "apk":
        res = host.try_run(["apk", "info", "-v"], timeout=30)
        pattern = re.compile(r"^(.+)-(\d[^-\s]*(?:-r\d+)?)$")
        for line in res.stdout.splitlines():
            match = pattern.match(line.strip())
            if not match:
                continue
            packages.append({"binary": match.group(1), "version": match.group(2), "source": match.group(1), "source_version": match.group(2), "pm": "apk"})
    return packages


def _is_php_package(pkg: Dict[str, str]) -> bool:
    names = {pkg.get("binary", "").split(":")[0].lower(), pkg.get("source", "").split(":")[0].lower()}
    pattern = re.compile(r"^(php(\d+(\.\d+)?)?(-|$)|libapache2-mod-php|libphp)")
    return any(pattern.match(name) for name in names if name)


def _base_name(name: str) -> str:
    return name.split(":")[0]


def upstream_from_package_version(version: str) -> Optional[str]:
    match = re.search(r"(\d+\.\d+\.\d+)", version or "")
    return match.group(1) if match else None


# ---------------------------------------------------------------------------
# PHP scanning
# ---------------------------------------------------------------------------


def _collect_php_runtimes(host: Host, php_packages: List[Dict[str, str]], pm: Optional[str], progress: Progress) -> Tuple[List[Dict[str, str]], List[str]]:
    runtimes: List[Dict[str, str]] = []
    notes: List[str] = []
    seen_paths = set()

    def add_runtime(kind: str, name: str, version: str, path: str = "") -> None:
        if not version or not parse_version(version):
            return
        for runtime in runtimes:
            if runtime["kind"] == kind and runtime["name"] == name:
                return
        runtimes.append({"kind": kind, "name": name, "version": version, "path": path})

    # CLI
    cli = host.which("php")
    if cli:
        res = host.try_run([cli, "-v"], timeout=10)
        version = parse_php_output(res.stdout + "\n" + res.stderr)
        if version:
            add_runtime("cli", "php", version, cli)
            seen_paths.add(os.path.realpath(cli))
        else:
            notes.append("Found php but could not read its version.")
    progress(0.15, "Checking PHP CLI")

    # FPM binaries
    fpm_names = ["php-fpm"] + [f"php-fpm{branch}" for branch in ("8.2", "8.3", "8.4", "8.5", "8.6")]
    for name in fpm_names:
        path = host.which(name, extras=("/usr/sbin", "/usr/local/sbin", "/usr/local/bin"))
        if not path:
            continue
        real = os.path.realpath(path)
        if real in seen_paths:
            continue
        seen_paths.add(real)
        res = host.try_run([path, "-v"], timeout=10)
        version = parse_php_output(res.stdout + "\n" + res.stderr)
        if version:
            add_runtime("fpm", name, version, path)
    progress(0.3, "Checking PHP-FPM")

    # Apache module (mod_php). The module has no single binary with -v output,
    # so the upstream version comes from the installed libapache2-mod-php package.
    apache = host.which("apache2ctl") or host.which("apachectl") or host.which("httpd")
    if apache:
        res = host.try_run([apache, "-M"], timeout=10)
        listing = res.stdout + "\n" + res.stderr
        if re.search(r"\bphp\d*_module\b", listing):
            preferred = [p for p in php_packages if _base_name(p["binary"]).startswith("libapache2-mod-php") or _base_name(p["binary"]).startswith("libphp")]
            version = None
            for pkg in preferred + php_packages:
                version = upstream_from_package_version(pkg["version"])
                if version:
                    break
            if version:
                add_runtime("mod_php", "Apache PHP module", version, apache)
            else:
                notes.append("Apache loads the PHP module, but its version could not be read from installed packages.")
    progress(0.42, "Checking Apache mod_php")

    # Running Docker containers with PHP.
    docker = host.which("docker")
    if docker:
        res = host.try_run([docker, "ps", "--format", "{{.Names}}\t{{.Image}}"], timeout=10)
        if res.returncode == 0:
            lines = [line for line in res.stdout.splitlines() if line.strip()][:25]
            for idx, line in enumerate(lines):
                parts = re.split(r"\t|\\t", line, maxsplit=1)
                name = parts[0].strip()
                image = parts[1].strip() if len(parts) > 1 else ""
                if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$", name):
                    continue
                out = host.try_run([docker, "exec", name, "php", "-r", "echo PHP_VERSION;"], timeout=6)
                version = out.stdout.strip().splitlines()[-1].strip() if out.returncode == 0 and out.stdout.strip() else ""
                if re.match(r"^\d+\.\d+\.\d+", version):
                    add_runtime("docker", f"container {name}" + (f" ({image})" if image else ""), version, docker)
                if idx % 3 == 0:
                    progress(0.42 + 0.08 * (idx + 1) / max(1, len(lines)), f"Checking container {name}")
    progress(0.5, "Checking PHP containers")
    return runtimes, notes


def _vendor_changelog_text(host: Host, php_packages: List[Dict[str, str]], pm: Optional[str]) -> str:
    """Read PHP package changelogs so distribution backports are recognised."""
    chunks: List[str] = []
    if pm == "apt":
        docs = set()
        for pkg in php_packages[:12]:
            base = _base_name(pkg["binary"])
            for folder in (base, pkg["source"]):
                for filename in ("changelog.Debian.gz", "changelog.Debian", "changelog.gz"):
                    docs.add(f"/usr/share/doc/{folder}/{filename}")
        for path in sorted(docs):
            text = host.read_text(path, max_bytes=1_500_000)
            if text:
                chunks.append(text.lower())
    elif pm == "dnf":
        for pkg in php_packages[:8]:
            res = host.try_run(["rpm", "-q", "--changelog", _base_name(pkg["binary"])], timeout=15)
            if res.returncode == 0 and res.stdout:
                chunks.append(res.stdout.lower())
    return "\n".join(chunks)


def scan_php(
    host: Host,
    php_packages: List[Dict[str, str]],
    pm: Optional[str],
    progress: Progress = _noop_progress,
) -> Tuple[List[Dict[str, Any]], bool, str]:
    runtimes, notes = _collect_php_runtimes(host, php_packages, pm, progress)
    progress(0.55, "Comparing PHP versions against advisories")
    if not runtimes:
        return [], True, "No PHP runtime found."

    affected_runtimes = [r for r in runtimes if php_is_affected(r["version"])]
    if not affected_runtimes:
        versions = ", ".join(sorted({r["version"] for r in runtimes}))
        return [], True, f"PHP {versions} is not affected by the December 2026 advisories."

    changelog = _vendor_changelog_text(host, php_packages, pm)
    managed_packages = sorted({p["binary"] for p in php_packages})
    container_runtimes = [r for r in affected_runtimes if r["kind"] == "docker"]
    non_container_affected = [r for r in affected_runtimes if r["kind"] != "docker"]

    manual_targets: List[str] = []
    for runtime in container_runtimes:
        manual_targets.append(
            f"{runtime['name']} runs PHP {runtime['version']}; rebuild or pull its image with a fixed release "
            f"(8.4.29 / 8.3.38 / 8.2.37 for the matching branch), then recreate the container."
        )

    patch: Dict[str, Any]
    if managed_packages and pm in ("apt", "dnf", "apk"):
        patch = {"kind": "package", "manager": pm, "packages": managed_packages}
    else:
        patch = {
            "kind": "manual",
            "reason": "PHP was not found in the supported package manager (apt, dnf or apk). Upgrade PHP by hand or use the container image/build that installed it.",
        }
        if container_runtimes and not non_container_affected:
            patch["reason"] = manual_targets[0]

    hostname = getattr(host, "hostname", "server")
    findings: List[Dict[str, Any]] = []
    skipped_backports: List[str] = []
    for advisory in PHP_ADVISORIES:
        cve = advisory["id"]
        if changelog and cve.lower() in changelog:
            skipped_backports.append(cve)
            continue
        finding = php_finding(advisory, affected_runtimes, hostname, patch, manual_targets=manual_targets or None)
        findings.append(finding)
    progress(1.0, "PHP check complete")
    note = f"PHP {', '.join(sorted({r['version'] for r in affected_runtimes}))} found in {len(affected_runtimes)} runtime(s); {len(findings)} advisories apply."
    if skipped_backports:
        note += f" Skipped {len(skipped_backports)} CVE(s) already named in the package changelog."
    if notes:
        note += " " + " ".join(notes)
    return findings, True, note


# ---------------------------------------------------------------------------
# OSV.dev
# ---------------------------------------------------------------------------


class OSVError(RuntimeError):
    pass


class OSVClient:
    def __init__(self, base_url: str = "https://api.osv.dev", timeout: float = 30.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _request(self, path: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        url = self.base_url + path
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Accept": "application/json", "User-Agent": "vulnwatch/1.0"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        last_error: Optional[Exception] = None
        for attempt in range(3):
            try:
                request = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    return json.loads(response.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    raise
                last_error = exc
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
                last_error = exc
            if attempt < 2:
                time.sleep(0.5 * (attempt + 1))
        raise OSVError(f"OSV request failed: {last_error}")

    def query_batch(self, queries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        response = self._request("/v1/querybatch", {"queries": queries})
        results = response.get("results")
        if not isinstance(results, list):
            raise OSVError("OSV querybatch returned no results.")
        return results

    def get_vuln(self, vuln_id: str) -> Optional[Dict[str, Any]]:
        try:
            data = self._request("/v1/vulns/" + urllib.parse.quote(vuln_id, safe=""))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise OSVError(f"OSV detail request failed for {vuln_id}: {exc}") from exc
        return data if isinstance(data, dict) else None


def _roundup(value: float) -> float:
    integer = int(round(value * 100000))
    if integer % 10000 == 0:
        return integer / 100000.0
    return (math.floor(integer / 10000) + 1) / 10.0


def cvss3_base_score(vector: str) -> Optional[float]:
    """CVSS v3.0/v3.1 base score from a vector string. Returns None if unknown."""
    try:
        metrics = dict(part.split(":", 1) for part in vector.strip().split("/")[1:] if ":" in part)
        changed = metrics["S"] == "C"
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
        ac = {"L": 0.77, "H": 0.44}[metrics["AC"]]
        pr = ({"N": 0.85, "L": 0.68, "H": 0.5} if changed else {"N": 0.85, "L": 0.62, "H": 0.27})[metrics["PR"]]
        ui = {"N": 0.85, "R": 0.62}[metrics["UI"]]
        cia = {"H": 0.56, "L": 0.22, "N": 0.0}
        conf, integ, avail = cia[metrics["C"]], cia[metrics["I"]], cia[metrics["A"]]
        iss = 1 - (1 - conf) * (1 - integ) * (1 - avail)
        if changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        exploitability = 8.22 * av * ac * pr * ui
        if impact <= 0:
            return 0.0
        raw = min((1.08 if changed else 1.0) * (impact + exploitability), 10.0)
        return _roundup(raw)
    except (KeyError, ValueError, TypeError):
        return None


def _severity_from_osv(vuln: Dict[str, Any]) -> str:
    best: Optional[str] = None
    for item in vuln.get("severity") or []:
        if not isinstance(item, dict):
            continue
        vector = item.get("score")
        if not isinstance(vector, str):
            continue
        if item.get("type", "").startswith("CVSS_V3"):
            score = cvss3_base_score(vector)
            if score is not None:
                label = "critical" if score >= 9.0 else "high" if score >= 7.0 else "medium" if score >= 4.0 else "low"
                if best is None or SEVERITY_PRIORITY[label] < SEVERITY_PRIORITY[best]:
                    best = label
    database = vuln.get("database_specific") or {}
    for candidate in (database.get("severity"), vuln.get("ecosystem_specific", {}).get("severity") if isinstance(vuln.get("ecosystem_specific"), dict) else None):
        if isinstance(candidate, str) and candidate.lower() in SEVERITY_PRIORITY:
            label = candidate.lower()
            if best is None or SEVERITY_PRIORITY[label] < SEVERITY_PRIORITY[best]:
                best = label
    return best or "medium"


def _osv_fixed_versions(vuln: Dict[str, Any], package: str, ecosystem: str) -> List[str]:
    fixed: List[str] = []
    for affected in vuln.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        pkg = affected.get("package") or {}
        if pkg.get("name") != package or pkg.get("ecosystem") != ecosystem:
            continue
        for rng in affected.get("ranges") or []:
            for event in (rng or {}).get("events") or []:
                value = (event or {}).get("fixed")
                if isinstance(value, str) and value not in fixed:
                    fixed.append(value)
    return fixed[:4]


def _osv_display_id(vuln: Dict[str, Any]) -> str:
    for alias in vuln.get("aliases") or []:
        if isinstance(alias, str) and alias.startswith("CVE-"):
            return alias
    return str(vuln.get("id", "unknown"))


class OsvCache:
    def __init__(self, data_dir: Optional[str], ttl_seconds: int = 7 * 86400):
        self.path = os.path.join(data_dir, "osv_cache.json") if data_dir else None
        self.ttl = ttl_seconds
        self._data: Dict[str, Any] = {}
        self._dirty = False
        if self.path:
            try:
                with open(self.path, "r", encoding="utf-8") as handle:
                    loaded = json.load(handle)
                if isinstance(loaded, dict):
                    self._data = loaded
            except (OSError, ValueError):
                self._data = {}

    def get(self, vuln_id: str) -> Optional[Dict[str, Any]]:
        entry = self._data.get(vuln_id)
        if isinstance(entry, dict) and time.time() - float(entry.get("fetched", 0)) < self.ttl:
            data = entry.get("data")
            return data if isinstance(data, dict) else None
        return None

    def put(self, vuln_id: str, data: Dict[str, Any]) -> None:
        self._data[vuln_id] = {"fetched": time.time(), "data": data}
        self._dirty = True
        if len(self._data) > 5000:
            # Keep the most recently fetched entries.
            newest = sorted(self._data.items(), key=lambda kv: float(kv[1].get("fetched", 0)), reverse=True)[:4000]
            self._data = dict(newest)

    def save(self) -> None:
        if not self.path or not self._dirty:
            return
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(self._data, handle)
            os.replace(tmp, self.path)
            self._dirty = False
        except OSError as exc:
            LOG.warning("Could not save OSV cache: %s", exc)


def _slim_vuln(data: Dict[str, Any]) -> Dict[str, Any]:
    affected = []
    for item in (data.get("affected") or [])[:40]:
        if not isinstance(item, dict):
            continue
        affected.append(
            {
                "package": item.get("package"),
                "ranges": item.get("ranges"),
                "versions": (item.get("versions") or [])[:200],
            }
        )
    return {
        "id": data.get("id"),
        "aliases": data.get("aliases"),
        "summary": (data.get("summary") or "")[:500],
        "details": (data.get("details") or "")[:1500],
        "severity": data.get("severity"),
        "database_specific": data.get("database_specific"),
        "affected": affected,
    }


def _osv_ecosystem(os_release: Dict[str, str]) -> Optional[Tuple[str, str]]:
    os_id = (os_release.get("ID") or "").lower()
    version = os_release.get("VERSION_ID") or ""
    if not version:
        return None
    if os_id == "debian":
        return f"Debian:{version}", "apt"
    if os_id == "ubuntu":
        lts = {"18.04", "20.04", "22.04", "24.04", "26.04"}
        ecosystem = f"Ubuntu:{version}:LTS" if version in lts else f"Ubuntu:{version}"
        return ecosystem, "apt"
    if os_id == "fedora":
        return f"Fedora:{version}", "dnf"
    if os_id == "alpine":
        return f"Alpine:v{version}", "apk"
    return None


def _build_package_groups(packages: List[Dict[str, str]], pm: str) -> List[Dict[str, Any]]:
    groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for pkg in packages:
        name = pkg["source"] if pm == "apt" else pkg["binary"]
        version = pkg["source_version"] if pm == "apt" else pkg["version"]
        key = (name, version)
        group = groups.setdefault(key, {"name": name, "version": version, "packages": [], "pm": pm})
        if pkg["binary"] not in group["packages"]:
            group["packages"].append(pkg["binary"])
    return [groups[key] for key in sorted(groups)]


def scan_packages_osv(
    host: Host,
    pm: Optional[str],
    installed: List[Dict[str, str]],
    osv: Optional[OSVClient],
    ecosystem: Optional[str],
    progress: Progress = _noop_progress,
    cache: Optional[OsvCache] = None,
    max_details: int = 400,
) -> Tuple[List[Dict[str, Any]], bool, str]:
    if not osv or not ecosystem or not pm:
        return [], False, "OS package check skipped: this system is not a supported package manager/OS (Debian, Ubuntu, Fedora or Alpine)."
    if not installed:
        return [], False, "OS package check skipped: the package manager returned no installed packages."
    groups = _build_package_groups(installed, pm)
    progress(0.05, f"Querying OSV.dev for {len(groups)} source packages")
    vuln_ids_by_group: Dict[Tuple[str, str], List[str]] = {}
    batch_size = 200
    for start in range(0, len(groups), batch_size):
        batch = groups[start : start + batch_size]
        queries = [{"version": g["version"], "package": {"name": g["name"], "ecosystem": ecosystem}} for g in batch]
        try:
            results = osv.query_batch(queries)
        except Exception as exc:
            return [], False, f"OSV query failed; kept existing package issues: {exc}"
        if len(results) < len(batch):
            return [], False, "OSV returned fewer results than queries; kept existing package issues."
        for group, result in zip(batch, results):
            ids = []
            for item in (result or {}).get("vulns") or []:
                vid = item.get("id") if isinstance(item, dict) else None
                if isinstance(vid, str) and vid not in ids:
                    ids.append(vid)
            if ids:
                vuln_ids_by_group[(group["name"], group["version"])] = ids
        progress(0.05 + 0.2 * (start + len(batch)) / max(1, len(groups)), f"OSV matched vulnerabilities in {len(vuln_ids_by_group)} package group(s) so far")

    all_ids: List[str] = []
    for ids in vuln_ids_by_group.values():
        for vid in ids:
            if vid not in all_ids:
                all_ids.append(vid)
    if not all_ids:
        return [], True, f"OSV found no known vulnerabilities in {len(groups)} package group(s) ({ecosystem})."

    cache = cache or OsvCache(None)
    details: Dict[str, Optional[Dict[str, Any]]] = {}
    missing = []
    to_fetch = 0
    for vid in all_ids:
        cached = cache.get(vid)
        if cached is not None:
            details[vid] = cached
        elif to_fetch < max_details:
            missing.append(vid)
            to_fetch += 1
        else:
            details[vid] = None

    fetched_count = 0

    def fetch_one(vid: str) -> Tuple[str, Optional[Dict[str, Any]], Optional[str]]:
        try:
            data = osv.get_vuln(vid)
        except Exception as exc:  # one failed detail should not abort the whole scan
            return vid, None, str(exc)
        if not data:
            return vid, None, None
        slim = _slim_vuln(data)
        return vid, slim, None

    if missing:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futures = {pool.submit(fetch_one, vid): vid for vid in missing}
            for future in concurrent.futures.as_completed(futures):
                vid, data, error = future.result()
                fetched_count += 1
                if data is not None:
                    details[vid] = data
                    cache.put(vid, data)
                else:
                    details[vid] = None
                if fetched_count % 5 == 0 or fetched_count == len(missing):
                    progress(
                        0.25 + 0.55 * fetched_count / max(1, len(missing)),
                        f"Reading OSV details ({fetched_count}/{len(missing)})",
                    )
    cache.save()

    progress(0.85, "Building package findings")
    findings: List[Dict[str, Any]] = []
    for group in groups:
        ids = vuln_ids_by_group.get((group["name"], group["version"]))
        if not ids:
            continue
        vuln_rows = []
        worst = "low"
        sections = []
        for vid in ids:
            data = details.get(vid)
            if not data:
                # Detail missing: keep the finding with a neutral severity.
                vid_display = vid.replace("DEBIAN-CVE-", "CVE-").replace("UBUNTU-CVE-", "CVE-")
                if vid_display not in [r[0] for r in vuln_rows]:
                    vuln_rows.append((vid_display, "medium", [], "Details could not be loaded from OSV."))
                if SEVERITY_PRIORITY["medium"] < SEVERITY_PRIORITY[worst]:
                    worst = "medium"
                continue
            display = _osv_display_id(data)
            severity = _severity_from_osv(data)
            fixed = _osv_fixed_versions(data, group["name"], ecosystem)
            summary = (data.get("summary") or (data.get("details") or "").split("\n", 1)[0] or "").strip()[:300]
            if display not in [r[0] for r in vuln_rows]:
                vuln_rows.append((display, severity, fixed, summary))
            if SEVERITY_PRIORITY[severity] < SEVERITY_PRIORITY[worst]:
                worst = severity
        vuln_rows.sort(key=lambda row: (SEVERITY_PRIORITY.get(row[1], 9), row[0]))
        for display, severity, fixed, summary in vuln_rows[:30]:
            fixed_text = f"; fixed in {', '.join(fixed)}" if fixed else ""
            sections.append(f"- {display} [{severity}{fixed_text}]: {summary or 'No summary.'}")
        if len(vuln_rows) > 30:
            sections.append(f"- ... and {len(vuln_rows) - 30} more")
        count = len(vuln_rows)
        cve_single = vuln_rows[0][0] if count == 1 else None
        title = (
            f"{group['name']}: {cve_single} affects installed {group['version']}"
            if cve_single
            else f"{group['name']}: {count} known vulnerabilities in installed {group['version']}"
        )
        fixed_versions: List[str] = []
        for _, _, fixed, _ in vuln_rows:
            for fv in fixed:
                if fv not in fixed_versions:
                    fixed_versions.append(fv)
        fixed_summary_text = ", ".join(fixed_versions[:5]) if fixed_versions else None
        packages = sorted(group["packages"])
        lines = [
            f"OSV.dev reports {count} known vulnerabilit{'y' if count == 1 else 'ies'} for the installed package.",
            "",
            f"Package: {group['name']}",
            f"Installed version: {group['version']}",
            f"Distribution ecosystem: {ecosystem}",
            f"Packages to upgrade: {', '.join(packages)}",
            f"Package manager: {group['pm']}",
        ]
        if fixed_summary_text:
            lines.append(f"Fixed versions in this ecosystem: {fixed_summary_text}")
        lines += ["", "Vulnerabilities:"] + sections
        lines += [
            "",
            "Fix: upgrade the package from the distribution repositories, then rescan. A reboot or service restart may be needed for a new kernel or library to take effect.",
            "Source: https://osv.dev/list?q=" + urllib.parse.quote(group["name"]),
        ]
        patch_plan = {"kind": "package", "manager": group["pm"], "packages": packages}
        finding = {
            "fingerprint": f"osv:{ecosystem}:{group['name']}",
            "source": "osv",
            "title": title[:240],
            "description": "\n".join(lines)[:8000],
            "priority": SEVERITY_PRIORITY[worst],
            "severity": worst,
            "cve": cve_single,
            "package": group["name"],
            "fixedVersion": fixed_summary_text,
            "patch": patch_plan,
            "labelKeys": ["security", "package"] + (["critical"] if worst == "critical" else []),
            "ecosystem": ecosystem,
        }
        findings.append(finding)
    progress(1.0, "Package check complete")
    ok_details = sum(1 for vid in all_ids if details.get(vid))
    note = f"OSV checked {len(groups)} package group(s); {len(findings)} package group(s) have {ok_details} known vulnerability record(s)."
    if len(all_ids) > ok_details:
        note += f" {len(all_ids) - ok_details} detail record(s) were unavailable and use medium severity until OSV has them."
    return findings, True, note


# ---------------------------------------------------------------------------
# Scan orchestration
# ---------------------------------------------------------------------------


def scan_host(
    host: Host,
    config: Any = None,
    progress: Optional[Progress] = None,
    osv: Optional[OSVClient] = None,
    installed: Optional[List[Dict[str, str]]] = None,
    cache: Optional[OsvCache] = None,
    intel: Any = None,
    intel_cache: Optional[IntelCache] = None,
    inventory: Optional[Dict[str, Any]] = None,
    watch_out: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run all checks that apply to this host.

    Returns {"findings": [...], "sources": {...}}. A source with ok=False is
    never reconciled as resolved. Intel feed keys are intel:kev, intel:nvd and
    intel:news.
    """
    outer = progress or _noop_progress

    def scaled(start: float, end: float) -> Progress:
        def inner(fraction: float, message: str) -> None:
            outer(start + (end - start) * max(0.0, min(1.0, fraction)), message)

        return inner

    outer(0.01, "Detecting operating system and package manager")
    os_release = host.read_os_release() or {}
    pm = detect_package_manager(host)
    if installed is None:
        try:
            installed = _parse_installed(host, pm) if pm else []
        except Exception as exc:
            LOG.warning("Could not list installed packages: %s", exc)
            installed = []
    php_packages = [p for p in installed if _is_php_package(p)]
    findings: List[Dict[str, Any]] = []
    sources: Dict[str, Dict[str, Any]] = {}

    # PHP check (local, offline).
    try:
        php_end = 0.34 if intel is not None else 0.4
        php_findings, php_ok, php_note = scan_php(host, php_packages, pm, scaled(0.02, php_end))
        findings.extend(php_findings)
        sources["php"] = {"ok": php_ok, "note": php_note}
    except Exception as exc:
        LOG.exception("PHP scan failed")
        sources["php"] = {"ok": False, "note": f"PHP check failed: {exc}"}
    outer(0.34 if intel is not None else 0.4, "PHP check finished")

    # OS package check (OSV.dev).
    osv_enabled = bool(getattr(config, "osv_enabled", True))
    eco_pair = _osv_ecosystem(os_release)
    if not osv_enabled:
        sources["osv"] = {"ok": False, "note": "OSV package check is disabled in the configuration."}
    elif not eco_pair:
        sources["osv"] = {"ok": False, "note": f"OSV package check skipped: OS '{os_release.get('ID', 'unknown')}' is not supported (Debian, Ubuntu, Fedora and Alpine are supported)."}
    else:
        ecosystem, expected_pm = eco_pair
        if expected_pm != pm:
            sources["osv"] = {"ok": False, "note": f"OSV package check skipped: expected package manager {expected_pm}, found {pm or 'none'}."}
        else:
            client = osv
            if client is None and getattr(config, "osv_url", None) is not False:
                client = OSVClient(getattr(config, "osv_url", "https://api.osv.dev") or "https://api.osv.dev")
            try:
                osv_findings, osv_ok, osv_note = scan_packages_osv(
                    host,
                    pm,
                    installed,
                    client,
                    ecosystem,
                    scaled(0.34, 0.72) if intel is not None else scaled(0.4, 0.98),
                    cache=cache or OsvCache(getattr(config, "data_dir", None)),
                    max_details=int(getattr(config, "max_osv_details", 400)),
                )
                findings.extend(osv_findings)
                sources["osv"] = {"ok": osv_ok, "note": osv_note}
            except Exception as exc:
                LOG.exception("OSV package scan failed")
                sources["osv"] = {"ok": False, "note": f"OS package check failed; kept existing package issues: {exc}"}

    # CVE and security-news watch matched against the host inventory. The
    # watch bucket also keeps every fetched feed item for the TUI watch center.
    intel_watch: Optional[Dict[str, Any]] = None
    if intel is not None:
        intel_watch = watch_out if watch_out is not None else {}
        try:
            if inventory is None:
                inventory = collect_inventory(host, installed, pm)
            intel_findings, intel_sources = scan_intel(
                inventory, intel, intel_cache, scaled(0.72, 0.99), watch=intel_watch
            )
            findings.extend(intel_findings)
            sources.update(intel_sources)
        except Exception as exc:
            LOG.exception("Intel scan failed")
            for key in ("intel:kev", "intel:nvd", "intel:news"):
                sources[key] = {"ok": False, "note": f"CVE/news check failed; kept existing intel issues: {exc}"}
    outer(1.0, "Scan complete")
    result: Dict[str, Any] = {"findings": findings, "sources": sources}
    if intel_watch:
        result["watch"] = intel_watch
    return result
