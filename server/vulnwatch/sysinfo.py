"""Host inventory, hosted-site discovery, patch preflight and health checks.

This module answers three questions:
  1. What software is actually running on this host? (services, web servers,
     listening processes, containers, hosted sites, packages)
  2. Is that software healthy right now? (systemd units, HTTP sites, containers)
  3. Is a package upgrade transaction safe to attempt? (disk space, dpkg audit,
     apt simulation showing removals)

It uses only stdlib modules and the Host.run/which/read_text methods, so tests
can replace the host with a fake.
"""

from __future__ import annotations

import ipaddress
import os
import posixpath
import re
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

Progress = Callable[[float, str], None]

WEB_SERVER_PATTERNS = (
    "nginx",
    "apache2",
    "httpd",
    "caddy",
    "lighttpd",
    "haproxy",
    "traefik",
    "openlitespeed",
    "litespeed",
    "php-fpm",
)
DEFAULT_WEB_PORTS = (80, 443)

STOP_WORDS = {
    "common",
    "core",
    "data",
    "libs",
    "server",
    "client",
    "tools",
    "utils",
    "base",
    "bin",
    "dev",
    "doc",
    "docs",
    "extra",
    "modules",
    "module",
    "all",
    "minimal",
    "standard",
    "runtime",
    "shared",
    "system",
    "local",
    "default",
    "daemon",
    "service",
    "services",
    "manager",
}

# Alias rules turn package/unit/container names into product names that appear
# in CVE descriptions and news headlines. Lower-case regex -> keywords.
ALIAS_RULES: List[Tuple[str, List[str]]] = [
    (r"^php($|[0-9._-])", ["php"]),
    (r"^apache2?($|[-_.])|^httpd($|[-_.])", ["apache", "apache http server", "httpd"]),
    (r"^nginx($|[-_.])", ["nginx"]),
    (r"^(openssl|libssl|libcrypto)([0-9._-]|$)", ["openssl"]),
    (r"^openssh|^ssh$", ["openssh", "openssh server"]),
    (r"^(linux-image|linux-headers|linux-base|linux-libc|linux-source|linux$|kernel)", ["linux kernel"]),
    (r"^mariadb", ["mariadb"]),
    (r"^mysql", ["mysql"]),
    (r"^postgresql|^postgres$", ["postgresql"]),
    (r"^(docker|docker-ce|docker.io|containerd|runc|moby)", ["docker", "containerd", "runc"]),
    (r"^bind9|^bind$|^named$", ["isc bind", "bind9"]),
    (r"^samba|^smbd$", ["samba"]),
    (r"^sudo$", ["sudo"]),
    (r"^curl$|^libcurl", ["curl", "libcurl"]),
    (r"^systemd$", ["systemd"]),
    (r"^libc6$|^glibc", ["glibc"]),
    (r"^wordpress|^wp-cli", ["wordpress"]),
    (r"^nextcloud", ["nextcloud"]),
    (r"^dnsmasq", ["dnsmasq"]),
    (r"^exim", ["exim"]),
    (r"^postfix$", ["postfix"]),
    (r"^git$", ["git"]),
    (r"^cups", ["cups"]),
    (r"^rsync$", ["rsync"]),
    (r"^nodejs$|^node$", ["node.js", "nodejs"]),
    (r"^python3?($|[._-])", ["python"]),
    (r"^vim$", ["vim"]),
    (r"^zlib", ["zlib"]),
    (r"^openjdk|^default-jre|^default-jdk", ["openjdk", "java"]),
    (r"^openssl", ["openssl"]),
]


def _safe_call(host: Any, name: str, default: Any = None) -> Any:
    attr = getattr(host, name, None)
    return attr if callable(attr) else default


def _read_file(host: Any, path: str) -> Optional[str]:
    reader = _safe_call(host, "read_text")
    if reader is None:
        return None
    try:
        value = reader(path)
    except Exception:
        return None
    return value if isinstance(value, str) else None


def _list_dir(host: Any, path: str) -> List[str]:
    lister = _safe_call(host, "list_dir")
    if lister is None:
        return []
    try:
        names = lister(path)
    except Exception:
        return []
    return [str(n) for n in names] if isinstance(names, (list, tuple)) else []


def _exists(host: Any, path: str) -> bool:
    checker = _safe_call(host, "path_exists")
    if checker is not None:
        try:
            return bool(checker(path))
        except Exception:
            pass
    return _read_file(host, path) is not None


def _run(host: Any, argv: Sequence[str], timeout: float = 10) -> Tuple[int, str, str]:
    try:
        result = host.try_run(list(argv), timeout=timeout)
        return int(result.returncode), result.stdout or "", result.stderr or ""
    except Exception as exc:
        return 126, "", str(exc)


def _clean_token(value: str) -> str:
    token = value.strip().lower().strip("'\"")
    token = re.sub(r"\s+", " ", token)
    return token


def _is_keyword(value: str) -> bool:
    if len(value) < 3 or len(value) > 64:
        return False
    if value in STOP_WORDS:
        return False
    if re.match(r"^(lib[a-z0-9.+-]+|[0-9][0-9.+~:-]*)$", value):
        return False
    if re.match(r"^(linux-image-|linux-headers-|linux-modules-|linux-firmware)", value):
        return False
    return True


def _aliases_for(name: str) -> List[str]:
    low = name.lower()
    out: List[str] = []
    for pattern, keywords in ALIAS_RULES:
        if re.search(pattern, low):
            out.extend(keywords)
    return out


def _add_keyword(key: str, packages: Optional[Set[str]], keyword_map: Dict[str, Set[str]]) -> None:
    key = _clean_token(key)
    if not _is_keyword(key):
        return
    bucket = keyword_map.setdefault(key, set())
    if packages:
        bucket.update(packages)


def _derive_keywords(installed: List[Dict[str, str]], units: List[str], listeners: List[Dict[str, Any]], containers: List[Dict[str, str]], sites: List[Dict[str, Any]], web_servers: List[str]) -> Dict[str, Set[str]]:
    keyword_map: Dict[str, Set[str]] = {}

    # Packages: source and binary names plus product aliases.
    by_source: Dict[str, Set[str]] = {}
    for pkg in installed:
        binary = str(pkg.get("binary", "")).split(":")[0].strip().lower()
        source = str(pkg.get("source", "")).split(":")[0].strip().lower()
        if not binary:
            continue
        if source:
            by_source.setdefault(source, set()).add(binary)
    for pkg in installed:
        binary = str(pkg.get("binary", "")).split(":")[0].strip().lower()
        source = str(pkg.get("source", "")).split(":")[0].strip().lower()
        if not binary:
            continue
        pkg_set = {binary}
        for name in {binary, source}:
            if not name:
                continue
            _add_keyword(name, pkg_set, keyword_map)
            for alias in _aliases_for(name):
                _add_keyword(alias, pkg_set, keyword_map)
            if name in by_source:
                for alias in _aliases_for(name):
                    _add_keyword(alias, by_source[name], keyword_map)

    # Running systemd units and listening processes.
    for unit in units:
        name = unit[:-8] if unit.endswith(".service") else unit
        pkg_set = keyword_map.get(name.lower(), set())
        _add_keyword(name, pkg_set or None, keyword_map)
        for alias in _aliases_for(name):
            _add_keyword(alias, pkg_set or None, keyword_map)
    for listener in listeners:
        name = str(listener.get("process") or "")
        if not name:
            continue
        pkg_set = keyword_map.get(name.lower(), set())
        _add_keyword(name, pkg_set or None, keyword_map)
        for alias in _aliases_for(name):
            _add_keyword(alias, pkg_set or None, keyword_map)

    # Docker containers: image repository name and name parts.
    for container in containers:
        image = str(container.get("image") or "").split("@")[0]
        repo = image.rsplit("/", 1)[-1]
        repo = repo.split(":", 1)[0].strip().lower()
        cname = str(container.get("name") or "").lower()
        for name in {repo, cname} | {part for part in re.split(r"[-_]+", cname) if part}:
            if not name:
                continue
            _add_keyword(name, None, keyword_map)
            for alias in _aliases_for(name):
                _add_keyword(alias, None, keyword_map)

    # Web server product names are always relevant when a web server runs.
    for name in web_servers:
        _add_keyword(name, keyword_map.get(name.lower(), set()) or None, keyword_map)
        for alias in _aliases_for(name):
            _add_keyword(alias, keyword_map.get(name.lower(), set()) or None, keyword_map)

    return keyword_map


# ---------------------------------------------------------------------------
# Config parsing for hosted sites
# ---------------------------------------------------------------------------


def _server_block_directives_nginx(text: str) -> List[Dict[str, Any]]:
    """Extract server_name/listen/root from nginx `server { ... }` blocks."""
    blocks: List[Dict[str, Any]] = []
    depth = 0
    current: Optional[Dict[str, Any]] = None
    current_depth = 0

    def parse_server_line(line: str, block: Dict[str, Any]) -> None:
        for match in re.finditer(r"(?:^|;)\s*(server_name|listen|root)\s+([^;]+);", ";" + line):
            directive, value = match.group(1), match.group(2).strip()
            if directive == "server_name":
                for token in value.split():
                    token = token.strip().strip("'\"")
                    if token and token not in ("_",):
                        block["names"].append(token)
            elif directive == "listen":
                parts = value.split()
                if not parts:
                    continue
                first = parts[0]
                ssl = "ssl" in [p.lower() for p in parts[1:]] or "ssl" in first.lower()
                if first.isdigit():
                    port = int(first)
                elif ":" in first:
                    port_match = re.search(r":(\d+)$", first)
                    port = int(port_match.group(1)) if port_match else (443 if ssl else 80)
                else:
                    port = 443 if ssl else 80
                block["listens"].append({"port": port, "ssl": ssl})
            elif directive == "root":
                block["roots"].append(value.strip("'\""))

    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if current is None:
            if re.search(r"\bserver\s*\{", line):
                current = {"names": [], "listens": [], "roots": []}
                current_depth = depth + line.count("{")
                # Parse any directives that share the opening line after '{'.
                after = line.split("{", 1)[1] if "{" in line else ""
                if after.strip():
                    parse_server_line(after, current)
            depth += line.count("{") - line.count("}")
            if current is not None and depth < current_depth:
                blocks.append(current)
                current = None
            continue

        if depth == current_depth:
            parse_server_line(line, current)
        depth += line.count("{") - line.count("}")
        if depth < current_depth:
            blocks.append(current)
            current = None
    if current is not None:
        blocks.append(current)
    return blocks


def _nginx_files(host: Any) -> List[str]:
    files = []
    if _exists(host, "/etc/nginx/nginx.conf"):
        files.append("/etc/nginx/nginx.conf")
    for folder in ("/etc/nginx/sites-enabled", "/etc/nginx/conf.d"):
        for name in _list_dir(host, folder):
            if name.startswith("."):
                continue
            path = posixpath.join(folder, name)
            if _read_file(host, path) is not None:
                files.append(path)
    return files


def _sites_from_nginx(host: Any) -> List[Dict[str, Any]]:
    sites: List[Dict[str, Any]] = []
    for path in _nginx_files(host):
        text = _read_file(host, path)
        if not text:
            continue
        for block in _server_block_directives_nginx(text):
            names = []
            for raw in block["names"]:
                name = raw.lower()
                if name.startswith(("~", "*", ".")) or name in ("localhost", "127.0.0.1"):
                    continue
                if re.match(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$", name):
                    names.append(name)
            listens = block["listens"] or [{"port": 80, "ssl": False}]
            if not names:
                ports = {(l["port"], bool(l["ssl"])) for l in listens}
                for port, ssl in ports:
                    sites.append({"label": f"default site on port {port}", "host": "localhost", "port": port, "scheme": "https" if ssl or port == 443 else "http", "server": "nginx", "source": path})
                continue
            for name in names[:12]:
                for listen in listens[:6]:
                    port = int(listen["port"])
                    scheme = "https" if listen["ssl"] or port == 443 else "http"
                    sites.append({"label": name, "host": name, "port": port, "scheme": scheme, "server": "nginx", "source": path})
    return sites


def _sites_from_apache(host: Any) -> List[Dict[str, Any]]:
    folders = ("/etc/apache2/sites-enabled", "/etc/httpd/conf.d", "/etc/apache2/conf-enabled")
    sites: List[Dict[str, Any]] = []
    for folder in folders:
        for name in _list_dir(host, folder):
            if name.startswith("."):
                continue
            path = posixpath.join(folder, name)
            text = _read_file(host, path)
            if not text:
                continue
            for match in re.finditer(r"<VirtualHost\s+([^>]+)>(.*?)</VirtualHost>", text, re.IGNORECASE | re.DOTALL):
                header, body = match.group(1), match.group(2)
                ports = sorted({int(p) for p in re.findall(r":(\d+)\b", header) if p.isdigit()})
                if not ports:
                    ports = [80]
                names: List[str] = []
                for directive in ("ServerName", "ServerAlias"):
                    for value in re.findall(r"^\s*" + directive + r"\s+([^\s#]+)", body, re.IGNORECASE | re.MULTILINE):
                        for token in value.split():
                            token = token.strip().lower()
                            if token and not token.startswith("*") and re.match(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$", token) and token not in names:
                                names.append(token)
                if not names:
                    names = ["localhost"]
                for port in ports[:6]:
                    scheme = "https" if port == 443 else "http"
                    for name in names[:12]:
                        sites.append({"label": name, "host": name, "port": port, "scheme": scheme, "server": "apache", "source": path})
    return sites


def _sites_from_caddy(host: Any) -> List[Dict[str, Any]]:
    text = _read_file(host, "/etc/caddy/Caddyfile")
    if not text:
        return []
    sites: List[Dict[str, Any]] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or "{" not in line:
            continue
        left = line.split("{", 1)[0].strip()
        if not left or left.startswith(("(", ")", "}", "@")):
            continue
        first = left.split()[0]
        if first.lower() in ("http", "https", "import", "handle", "handle_path", "route", "reverse_proxy", "file_server"):
            continue
        for address in left.split(","):
            address = address.strip()
            if not address:
                continue
            scheme = "https"
            if address.startswith("http://"):
                scheme, address = "http", address[len("http://") :]
            elif address.startswith("https://"):
                address = address[len("https://") :]
            address = address.split("/", 1)[0]
            port = 443 if scheme == "https" else 80
            if ":" in address and not address.startswith("["):
                host_part, port_part = address.rsplit(":", 1)
                if port_part.isdigit():
                    address, port = host_part, int(port_part)
            host_part = address.lower()
            if not host_part or host_part in ("localhost", "127.0.0.1") or host_part.startswith("*"):
                continue
            if re.match(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$", host_part):
                sites.append({"label": host_part, "host": host_part, "port": port, "scheme": scheme, "server": "caddy", "source": "/etc/caddy/Caddyfile"})
    return sites


def _default_sites(web_servers: List[str], listeners: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    ports: Set[int] = set()
    for listener in listeners:
        process = str(listener.get("process") or "").lower()
        port = listener.get("port")
        if not isinstance(port, int):
            continue
        if any(server in process for server in WEB_SERVER_PATTERNS) or port in DEFAULT_WEB_PORTS:
            ports.add(port)
    if not ports:
        ports = set(DEFAULT_WEB_PORTS)
    sites = []
    for port in sorted(p for p in ports if p in (80, 443, 8000, 8080, 8443))[:6]:
        scheme = "https" if port in (443, 8443) else "http"
        label = f"localhost:{port}"
        sites.append({"label": label, "host": "localhost", "port": port, "scheme": scheme, "server": ", ".join(web_servers) or "web", "source": "listening port"})
    return sites


def _dedupe_sites(sites: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    out: List[Dict[str, Any]] = []
    for site in sites:
        host = str(site.get("host") or "localhost").lower()
        port = int(site.get("port") or 80)
        scheme = str(site.get("scheme") or "http")
        key = f"{scheme}://{host}:{port}"
        if key in seen:
            continue
        seen.add(key)
        site = dict(site)
        site["host"] = host
        site["port"] = port
        site["scheme"] = scheme
        site["key"] = key
        site["label"] = site.get("label") or host
        out.append(site)
        if len(out) >= 40:
            break
    return out


# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------


def _collect_units(host: Any) -> List[str]:
    if not host.which("systemctl"):
        return []
    rc, out, _ = _run(host, ["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager", "--plain"], 10)
    if rc != 0:
        return []
    units: List[str] = []
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        unit = parts[0].lstrip("●*").strip()
        if not unit.endswith(".service"):
            continue
        if unit not in units:
            units.append(unit)
    return units[:150]


def _collect_listeners(host: Any) -> List[Dict[str, Any]]:
    if not host.which("ss"):
        return []
    rc, out, _ = _run(host, ["ss", "-ltnp"], 10)
    if rc != 0:
        return []
    listeners: List[Dict[str, Any]] = []
    seen = set()
    for line in out.splitlines():
        if not line.strip() or line.lstrip().startswith(("State", "Netid")):
            continue
        port_match = re.search(r":(\d+)\s", line)
        if not port_match:
            continue
        port = int(port_match.group(1))
        processes = re.findall(r'users:\(\("([^"]+)"', line)
        if not processes:
            processes = [""]
        for process in processes:
            key = (port, process)
            if key in seen:
                continue
            seen.add(key)
            listeners.append({"port": port, "process": process})
    return listeners[:150]


def _collect_containers(host: Any) -> List[Dict[str, Any]]:
    if not host.which("docker"):
        return []
    rc, out, _ = _run(host, ["docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Ports}}"], 10)
    if rc != 0:
        return []
    containers: List[Dict[str, Any]] = []
    for line in out.splitlines():
        if not line.strip():
            continue
        parts = re.split(r"\t|\\t", line, maxsplit=2)
        name = parts[0].strip()
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$", name):
            continue
        containers.append({"name": name, "image": parts[1].strip() if len(parts) > 1 else "", "ports": parts[2].strip() if len(parts) > 2 else ""})
        if len(containers) >= 50:
            break
    return containers


def _is_web_server_name(name: str) -> bool:
    low = name.lower()
    if re.match(r"^php[\d.]*-?fpm", low):
        return True
    return any(low == pat or low.startswith(pat + "-") or low.startswith(pat + "@") for pat in WEB_SERVER_PATTERNS)


def collect_inventory(host: Any, installed: Optional[List[Dict[str, str]]] = None, pm: Optional[str] = None) -> Dict[str, Any]:
    """Collect running software, hosted sites and keywords for intel matching."""
    installed = installed or []
    units = _collect_units(host)
    listeners = _collect_listeners(host)
    containers = _collect_containers(host)

    web_servers: Set[str] = set()
    for unit in units:
        name = unit[:-8] if unit.endswith(".service") else unit
        if _is_web_server_name(name):
            web_servers.add(name)
    for listener in listeners:
        process = str(listener.get("process") or "")
        if process and _is_web_server_name(process):
            web_servers.add(process)
    web_server_list = sorted(web_servers)

    sites: List[Dict[str, Any]] = []
    if web_server_list:
        if any(s.startswith("nginx") for s in web_server_list):
            sites.extend(_sites_from_nginx(host))
        if any(s.startswith(("apache", "httpd")) for s in web_server_list):
            sites.extend(_sites_from_apache(host))
        if any(s.startswith("caddy") for s in web_server_list):
            sites.extend(_sites_from_caddy(host))
        sites = _dedupe_sites(sites)
        if not sites:
            sites = _dedupe_sites(_default_sites(web_server_list, listeners))

    keyword_map = _derive_keywords(installed, units, listeners, containers, sites, web_server_list)
    os_name = "unknown"
    try:
        release = host.read_os_release() or {}
        os_name = release.get("PRETTY_NAME") or release.get("ID") or "unknown"
    except Exception:
        release = {}

    return {
        "hostname": getattr(host, "hostname", "server"),
        "os": os_name,
        "package_manager": pm,
        "systemd_units": units,
        "listeners": listeners,
        "web_servers": web_server_list,
        "sites": sites,
        "containers": containers,
        "installed_count": len(installed),
        "keywords": sorted(keyword_map.keys()),
        "keyword_packages": {key: sorted(value) for key, value in keyword_map.items()},
        "web_server_packages": {
            name: sorted({p["binary"] for p in installed if _is_web_server_name(str(p.get("binary", ""))) or _is_web_server_name(str(p.get("source", "")))})
            for name in web_server_list
        },
    }


def match_keywords(text: str, inventory: Dict[str, Any], limit: int = 8) -> List[str]:
    """Find inventory product keywords in free text, with word boundaries."""
    lower = " " + re.sub(r"\s+", " ", (text or "").lower()) + " "
    matched = []
    for keyword in inventory.get("keywords", []):
        if len(keyword) < 3:
            continue
        pattern = r"(?<![a-z0-9])" + re.escape(keyword) + r"(?![a-z0-9])"
        if re.search(pattern, lower):
            matched.append(keyword)
            if len(matched) >= limit:
                break
    return matched


def packages_for_keywords(keywords: Iterable[str], inventory: Dict[str, Any]) -> List[str]:
    packages: Set[str] = set()
    mapping = inventory.get("keyword_packages") or {}
    for keyword in keywords:
        packages.update(mapping.get(keyword, []))
    return sorted(packages)


# ---------------------------------------------------------------------------
# Health snapshot / verification / recovery
# ---------------------------------------------------------------------------


def _site_healthy(status: Optional[int]) -> bool:
    return isinstance(status, int) and 100 <= status < 500


def _unit_active(host: Any, unit: str) -> Optional[bool]:
    if not host.which("systemctl"):
        return None
    rc, out, _ = _run(host, ["systemctl", "is-active", unit], 8)
    first = (out.strip().splitlines() or [""])[0].strip()
    return first == "active"


def _running_containers(host: Any) -> Optional[Set[str]]:
    if not host.which("docker"):
        return None
    rc, out, _ = _run(host, ["docker", "ps", "--format", "{{.Names}}"], 8)
    if rc != 0:
        return None
    return {line.strip() for line in out.splitlines() if line.strip()}


def _probe_site(host: Any, site: Dict[str, Any]) -> Optional[int]:
    prober = _safe_call(host, "http_status")
    if prober is None:
        return None
    try:
        status = prober(site)
    except Exception:
        return None
    return int(status) if isinstance(status, int) else None


def capture_health(host: Any, inventory: Dict[str, Any], include_sites: bool = True) -> Dict[str, Any]:
    """Take a baseline snapshot of units, containers and hosted sites."""
    units: Dict[str, Optional[bool]] = {}
    for unit in inventory.get("systemd_units", []):
        units[unit] = _unit_active(host, unit)
    containers: Dict[str, bool] = {}
    running = _running_containers(host)
    if running is not None:
        for container in inventory.get("containers", []):
            name = container.get("name")
            if name:
                containers[name] = name in running
    sites: Dict[str, Dict[str, Any]] = {}
    if include_sites:
        for site in inventory.get("sites", []):
            key = site["key"]
            status = _probe_site(host, site)
            sites[key] = {"site": site, "status": status, "healthy": _site_healthy(status)}
    return {"units": units, "containers": containers, "sites": sites}


def _health_summary_text(baseline: Dict[str, Any]) -> str:
    units_total = sum(1 for v in baseline.get("units", {}).values() if v)
    sites = list(baseline.get("sites", {}).values())
    sites_ok = sum(1 for s in sites if s.get("healthy"))
    containers = sum(1 for v in baseline.get("containers", {}).values() if v)
    parts = []
    if baseline.get("units"):
        parts.append(f"{units_total}/{len(baseline['units'])} services active")
    if sites:
        parts.append(f"{sites_ok}/{len(sites)} websites responding")
    if baseline.get("containers"):
        parts.append(f"{containers}/{len(baseline['containers'])} containers running")
    return ", ".join(parts) if parts else "no tracked services or websites"


def capture_health_checked(host: Any, inventory: Dict[str, Any], progress: Optional[Progress] = None) -> Dict[str, Any]:
    if progress:
        progress(0.05, "Recording service and website health before patching")
    baseline = capture_health(host, inventory)
    baseline["summary"] = _health_summary_text(baseline)
    return baseline


def verify_health(
    host: Any,
    inventory: Dict[str, Any],
    baseline: Dict[str, Any],
    timeout: float = 30.0,
    recover: bool = True,
    progress: Optional[Progress] = None,
) -> Dict[str, Any]:
    """Wait for previously healthy units/sites/containers to be healthy again.

    If a unit, site or container regresses, try one restart (systemctl restart,
    docker start) when recover=True, then keep polling until timeout.
    """
    timeout = max(0.0, float(timeout))
    interval = min(1.0, max(0.05, timeout / 8.0)) if timeout > 0 else 0.0
    deadline = time.monotonic() + timeout
    restarted: Set[str] = set()

    def evaluate() -> Dict[str, Any]:
        failed_units: List[str] = []
        recovered_units_now: List[str] = []
        for unit, was_active in baseline.get("units", {}).items():
            if not was_active:
                continue
            active = _unit_active(host, unit)
            if active:
                if unit in restarted:
                    recovered_units_now.append(unit)
            else:
                failed_units.append(unit)

        failed_containers: List[str] = []
        recovered_containers_now: List[str] = []
        running = _running_containers(host)
        if running is not None:
            for name, was_running in baseline.get("containers", {}).items():
                if not was_running:
                    continue
                if name not in running:
                    failed_containers.append(name)
                elif name in restarted:
                    recovered_containers_now.append(name)

        failed_sites: List[Dict[str, Any]] = []
        site_results: Dict[str, Dict[str, Any]] = {}
        for key, info in baseline.get("sites", {}).items():
            if not info.get("healthy"):
                continue
            site = info["site"]
            status = _probe_site(host, site)
            healthy = _site_healthy(status)
            site_results[key] = {"label": site.get("label", key), "url": key, "status": status, "healthy": healthy}
            if not healthy:
                failed_sites.append(site_results[key])
        return {
            "failed_units": failed_units,
            "failed_containers": failed_containers,
            "failed_sites": failed_sites,
            "recovered_units": sorted(set(recovered_units_now)),
            "recovered_containers": sorted(set(recovered_containers_now)),
            "site_results": site_results,
        }

    # Let package post-install reloads and service restarts settle before
    # deciding that anything regressed and needs a restart.
    last = evaluate()
    if last["failed_units"] or last["failed_containers"] or last["failed_sites"]:
        grace = min(2.0, max(0.0, timeout * 0.2))
        if grace > 0:
            time.sleep(grace)
            last = evaluate()
    recovery_done = False
    while True:
        if not last["failed_units"] and not last["failed_containers"] and not last["failed_sites"]:
            return {
                "ok": True,
                "baselineSummary": baseline.get("summary", ""),
                "recoveredUnits": last["recovered_units"],
                "recoveredContainers": last["recovered_containers"],
                "failedUnits": [],
                "failedContainers": [],
                "failedSites": [],
                "sites": last["site_results"],
            }
        if recover and not recovery_done:
            recovery_done = True
            for unit in last["failed_units"]:
                restarted.add(unit)
                if progress:
                    progress(0.7, f"Service {unit} is not active after patching; trying to restart it")
                _run(host, ["systemctl", "restart", unit], 60)
            for container in last["failed_containers"]:
                restarted.add(container)
                if progress:
                    progress(0.72, f"Container {container} is not running after patching; trying to start it")
                _run(host, ["docker", "start", container], 60)
        now = time.monotonic()
        if now >= deadline:
            break
        if progress:
            progress(0.75, "Waiting for services and websites to come back after patching")
        time.sleep(min(interval, max(0.0, deadline - now)))
        last = evaluate()

    failed = list(last["failed_units"]) + list(last["failed_containers"]) + [s["url"] for s in last["failed_sites"]]
    return {
        "ok": False,
        "baselineSummary": baseline.get("summary", ""),
        "recoveredUnits": last["recovered_units"],
        "recoveredContainers": last["recovered_containers"],
        "failedUnits": last["failed_units"],
        "failedContainers": last["failed_containers"],
        "failedSites": last["failed_sites"],
        "sites": last["site_results"],
        "failures": failed,
    }


def reboot_required(host: Any) -> bool:
    return _exists(host, "/var/run/reboot-required") or _exists(host, "/run/reboot-required")


# ---------------------------------------------------------------------------
# Patch preflight
# ---------------------------------------------------------------------------


def _apt_missing_packages(text: str, packages: List[str]) -> List[str]:
    """Find package names apt reported as unavailable in a simulation error."""
    names: Set[str] = set()
    patterns = (
        r"['`]([A-Za-z0-9.+:_-]+)['`]\s+has no installation candidate",
        r"Package\s+([A-Za-z0-9.+:_-]+)\s+has no installation candidate",
        r"Unable to locate package\s+([A-Za-z0-9.+:_-]+)",
    )
    for line in (text or "").splitlines():
        for pattern in patterns:
            for match in re.finditer(pattern, line, re.IGNORECASE):
                name = match.group(1)
                if name in packages:
                    names.add(name)
    return [p for p in packages if p in names]


def preflight_patch(host: Any, plan: Dict[str, Any], min_free_bytes: int = 300 * 1024 * 1024) -> Dict[str, Any]:
    """Check disk space and (for apt) simulate the upgrade without removals.

    If apt has no installation candidate for some selected packages, those
    packages are skipped and the rest are simulated again. Removals or other
    apt errors still stop the whole patch.
    """
    if plan.get("kind") != "package":
        return {"ok": True, "message": "No package transaction to preflight.", "packages": list(plan.get("packages", []))}
    warnings: List[str] = []
    free_fn = _safe_call(host, "disk_free")
    free: Optional[int] = None
    if free_fn is not None:
        try:
            free = free_fn("/")
        except Exception:
            free = None
    if isinstance(free, int) and free < min_free_bytes:
        return {
            "ok": False,
            "message": f"Not enough free disk space to patch safely ({free // (1024 * 1024)} MB free, need at least {min_free_bytes // (1024 * 1024)} MB).",
            "warnings": warnings,
        }
    manager = plan.get("manager")
    packages = [str(p) for p in plan.get("packages", [])]
    if manager == "apt" and host.which("apt-get"):
        rc, out, err = _run(host, ["dpkg", "--audit"], 15) if host.which("dpkg") else (127, "", "")
        if rc == 0 and out.strip():
            return {
                "ok": False,
                "message": "dpkg reports unfinished or broken package state; fix it before patching: " + " ".join(out.split())[:300],
                "warnings": warnings,
            }
        remaining = list(packages)
        skipped: List[str] = []
        while remaining:
            simulate = [
                "apt-get",
                "-s",
                "install",
                "-y",
                "--only-upgrade",
                "-o",
                "Dpkg::Options::=--force-confdef",
                "-o",
                "Dpkg::Options::=--force-confold",
            ] + remaining
            rc, out, err = _run(host, simulate, 60)
            if rc == 0:
                removals = [line.strip() for line in out.splitlines() if line.startswith("Remv ")]
                if removals:
                    return {
                        "ok": False,
                        "message": "The proposed apt upgrade would remove installed packages, so Vulnwatch stopped before changing anything: " + "; ".join(removals[:6]),
                        "warnings": warnings,
                    }
                if "0 upgraded, 0 newly installed, 0 to remove" in out:
                    warnings.append("apt simulation says no packages would change (the packages may already be at the newest version in the configured repositories).")
                if skipped:
                    skip_text = ", ".join(skipped[:20])
                    warnings.append(f"Skipped package(s) with no apt install candidate: {skip_text}. They were not changed; check them by hand.")
                    return {
                        "ok": True,
                        "message": "Preflight passed. Skipped package(s) with no apt install candidate: " + skip_text + ("." if warnings else ""),
                        "warnings": warnings,
                        "packages": remaining,
                        "skippedPackages": skipped,
                    }
                return {"ok": True, "message": "Preflight passed." + (" " + " ".join(warnings) if warnings else ""), "warnings": warnings, "packages": remaining}
            if rc in (1, 100):
                missing = _apt_missing_packages((err or "") + "\n" + (out or ""), remaining)
                if missing:
                    skipped.extend(missing)
                    remaining = [p for p in remaining if p not in missing]
                    if not remaining:
                        return {
                            "ok": False,
                            "message": "apt has no installation candidate for any selected package, so Vulnwatch stopped before changing anything: " + ", ".join(skipped[:20]),
                            "warnings": warnings,
                            "skippedPackages": skipped,
                        }
                    continue
                detail = " ".join((err or out).split())[-300:]
                return {"ok": False, "message": f"apt simulation failed, so Vulnwatch stopped before changing anything: {detail}", "warnings": warnings}
            # rc 124/126/127: simulation unavailable or timed out; do not block the patch for that.
            break
        if skipped:
            skip_text = ", ".join(skipped[:20])
            warnings.append(f"Skipped package(s) with no apt install candidate: {skip_text}. They were not changed; check them by hand.")
            return {
                "ok": True,
                "message": "Preflight passed. Skipped package(s) with no apt install candidate: " + skip_text + ".",
                "warnings": warnings,
                "packages": remaining,
                "skippedPackages": skipped,
            }
    return {"ok": True, "message": "Preflight passed." + (" " + " ".join(warnings) if warnings else ""), "warnings": warnings, "packages": packages}
