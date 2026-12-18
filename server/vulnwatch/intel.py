"""CVE and security-news monitoring matched against the host inventory.

Sources:
  - CISA Known Exploited Vulnerabilities (KEV) feed: recently added entries.
  - NVD API 2.0: critical CVEs published in the last few days.
  - Security news RSS/Atom feeds (The Hacker News, BleepingComputer,
    SANS ISC, The Register Security).

Items are only turned into tracker issues when they match software detected on
this host (packages, running services, web servers, containers, hosted sites).
Each feed is cached briefly to avoid hammering public APIs during manual scans.
A failed feed never closes existing intel issues: its source is reported as
incomplete, and a stale cache is used when one is available.
"""

from __future__ import annotations

import email.utils
import hashlib
import html
import json
import logging
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from .advisories import SEVERITY_PRIORITY
from .sysinfo import match_keywords, packages_for_keywords

LOG = logging.getLogger("vulnwatch.intel")
Progress = Callable[[float, str], None]

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NEWS_FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("SANS ISC", "https://isc.sans.edu/rssfeed.xml"),
    ("The Register Security", "https://www.theregister.com/security/headlines.atom"),
]
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
SECURITY_TERMS_RE = re.compile(
    r"\b(vulnerab\w*|exploit\w*|critical|zero[- ]day|0[- ]day|security|flaw\w*|patch\w*|fixed|fixes|attack\w*|breach\w*|"
    r"rce|remote code execution|privilege escalation|sql injection|xss|csrf|denial of service|dos|malware|ransomware|backdoor|kev)\b",
    re.IGNORECASE,
)
TAG_RE = re.compile(r"<[^>]+>")


class IntelError(RuntimeError):
    pass


def _strip_html(text: Any, limit: int = 1200) -> str:
    value = str(text or "")
    value = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", value)
    value = TAG_RE.sub(" ", value)
    value = html.unescape(value)
    value = re.sub(r"\s+", " ", value).strip()
    return value[:limit]


def _parse_datetime(value: Any) -> Optional[datetime]:
    if not value:
        return None
    text = str(value).strip()
    try:
        dt = email.utils.parsedate_to_datetime(text)
        if dt is not None:
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError, IndexError):
        pass
    try:
        iso = text.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def parse_feed(data: bytes, feed_name: str, max_items: int = 25, max_age_days: int = 14) -> List[Dict[str, Any]]:
    """Parse RSS 2.0 or Atom into normalized news items."""
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise IntelError(f"{feed_name}: invalid XML ({exc})") from exc
    cutoff = datetime.now(timezone.utc) - timedelta(days=max_age_days)
    items: List[Dict[str, Any]] = []
    for element in root.iter():
        if _local_name(element.tag) not in ("item", "entry"):
            continue
        fields: Dict[str, str] = {}
        link = ""
        for child in list(element):
            name = _local_name(child.tag)
            if name == "link":
                href = child.attrib.get("href")
                text = (child.text or "").strip()
                link = href or text or link
            elif name in ("title", "description", "summary", "content", "encoded", "published", "updated", "pubdate", "date"):
                text = "".join(child.itertext()).strip()
                if text:
                    fields[name] = text
        title = _strip_html(fields.get("title", ""), 300)
        if not title:
            continue
        summary = _strip_html(fields.get("summary") or fields.get("description") or fields.get("content") or fields.get("encoded") or "", 900)
        published_raw = fields.get("pubdate") or fields.get("published") or fields.get("updated") or fields.get("date") or ""
        published_dt = _parse_datetime(published_raw)
        if published_dt is not None and published_dt < cutoff:
            continue
        items.append(
            {
                "feed": feed_name,
                "title": title,
                "link": link.split("#", 1)[0],
                "summary": summary,
                "published": published_dt.isoformat() if published_dt else "",
                "publishedAt": int(published_dt.timestamp() * 1000) if published_dt else 0,
            }
        )
        if len(items) >= max_items:
            break
    return items


def _extract_cves(text: str) -> List[str]:
    found: List[str] = []
    for cve in CVE_RE.findall(text or ""):
        cve = cve.upper()
        if cve not in found:
            found.append(cve)
    return found


class IntelClient:
    """Network access for threat-intel feeds. Kept separate so tests can fake it."""

    def __init__(
        self,
        timeout: float = 20.0,
        nvd_days: int = 3,
        kev_days: int = 45,
        news_days: int = 14,
        nvd_api_key: str = "",
        feeds: Optional[List[Tuple[str, str]]] = None,
        now: Optional[Callable[[], datetime]] = None,
    ):
        self.timeout = timeout
        self.nvd_days = max(1, min(int(nvd_days), 30))
        self.kev_days = max(1, min(int(kev_days), 365))
        self.news_days = max(1, min(int(news_days), 60))
        self.nvd_api_key = nvd_api_key
        self.feeds = list(feeds if feeds is not None else NEWS_FEEDS)
        self._now = now or (lambda: datetime.now(timezone.utc))

    def _get(self, url: str, headers: Optional[Dict[str, str]] = None) -> bytes:
        request_headers = {"User-Agent": "vulnwatch/1.1 (+self-hosted vulnerability monitor)", "Accept": "*/*"}
        if headers:
            request_headers.update(headers)
        last_error: Optional[Exception] = None
        for attempt in range(3):
            try:
                request = urllib.request.Request(url, headers=request_headers)
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    return response.read()
            except urllib.error.HTTPError as exc:
                last_error = exc
                if exc.code in (400, 401, 403, 404):
                    break
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_error = exc
            if attempt < 2:
                time.sleep(1.0 * (attempt + 1))
        raise IntelError(f"request failed for {url.split('?', 1)[0]}: {last_error}")

    def fetch_kev(self) -> List[Dict[str, Any]]:
        data = json.loads(self._get(KEV_URL).decode("utf-8", "replace"))
        vulnerabilities = data.get("vulnerabilities")
        if not isinstance(vulnerabilities, list):
            raise IntelError("KEV feed has no vulnerabilities list.")
        cutoff = (self._now() - timedelta(days=self.kev_days)).date()
        items: List[Dict[str, Any]] = []
        for entry in vulnerabilities:
            if not isinstance(entry, dict):
                continue
            cve = str(entry.get("cveID") or "").strip().upper()
            if not cve:
                continue
            added_raw = str(entry.get("dateAdded") or "")
            try:
                added = datetime.strptime(added_raw[:10], "%Y-%m-%d").date()
            except ValueError:
                added = None
            if added is not None and added < cutoff:
                continue
            items.append(
                {
                    "cve": cve,
                    "vendor": str(entry.get("vendorProject") or ""),
                    "product": str(entry.get("product") or ""),
                    "name": str(entry.get("vulnerabilityName") or ""),
                    "description": str(entry.get("shortDescription") or ""),
                    "action": str(entry.get("requiredAction") or ""),
                    "dueDate": str(entry.get("dueDate") or ""),
                    "ransomware": str(entry.get("knownRansomwareCampaignUse") or "Unknown"),
                    "dateAdded": added_raw[:10],
                }
            )
        return items

    def fetch_nvd(self) -> List[Dict[str, Any]]:
        end = self._now()
        start = end - timedelta(days=self.nvd_days)
        params = {
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
            "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
            "cvssV3Severity": "CRITICAL",
            "resultsPerPage": "100",
        }
        headers = {"apiKey": self.nvd_api_key} if self.nvd_api_key else None
        data = json.loads(self._get(NVD_URL + "?" + urllib.parse.urlencode(params), headers=headers).decode("utf-8", "replace"))
        vulnerabilities = data.get("vulnerabilities")
        if not isinstance(vulnerabilities, list):
            raise IntelError("NVD response has no vulnerabilities list.")
        items: List[Dict[str, Any]] = []
        for entry in vulnerabilities:
            cve_obj = entry.get("cve") if isinstance(entry, dict) else None
            if not isinstance(cve_obj, dict):
                continue
            cve = str(cve_obj.get("id") or "").upper()
            if not cve:
                continue
            description = ""
            for desc in cve_obj.get("descriptions") or []:
                if isinstance(desc, dict) and str(desc.get("lang", "")).lower().startswith("en"):
                    description = str(desc.get("value") or "")
                    break
            score: Optional[float] = None
            severity = "critical"
            metrics = cve_obj.get("metrics") or {}
            candidates: List[Dict[str, Any]] = []
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                for metric in metrics.get(key) or []:
                    cvss = metric.get("cvssData") if isinstance(metric, dict) else None
                    if isinstance(cvss, dict):
                        candidates.append(cvss)
            for cvss in candidates:
                base = cvss.get("baseScore")
                label = str(cvss.get("baseSeverity") or "").lower()
                if isinstance(base, (int, float)):
                    score = float(base) if score is None else max(score, float(base))
                if label in ("critical", "high", "medium", "low"):
                    severity = label if score is None else ("critical" if score >= 9.0 else "high" if score >= 7.0 else "medium" if score >= 4.0 else "low")
                    break
            if severity not in ("critical", "high"):
                continue
            items.append(
                {
                    "cve": cve,
                    "description": description,
                    "score": score,
                    "severity": severity,
                    "published": str(cve_obj.get("published") or ""),
                }
            )
        return items

    def fetch_news(self) -> Tuple[List[Dict[str, Any]], List[str]]:
        """Fetch all news feeds. Returns (items, failed feed names)."""
        items: List[Dict[str, Any]] = []
        failed: List[str] = []
        for name, url in self.feeds:
            try:
                data = self._get(url)
                items.extend(parse_feed(data, name, max_items=20, max_age_days=self.news_days))
            except Exception as exc:
                LOG.warning("News feed %s failed: %s", name, exc)
                failed.append(name)
        return items, failed


class IntelCache:
    """Small disk cache for raw intel feed items (default TTL 30 minutes)."""

    def __init__(self, data_dir: Optional[str], ttl_seconds: int = 1800):
        self.path = os.path.join(data_dir, "intel_cache.json") if data_dir else None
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

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        entry = self._data.get(key)
        if isinstance(entry, dict) and isinstance(entry.get("items"), list):
            return entry
        return None

    def is_fresh(self, key: str) -> bool:
        entry = self.get(key)
        return bool(entry and time.time() - float(entry.get("fetchedAt", 0)) < self.ttl)

    def put(self, key: str, items: List[Dict[str, Any]]) -> None:
        self._data[key] = {"fetchedAt": time.time(), "items": items}
        self._dirty = True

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
            LOG.warning("Could not save intel cache: %s", exc)


def _cache_age_text(entry: Dict[str, Any]) -> str:
    age = max(0, int(time.time() - float(entry.get("fetchedAt", 0))))
    if age < 120:
        return f"{age}s ago"
    if age < 7200:
        return f"{age // 60}m ago"
    return f"{age // 3600}h ago"


def _load_or_fetch(
    key: str,
    label: str,
    cache: Optional[IntelCache],
    fetch: Callable[[], List[Dict[str, Any]]],
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    cached = cache.get(key) if cache else None
    if cache and cached and cache.is_fresh(key):
        return cached["items"], {"ok": True, "note": f"{label}: using cached data ({len(cached['items'])} item(s), fetched {_cache_age_text(cached)})."}
    try:
        items = fetch()
        if cache:
            cache.put(key, items)
        return items, {"ok": True, "note": f"{label}: fetched {len(items)} item(s)."}
    except Exception as exc:
        if cached:
            return cached["items"], {
                "ok": False,
                "note": f"{label}: refresh failed ({exc}); using cached data from {_cache_age_text(cached)} and keeping existing issues open.",
            }
        return [], {"ok": False, "note": f"{label}: unavailable ({exc}); existing issues kept."}


def _finding(
    feed: str,
    key: str,
    title: str,
    description_lines: List[str],
    severity: str,
    matched: List[str],
    inventory: Dict[str, Any],
    cve: Optional[str],
    link: str,
    extra_labels: Optional[List[str]] = None,
) -> Dict[str, Any]:
    packages = packages_for_keywords(matched, inventory)
    pm = inventory.get("package_manager")
    if packages and pm in ("apt", "dnf", "apk"):
        patch: Dict[str, Any] = {"kind": "package", "manager": pm, "packages": packages}
    else:
        if packages and pm not in ("apt", "dnf", "apk"):
            reason = "The affected package was matched, but this host has no supported package manager. Review the advisory and patch the software by hand."
        else:
            reason = (
                "This item matches software on this host, but Vulnwatch could not map it to an installed OS package. "
                "Review the advisory and patch the application, container image or vendor software by hand."
            )
        patch = {"kind": "manual", "reason": reason}
    priority = SEVERITY_PRIORITY.get(severity, 2)
    target = matched[0] if matched else (packages[0] if packages else "intel")
    label_keys = ["security", "intel"] + (["critical"] if priority == 1 else [])
    return {
        "fingerprint": f"intel:{feed}:{key}",
        "source": f"intel:{feed}",
        "title": title[:240],
        "description": "\n".join(description_lines)[:8000],
        "priority": priority,
        "severity": severity,
        "cve": cve,
        "package": target,
        "fixedVersion": None,
        "patch": patch,
        "labelKeys": label_keys,
        "intelFeed": feed,
        "intelLink": link,
        "matchedKeywords": matched[:12],
        "matchedPackages": packages[:30],
    }


def _matched_text(matched: List[str], packages: List[str]) -> str:
    text = ", ".join(matched[:10])
    if packages:
        text += f" (installed packages: {', '.join(packages[:10])}{' ...' if len(packages) > 10 else ''})"
    return text


def _date_ms(value: Any) -> int:
    text = str(value or "").strip()
    if not text:
        return 0
    try:
        dt = datetime.strptime(text[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    except ValueError:
        pass
    parsed = _parse_datetime(text)
    return int(parsed.timestamp() * 1000) if parsed is not None else 0


def scan_intel(
    inventory: Dict[str, Any],
    intel: Any,
    cache: Optional[IntelCache] = None,
    progress: Optional[Progress] = None,
    now: Optional[datetime] = None,
    watch: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    """Fetch feeds and build findings only for software on this host.

    When `watch` is given, it is filled with every fetched KEV, NVD and news
    item (matched or not) for the TUI Security Watch Center.
    """
    def tick(fraction: float, message: str) -> None:
        if progress:
            progress(max(0.0, min(1.0, fraction)), message)

    findings: List[Dict[str, Any]] = []
    sources: Dict[str, Dict[str, Any]] = {}
    kev_watch: List[Dict[str, Any]] = []
    nvd_watch: List[Dict[str, Any]] = []
    news_watch: List[Dict[str, Any]] = []
    keywords = inventory.get("keywords") or []
    sites = inventory.get("sites") or []
    if not keywords and not sites and not inventory.get("systemd_units"):
        for key, label in (("intel:kev", "CISA KEV"), ("intel:nvd", "NVD critical CVEs"), ("intel:news", "Security news")):
            sources[key] = {"ok": False, "note": f"{label}: no host inventory was collected, so existing intel issues were kept."}
        return findings, sources

    now = now or datetime.now(timezone.utc)
    software_text = ", ".join(keywords[:12]) + (" ..." if len(keywords) > 12 else "")
    if sites:
        software_text += f"; websites: {', '.join(s.get('label', s.get('host', '')) for s in sites[:8])}"
    dict_extra = {
        "Detected software": software_text,
        "Package manager": str(inventory.get("package_manager") or "not found"),
        "Web servers": ", ".join(inventory.get("web_servers") or []) or "none detected",
        "Services watched": str(len(inventory.get("systemd_units") or [])),
        "Containers watched": str(len(inventory.get("containers") or [])),
        "Websites watched": str(len(sites)),
    }

    # --- CISA KEV -----------------------------------------------------
    tick(0.05, "Fetching CISA Known Exploited Vulnerabilities")
    kev_items, kev_source = _load_or_fetch("kev", "CISA KEV", cache, intel.fetch_kev)
    sources["intel:kev"] = kev_source
    kev_cves: Set[str] = {str(i.get("cve", "")).upper() for i in kev_items if i.get("cve")}
    kev_findings: List[Dict[str, Any]] = []
    for item in kev_items:
        cve = str(item.get("cve", "")).upper()
        text = " ".join(str(item.get(k, "")) for k in ("vendor", "product", "name", "description"))
        matched = match_keywords(text, inventory)
        packages = packages_for_keywords(matched, inventory)
        title = f"{cve}: {item.get('vendor', '')} {item.get('product', '')} - {item.get('name', 'known exploited vulnerability')}".replace("  ", " ")
        if cve:
            kev_watch.append(
                {
                    "id": f"kev:{cve}",
                    "kind": "kev",
                    "title": title,
                    "cve": cve,
                    "severity": "critical",
                    "vendor": str(item.get("vendor") or ""),
                    "product": str(item.get("product") or ""),
                    "description": str(item.get("description") or ""),
                    "action": str(item.get("action") or ""),
                    "dueDate": str(item.get("dueDate") or ""),
                    "ransomware": str(item.get("ransomware") or "Unknown"),
                    "published": str(item.get("dateAdded") or ""),
                    "publishedAt": _date_ms(item.get("dateAdded")),
                    "matched": bool(matched),
                    "matchedKeywords": matched,
                    "matchedPackages": packages,
                    "link": KEV_URL,
                }
            )
        if not matched:
            continue
        lines = [
            f"CISA added {cve} to the Known Exploited Vulnerabilities catalog on {item.get('dateAdded') or 'an unknown date'}.",
            "",
            str(item.get("description", "")),
            "",
            f"Vendor/product: {item.get('vendor', '')} {item.get('product', '')}",
            f"Matched on this host: {_matched_text(matched, packages)}",
            f"Required action: {item.get('action') or 'Apply vendor updates.'}",
            f"Due date: {item.get('dueDate') or 'not listed'}",
            f"Known ransomware campaign use: {item.get('ransomware') or 'Unknown'}",
            "",
            "Why this matters: KEV entries are known to be exploited in attacks. Patched packages use the host package manager and only upgrade existing packages.",
            *[f"{k}: {v}" for k, v in dict_extra.items()],
            "",
            f"Source: {KEV_URL}",
            f"CVE record: https://www.cve.org/CVERecord?id={cve}",
        ]
        finding = _finding("kev", cve, title, lines, "critical", matched, inventory, cve, KEV_URL)
        findings.append(finding)
        kev_findings.append(finding)
    tick(0.3, f"CISA KEV: {len(kev_findings)} item(s) match this host")

    # --- NVD recent critical CVEs ------------------------------------
    tick(0.35, "Fetching recent critical CVEs from NVD")
    nvd_items, nvd_source = _load_or_fetch("nvd", "NVD critical CVEs", cache, intel.fetch_nvd)
    sources["intel:nvd"] = nvd_source
    covered_cves: Set[str] = set(kev_cves)
    nvd_findings: List[Dict[str, Any]] = []
    for item in nvd_items:
        cve = str(item.get("cve", "")).upper()
        if not cve:
            continue
        description = str(item.get("description") or "")
        matched = match_keywords(description, inventory)
        severity = str(item.get("severity") or "critical").lower()
        if severity not in ("critical", "high", "medium", "low"):
            severity = "critical"
        packages = packages_for_keywords(matched, inventory)
        score = item.get("score")
        published = str(item.get("published") or "")
        snippet = " ".join(description.split())[:140]
        watch_title = f"{cve}: {snippet}" if snippet else f"{cve}: recent {severity} CVE"
        nvd_watch.append(
            {
                "id": f"nvd:{cve}",
                "kind": "nvd",
                "title": watch_title,
                "cve": cve,
                "severity": severity,
                "score": score,
                "description": description,
                "published": published,
                "publishedAt": _date_ms(published),
                "inKev": cve in kev_cves,
                "matched": bool(matched),
                "matchedKeywords": matched,
                "matchedPackages": packages,
                "link": f"https://nvd.nist.gov/vuln/detail/{cve}",
            }
        )
        if cve in kev_cves:
            continue
        if not matched:
            continue
        covered_cves.add(cve)
        title = f"{cve}: {matched[0]} - recent {severity} CVE (NVD)"
        lines = [
            f"NVD published this {severity} CVE on {str(item.get('published') or '')[:10] or 'recently'}.",
            "",
            description,
            "",
            f"CVSS base score: {score if score is not None else 'not listed'}",
            f"Matched on this host: {_matched_text(matched, packages)}",
            "",
            "This issue is from the NVD feed, not from an OS package scan. If a matching package plan is shown, an upgrade of existing packages is safe to try; otherwise verify the affected version by hand.",
            *[f"{k}: {v}" for k, v in dict_extra.items()],
            "",
            f"Source: https://nvd.nist.gov/vuln/detail/{cve}",
            f"CVE record: https://www.cve.org/CVERecord?id={cve}",
        ]
        finding = _finding("nvd", cve, title, lines, severity, matched, inventory, cve, f"https://nvd.nist.gov/vuln/detail/{cve}")
        findings.append(finding)
        nvd_findings.append(finding)
    tick(0.6, f"NVD: {len(nvd_findings)} critical CVE(s) match this host")

    # --- Security news feeds -----------------------------------------
    tick(0.65, "Fetching security news feeds")
    news_findings: List[Dict[str, Any]] = []
    cached_news = cache.get("news") if cache else None
    news_items: List[Dict[str, Any]] = []
    news_ok = True
    news_note = ""
    if cache and cached_news and cache.is_fresh("news"):
        news_items = cached_news["items"]
        news_note = f"Security news: using cached data ({len(news_items)} item(s), fetched {_cache_age_text(cached_news)})."
    else:
        try:
            fetched, failed = intel.fetch_news()
        except Exception as exc:
            fetched, failed = [], ["all feeds"]
            LOG.warning("News fetch failed: %s", exc)
        if failed:
            if not fetched and cached_news:
                news_items = cached_news["items"]
                news_ok = False
                news_note = f"Security news: feeds unavailable ({', '.join(failed)}); using cached data from {_cache_age_text(cached_news)} and keeping existing issues open."
            else:
                news_items = fetched
                news_ok = False
                news_note = f"Security news: {len(failed)} feed(s) failed ({', '.join(failed[:5])}); items from working feeds were checked and old news issues were kept."
        else:
            news_items = fetched
            if cache:
                cache.put("news", fetched)
            news_note = f"Security news: fetched {len(fetched)} item(s) from {len(getattr(intel, 'feeds', []) or []) or 'all'} feed(s)."
    sources["intel:news"] = {"ok": news_ok, "note": news_note}

    # Every unique news item goes into the watch center, matched or not.
    seen_watch_titles: Set[str] = set()
    seen_watch_ids: Set[str] = set()
    for item in news_items:
        title = str(item.get("title") or "").strip()
        if not title:
            continue
        watch_title_key = re.sub(r"[^a-z0-9]+", " ", title.lower()).strip()
        if watch_title_key in seen_watch_titles:
            continue
        seen_watch_titles.add(watch_title_key)
        summary = str(item.get("summary") or "")
        text = title + " " + summary
        cves = _extract_cves(text)
        matched = match_keywords(text, inventory)
        link = str(item.get("link") or "")
        watch_key = hashlib.sha1((link or title).encode("utf-8", "replace")).hexdigest()[:16]
        if watch_key in seen_watch_ids:
            continue
        seen_watch_ids.add(watch_key)
        published = str(item.get("published") or "")
        watch_severity = "critical" if any(c in kev_cves for c in cves) else ("high" if (matched or cves) else "info")
        news_watch.append(
            {
                "id": f"news:{watch_key}",
                "kind": "news",
                "title": title,
                "feed": str(item.get("feed") or ""),
                "summary": summary,
                "cves": cves,
                "cve": cves[0] if len(cves) == 1 else None,
                "severity": watch_severity,
                "published": published,
                "publishedAt": int(item.get("publishedAt") or 0) or _date_ms(published),
                "matched": bool(matched),
                "matchedKeywords": matched,
                "matchedPackages": packages_for_keywords(matched, inventory),
                "link": link,
            }
        )
        if len(news_watch) >= 200:
            break

    seen_titles: Set[str] = set()
    seen_fps: Set[str] = set()
    for item in news_items:
        title = str(item.get("title") or "").strip()
        summary = str(item.get("summary") or "")
        text = title + " " + summary
        if not title or not SECURITY_TERMS_RE.search(text):
            continue
        title_key = re.sub(r"[^a-z0-9]+", " ", title.lower()).strip()
        if title_key in seen_titles:
            continue
        cves = _extract_cves(text)
        matched = match_keywords(text, inventory)
        if cves and set(cves) <= covered_cves and not matched:
            continue
        if not matched:
            continue
        if cves and set(cves) <= covered_cves:
            # Already tracked from KEV/NVD; a second news issue for the same CVE is noise.
            continue
        seen_titles.add(title_key)
        link = str(item.get("link") or "")
        fp_key = hashlib.sha1((link or title).encode("utf-8", "replace")).hexdigest()[:16]
        if fp_key in seen_fps:
            continue
        seen_fps.add(fp_key)
        severity = "critical" if any(cve in kev_cves for cve in cves) else "high"
        packages = packages_for_keywords(matched, inventory)
        cve = cves[0] if len(cves) == 1 else None
        headline = f"News: {title} (matches: {', '.join(matched[:4])})"
        lines = [
            f"Security news item from {item.get('feed') or 'a news feed'}.",
            f"Published: {str(item.get('published') or 'unknown')[:16]}",
            "",
            summary or title,
            "",
            f"CVEs mentioned: {', '.join(cves) if cves else 'none in the feed summary'}",
            f"Matched on this host: {_matched_text(matched, packages)}",
            "",
            "News reports can be early or incomplete. Treat this as a lead: check the linked article and the vendor advisory before changing software. If a package plan is shown, it only upgrades installed packages.",
            *[f"{k}: {v}" for k, v in dict_extra.items()],
            "",
            f"Article: {link or 'no link in feed'}",
        ]
        finding = _finding("news", fp_key, headline, lines, severity, matched, inventory, cve, link)
        findings.append(finding)
        news_findings.append(finding)
    tick(0.95, f"Security news: {len(news_findings)} relevant item(s)")
    if not inventory.get("keywords"):
        # No packages/services at all: keep every intel source incomplete so old issues are not closed.
        for key in list(sources):
            sources[key] = {"ok": False, "note": sources[key].get("note", "") + " No software keywords were available."}
    if cache:
        cache.save()
    sources["intel:kev"]["note"] += f" {len(kev_findings)} matched this host."
    sources["intel:nvd"]["note"] += f" {len(nvd_findings)} matched this host."
    sources["intel:news"]["note"] += f" {len(news_findings)} matched this host."
    if watch is not None:
        watch.clear()
        watch.update(
            {
                "updatedAt": int(time.time() * 1000),
                "kev": kev_watch[:200],
                "nvd": nvd_watch[:150],
                "news": news_watch[:200],
                "sources": {key: dict(value) for key, value in sources.items()},
            }
        )
    tick(1.0, "CVE and news check complete")
    return findings, sources
