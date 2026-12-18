"""Curses terminal UI for Vulnwatch.

Keys:
  j/k or arrows  move selection        g/G      first/last
  Enter          open full issue/CVE details
  s              scan now              p        patch selected issue
  P              patch all patchable    i        ignore selected issue
  a              cycle auto-patch mode  f        show open / all issues
  r              refresh now            ?        help
  q              quit (the server keeps running)
  Mouse           click selects; click again or double-click opens details
"""

from __future__ import annotations

import copy
import curses
import locale
import os
import sys
import textwrap
import time
from typing import Any, Dict, List, Optional, Tuple

from .client import ApiError, Client

MIN_ROWS = 22
MIN_COLS = 80
OPEN_STATUSES = {"backlog", "todo", "in_progress", "in_review", "blocked"}
SEVERITY_ORDER = {"critical": 1, "high": 2, "medium": 3, "low": 4}
AUTO_ORDER = ["off", "critical", "all"]
AUTO_NEXT = {"off": "critical", "critical": "all", "all": "off"}


# ---------------------------------------------------------------------------
# Pure formatting helpers (also used by tests and the --snapshot mode)
# ---------------------------------------------------------------------------


def _ascii(text: Any) -> str:
    return str(text).encode("ascii", "replace").decode("ascii")


def fmt_time(ms: Optional[int]) -> str:
    if not ms:
        return "never"
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ms / 1000))


def fmt_clock(ms: Optional[int]) -> str:
    if not ms:
        return "--:--"
    return time.strftime("%H:%M:%S", time.localtime(ms / 1000))


def priority_name(issue: Dict[str, Any]) -> str:
    from .advisories import PRIORITY_SEVERITY

    return PRIORITY_SEVERITY.get(issue.get("priority"), "low")


def is_open(issue: Dict[str, Any]) -> bool:
    return issue.get("status") in OPEN_STATUSES


def is_patchable(issue: Dict[str, Any]) -> bool:
    patch = issue.get("patch") or {}
    return is_open(issue) and isinstance(patch, dict) and patch.get("kind") == "package" and bool(patch.get("packages"))


def visible_issues(state: Optional[Dict[str, Any]], show_all: bool = False) -> List[Dict[str, Any]]:
    if not state:
        return []
    issues = [i for i in state.get("issues", []) if isinstance(i, dict)]
    open_ones = [i for i in issues if is_open(i)]
    open_ones.sort(key=lambda i: (SEVERITY_ORDER.get(priority_name(i), 9), -int(i.get("number", 0))))
    if not show_all:
        return open_ones
    closed = [i for i in issues if not is_open(i)]
    closed.sort(key=lambda i: -int(i.get("number", 0)))
    return open_ones + closed


def counts_from_state(state: Optional[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "open": 0, "done": 0, "ignored": 0, "patchable": 0, "total": 0}
    if not state:
        return counts
    for issue in state.get("issues", []):
        if not isinstance(issue, dict):
            continue
        counts["total"] += 1
        status = issue.get("status", "todo")
        if status == "done":
            counts["done"] += 1
        elif status == "canceled":
            counts["ignored"] += 1
        else:
            counts["open"] += 1
            counts[priority_name(issue)] = counts.get(priority_name(issue), 0) + 1
            if is_patchable(issue):
                counts["patchable"] += 1
    return counts


def progress_bar(percent: float, width: int = 24) -> str:
    width = max(6, width)
    filled = int(max(0.0, min(100.0, percent)) / 100.0 * width + 0.5)
    return "[" + "#" * filled + "-" * (width - filled) + "]"


def progress_line(activity: Optional[Dict[str, Any]], width: int = 100) -> str:
    if not activity:
        return "Waiting for the Vulnwatch service..."
    if activity.get("running"):
        kind = str(activity.get("kind") or "scan").upper()
        percent = float(activity.get("percent") or 0.0)
        bar = progress_bar(percent, 24 if width >= 100 else 16)
        return _ascii(f" {kind:<5} {bar} {percent:5.1f}%  {activity.get('message', '')}")[:width]
    success = activity.get("success")
    if success is False:
        return _ascii(f" LAST ERROR: {activity.get('message', 'Operation failed')}")[:width]
    if success is True:
        last = activity.get("finishedAt")
        return _ascii(f" Last run {fmt_clock(last)}: {activity.get('message', '')}")[:width]
    last_scan = activity.get("lastScanAt")
    return _ascii(f" Idle. Last scan: {fmt_time(last_scan)}. Press s to scan now.")[:width]


def summary_line(activity: Optional[Dict[str, Any]], counts: Dict[str, int]) -> str:
    auto = (activity or {}).get("autoMode", "critical")
    return _ascii(
        f" OPEN {counts['open']:<3}  CRIT {counts['critical']:<2}  HIGH {counts['high']:<2}  MED {counts['medium']:<2}  LOW {counts['low']:<2}  |  "
        f"PATCHABLE {counts['patchable']:<2}  DONE {counts['done']:<2}  IGNORED {counts['ignored']:<2}  |  AUTO-PATCH {auto}"
    )


def target_name(issue: Dict[str, Any]) -> str:
    pkg = issue.get("package")
    return str(pkg) if pkg else "-"


def patch_summary(issue: Dict[str, Any]) -> str:
    patch = issue.get("patch") or {}
    if not isinstance(patch, dict):
        return "No patch plan"
    if patch.get("kind") == "package":
        packages = [str(p) for p in patch.get("packages", [])]
        return f"PATCH ({patch.get('manager', '?')}): upgrade {', '.join(packages[:8])}" + (" ..." if len(packages) > 8 else "")
    return "MANUAL: " + str(patch.get("reason") or "This issue needs a manual fix.")


def detail_lines(issue: Optional[Dict[str, Any]], width: int, max_lines: int = 8) -> List[str]:
    if not issue:
        return ["No issue selected."]
    wrap_width = max(20, width - 4)
    lines: List[str] = []
    meta = f"#{issue.get('number')}  [{priority_name(issue).upper()}]  {issue.get('status', 'todo')}  {target_name(issue)}"
    if issue.get("cve"):
        meta += f"  {issue.get('cve')}"
    lines.append(meta)
    title_lines = textwrap.wrap(_ascii(issue.get("title", "")), wrap_width) or [""]
    for line in title_lines[:2]:
        lines.append(line)
    fixed = issue.get("fixedVersion")
    if fixed:
        lines.append(_ascii(f"Fixed in: {fixed}")[:wrap_width])
    patch_lines = textwrap.wrap(_ascii(patch_summary(issue)), wrap_width) or [""]
    for line in patch_lines[:2]:
        lines.append(line)
    remaining = max_lines - len(lines)
    if remaining > 0:
        comments = issue.get("comments") or []
        last = ""
        if comments and isinstance(comments[-1], dict):
            last = str(comments[-1].get("body", ""))
        hint = f"Comments: {len(comments)}"
        if last:
            hint += "  last: " + " ".join(last.split())
        for line in textwrap.wrap(_ascii(hint), wrap_width)[:remaining]:
            lines.append(line)
    return lines[:max_lines]


def _wrapped_lines(text: Any, width: int) -> List[str]:
    out: List[str] = []
    for raw in str(text or "").splitlines():
        if not raw.strip():
            out.append("")
        else:
            out.extend(textwrap.wrap(_ascii(raw), width) or [""])
    return out


def full_detail_lines(issue: Optional[Dict[str, Any]], width: int = 100) -> List[str]:
    """Build the complete scrollable detail view for one issue (CVE, patch, description, comments)."""
    if not issue:
        return ["No issue selected."]
    width = max(30, int(width))
    lines: List[str] = []
    meta = f"#{issue.get('number')}  [{priority_name(issue).upper()}]  {issue.get('status', 'todo')}  {target_name(issue)}"
    if issue.get("cve"):
        meta += f"  {issue.get('cve')}"
    lines.extend(_wrapped_lines(meta, width))
    lines.append("")
    lines.extend(_wrapped_lines(issue.get("title", ""), width))
    lines.append("")
    facts = [
        ("CVE", issue.get("cve")),
        ("Severity", priority_name(issue).upper()),
        ("Status", issue.get("status", "todo")),
        ("Source", issue.get("source")),
        ("Target", target_name(issue)),
        ("Fixed version", issue.get("fixedVersion")),
        ("Intel feed", issue.get("intelFeed")),
        ("Advisory link", issue.get("intelLink")),
    ]
    for key, value in facts:
        if value not in (None, ""):
            lines.extend(_wrapped_lines(f"{key}: {value}", width))
    lines.extend(_wrapped_lines("Patch: " + patch_summary(issue), width))
    if issue.get("matchedKeywords"):
        lines.extend(_wrapped_lines("Matched keywords: " + ", ".join(str(k) for k in issue["matchedKeywords"]), width))
    if issue.get("matchedPackages"):
        lines.extend(_wrapped_lines("Matched packages: " + ", ".join(str(p) for p in issue["matchedPackages"]), width))
    affected = issue.get("affected")
    if isinstance(affected, list) and affected:
        names = [str(a.get("name")) for a in affected if isinstance(a, dict) and a.get("name")]
        if names:
            lines.extend(_wrapped_lines("Affected: " + ", ".join(names), width))

    lines.extend(["", "DESCRIPTION", "-" * min(width, 60)])
    lines.extend(_wrapped_lines(issue.get("description") or "No description.", width))

    comments = issue.get("comments") or []
    if comments:
        lines.extend(["", f"COMMENTS ({len(comments)})", "-" * min(width, 60)])
        for comment in comments:
            if not isinstance(comment, dict):
                continue
            when = fmt_time(comment.get("createdAt")) if comment.get("createdAt") else "unknown time"
            who = comment.get("authorId") or "system"
            lines.extend(_wrapped_lines(f"[{when}] {who}: {comment.get('body', '')}", width))
            lines.append("")

    if issue.get("cve"):
        lines.append("")
        lines.extend(_wrapped_lines(f"CVE record: https://www.cve.org/CVERecord?id={issue.get('cve')}", width))
    return lines


def render_snapshot_text(
    state: Optional[Dict[str, Any]],
    activity: Optional[Dict[str, Any]],
    width: int = 100,
    selected: Optional[int] = None,
    show_all: bool = False,
) -> str:
    """Plain text rendering of the main TUI panels for non-interactive use."""
    width = max(80, min(width, 160))
    counts = counts_from_state(state)
    hostname = (activity or {}).get("hostname") or "server"
    lines = ["=" * width, f" VULNWATCH  {hostname}  ({fmt_time((activity or {}).get('startedAt'))})".ljust(width), "=" * width]
    lines.append(summary_line(activity, counts)[:width])
    lines.append(progress_line(activity, width))
    lines.append("-" * width)
    issues = visible_issues(state, show_all)
    title = "OPEN ISSUES" if not show_all else "ALL ISSUES"
    lines.append(f" {title} ({len(issues)})")
    lines.append(f" {'ID':<6} {'SEV':<8} {'STATUS':<12} {'TARGET':<16} TITLE")
    if not issues:
        lines.append("  (none)")
    for issue in issues[:30]:
        if selected is None:
            selected = int(issue["number"]) if issues else None
        mark = ">" if int(issue.get("number", 0)) == selected else " "
        row = f"{mark}#{int(issue.get('number', 0)):<5} {priority_name(issue).upper():<8} {str(issue.get('status', '')):<12} {target_name(issue)[:15]:<16} {_ascii(issue.get('title', ''))}"
        lines.append(" " + row[: width - 1])
    lines.append("-" * width)
    chosen = next((i for i in issues if int(i.get("number", 0)) == selected), issues[0] if issues else None)
    lines.extend(detail_lines(chosen, width, 8))
    lines.append("-" * width)
    logs = (activity or {}).get("logs") or []
    if logs:
        lines.append(" Log:")
        for entry in logs[-5:]:
            lines.append("   " + _ascii(entry.get("text", ""))[: width - 3])
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Curses application
# ---------------------------------------------------------------------------


class Palette:
    def __init__(self) -> None:
        self.colors = curses.has_colors()
        self.pairs: Dict[str, int] = {}
        if not self.colors:
            return
        try:
            curses.start_color()
        except curses.error:
            self.colors = False
            return
        try:
            curses.use_default_colors()
            background = -1
        except curses.error:
            background = curses.COLOR_BLACK
        specs = {
            "critical": curses.COLOR_RED,
            "high": curses.COLOR_YELLOW,
            "medium": curses.COLOR_CYAN,
            "low": curses.COLOR_GREEN,
            "good": curses.COLOR_GREEN,
            "muted": curses.COLOR_WHITE,
            "bar": curses.COLOR_CYAN,
        }
        for idx, (name, fg) in enumerate(specs.items(), start=1):
            try:
                curses.init_pair(idx, fg, background)
                self.pairs[name] = curses.color_pair(idx)
            except curses.error:
                self.pairs[name] = 0

    def attr(self, name: str, fallback: int = 0) -> int:
        return self.pairs.get(name, fallback) if self.colors else fallback


def _safe_addstr(win: Any, y: int, x: int, text: str, attr: int = 0, max_width: Optional[int] = None) -> int:
    h, w = win.getmaxyx()
    if y < 0 or y >= h or x < 0 or x >= w:
        return x
    clean = _ascii(text)
    if max_width is not None:
        clean = clean[: max(0, max_width)]
    clean = clean[: max(0, w - x)]
    if not clean:
        return x
    try:
        win.addnstr(y, x, clean, len(clean), attr)
    except curses.error:
        pass
    return x + len(clean)


def _hline(win: Any, y: int, ch: str = "-", attr: int = 0) -> None:
    h, w = win.getmaxyx()
    if 0 <= y < h:
        try:
            win.addnstr(y, 0, ch * (w - 1), w - 1, attr)
        except curses.error:
            pass


class TuiApp:
    def __init__(self, stdscr: Any, client: Client):
        self.stdscr = stdscr
        self.client = client
        self.palette = Palette()
        self.state: Optional[Dict[str, Any]] = None
        self.activity: Optional[Dict[str, Any]] = None
        self.show_all = False
        self.selected: Optional[int] = None
        self.offset = 0
        self.dialog: Optional[Dict[str, Any]] = None
        self.offline_error: Optional[str] = None
        self.online = False
        self.notice: Optional[str] = None
        self.notice_until = 0.0
        self.last_activity_fetch = 0.0
        self.last_state_fetch = 0.0
        self.last_server_ok = 0.0
        self.running = True
        self.hostname = "server"
        self.mouse_enabled = False

    # -- data helpers ---------------------------------------------------

    def issues(self) -> List[Dict[str, Any]]:
        return visible_issues(self.state, self.show_all)

    def selected_issue(self) -> Optional[Dict[str, Any]]:
        for issue in self.issues():
            if int(issue.get("number", 0)) == self.selected:
                return issue
        return None

    def fix_selection(self) -> None:
        items = self.issues()
        numbers = [int(i.get("number", 0)) for i in items]
        if not items:
            self.selected = None
            self.offset = 0
            return
        if self.selected not in numbers:
            self.selected = numbers[0]
        idx = numbers.index(self.selected)
        view_rows = self.list_view_rows()
        if idx < self.offset:
            self.offset = idx
        elif idx >= self.offset + view_rows:
            self.offset = max(0, idx - view_rows + 1)
        max_offset = max(0, len(items) - view_rows)
        self.offset = max(0, min(self.offset, max_offset))

    def list_view_rows(self) -> int:
        h, _ = self.stdscr.getmaxyx()
        detail_h = max(8, min(13, h // 3))
        detail_top = h - 1 - detail_h
        return max(1, detail_top - 5)

    def flash(self, text: str, seconds: float = 3.0) -> None:
        self.notice = text
        self.notice_until = time.monotonic() + seconds

    def fetch(self, force_state: bool = False) -> None:
        now = time.monotonic()
        activity_interval = 0.25 if (self.activity or {}).get("running") else 0.75
        if now - self.last_activity_fetch >= activity_interval or force_state:
            self.last_activity_fetch = now
            try:
                activity = self.client.activity()
                if isinstance(activity, dict):
                    self.activity = activity
                    self.online = True
                    self.offline_error = None
                    self.last_server_ok = time.monotonic()
                    if not getattr(self, "_got_hostname", False):
                        self._got_hostname = True
                        try:
                            settings = self.client.settings()
                            if isinstance(settings, dict) and settings.get("hostname"):
                                self.hostname = str(settings["hostname"])
                        except ApiError:
                            pass
            except ApiError as exc:
                self.online = False
                self.offline_error = str(exc)
                self.last_activity_fetch = now + 1.0
        state_interval = 1.0
        if force_state or now - self.last_state_fetch >= state_interval:
            self.last_state_fetch = now
            try:
                state = self.client.state()
                if isinstance(state, dict):
                    self.state = state
                    self.online = True
                    self.offline_error = None
                    self.last_server_ok = time.monotonic()
                    self.fix_selection()
            except ApiError as exc:
                self.online = False
                self.offline_error = str(exc)
                self.last_state_fetch = now + 1.0
                self.fix_selection()

    # -- drawing --------------------------------------------------------

    def draw(self) -> None:
        stdscr = self.stdscr
        stdscr.erase()
        h, w = stdscr.getmaxyx()
        if h < MIN_ROWS or w < MIN_COLS:
            _safe_addstr(stdscr, 0, 0, f"Vulnwatch needs at least {MIN_COLS}x{MIN_ROWS} terminal cells (now {w}x{h}). Resize or press q.", curses.A_BOLD)
            stdscr.refresh()
            return

        reverse = curses.A_REVERSE
        bold = curses.A_BOLD
        dim = curses.A_DIM
        pal = self.palette

        # Header
        left = f" VULNWATCH  {self.hostname}  {self.client.base_url}"
        status_text = "ONLINE " if self.online else "OFFLINE"
        right = f"{status_text}  {fmt_time(int(time.time() * 1000))} "
        _safe_addstr(stdscr, 0, 0, left, reverse | bold, max(0, w - len(right) - 1))
        _safe_addstr(stdscr, 0, max(0, w - len(right) - 1), right, reverse | (bold if self.online else pal.attr("critical", bold)))

        counts = counts_from_state(self.state)
        # Summary row with severity colours.
        x = 0
        segments: List[Tuple[str, int]] = [
            (f" OPEN {counts['open']:<3}  ", bold),
            (f"CRIT {counts['critical']:<2}  ", pal.attr("critical", bold) | (bold if counts["critical"] else dim)),
            (f"HIGH {counts['high']:<2}  ", pal.attr("high", bold) | (bold if counts["high"] else dim)),
            (f"MED {counts['medium']:<2}  ", pal.attr("medium", bold) | (bold if counts["medium"] else dim)),
            (f"LOW {counts['low']:<2}  |  ", pal.attr("low", bold) | dim),
            (f"PATCHABLE {counts['patchable']:<2}  DONE {counts['done']:<2}  IGNORED {counts['ignored']:<2}  |  ", 0),
            (f"AUTO-PATCH {((self.activity or {}).get('autoMode') or 'critical')}", bold),
        ]
        for text, attr in segments:
            if x >= w - 1:
                break
            x = _safe_addstr(stdscr, 1, x, text, attr, w - x - 1)

        # Progress / status row
        if self.offline_error and not self.online:
            _safe_addstr(stdscr, 2, 0, f" OFFLINE: {self.offline_error}"[: w - 1], pal.attr("critical", bold) | bold)
        else:
            pl = progress_line(self.activity, w)
            attr = bold | pal.attr("bar", 0) if (self.activity or {}).get("running") else (pal.attr("good", 0) if (self.activity or {}).get("success") else 0)
            if (self.activity or {}).get("success") is False:
                attr = pal.attr("critical", bold) | bold
            _safe_addstr(stdscr, 2, 0, pl, attr, w - 1)
        _hline(stdscr, 3, "-", dim)

        # Issue list
        detail_h = max(8, min(13, h // 3))
        detail_top = h - 1 - detail_h
        items = self.issues()
        list_start = 5
        view_rows = max(1, detail_top - list_start)
        self.fix_selection()
        header = f" {'':1}{'ID':<6} {'SEV':<8} {'STATUS':<12} {'TARGET':<16} TITLE"
        label = "OPEN ISSUES" if not self.show_all else "ALL ISSUES"
        _safe_addstr(stdscr, 4, 0, header, bold, w - 1)
        counter = f"{label} {len(items)}/{counts['total']} "
        _safe_addstr(stdscr, 4, max(1, w - len(counter) - 1), counter, dim)

        if not items:
            if self.state is None:
                msg = "No data yet. Waiting for the server..." if self.online or self.offline_error is None else "Cannot load issues: " + (self.offline_error or "")
            elif counts["total"] == 0:
                msg = "No issues yet. Press s to scan this host."
            else:
                msg = "No open issues. Press f to show resolved and ignored issues, or s to scan."
            _safe_addstr(stdscr, list_start + 1, 2, msg, dim, w - 5)
        else:
            numbers = [int(i.get("number", 0)) for i in items]
            if self.selected in numbers:
                sel_idx = numbers.index(self.selected)
            else:
                sel_idx = 0
            for row in range(view_rows):
                idx = self.offset + row
                if idx >= len(items):
                    break
                issue = items[idx]
                num = int(issue.get("number", 0))
                sev = priority_name(issue)
                status = str(issue.get("status", "todo"))
                target = target_name(issue)[:15]
                title = _ascii(issue.get("title", ""))
                selected = num == self.selected
                attr = reverse if selected else 0
                sev_attr = reverse if selected else (pal.attr(sev, 0) | (bold if sev in ("critical", "high") else 0))
                if status == "canceled" and not selected:
                    attr |= dim
                y = list_start + row
                _safe_addstr(stdscr, y, 0, " " + ("*" if selected else " "), attr | (bold if selected else 0), 2)
                _safe_addstr(stdscr, y, 2, f"#{num:<5}", attr, 7)
                _safe_addstr(stdscr, y, 9, f"{sev.upper():<8}", sev_attr, 9)
                _safe_addstr(stdscr, y, 18, f"{status:<12}", attr, 13)
                _safe_addstr(stdscr, y, 31, f"{target:<16}", attr | (dim if not selected else 0), 17)
                title_attr = reverse if selected else (dim if status in ("done", "canceled") else 0)
                _safe_addstr(stdscr, y, 48, title, title_attr, max(0, w - 49))
        if len(items) > view_rows:
            pos = f" {sel_idx + 1}/{len(items)} "
            _safe_addstr(stdscr, detail_top - 1, max(1, w - len(pos) - 1), pos, dim)

        # Detail panel
        _hline(stdscr, detail_top, "-", dim)
        issue = self.selected_issue()
        detail = detail_lines(issue, w, max(1, detail_h - 1))
        for idx, line in enumerate(detail[: detail_h - 1]):
            attr = bold if idx == 0 else 0
            if idx == 0 and issue:
                attr |= self.palette.attr(priority_name(issue), 0)
            _safe_addstr(stdscr, detail_top + 1 + idx, 1, line, attr, w - 3)

        # Footer
        keys = " Enter details  s scan  p patch  P all  i ignore  a auto  f filter  r refresh  ? help  q quit "
        if self.notice and time.monotonic() < self.notice_until:
            footer = " " + self.notice + " "
            _safe_addstr(stdscr, h - 1, 0, footer.ljust(w - 1), reverse | bold, w - 1)
        else:
            _safe_addstr(stdscr, h - 1, 0, keys.ljust(w - 1), reverse, w - 1)

        if self.dialog:
            if self.dialog.get("kind") == "detail":
                self.draw_detail_dialog(self.dialog)
            else:
                self.draw_dialog(self.dialog)
        stdscr.refresh()

    def draw_detail_dialog(self, dialog: Dict[str, Any]) -> None:
        stdscr = self.stdscr
        h, w = stdscr.getmaxyx()
        pal = self.palette
        border_attr = curses.A_BOLD | pal.attr("bar", 0)
        lines = self.detail_dialog_lines(dialog)
        inner_h = max(1, h - 5)
        max_scroll = max(0, len(lines) - inner_h)
        scroll = max(0, min(int(dialog.get("scroll") or 0), max_scroll))
        dialog["scroll"] = scroll
        box_w = max(20, w - 2)
        inner_w = max(1, box_w - 4)
        top = "+" + "-" * (box_w - 2) + "+"
        _safe_addstr(stdscr, 0, 0, top, border_attr, box_w)
        issue = self.issue_by_number(int(dialog.get("number") or 0))
        if issue:
            head = f" CVE DETAILS  #{issue.get('number')}  [{priority_name(issue).upper()}]  {issue.get('status', 'todo')} "
        else:
            head = " CVE DETAILS "
        _safe_addstr(stdscr, 1, 0, "| " + head.center(inner_w)[:inner_w] + " |", curses.A_BOLD, box_w)
        _safe_addstr(stdscr, 2, 0, top, border_attr, box_w)
        for row in range(inner_h):
            idx = scroll + row
            text = lines[idx] if idx < len(lines) else ""
            _safe_addstr(stdscr, 3 + row, 0, "| " + text.ljust(inner_w)[:inner_w] + " |", 0, box_w)
        _safe_addstr(stdscr, h - 2, 0, top, border_attr, box_w)
        first = scroll + 1 if lines else 0
        last = min(len(lines), scroll + inner_h)
        footer = f" Up/Down PgUp/PgDn Home/End or wheel: scroll  |  Enter/Esc/q: close  |  line {first}-{last} of {len(lines)} "
        _safe_addstr(stdscr, h - 1, 0, footer.ljust(w - 1), curses.A_REVERSE | curses.A_BOLD, w - 1)

    def draw_dialog(self, dialog: Dict[str, Any]) -> None:
        stdscr = self.stdscr
        h, w = stdscr.getmaxyx()
        title = _ascii(dialog.get("title", ""))
        lines = [_ascii(line) for line in dialog.get("lines", [])]
        inner = max([len(title)] + [len(line) for line in lines] + [40])
        inner = min(inner, w - 8)
        box_w = inner + 4
        wrapped: List[str] = []
        for line in lines:
            wrapped.extend(textwrap.wrap(line, inner) or [""])
        box_h = len(wrapped) + 4
        y0 = max(0, (h - box_h) // 2)
        x0 = max(0, (w - box_w) // 2)
        pal = self.palette
        border_attr = curses.A_BOLD | pal.attr("bar", 0)
        top = "+" + "-" * (box_w - 2) + "+"
        _safe_addstr(stdscr, y0, x0, top, border_attr, box_w)
        _safe_addstr(stdscr, y0 + 1, x0, "| " + title.center(box_w - 4)[: box_w - 4] + " |", curses.A_BOLD, box_w)
        _safe_addstr(stdscr, y0 + 2, x0, "+" + "-" * (box_w - 2) + "+", border_attr, box_w)
        for idx, line in enumerate(wrapped):
            _safe_addstr(stdscr, y0 + 3 + idx, x0, "| " + line.ljust(inner)[:inner] + " |", 0, box_w)
        bottom = "+" + "-" * (box_w - 2) + "+"
        _safe_addstr(stdscr, y0 + 3 + len(wrapped), x0, bottom, border_attr, box_w)

    # -- full issue/CVE details --------------------------------------

    def issue_by_number(self, number: int) -> Optional[Dict[str, Any]]:
        for issue in (self.state or {}).get("issues", []):
            if isinstance(issue, dict) and int(issue.get("number", 0)) == number:
                return issue
        return None

    def detail_dialog_lines(self, dialog: Dict[str, Any]) -> List[str]:
        _, w = self.stdscr.getmaxyx()
        issue = self.issue_by_number(int(dialog.get("number") or 0))
        return full_detail_lines(issue, max(30, w - 6))

    def detail_view_rows(self) -> int:
        h, _ = self.stdscr.getmaxyx()
        return max(1, h - 5)

    def scroll_detail(self, delta: int) -> None:
        if not self.dialog or self.dialog.get("kind") != "detail":
            return
        total = len(self.detail_dialog_lines(self.dialog))
        max_scroll = max(0, total - self.detail_view_rows())
        self.dialog["scroll"] = max(0, min(max_scroll, int(self.dialog.get("scroll") or 0) + delta))

    def open_detail(self, number: Optional[int] = None) -> None:
        if number is None:
            issue = self.selected_issue()
            if not issue:
                self.flash("No issue selected.")
                return
            number = int(issue.get("number", 0))
        self.dialog = {"kind": "detail", "number": int(number), "scroll": 0}

    def issue_at_row(self, y: int) -> Optional[int]:
        if y < 5:
            return None
        items = self.issues()
        idx = self.offset + (y - 5)
        if y - 5 >= self.list_view_rows() or idx < 0 or idx >= len(items):
            return None
        return int(items[idx].get("number", 0))

    def handle_mouse(self, event: Any) -> None:
        try:
            _, _x, y, _z, bstate = event
        except Exception:
            return
        wheel_up = getattr(curses, "BUTTON4_PRESSED", 0)
        wheel_down = getattr(curses, "BUTTON5_PRESSED", 0)
        if self.dialog:
            if self.dialog.get("kind") == "detail":
                if wheel_up and bstate & wheel_up:
                    self.scroll_detail(-3)
                elif wheel_down and bstate & wheel_down:
                    self.scroll_detail(3)
            return
        if wheel_up and bstate & wheel_up:
            self.move(-3)
            return
        if wheel_down and bstate & wheel_down:
            self.move(3)
            return
        double = bstate & getattr(curses, "BUTTON1_DOUBLE_CLICKED", 0)
        single = bstate & (getattr(curses, "BUTTON1_CLICKED", 0) | getattr(curses, "BUTTON1_PRESSED", 0))
        if not (single or double):
            return
        number = self.issue_at_row(int(y))
        if number is None:
            return
        was_selected = self.selected == number
        self.selected = number
        self.fix_selection()
        if double or (single and was_selected):
            self.open_detail(number)

    # -- actions --------------------------------------------------------

    def open_info(self, title: str, lines: List[str]) -> None:
        self.dialog = {"kind": "info", "title": title, "lines": lines}

    def open_confirm(self, title: str, lines: List[str], action: Any) -> None:
        self.dialog = {"kind": "confirm", "title": title, "lines": lines, "action": action}

    def do_action(self, action: Any) -> None:
        try:
            action()
        except ApiError as exc:
            self.open_info("Error", [str(exc), "", "[Enter] close"])
        except Exception as exc:
            self.open_info("Error", [str(exc), "", "[Enter] close"])

    def start_scan(self) -> None:
        def action() -> None:
            self.client.start_scan()
            self.flash("Scan started. Progress updates below.")
            self.fetch(force_state=False)

        self.do_action(action)

    def request_patch_selected(self) -> None:
        issue = self.selected_issue()
        if not issue:
            self.flash("No issue selected.")
            return
        num = int(issue["number"])
        if not is_open(issue):
            self.flash(f"#{num} is already {issue.get('status')}.")
            return
        patch = issue.get("patch") or {}
        if not is_patchable(issue):
            self.open_info("Manual action needed", [f"#{num} {issue.get('title', '')}", "", patch.get("reason") or "This issue has no automatic patch.", "", "[Enter] close"])
            return
        packages = [str(p) for p in patch.get("packages", [])]
        pkg_line = ", ".join(packages[:8]) + (" ..." if len(packages) > 8 else "")
        lines = [
            f"#{num}  {issue.get('title', '')}",
            "",
            f"Plan: {patch.get('manager', '?')} upgrade --only-upgrade (existing packages only)",
            f"Packages: {pkg_line}",
            "A rescan runs after the upgrade to check whether the issue is fixed.",
            "",
            "Run this patch now?  [y] yes   [n] no",
        ]
        self.open_confirm("Patch selected issue", lines, lambda: self._patch_action([num]))

    def request_patch_all(self) -> None:
        patchable = [i for i in visible_issues(self.state, show_all=True) if is_patchable(i)]
        if not patchable:
            self.flash("No open issues with an automatic patch.")
            return
        packages: List[str] = []
        for issue in patchable:
            for pkg in (issue.get("patch") or {}).get("packages", []):
                if pkg not in packages:
                    packages.append(str(pkg))
        pkg_text = ", ".join(packages[:10]) + (" ..." if len(packages) > 10 else "")
        lines = [
            f"Patch {len(patchable)} open issue(s) and {len(packages)} package(s).",
            f"Issues: {', '.join('#' + str(i['number']) for i in patchable[:12])}" + (" ..." if len(patchable) > 12 else ""),
            f"Packages: {pkg_text}",
            "Only already-installed packages are upgraded. A rescan runs afterwards.",
            "",
            "Run all patches now?  [y] yes   [n] no",
        ]
        self.open_confirm("Patch all patchable issues", lines, lambda: self._patch_all_action())

    def _patch_action(self, numbers: List[int]) -> None:
        self.client.start_patch(numbers=numbers)
        self.flash(f"Patch started for {len(numbers)} issue(s).")
        self.last_activity_fetch = 0.0
        self.fetch()

    def _patch_all_action(self) -> None:
        self.client.start_patch(all_issues=True)
        self.flash("Patch started for all patchable issues.")
        self.last_activity_fetch = 0.0
        self.fetch()

    def request_ignore(self) -> None:
        issue = self.selected_issue()
        if not issue:
            self.flash("No issue selected.")
            return
        num = int(issue["number"])
        if not is_open(issue):
            self.flash(f"#{num} is already {issue.get('status')}.")
            return
        lines = [
            f"#{num}  {issue.get('title', '')}",
            "",
            "The scanner will not reopen this issue on later scans.",
            "Mark it as ignored?  [y] yes   [n] no",
        ]
        self.open_confirm("Ignore issue", lines, lambda: self._ignore_action(num))

    def _ignore_action(self, number: int) -> None:
        if not self.state:
            raise ApiError("No state loaded yet.")
        snapshot = copy.deepcopy(self.state)
        found = False
        now_ms = int(time.time() * 1000)
        for issue in snapshot.get("issues", []):
            if isinstance(issue, dict) and int(issue.get("number", 0)) == number:
                issue["status"] = "canceled"
                issue["completedAt"] = now_ms
                issue["updatedAt"] = now_ms
                found = True
                break
        if not found:
            raise ApiError(f"Issue #{number} no longer exists.")
        merged = self.client.put_state(snapshot)
        if isinstance(merged, dict):
            self.state = merged
            self.fix_selection()
        self.flash(f"#{number} marked as ignored.")
        self.last_state_fetch = 0.0

    def cycle_auto(self) -> None:
        current = (self.activity or {}).get("autoMode") or "critical"
        new_mode = AUTO_NEXT.get(current, "critical")

        def action() -> None:
            settings = self.client.update_settings({"autoMode": new_mode})
            if self.activity is not None and isinstance(settings, dict):
                self.activity["autoMode"] = settings.get("autoMode", new_mode)
            self.flash(f"Auto-patch mode is now {new_mode}.")

        self.do_action(action)

    def toggle_filter(self) -> None:
        self.show_all = not self.show_all
        self.offset = 0
        self.fix_selection()
        self.flash("Showing all issues." if self.show_all else "Showing open issues only.")

    def open_help(self) -> None:
        self.open_info(
            "Vulnwatch help",
            [
                "j/k or arrows   move selection      g/G  first/last",
                "Enter           open full issue/CVE details (scroll with arrows/wheel)",
                "Mouse           click a row to select; click again or double-click for details",
                "s               scan this host now",
                "p               patch selected issue (asks to confirm)",
                "P               patch every patchable open issue",
                "i               ignore selected issue",
                "a               cycle auto-patch: off -> critical -> all",
                "f               switch open issues / all issues",
                "r               refresh immediately",
                "q               quit the TUI (patching continues on the server)",
                "",
                "Patch commands upgrade existing packages only and then rescan.",
                "[Enter] close",
            ],
        )

    def move(self, delta: int) -> None:
        items = self.issues()
        if not items:
            return
        numbers = [int(i.get("number", 0)) for i in items]
        if self.selected not in numbers:
            self.selected = numbers[0]
            return
        idx = max(0, min(len(numbers) - 1, numbers.index(self.selected) + delta))
        self.selected = numbers[idx]
        self.fix_selection()

    def move_edge(self, end: bool) -> None:
        items = self.issues()
        if not items:
            return
        self.selected = int(items[-1 if end else 0].get("number", 0))
        self.fix_selection()

    # -- input ----------------------------------------------------------

    def handle_key(self, ch: Any) -> None:
        if self.dialog:
            dialog = self.dialog
            if dialog.get("kind") == "detail":
                page = self.detail_view_rows()
                total = len(self.detail_dialog_lines(dialog))
                max_scroll = max(0, total - page)
                scroll = int(dialog.get("scroll") or 0)
                if ch in (ord("q"), ord("Q"), 27, 10, 13, curses.KEY_ENTER):
                    self.dialog = None
                elif ch in (ord("k"), curses.KEY_UP):
                    dialog["scroll"] = max(0, scroll - 1)
                elif ch in (ord("j"), curses.KEY_DOWN):
                    dialog["scroll"] = min(max_scroll, scroll + 1)
                elif ch == curses.KEY_PPAGE:
                    dialog["scroll"] = max(0, scroll - page)
                elif ch == curses.KEY_NPAGE:
                    dialog["scroll"] = min(max_scroll, scroll + page)
                elif ch in (ord("g"), curses.KEY_HOME):
                    dialog["scroll"] = 0
                elif ch in (ord("G"), curses.KEY_END):
                    dialog["scroll"] = max_scroll
                return
            if dialog["kind"] == "confirm":
                if ch in (ord("y"), ord("Y")):
                    action = dialog.get("action")
                    self.dialog = None
                    if action:
                        self.do_action(action)
                elif ch in (ord("n"), ord("N"), 27, 10, 13, curses.KEY_ENTER):
                    self.dialog = None
            else:
                if ch not in (-1, curses.KEY_RESIZE):
                    self.dialog = None
            return
        if ch in (ord("q"), ord("Q")):
            self.running = False
        elif ch in (ord("j"), curses.KEY_DOWN):
            self.move(1)
        elif ch in (ord("k"), curses.KEY_UP):
            self.move(-1)
        elif ch == ord("g"):
            self.move_edge(False)
        elif ch == ord("G"):
            self.move_edge(True)
        elif ch in (10, 13, curses.KEY_ENTER):
            self.open_detail()
        elif ch == getattr(curses, "KEY_MOUSE", -999):
            try:
                self.handle_mouse(curses.getmouse())
            except Exception:
                pass
        elif ch == ord("s"):
            self.start_scan()
        elif ch == ord("p"):
            self.request_patch_selected()
        elif ch == ord("P"):
            self.request_patch_all()
        elif ch == ord("i"):
            self.request_ignore()
        elif ch == ord("a"):
            self.cycle_auto()
        elif ch == ord("f"):
            self.toggle_filter()
        elif ch == ord("r"):
            self.fetch(force_state=True)
            self.flash("Refreshed.")
        elif ch == ord("?"):
            self.open_help()
        elif ch == curses.KEY_RESIZE:
            self.fix_selection()

    def run(self) -> None:
        self.stdscr.timeout(200)
        self.stdscr.keypad(True)
        try:
            if hasattr(curses, "mousemask"):
                mask = curses.mousemask(getattr(curses, "ALL_MOUSE_EVENTS", 0))
                self.mouse_enabled = bool(mask)
                if hasattr(curses, "mouseinterval"):
                    curses.mouseinterval(250)
        except (curses.error, AttributeError):
            self.mouse_enabled = False
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        self.fetch(force_state=True)
        while self.running:
            now = time.monotonic()
            running = bool((self.activity or {}).get("running"))
            if now - self.last_activity_fetch >= (0.25 if running else 0.75) or now - self.last_state_fetch >= 1.0:
                self.fetch()
            self.draw()
            ch = self.stdscr.getch()
            if ch == -1:
                continue
            self.handle_key(ch)


def run_tui(client: Optional[Client] = None) -> int:
    client = client or Client()
    if not sys.stdout.isatty():
        print("The Vulnwatch TUI needs an interactive terminal. Use `vulnwatch status` for a plain snapshot.")
        return 2
    try:
        locale.setlocale(locale.LC_ALL, "")
    except locale.Error:
        pass
    os.environ.setdefault("ESCDELAY", "25")

    def main(stdscr: Any) -> None:
        TuiApp(stdscr, client).run()

    try:
        curses.wrapper(main)
    except KeyboardInterrupt:
        pass
    except curses.error as exc:
        print(f"Curses could not start: {exc}. Check that TERM is set (for example TERM=xterm-256color).", file=sys.stderr)
        return 1
    return 0
