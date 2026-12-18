"""State shapes, scanner reconciliation and web-state merging.

The web tracker sends its whole workspace as JSON to PUT /api/state. Scanner
issues are owned by the server: a browser can change status, priority,
comments and other user fields, but it cannot delete or forge an alert.
"""

from __future__ import annotations

import copy
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .advisories import PRIORITY_SEVERITY, SEVERITY_PRIORITY

SCANNER_SOURCES = ("php", "osv")
SCANNER_MEMBER = {"id": "scanner", "name": "Vulnwatch", "handle": "scanner", "hue": 150}
REQUIRED_LABELS = [
    {"id": "l-security", "name": "Security", "color": "#f43f5e"},
    {"id": "l-php", "name": "PHP", "color": "#8b5cf6"},
    {"id": "l-package", "name": "Package", "color": "#3b82f6"},
    {"id": "l-critical", "name": "Critical", "color": "#f97316"},
    {"id": "l-intel", "name": "Intel", "color": "#eab308"},
]
LABEL_BY_KEY = {
    "security": "l-security",
    "php": "l-php",
    "package": "l-package",
    "critical": "l-critical",
    "intel": "l-intel",
}
REQUIRED_LABEL_IDS = {label["id"] for label in REQUIRED_LABELS}

STATUSES = {"backlog", "todo", "in_progress", "in_review", "blocked", "done", "canceled"}
CLOSED = {"done", "canceled"}
PRIORITIES = {0, 1, 2, 3, 4, 5}


def initial_state(hostname: str) -> Dict[str, Any]:
    host = (hostname or "server").strip() or "server"
    return {
        "version": 1,
        "workspace": f"{host} Security",
        "meId": "m1",
        "nextNumber": 1,
        "issues": [],
        "members": [
            {"id": "m1", "name": "Server admin", "handle": "admin", "hue": 28},
            {**SCANNER_MEMBER},
        ],
        "labels": [dict(label) for label in REQUIRED_LABELS],
        "cycles": [],
        "notices": [],
    }


def ensure_defaults(state: Dict[str, Any]) -> Dict[str, Any]:
    state.setdefault("version", 1)
    state.setdefault("workspace", "Server Security")
    state.setdefault("meId", "m1")
    state.setdefault("nextNumber", 1)
    state.setdefault("issues", [])
    state.setdefault("members", [])
    state.setdefault("labels", [])
    state.setdefault("cycles", [])
    state.setdefault("notices", [])
    labels = state["labels"]
    existing = {l.get("id") for l in labels if isinstance(l, dict)}
    for label in REQUIRED_LABELS:
        if label["id"] not in existing:
            labels.append(dict(label))
    members = state["members"]
    if not any(m.get("id") == "scanner" for m in members if isinstance(m, dict)):
        members.append({**SCANNER_MEMBER})
    if not any(m.get("id") == state["meId"] for m in members if isinstance(m, dict)):
        members.append({"id": state["meId"], "name": "Server admin", "handle": "admin", "hue": 28})
    return state


def _is_scanner_issue(issue: Dict[str, Any]) -> bool:
    source = str(issue.get("source") or "")
    return source in SCANNER_SOURCES or source.startswith("intel") or bool(issue.get("fingerprint"))


def _base_label_ids(issue: Dict[str, Any]) -> List[str]:
    return [lid for lid in issue.get("labelIds", []) if lid in REQUIRED_LABEL_IDS]


def _new_comment(body: str, author_id: str, now_ms: int, suffix: str = "") -> Dict[str, Any]:
    return {
        "id": f"vw-{now_ms}-{suffix}"[:64],
        "authorId": author_id,
        "body": body,
        "createdAt": now_ms,
    }


def reconcile(
    state: Dict[str, Any],
    findings: List[Dict[str, Any]],
    completed_sources: Iterable[str],
    now_ms: Optional[int] = None,
) -> Tuple[Dict[str, Any], Dict[str, int]]:
    """Apply scanner findings to the tracker state.

    Only issue sources in `completed_sources` are auto-resolved. If OSV was
    unreachable, existing OSV issues stay open instead of being closed by an
    incomplete scan. Canceled issues are treated as ignored and stay canceled.
    """
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    state = copy.deepcopy(ensure_defaults(state))
    completed = set(completed_sources)
    issues: List[Dict[str, Any]] = state["issues"]
    existing_by_fp = {i.get("fingerprint"): i for i in issues if _is_scanner_issue(i)}
    found_fps = {f["fingerprint"] for f in findings}
    stats = {"new": 0, "updated": 0, "reopened": 0, "resolved": 0}
    notices: List[Dict[str, Any]] = []

    def add_notice(issue_number: int, text: str) -> None:
        notices.append(
            {
                "id": f"n-{now_ms}-{len(notices)}",
                "issueNumber": issue_number,
                "actorId": "scanner",
                "kind": "status",
                "text": text[:160],
                "createdAt": now_ms,
                "read": False,
            }
        )

    for finding in findings:
        fp = finding["fingerprint"]
        label_ids = [LABEL_BY_KEY[k] for k in finding.get("labelKeys", []) if k in LABEL_BY_KEY]
        if not label_ids:
            label_ids = ["l-security"]
        existing = existing_by_fp.get(fp)
        if existing is None:
            number = int(state.get("nextNumber", 1))
            state["nextNumber"] = number + 1
            issue = {
                "number": number,
                "title": finding["title"][:240],
                "description": finding.get("description", "")[:8000],
                "status": "todo",
                "priority": int(finding["priority"]),
                "assigneeId": None,
                "labelIds": label_ids,
                "cycleId": None,
                "due": None,
                "createdAt": now_ms,
                "updatedAt": now_ms,
                "completedAt": None,
                "comments": [],
                "source": finding["source"],
                "fingerprint": fp,
                "cve": finding.get("cve"),
                "package": finding.get("package"),
                "fixedVersion": finding.get("fixedVersion"),
                "severity": finding.get("severity") or PRIORITY_SEVERITY.get(int(finding["priority"]), "medium"),
                "scannerPriority": int(finding["priority"]),
                "patch": finding.get("patch") or {"kind": "manual", "reason": "No automatic patch is available."},
                "manualTargets": finding.get("manualTargets", []),
                "lastSeenAt": now_ms,
            }
            issues.append(issue)
            existing_by_fp[fp] = issue
            stats["new"] += 1
            if issue["priority"] <= 2:
                add_notice(number, f"found {issue['severity']} issue: {issue['title']}")
            continue

        changed = False
        for key in ("title", "description", "cve", "package", "fixedVersion", "severity"):
            value = finding.get(key)
            if key in ("title", "description") or value is not None:
                if existing.get(key) != value and value is not None:
                    existing[key] = value[:8000] if key == "description" else value[:240] if key == "title" else value
                    changed = True
        new_patch = finding.get("patch") or existing.get("patch")
        if existing.get("patch") != new_patch:
            existing["patch"] = new_patch
            changed = True
        if existing.get("manualTargets", []) != finding.get("manualTargets", []):
            existing["manualTargets"] = finding.get("manualTargets", [])
            changed = True

        new_priority = int(finding["priority"])
        old_scanner_priority = int(existing.get("scannerPriority", existing.get("priority", new_priority)))
        if existing.get("priority") == old_scanner_priority:
            # The user has not overridden priority, so follow the scanner.
            if existing.get("priority") != new_priority:
                existing["priority"] = new_priority
                changed = True
            existing["scannerPriority"] = new_priority
        else:
            # Keep the user's priority override, but remember the scanner's.
            existing["scannerPriority"] = new_priority
        existing.setdefault("scannerPriority", new_priority)

        existing["lastSeenAt"] = now_ms
        status = existing.get("status", "todo")
        if status == "canceled":
            pass
        elif status == "done":
            existing["status"] = "todo"
            existing["completedAt"] = None
            existing["updatedAt"] = now_ms
            existing["comments"] = list(existing.get("comments", [])) + [
                _new_comment("[Vulnwatch] Reopened: the scanner still detects this issue.", "scanner", now_ms, f"reopen-{existing['number']}")
            ]
            add_notice(existing["number"], f"reopened: {existing['title']}")
            stats["reopened"] += 1
        elif changed:
            existing["updatedAt"] = now_ms
            stats["updated"] += 1

    # Auto-resolve issues only for sources whose scan completed this time.
    for issue in issues:
        if not _is_scanner_issue(issue) or issue.get("fingerprint") in found_fps:
            continue
        if issue.get("source") not in completed:
            continue
        if issue.get("status") in CLOSED:
            continue
        issue["status"] = "done"
        issue["completedAt"] = now_ms
        issue["updatedAt"] = now_ms
        issue["comments"] = list(issue.get("comments", [])) + [
            _new_comment("[Vulnwatch] Resolved automatically: no longer detected by the scanner.", "scanner", now_ms, f"fixed-{issue['number']}")
        ]
        stats["resolved"] += 1

    if notices:
        state["notices"] = (notices + list(state.get("notices", [])))[:300]
    state["issues"] = issues
    max_number = max((int(i.get("number", 0)) for i in issues), default=0)
    state["nextNumber"] = max(int(state.get("nextNumber", 1)), max_number + 1)
    return state, stats


# ---------------------------------------------------------------------------
# Merge a browser PUT /api/state into the server-owned state
# ---------------------------------------------------------------------------


def _clean_comment(raw: Any, member_ids: set, fallback_author: str, now_ms: int, index: int) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    body = raw.get("body")
    if not isinstance(body, str) or not body.strip():
        return None
    author = raw.get("authorId")
    if not isinstance(author, str) or author not in member_ids:
        author = fallback_author
    created = raw.get("createdAt")
    if not isinstance(created, (int, float)) or created <= 0:
        created = now_ms
    cid = raw.get("id")
    if not isinstance(cid, str) or not cid or len(cid) > 64:
        cid = f"c-{now_ms}-{index}"
    return {"id": cid, "authorId": author, "body": body[:4000], "createdAt": int(created)}


def _clean_comments(raw: Any, member_ids: set, fallback_author: str, now_ms: int) -> List[Dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    out = []
    seen = set()
    for idx, item in enumerate(raw[-200:]):
        comment = _clean_comment(item, member_ids, fallback_author, now_ms, idx)
        if comment and comment["id"] not in seen:
            seen.add(comment["id"])
            out.append(comment)
    return out


def _pick(value: Any, allowed: set, fallback: Any) -> Any:
    return value if value in allowed else fallback


def merge_ui_state(existing: Dict[str, Any], incoming: Any, now_ms: Optional[int] = None) -> Dict[str, Any]:
    """Merge a full workspace state sent by the web tracker.

    Manual issues are replaced by the incoming set. Scanner issues keep their
    server-controlled alert fields, but accept user edits (status, priority,
    assignee, labels, due date, cycle and comments). A scanner issue missing
    from the incoming state is marked canceled (ignored), not silently dropped.
    """
    if not isinstance(incoming, dict):
        raise ValueError("Body must be a JSON object.")
    if incoming.get("version") != 1 or not isinstance(incoming.get("issues"), list):
        raise ValueError("Expected a version 1 workspace with an issues array.")
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    existing = copy.deepcopy(ensure_defaults(existing))

    # Labels, cycles and members from the browser, with server defaults added.
    labels_in = incoming.get("labels") if isinstance(incoming.get("labels"), list) else []
    labels = []
    for label in labels_in[:300]:
        if isinstance(label, dict) and isinstance(label.get("id"), str) and isinstance(label.get("name"), str):
            labels.append(
                {
                    "id": label["id"][:64],
                    "name": label["name"][:60],
                    "color": label.get("color") if isinstance(label.get("color"), str) and label.get("color", "").startswith("#") else "#a1a1aa",
                }
            )
    cycles_in = incoming.get("cycles") if isinstance(incoming.get("cycles"), list) else []
    cycles = []
    for cycle in cycles_in[:100]:
        if isinstance(cycle, dict) and isinstance(cycle.get("id"), str):
            start = cycle.get("start") if isinstance(cycle.get("start"), str) else ""
            end = cycle.get("end") if isinstance(cycle.get("end"), str) else ""
            cycles.append({"id": cycle["id"][:64], "name": str(cycle.get("name", "Cycle"))[:60], "start": start[:10], "end": end[:10]})

    members_in = incoming.get("members") if isinstance(incoming.get("members"), list) else []
    members = []
    seen_members = set()
    for member in members_in[:200]:
        if isinstance(member, dict) and isinstance(member.get("id"), str):
            mid = member["id"][:64]
            if mid in seen_members:
                continue
            seen_members.add(mid)
            hue = member.get("hue")
            members.append(
                {
                    "id": mid,
                    "name": str(member.get("name", "Member"))[:80],
                    "handle": str(member.get("handle", "member"))[:40],
                    "hue": int(hue) % 360 if isinstance(hue, (int, float)) else 210,
                }
            )
    me_id = incoming.get("meId") if isinstance(incoming.get("meId"), str) else existing.get("meId", "m1")
    if me_id not in seen_members:
        me_id = existing.get("meId", "m1") if existing.get("meId", "m1") in seen_members else (members[0]["id"] if members else "m1")
    if not members:
        members = [{"id": "m1", "name": "Server admin", "handle": "admin", "hue": 28}]
        me_id = "m1"
        seen_members.add("m1")
    if "scanner" not in seen_members:
        members.append({**SCANNER_MEMBER})
        seen_members.add("scanner")

    label_ids = {l["id"] for l in labels}
    cycle_ids = {c["id"] for c in cycles}
    workspace = incoming.get("workspace") if isinstance(incoming.get("workspace"), str) and incoming.get("workspace", "").strip() else existing.get("workspace", "Server Security")

    merged: Dict[str, Any] = {
        "version": 1,
        "workspace": workspace[:80],
        "meId": me_id,
        "nextNumber": int(existing.get("nextNumber", 1)),
        "issues": [],
        "members": members,
        "labels": labels,
        "cycles": cycles,
        "notices": [],
    }
    # Keep the server's required labels if the browser removed them.
    required = {label["id"]: label for label in REQUIRED_LABELS}
    have_labels = {l["id"] for l in labels}
    for label in labels:
        if label["id"] in required:
            required.pop(label["id"], None)
    labels.extend(dict(label) for label in required.values())
    label_ids = {l["id"] for l in labels}

    incoming_issues = [i for i in incoming["issues"][:5000] if isinstance(i, dict) and isinstance(i.get("number"), int)]
    incoming_by_number = {i["number"]: i for i in incoming_issues}

    used_numbers = set()
    # 1. Server-owned scanner issues.
    for old in existing["issues"]:
        if not isinstance(old, dict):
            continue
        if _is_scanner_issue(old):
            issue = copy.deepcopy(old)
            num = int(issue.get("number", 0))
            raw = incoming_by_number.get(num)
            if raw is None:
                if issue.get("status") != "canceled":
                    issue["status"] = "canceled"
                    issue["completedAt"] = now_ms
                    issue["updatedAt"] = now_ms
            else:
                old_status = issue.get("status", "todo")
                new_status = _pick(raw.get("status"), STATUSES, old_status)
                issue["status"] = new_status
                if new_status != old_status:
                    issue["completedAt"] = now_ms if new_status in CLOSED else None
                    issue["updatedAt"] = now_ms
                new_priority = raw.get("priority")
                if isinstance(new_priority, int) and new_priority in PRIORITIES:
                    issue["priority"] = new_priority
                assignee = raw.get("assigneeId")
                issue["assigneeId"] = assignee if isinstance(assignee, str) and assignee in seen_members else None
                due = raw.get("due")
                issue["due"] = due[:10] if isinstance(due, str) and due else None
                cycle_id = raw.get("cycleId")
                issue["cycleId"] = cycle_id if isinstance(cycle_id, str) and cycle_id in cycle_ids else None
                raw_labels = raw.get("labelIds") if isinstance(raw.get("labelIds"), list) else []
                label_list = []
                for lid in raw_labels:
                    if isinstance(lid, str) and lid in label_ids and lid not in label_list:
                        label_list.append(lid)
                for lid in _base_label_ids(issue):
                    if lid not in label_list:
                        label_list.append(lid)
                issue["labelIds"] = label_list
                comments = _clean_comments(raw.get("comments"), seen_members, me_id, now_ms)
                if comments != issue.get("comments", []):
                    issue["comments"] = comments
                    issue["updatedAt"] = now_ms
            merged["issues"].append(issue)
            used_numbers.add(num)

    # 2. Manual issues from the browser (server-owned scanner fields cannot be forged).
    for raw in incoming_issues:
        if _is_scanner_issue(raw):
            continue
        number = raw["number"]
        if number <= 0 or number in used_numbers:
            number = int(merged["nextNumber"])
            merged["nextNumber"] = number + 1
        used_numbers.add(number)
        status = _pick(raw.get("status"), STATUSES, "todo")
        priority = raw.get("priority") if isinstance(raw.get("priority"), int) and raw.get("priority") in PRIORITIES else 0
        assignee = raw.get("assigneeId")
        cycle_id = raw.get("cycleId")
        raw_labels = raw.get("labelIds") if isinstance(raw.get("labelIds"), list) else []
        created = raw.get("createdAt")
        updated = raw.get("updatedAt")
        completed = raw.get("completedAt")
        issue = {
            "number": number,
            "title": str(raw.get("title", "Untitled issue"))[:240],
            "description": str(raw.get("description", ""))[:8000],
            "status": status,
            "priority": priority,
            "assigneeId": assignee if isinstance(assignee, str) and assignee in seen_members else None,
            "labelIds": [lid for lid in raw_labels if isinstance(lid, str) and lid in label_ids],
            "cycleId": cycle_id if isinstance(cycle_id, str) and cycle_id in cycle_ids else None,
            "due": raw.get("due")[:10] if isinstance(raw.get("due"), str) and raw.get("due") else None,
            "createdAt": int(created) if isinstance(created, (int, float)) and created > 0 else now_ms,
            "updatedAt": int(updated) if isinstance(updated, (int, float)) and updated > 0 else now_ms,
            "completedAt": int(completed) if isinstance(completed, (int, float)) and completed > 0 else None,
            "comments": _clean_comments(raw.get("comments"), seen_members, me_id, now_ms),
            "source": "manual",
        }
        merged["issues"].append(issue)

    # 3. Notices: browser-managed, sanitised.
    notices_in = incoming.get("notices") if isinstance(incoming.get("notices"), list) else []
    issue_numbers = {i["number"] for i in merged["issues"]}
    for notice in notices_in[:300]:
        if not isinstance(notice, dict):
            continue
        num = notice.get("issueNumber")
        if not isinstance(num, int) or num not in issue_numbers:
            continue
        kind = notice.get("kind") if notice.get("kind") in {"assigned", "comment", "status", "mention"} else "status"
        actor = notice.get("actorId") if isinstance(notice.get("actorId"), str) and notice.get("actorId") in seen_members else "scanner"
        created = notice.get("createdAt")
        merged["notices"].append(
            {
                "id": str(notice.get("id", f"n-{now_ms}-{len(merged['notices'])}"))[:64],
                "issueNumber": num,
                "actorId": actor,
                "kind": kind,
                "text": str(notice.get("text", ""))[:200],
                "createdAt": int(created) if isinstance(created, (int, float)) and created > 0 else now_ms,
                "read": bool(notice.get("read", False)),
            }
        )

    max_number = max((i["number"] for i in merged["issues"]), default=0)
    incoming_next = incoming.get("nextNumber") if isinstance(incoming.get("nextNumber"), int) else 1
    merged["nextNumber"] = max(int(existing.get("nextNumber", 1)), incoming_next, max_number + 1, merged["nextNumber"])
    merged["issues"].sort(key=lambda i: i["number"], reverse=True)
    return ensure_defaults(merged)


def open_counts(state: Dict[str, Any]) -> Dict[str, int]:
    """Count open issues by severity/priority and overall status."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "open": 0, "resolved": 0, "ignored": 0, "patchable": 0, "total": 0}
    for issue in state.get("issues", []):
        if not isinstance(issue, dict):
            continue
        counts["total"] += 1
        status = issue.get("status", "todo")
        if status == "done":
            counts["resolved"] += 1
            continue
        if status == "canceled":
            counts["ignored"] += 1
            continue
        counts["open"] += 1
        sev = PRIORITY_SEVERITY.get(issue.get("priority"), "low")
        counts[sev] = counts.get(sev, 0) + 1
        patch = issue.get("patch") or {}
        if isinstance(patch, dict) and patch.get("kind") == "package" and patch.get("packages"):
            counts["patchable"] += 1
    return counts
