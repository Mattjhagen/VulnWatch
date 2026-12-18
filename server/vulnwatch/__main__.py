"""Command line entry point for Vulnwatch."""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .api import create_server
from .client import ApiError, Client
from .config import Config, VALID_AUTO_MODES
from .helper import build_brief_from_client, freebuff_binary, helper_prompt, launch_freebuff, project_dir, write_brief
from .service import Service
from .tui import progress_line, render_snapshot_text, run_tui

LOG = logging.getLogger("vulnwatch")


def _default_static_dir() -> Optional[str]:
    candidates = [
        Path(__file__).resolve().parents[2] / "dist" / "client",
        Path.cwd() / "dist" / "client",
    ]
    for path in candidates:
        if (path / "index.html").is_file():
            return str(path)
    return None


def _base_from_args(args: argparse.Namespace) -> Client:
    return Client(base_url=getattr(args, "url", None), token=getattr(args, "token", None))


def _print_progress(activity: Dict[str, Any], tty: bool, last: List[str]) -> None:
    line = progress_line(activity, 110)
    if tty:
        sys.stdout.write("\r" + line.ljust(112))
        sys.stdout.flush()
    elif line not in last:
        print(line.rstrip())
        last.append(line)


def _wait_for_operation(client: Client, timeout: int = 1800, watch_existing: bool = False) -> int:
    """Wait for the active operation to finish. Returns 0 on success."""
    tty = sys.stdout.isatty()
    deadline = time.monotonic() + timeout
    last: List[str] = []
    saw_running = False
    time.sleep(0.15)
    try:
        while time.monotonic() < deadline:
            activity = client.activity()
            running = bool(activity.get("running"))
            if running:
                saw_running = True
                _print_progress(activity, tty, last)
            elif saw_running or watch_existing:
                if tty:
                    sys.stdout.write("\r" + " " * 112 + "\r")
                    sys.stdout.flush()
                print(progress_line(activity, 160).strip())
                success = activity.get("success") is True
                if success and activity.get("message"):
                    pass
                return 0 if success else 1
            time.sleep(0.35)
        if tty:
            sys.stdout.write("\n")
        print(f"Timed out after {timeout} seconds waiting for the operation. It may still be running on the server.", file=sys.stderr)
        return 1
    except ApiError as exc:
        if tty:
            sys.stdout.write("\n")
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        if tty:
            sys.stdout.write("\n")
        print("Stopped waiting. The operation continues on the server.")
        return 130


def _cmd_serve(args: argparse.Namespace) -> int:
    overrides: Dict[str, Any] = {}
    if args.host is not None:
        overrides["host"] = args.host
    if args.port is not None:
        overrides["port"] = args.port
    if args.data_dir is not None:
        overrides["data_dir"] = args.data_dir
    if args.token is not None:
        overrides["token"] = args.token
    if args.interval is not None:
        overrides["interval"] = args.interval
    if args.auto_patch is not None:
        overrides["auto_patch"] = args.auto_patch
    if args.static is not None:
        overrides["static_dir"] = args.static
    if args.no_osv:
        overrides["osv_enabled"] = False
    if args.no_auto_loop:
        overrides["auto_loop"] = False
        overrides["scan_on_start"] = False
    elif args.no_scan_on_start:
        overrides["scan_on_start"] = False
    if args.no_auto_patch:
        overrides["auto_patch"] = "off"
    config = Config.from_env(**overrides)
    if config.static_dir is None:
        config.static_dir = _default_static_dir()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s", datefmt="%H:%M:%S")
    try:
        service = Service(config)
        server = create_server(config, service)
    except OSError as exc:
        print(f"Could not listen on {config.host}:{config.port}: {exc}", file=sys.stderr)
        return 1
    print(f"Vulnwatch {__version__} listening on http://{config.host}:{config.port}")
    print(f"Data directory: {os.path.abspath(config.data_dir)}")
    print(f"Web UI: {config.static_dir or 'not built (TUI and API still work)'}")
    print(f"Auto-patch mode: {service.auto_mode()}  |  scan interval: {service.interval()}s  |  OSV: {'on' if config.osv_enabled else 'off'}")
    if config.host not in ("127.0.0.1", "localhost", "::1"):
        print("Note: the API is reachable from other hosts. Set VULNWATCH_TOKEN or put the service behind a firewall/reverse proxy.")
    sys.stdout.flush()

    def shutdown_handler(_signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown_handler)
    signal.signal(signal.SIGINT, shutdown_handler)
    if config.auto_loop:
        service.start_auto_loop()
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        service.stop()
        server.server_close()
        service.store.close()
        print("Vulnwatch stopped.")
    return 0


def _cmd_tui(args: argparse.Namespace) -> int:
    client = _base_from_args(args)
    if args.snapshot:
        try:
            state = client.state()
            activity = client.activity()
            settings = client.settings()
            if isinstance(activity, dict) and isinstance(settings, dict):
                activity["hostname"] = settings.get("hostname")
            print(render_snapshot_text(state, activity, width=args.width, show_all=args.all))
            return 0
        except ApiError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    return run_tui(client)


def _cmd_status(args: argparse.Namespace) -> int:
    client = _base_from_args(args)
    try:
        state = client.state()
        activity = client.activity()
        settings = client.settings()
    except ApiError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"settings": settings, "counts": activity.get("counts"), "activity": {k: v for k, v in activity.items() if k != "logs"}}, indent=2))
        return 0
    if isinstance(activity, dict) and isinstance(settings, dict):
        activity["hostname"] = settings.get("hostname")
    print(render_snapshot_text(state, activity, width=args.width, show_all=args.all))
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    client = _base_from_args(args)
    attached = False
    try:
        client.start_scan()
    except ApiError as exc:
        if exc.status == 409:
            attached = True
            print("Another scan or patch is already running; waiting for it to finish.")
        else:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    if args.no_wait:
        print("Scan started. Follow progress with: vulnwatch status")
        return 0
    # The operation may finish before the first poll; a successful POST or a
    # 409 both mean there is an operation whose result we should wait for.
    return _wait_for_operation(client, timeout=args.timeout, watch_existing=True)


def _cmd_patch(args: argparse.Namespace) -> int:
    client = _base_from_args(args)
    if not args.all and not args.numbers:
        print("Give issue numbers (for example: vulnwatch patch 3 4) or use --all.", file=sys.stderr)
        return 2
    if not args.yes:
        if not sys.stdin.isatty():
            print("Refusing to patch without confirmation in a non-interactive shell. Add --yes.", file=sys.stderr)
            return 2
        try:
            state = client.state()
        except ApiError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        by_number = {int(i["number"]): i for i in state.get("issues", []) if isinstance(i, dict)}
        if args.all:
            targets = [i for i in state.get("issues", []) if isinstance(i, dict) and i.get("status") not in ("done", "canceled") and isinstance(i.get("patch"), dict) and i["patch"].get("kind") == "package"]
            label = "ALL patchable open issues"
        else:
            targets = [by_number[n] for n in args.numbers if n in by_number]
            label = ", ".join(f"#{n}" for n in args.numbers)
        print(f"About to request patches for {label}:")
        for issue in targets[:20]:
            patch = issue.get("patch") or {}
            pkgs = ", ".join(patch.get("packages", [])[:6]) if patch.get("kind") == "package" else "manual"
            print(f"  #{issue['number']}  {issue.get('title', '')}  [{pkgs}]")
        try:
            answer = input("Patch now? [y/N] ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("y", "yes"):
            print("Cancelled.")
            return 1
    try:
        if args.all:
            client.start_patch(all_issues=True, dry_run=args.dry_run)
        else:
            client.start_patch(numbers=args.numbers, dry_run=args.dry_run)
    except ApiError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if args.no_wait:
        print("Patch started. Follow progress with: vulnwatch status")
        return 0
    return _wait_for_operation(client, timeout=args.timeout, watch_existing=True)


def _cmd_helper(args: argparse.Namespace) -> int:
    client = _base_from_args(args)
    try:
        brief = build_brief_from_client(client)
    except ApiError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    path = write_brief(brief, args.output)
    print(f"Saved Vulnwatch helper brief: {path}")
    binary = freebuff_binary()
    if not binary:
        print("Freebuff CLI is not installed. Install it with: npm install -g freebuff", file=sys.stderr)
        return 1
    prompt = helper_prompt(path)
    if args.print_only or not sys.stdout.isatty():
        print("Open Freebuff CLI in the project folder and paste this prompt:")
        print(f"  freebuff --cwd {project_dir()}")
        print(f"  {prompt}")
        return 0
    if os.environ.get("TMUX"):
        ok, message = launch_freebuff(path)
        print(message)
        if ok:
            print("Prompt:", prompt)
            return 0
        return 1
    print("Opening Freebuff CLI. When it starts, paste this prompt:")
    print(f"  {prompt}")
    sys.stdout.flush()
    try:
        os.execvp(binary, [binary, "--cwd", project_dir()])
    except OSError as exc:
        print(f"Could not start Freebuff CLI: {exc}", file=sys.stderr)
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vulnwatch", description="Self-hosted vulnerability tracker and patcher with a terminal UI.")
    parser.add_argument("--version", action="version", version=f"Vulnwatch {__version__}")
    sub = parser.add_subparsers(dest="command")

    serve = sub.add_parser("serve", help="run the API, web UI and scheduler on this host")
    serve.add_argument("--host", default=None, help="bind address (default 127.0.0.1; env VULNWATCH_HOST)")
    serve.add_argument("--port", type=int, default=None, help="bind port (default 8787; env VULNWATCH_PORT)")
    serve.add_argument("--data-dir", default=None, help="SQLite and cache directory (env VULNWATCH_DATA_DIR)")
    serve.add_argument("--static", default=None, help="built web UI directory (default dist/client)")
    serve.add_argument("--token", default=None, help="require Authorization: Bearer <token> for API access")
    serve.add_argument("--interval", type=int, default=None, help="seconds between scheduled scans (default 21600)")
    serve.add_argument("--auto-patch", choices=VALID_AUTO_MODES, default=None, help="automatic patching: off, critical (default) or all")
    serve.add_argument("--no-auto-patch", action="store_true", help="same as --auto-patch off")
    serve.add_argument("--no-auto-loop", action="store_true", help="disable scheduled/startup scans (manual scans still work)")
    serve.add_argument("--no-scan-on-start", action="store_true", help="do not scan immediately on startup")
    serve.add_argument("--no-osv", action="store_true", help="disable OSV.dev package checks")
    serve.set_defaults(func=_cmd_serve)

    for name, func, help_text in (
        ("tui", _cmd_tui, "open the terminal UI"),
        ("status", _cmd_status, "print a one-shot status snapshot"),
    ):
        cmd = sub.add_parser(name, help=help_text)
        if name == "tui":
            cmd.add_argument("--snapshot", action="store_true", help="print the TUI panels once instead of opening curses")
            cmd.add_argument("--width", type=int, default=110, help="snapshot width (default 110)")
            cmd.add_argument("--all", action="store_true", help="include resolved and ignored issues in the snapshot")
        else:
            cmd.add_argument("--json", action="store_true", help="print machine-readable JSON")
            cmd.add_argument("--width", type=int, default=110, help="snapshot width (default 110)")
            cmd.add_argument("--all", action="store_true", help="include resolved and ignored issues")
        cmd.add_argument("--url", default=None, help="service URL (default http://127.0.0.1:8787; env VULNWATCH_URL)")
        cmd.add_argument("--token", default=None, help="API bearer token (env VULNWATCH_TOKEN)")
        cmd.set_defaults(func=func)

    scan = sub.add_parser("scan", help="ask the running service to scan now and wait for progress")
    scan.add_argument("--no-wait", action="store_true", help="return after starting the scan")
    scan.add_argument("--timeout", type=int, default=1800, help="seconds to wait (default 1800)")
    scan.add_argument("--url", default=None, help="service URL")
    scan.add_argument("--token", default=None, help="API bearer token")
    scan.set_defaults(func=_cmd_scan)

    patch = sub.add_parser("patch", help="patch issues through the running service and wait for progress")
    patch.add_argument("numbers", nargs="*", type=int, help="issue numbers to patch")
    patch.add_argument("--all", action="store_true", help="patch every open issue with an automatic patch")
    patch.add_argument("--dry-run", action="store_true", help="show the commands without changing packages")
    patch.add_argument("--yes", "-y", action="store_true", help="do not ask for confirmation")
    patch.add_argument("--no-wait", action="store_true", help="return after starting the patch")
    patch.add_argument("--timeout", type=int, default=1800, help="seconds to wait (default 1800)")
    patch.add_argument("--url", default=None, help="service URL")
    patch.add_argument("--token", default=None, help="API bearer token")
    patch.set_defaults(func=_cmd_patch)

    helper = sub.add_parser("helper", help="prepare a diagnostic brief and open Freebuff CLI to help fix Vulnwatch")
    helper.add_argument("--print-only", action="store_true", help="save the brief and print the prompt without opening Freebuff CLI")
    helper.add_argument("--output", default=None, help="path for the helper brief (default /tmp/vulnwatch-helper-brief.md)")
    helper.add_argument("--url", default=None, help="service URL")
    helper.add_argument("--token", default=None, help="API bearer token")
    helper.set_defaults(func=_cmd_helper)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 2
    if args.command != "serve":
        logging.basicConfig(level=logging.WARNING, format="%(message)s")
    return int(args.func(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
