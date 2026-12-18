# Vulnwatch

A self-hosted security suite for your Dell PowerEdge R510. Server protection comes first: it audits the real host, scans for vulnerabilities, opens issues in a web tracker and a terminal UI, and patches installed packages when you ask it to (or automatically for critical findings if you leave that on). A separate training simulator lets you practice incident response without touching the server.

It replaces the browser-only demo store with a small Python server on the R510. There are no Python dependencies outside the standard library.

## What it checks

- **PHP security advisories.** Local version checks for all 15 CVEs in the 17 December 2026 PHP security release (fixed in **8.2.37, 8.3.38, 8.4.29, 8.5.14 and 8.6.1**). It looks at the PHP CLI, PHP-FPM binaries, Apache `mod_php`, and running Docker containers that have PHP. It checks PHP package changelogs so distribution backports are not reported as missing. PHP 8.1 and older are marked end of life (no upstream fix).
- **Installed OS packages.** Uses [OSV.dev](https://osv.dev) on Debian, Ubuntu, Fedora and Alpine. Debian/Ubuntu binary packages are grouped by source package so one issue maps to one real upgrade. Severity comes from the CVSS v3 vector when OSV has one.
- **Docker PHP containers** are detected through `docker exec` and become manual follow-up items (rebuild or pull a fixed image); package patching on the host cannot fix them.
- **CVE and security-news watch** (on by default, `VULNWATCH_INTEL=1`). It builds an inventory of installed packages, running systemd services, listening processes, web servers, Docker containers and hosted websites. It then checks:
  - [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) entries added in the last 45 days (`VULNWATCH_KEV_DAYS`).
  - [NVD](https://nvd.nist.gov/) critical CVEs published in the last 3 days (`VULNWATCH_NVD_DAYS`). Set `VULNWATCH_NVD_API_KEY` to use an NVD API key and get higher rate limits.
  - Security news RSS/Atom feeds: The Hacker News, BleepingComputer, SANS ISC and The Register Security. Only recent items that mention software found on this host become issues.
  - Matched items get an **Intel** label. KEV matches are critical; news matches are high. If the matched keyword maps to an installed package, the issue gets an apt/dnf/apk upgrade plan for that package. Otherwise it is a manual item (for example a container image or an application without a matching package).
  - Raw feed data is cached in `<data-dir>/intel_cache.json` for 30 minutes (`VULNWATCH_INTEL_TTL`). A failed or partial feed is reported as incomplete, keeps old issues from that feed open, and uses stale cached data when available. A failed feed is never treated as "no vulnerabilities".
  - Each completed scan saves a **watch snapshot** of all fetched KEV, NVD and news items, including items that do not match this host. The TUI Security Watch Center shows this snapshot, and `GET /api/watch` serves it. It is a view of recent live feeds, not a full historical CVE database.

- **Server Protection audit** (read-only, runs at the start of every scan and saves `security_snapshot`). It inspects the real host and scores 15 checks out of 100 with a grade A–F: API bind address and bearer token, patch safety checks, auto-patch mode, SSH root login / password login / empty passwords, host firewall, public listening ports (including a public Vulnwatch port and high-risk ports such as Redis, RDP, SMB, VNC and MongoDB), sensitive file permissions (`/etc/shadow`, `/etc/passwd`, `sshd_config`, `sudoers`, `/etc/crontab`), sudo `NOPASSWD` rules, kernel ASLR and TCP SYN cookies, automatic security updates, time sync, and intrusion prevention (fail2ban, sshguard or CrowdSec). It **never changes SSH, firewall, sudo, users or packages**. Each failed or warning check gives a manual recommendation. `GET /api/security` serves the report, the TUI has a Server Protection view (key `v`), and the web UI has **Server Protection** at `/app/security`.

CVE/news matching is keyword-based and **does not check whether the installed version is affected** the way the PHP and OSV checks do. Treat a KEV/NVD/news issue as a lead: check the linked advisory, then let the package upgrade or manual fix handle it. It also does **not** scan application source code, arbitrary language dependencies, Windows hosts, or network devices.

## What patching does

- `POST /api/patch` / TUI `p` or `P` runs the host package manager on **already-installed packages only**:
  - apt: `apt-get update`, then `apt-get install -y --only-upgrade` with non-interactive config handling
  - dnf: `dnf -y makecache`, then `dnf -y upgrade <packages>`
  - apk: `apk update`, then `apk upgrade <packages>`
- Package names are validated and passed as separate arguments, never through a shell. A patch plan cannot install new packages, add repositories or remove packages.
- Large patches are split into safe batches of at most 300 unique packages per apt/dnf/apk run. Each batch runs its own preflight and health check, then one rescan verifies all targets. This keeps auto-patch mode `all` from failing when many issues add up to hundreds of packages.
- **Safety checks before a patch** (`VULNWATCH_HEALTH_CHECK=1`):
  - It checks free disk space on `/` (needs at least 300 MB), runs `dpkg --audit` when available, and runs an `apt-get -s` simulation. If the simulation fails or would **remove** installed packages, Vulnwatch stops before changing anything. Packages that apt has no install candidate for (for example leftover old kernel module packages) are skipped, and the rest are simulated again. Removed packages with leftover config files are not scanned as installed software.
  - It records a baseline of services, containers and hosted sites before upgrading. Sites come from nginx, Apache and Caddy configs (or common localhost ports when no site config is found). Only things that were healthy before the patch are watched.
- **Safety checks after a patch**:
  - It waits for the package transaction and service reloads, then checks baseline systemd units with `systemctl is-active`, baseline containers with `docker ps`, and hosted sites over HTTP/HTTPS on localhost (`Host` header or `curl --resolve`). Any HTTP response below 500 counts as responding.
  - If a previously healthy service or container regressed, Vulnwatch makes **one** restart attempt (`systemctl restart` / `docker start`) and keeps checking until `VULNWATCH_HEALTH_TIMEOUT` (default 30 seconds).
  - If something is still unhealthy, the patch is reported as **failed**, the audit comment includes the failing services/sites, the verification scan is skipped, and the issue stays open so it is not hidden.
  - If the package manager created `/var/run/reboot-required` (or `/run/reboot-required`), the result notes that a reboot is needed. **Vulnwatch never reboots automatically.** A reboot can take hosted sites offline until the machine comes back, so do it yourself at a time you choose.
- After a successful patch and health check, Vulnwatch runs a verification scan. Issues that disappear become **Done** with an audit comment; issues that remain open get a warning (newest package already installed, reboot/service restart needed, or manual upgrade needed).
- The service needs root for patching. The installer runs it as root; the API listens on `127.0.0.1:8787` by default.
- **Auto-patch default is `critical`**: after each scheduled/startup scan, critical issues with an apt/dnf/apk patch plan are patched automatically. This includes critical KEV matches that map to an installed package and critical OSV issues. Change it in the TUI with `a` (`off` → `critical` → `all`), with `--auto-patch`, or with `VULNWATCH_AUTO_PATCH`. Manual-only issues (containers, source installs, older PHP, unmatched news items) are never auto-patched.
- These checks reduce risk but do **not** guarantee zero downtime. A service restart can drop active connections briefly, and kernel or library updates may need a reboot before they take effect.

## Quick start (local)

```sh
bun install
bun run build                 # builds dist/client for the web tracker
bun run serve                 # Vulnwatch API + web UI on http://127.0.0.1:8787
bun run tui                   # in a second terminal
```

Other commands:

```sh
PYTHONPATH=server python3 -m vulnwatch scan          # scan now, wait, show progress
PYTHONPATH=server python3 -m vulnwatch status        # one-shot plain snapshot
PYTHONPATH=server python3 -m vulnwatch patch 3       # patch issue #3 (asks to confirm)
PYTHONPATH=server python3 -m vulnwatch patch --all --dry-run
PYTHONPATH=server python3 -m vulnwatch tui --snapshot --all
```

`./bin/vulnwatch` does the same as `PYTHONPATH=server python3 -m vulnwatch`, so after the first command the examples become `./bin/vulnwatch tui`, etc.

On a machine without apt/dnf/apk (for example macOS), scanning and the TUI still work, but patching reports that no supported package manager is available.

## Install on the R510

On a build machine (with Bun):

```sh
bun install
bun run build
```

Copy the project folder (including `dist/`) to the R510, then run on the R510:

```sh
cd bug-tracker
sudo ./scripts/install-r510.sh
```

The installer copies the server and built web UI to `/opt/vulnwatch`, stores data in `/var/lib/vulnwatch`, installs `deploy/vulnwatch.service` as `/etc/systemd/system/vulnwatch.service`, enables it and starts it. It needs Python 3.9+ and systemd; it installs `python3` with apt if it is missing.

Check it:

```sh
systemctl status vulnwatch
journalctl -u vulnwatch -f
/opt/vulnwatch/bin/vulnwatch status
/opt/vulnwatch/bin/vulnwatch tui
vulnwatch-tui                # from any folder: attach to tmux, or start it
```

Open the web tracker through an SSH tunnel from your laptop:

```sh
ssh -L 8787:127.0.0.1:8787 <user>@<r510-ip>
# then open http://127.0.0.1:8787/app
```

The installer also links `vulnwatch-tui` into `/usr/local/bin`. Run it from any folder on the R510 to attach to the `vulnwatch-tui` tmux session; if the session does not exist, it creates it first. Inside another tmux session it switches to it.

The landing page is at `/`, the tracker at `/app`, board at `/app/board`, inbox at `/app/inbox`, insights at `/app/insights`, settings at `/app/settings`, **Server Protection** at `/app/security` (first item in the sidebar), and the training **Security Operations Center** at `/app/ops` (also in the sidebar as **Ops Center**). The web tracker now saves to the server instead of `localStorage`; it polls every five seconds for scanner updates. If the server is unreachable (for example during `bun run dev` with the Cloudflare Worker), it falls back to the browser-only demo store.

**Server Protection** is the real host security view. It shows the score, grade, summary counts, top actions and every check with its detail and manual fix. It is read-only: apply fixes yourself in a safe SSH session, then run a new scan.

The Ops Center is a training simulation only. Its hosts, IP addresses, CVEs and alerts are fictional and stay in the browser. It does not touch the Vulnwatch scanner, host data or real network traffic. For real protection, use **Server Protection**; the Ops Center links to it.

Configuration overrides can go in `/etc/default/vulnwatch` (the installer adds an optional `EnvironmentFile` when that file exists), then `systemctl restart vulnwatch`:

```sh
VULNWATCH_AUTO_PATCH=critical   # off | critical | all
VULNWATCH_INTERVAL=21600        # seconds between scheduled scans
VULNWATCH_TOKEN=change-me       # require Bearer token for API access
VULNWATCH_HOST=127.0.0.1        # keep localhost; use SSH tunnel or a reverse proxy
VULNWATCH_OSV=1                 # 0 disables OSV package checks
VULNWATCH_INTEL=1               # 0 disables CVE/news feed checks
VULNWATCH_INTEL_TTL=1800        # feed cache seconds (60-86400)
VULNWATCH_KEV_DAYS=45           # recent CISA KEV window, in days
VULNWATCH_NVD_DAYS=3            # recent NVD critical CVE window, in days
VULNWATCH_NEWS_DAYS=14          # how old a news item can be
# VULNWATCH_NVD_API_KEY=...     # optional NVD API key for higher rate limits
VULNWATCH_HEALTH_CHECK=1        # 0 skips preflight and health checks (not recommended)
VULNWATCH_HEALTH_TIMEOUT=30     # seconds to wait for services/sites after a patch
```

To uninstall: `sudo systemctl disable --now vulnwatch`, remove `/etc/systemd/system/vulnwatch.service`, `/opt/vulnwatch`, and (if you want to delete history) `/var/lib/vulnwatch`.

### Token mode caveat

If you set `VULNWATCH_TOKEN`, the TUI and CLI need `VULNWATCH_TOKEN` in their environment or `--token`. Browsers cannot attach a Bearer header when loading `/app`, so keep the service on localhost and use SSH port forwarding when using the web UI, or put an authenticating reverse proxy in front of it.

## Terminal UI

```text
Tracker issues:   s scan  p patch  P patch all  i ignore  a auto  f filter  w watch  v guard  r refresh  ? help  q quit
Watch Center:     w issues  v guard  1 all  2 KEV  3 NVD  4 news  Enter details  s scan  r refresh  ? help  q quit
Server Protection: v issues  w watch  j/k move  s scan  r refresh  ? help  q quit
j/k or arrows move    g/G first/last    Enter open full issue/watch details
```

CVE and issue details come from the live scans, not from a bundled CVE file: OSV package advisories, CISA KEV, NVD, security news and the PHP advisory list. Each scan refreshes them (raw intel feeds are cached for 30 minutes; OSV details for 7 days). The TUI shows the details stored by the last scan.

### AI Helper (Freebuff CLI)

Press `h` in the TUI, or run `vulnwatch helper`, to prepare a diagnostic brief with the latest failure, settings, open issue counts, Server Protection gaps, recent runs and logs. The helper opens the Freebuff CLI in a new tmux window (when inside tmux) in the project folder and preloads a prompt that points to the brief. Freebuff reads the brief and helps find or fix the problem in the source checkout. Run Freebuff as the same user that ran `freebuff login` (for example `matt` on the R510). The helper never runs privileged commands; install a fix later with `cd ~/r510-cve-tracker && sudo ./scripts/install-r510.sh`.

`vulnwatch helper --print-only` saves the brief and prints the Freebuff command and prompt without opening the CLI. `vulnwatch helper --output /path/brief.md` chooses the brief path. The default brief path is `/tmp/vulnwatch-helper-brief.md`.

Press `Enter` on an issue, or click the selected issue with the mouse (double-click also works), to open the full detail view. It shows the title, CVE, source, fixed version, patch plan, full description and audit comments. Scroll with Up/Down, PageUp/PageDown, Home/End, or the mouse wheel. Press `Enter`, `Esc` or `q` to close it. For mouse clicks inside tmux, add `set -g mouse on` to `~/.tmux.conf`, then reload tmux (`tmux source-file ~/.tmux.conf`).

### Server Protection (TUI)

Press `v` to open the read-only Server Protection audit. It lists all 15 checks sorted with fail, warn and unknown first, then pass. The header shows `SCORE n/100` and counts, and the lower panel shows the selected check's detail and manual recommendation. `j/k` or arrows move, `g/G` jump to the first or last check, mouse clicks select a row, `s` starts a new scan (the audit runs at the start of every scan), and `r` refreshes. `v` returns to the tracker issues. Patching and ignoring are disabled in this view; press `v` to return to Issues first. The audit never changes the host, and it runs before auto-patch so the report is saved even if patching fails.

### Security Watch Center

Press `w` to switch the TUI between the tracker issues and the Security Watch Center. The Watch Center lists **all items from the latest scan's feed snapshot**, not only items that match installed software:

- `1` All, `2` KEV (CISA Known Exploited Vulnerabilities), `3` NVD (recent critical CVEs), `4` News (security news feeds)
- Rows show kind, severity, publish date, a `HOST` marker when the item matches this host, and the title
- A `HOST n` count in the header shows how many fetched items match this host
- `j/k` or arrows move, `g/G` go to the first/last item, and mouse clicks select a row
- `Enter`, a second click, or a double-click opens **Watch details**: full description or news summary, CVE IDs, vendor/product, required action, due date, ransomware status, matched host keywords and packages, and links
- Scroll details with Up/Down, PageUp/PageDown, Home/End, or the mouse wheel; close with `Enter`, `Esc` or `q`
- `s` starts a scan, `r` refreshes, and `a` changes auto-patch mode. Patching and ignoring stay in the tracker issues view; press `w` to go back.

The Watch Center uses the last scan's saved snapshot. It shows recent live feeds, not a full historical CVE database: KEV entries from the last `VULNWATCH_KEV_DAYS` (45) days, NVD critical CVEs from the last `VULNWATCH_NVD_DAYS` (3) days, and news from the last `VULNWATCH_NEWS_DAYS` (14) days. Run a scan to refresh it.

The TUI shows:

- hostname, connection state, the open/critical/high/medium/low counts, patchable count and auto-patch mode
- a live progress bar and the current scan/patch step (or the last result/error)
- open issues sorted by severity (press `f` for resolved and ignored issues)
- a detail panel with the CVE/package, fixed version, patch plan and last comment
- the Security Watch Center with all fetched KEV/NVD/news items and full watch details
- confirmations before patching or ignoring; patch operations continue on the server if you quit the TUI

`q` only closes the TUI. Scans and patches keep running in the systemd service.

## Security Operations Center (training simulator)

Open **Ops Center** in the web tracker sidebar or go to `/app/ops`. It is a safe place to learn cybersecurity by watching a simulated security team at work and by handling its alerts. All hosts, IP addresses, CVEs and attacker activity are fictional. Addresses use documentation ranges and CVE IDs use a `SIM-` prefix.

What is in the training range:

- **Network map**: a simulated company network across edge, DMZ, core and data zones. Click a host to inspect its role, services, simulated CVEs, alerts and status. Red dashed lines show open threat paths. A host can be isolated or rebuilt and returned to service.
- **Live alert queue**: alerts arrive over a 15-minute shift. You can pause, resume, change speed (1x/2x/4x), end the shift early or start a new one. Each alert has a response timer.
- **Response console**: read the evidence, indicators, MITRE ATT&CK style tactic and technique, a hint and a playbook. Choose a response: isolate host, block source IP, patch the service, reset credentials, enable DDoS filtering, or close as a false positive. Wrong actions cost points and show a coaching hint. Correct actions resolve the alert and show a short lesson.
- **Vulnerability board**: simulated CVEs with CVSS scores, simulated KEV flags and affected hosts. Patching them removes the weakness and can resolve a linked alert or earn remediation credit.
- **Live telemetry**: simulated firewall, DNS, mail, endpoint, backup and SOC log lines. You can show all events or alerts only.
- **Field guide**: a simplified kill chain that highlights the active stage of open alerts, plus a glossary of common security terms.
- **After-action report**: at the end of a shift, see your score, rank, accuracy, missed alerts, patched CVEs and the lessons from alerts you resolved or missed.

Your progress is saved in this browser's `localStorage` under `vulnwatch:ops:v1`. The simulator makes no network requests. Use **New shift** to reset the range. For the real server, open **Server Protection** (`/app/security`); the training range only links to it and never calls the scanner, API or host.

## API

All responses are JSON. `POST`/`PUT` bodies are JSON with `Content-Length`; bodies over 2 MB are rejected with 413.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Liveness, version, hostname, current activity summary (no auth) |
| GET | `/api/state` | Full tracker workspace (`issues`, `members`, `labels`, `notices`, …) |
| GET | `/api/watch` | Latest Security Watch snapshot: `updatedAt`, `kev`, `nvd`, `news`, `sources` |
| GET | `/api/security` | Latest read-only Server Protection report: `updatedAt`, `score`, `grade`, `headline`, `summary`, `checks`, `topActions`, `publicPorts` |
| PUT | `/api/state` | Save browser edits; scanner-controlled fields are preserved by the server |
| GET | `/api/activity` | Progress, recent logs, counts, settings, last scan |
| GET | `/api/runs?limit=20` | Recent scan/patch history with logs |
| GET | `/api/settings` | Hostname, auto-patch mode, interval, OSV flag, intel flag, health-check flag |
| PUT | `/api/settings` | Change `autoMode` (`off`/`critical`/`all`) and/or `interval` (60–604800) |
| POST | `/api/scan` | Start a scan in the background; 409 if another operation is running |
| POST | `/api/patch` | `{"numbers":[3,4]}` or `{"all":true}`, optional `"dryRun":true`; 409 if busy, 400 for manual-only issues |
| POST | `/api/subscribe` | Changelog form stub from the landing page (validates email, stores nothing) |

Scanner issues are owned by the server. From the web tracker you can change status, priority, assignee, labels, due date, cycle and comments. Deleting a scanner issue marks it **Canceled** (ignored) rather than removing it: the scanner will not reopen ignored issues. A browser cannot forge or delete scanner alert fields.

## Data and state

- SQLite database: `<data-dir>/vulnwatch.sqlite3` (`state`, `settings`, `runs`). Default local dir is `~/.local/share/vulnwatch`; the systemd unit uses `/var/lib/vulnwatch`.
- OSV detail cache: `<data-dir>/osv_cache.json` (7-day TTL).
- Threat-intel cache: `<data-dir>/intel_cache.json` (30-minute TTL by default). It stores raw KEV, NVD and news items, not tracker state.
- Watch snapshot: the latest scan stores all fetched KEV/NVD/news watch items in the SQLite `settings` table under `watch_snapshot`; the TUI Watch Center and `GET /api/watch` read it.
- Security snapshot: each scan stores the read-only Server Protection report in the SQLite `settings` table under `security_snapshot` (before any auto-patch step); the TUI Server Protection view and `GET /api/security` read it.
- Issue lifecycle: new findings open as **Todo**; user-moved issues keep their status; a **Done** issue reopens if still detected; an issue missing from a completed source scan becomes **Done** automatically. If OSV, a package source or an intel feed (KEV, NVD, news) fails, issues from that source are left untouched instead of being closed by an incomplete scan.
- Intel issue fingerprints are `intel:kev:<CVE>`, `intel:nvd:<CVE>` and `intel:news:<hash of link or title>`. Issues whose CVE later appears in a higher-priority feed are not duplicated: KEV covers NVD, and KEV/NVD cover the same CVE in news.
- PHP advisory data lives in `server/vulnwatch/advisories.py` (sources: PHP 17 Dec 2026 security release and the linked GHSA advisories). Update that file when PHP publishes new advisories.
- Known limits of the safety checks: hosted-site discovery understands common nginx, Apache and Caddy configs; custom proxies, non-HTTP services and TLS client-certificate sites may not be probed. The preflight simulation covers apt package removals and broken dpkg state; dnf/apk still rely on the package manager and the before/after health checks. Health checks only watch what was running and responding before the patch.

## Tests and checks

```sh
bun run typecheck
bun test tests
PYTHONPATH=server python3 -m unittest discover -s tests_py -v
bash -n scripts/install-r510.sh
```

The Python suite covers version rules, PHP runtime detection (CLI, FPM, `mod_php`, Docker), changelog backports, OSV aggregation and CVSS scoring, reconciliation, browser-state merging, package-manager command construction and safeguards, service auto-patch plus verification, batch splitting for large patch plans, token auth, the HTTP API/static server, TUI formatting and the Security Watch Center (filters, navigation, mouse and detail dialog), Server Protection parsers, weighted scoring, fail/warn/unknown cases, public port and API exposure checks, collector with host facts and TUI security helpers, the Freebuff AI helper brief and tmux launcher, host inventory and hosted-site parsing, KEV/NVD/news feed parsing and matching, watch snapshot contents, intel cache and failure handling, preflight blocks, baseline health capture, restart recovery and health-failure handling. The Bun tests also cover the Ops Center simulation engine: alert responses and hints, ticking, spawning, missed deadlines, host rebuilds, CVE patching, the after-action report, and a check that the Ops Center files make no network calls and stay separate from the server API.

## Layout

```text
server/vulnwatch/     Python service (stdlib only)
  advisories.py       PHP CVE rules and fixed versions
  scanner.py          PHP, Docker and OSV package scanning
  intel.py            CISA KEV, NVD and security-news watch plus cache
  security.py         read-only Server Protection audit, scoring and recommendations
  helper.py           diagnostic brief builder and Freebuff CLI launcher
  sysinfo.py          host inventory, site discovery, health checks, preflight
  reconcile.py        issue lifecycle and browser-state merge
  store.py            SQLite persistence
  patcher.py          apt/dnf/apk runner with package-name validation
  service.py          background operations, progress, scheduler, auto-patch
  api.py              HTTP API + static web UI server
  client.py           HTTP client for TUI/CLI
  tui.py              curses terminal UI
  __main__.py         serve / tui / scan / patch / status commands
src/ops/              simulated Security Operations Center training range
  model.ts            pure simulation engine, simulated hosts/CVEs/alerts and lessons
  OpsCenter.tsx       ops dashboard UI (network map, alert queue, console, telemetry, report)
src/app/ServerProtection.tsx  real host security dashboard (/app/security)
bin/vulnwatch         launcher
bin/vulnwatch-tui     attach to or create the vulnwatch-tui tmux session from any folder
deploy/vulnwatch.service
scripts/install-r510.sh
src/app/store.ts      web tracker now syncs with /api/state
tests_py/             Python tests
```
