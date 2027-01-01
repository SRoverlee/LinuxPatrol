# LinuxPatrol — Host Inspection Tool

[简体中文](README.md) | **English** | [日本語](README.ja.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-83%2B38%20passed-brightgreen.svg)](#testing)

Inspect a Linux / BSD host over SSH using read-only commands, and automatically generate a 16-chapter structured inspection report (including a GB/T 22239-2019 level-3 compliance check). Reports can be viewed in the browser, downloaded as HTML / Markdown / JSON, or printed / saved as PDF with one click.

![Demo UI](演示界面.jpeg)

## Table of Contents

- [Features](#features)
- [Quick Start](#quick-start)
- [Environment Variables](#environment-variables)
- [API Endpoints](#api-endpoints)
- [Report Structure](#report-structure)
- [Project Layout](#project-layout)
- [Testing](#testing)
- [Deployment Notes](#deployment-notes)
- [Security & Privacy](#security--privacy)
- [Known Limitations](#known-limitations)
- [Documentation](#documentation)
- [License](#license)

## Features

- **Web form inspection**: provide `IP address / hostname`, `username`, `password` (required), plus optional `project` and `SSH port` (default 22).
- **16-chapter structured report**: summary stat cards on top + collapsible chapters; view in the browser or download HTML / Markdown / JSON.
- **GB/T 22239-2019 (Level 3) compliance check**: 40 checks across 11 control domains, with four-level verdicts (Pass / Partial / Fail / Manual review), risk level, evidence (collected values) and remediation advice. Thresholds live as constants at the top of `inspect_web/core/dengbao.py`.
- **Rule-based conclusions**: no LLM involved; findings are graded high / mid / low with suggestions.
- **Cross-distro compatibility**: RHEL family, Debian family, Arch, SUSE, BSD. Distro family is detected via `/etc/os-release` + `uname`; missing tools fall back automatically (`ss` → `netstat`, `ip` → `ifconfig`, etc.) and uncollected items are shown as “Not detected”.
- **Non-interactive shell guard support**: if the target's `.bashrc` silently exits when no PTY is allocated (a common guard), the runner detects it and switches to PTY mode automatically, stripping the echoed sudo password from the output.
- **Browser print / Save as PDF**: the report page and the standalone HTML both provide a “Print / Save as PDF” button (`window.print()` + `@media print`); no server-side Chrome required.
- **In-memory TTL storage**: results live in process memory only and expire after 60 minutes by default; expired links return 404.
- **Cobalt-blue theme**: unified design tokens shared by the report page and the standalone HTML.

## Quick Start

```bash
git clone https://github.com/SRoverlee/LinuxPatrol.git
cd Linux主机巡检工具

# Mirror in China (use when GitHub is slow to reach)
# git clone https://gitee.com/srover/LinuxPatrol.git

python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Development:

```bash
.venv/bin/python app.py            # listens on http://127.0.0.1:8090 by default (same as python -m inspect_web serve)
```

Production (waitress):

```bash
.venv/bin/waitress-serve --host=127.0.0.1 --port=8090 --threads=4 app:app
```

Debug mode: `HOSTINSPECT_DEBUG=1 .venv/bin/python app.py` (uses the Flask development server).

Open <http://127.0.0.1:8090/> and submit the form to start an inspection. `GET /healthz` returns `{"ok": true, "service": "hostinspect-web"}`.

### Command Line (CLI)

Inspect a host directly from the terminal (same collection and report pipeline as the Web UI / REST API):

```bash
# Markdown to stdout
.venv/bin/python -m inspect_web inspect \
  --address 192.0.2.10 --user operator --password-stdin --project demo --format md

# Read the password from stdin (keeps it out of shell history)
printf '%s\n' "$SSH_PASSWORD" | .venv/bin/python -m inspect_web inspect \
  --address 192.0.2.10 --user operator --password-stdin \
  --project demo --format html -o report.html

# Start the Web service (same as python app.py / waitress-serve)
.venv/bin/python -m inspect_web serve --host 127.0.0.1 --port 8090
```

| Option | Description |
| --- | --- |
| `--address` | Target host IP / hostname (required) |
| `--port` | SSH port (default 22) |
| `--user` | SSH username (required) |
| `--password` / `--password-stdin` | SSH password; the `HOSTINSPECT_PASSWORD` env var also works |
| `--project` | Project name (used in report title and filename) |
| `--format` | Output format: `md` (default) / `html` / `json` |
| `-o, --output` | Output file path (defaults to stdout) |

Exit codes: `0` success; `1` inspection failed (validation, SSH auth/connect, …); `2` usage or configuration error.

## Environment Variables

All settings can be overridden with `HOSTINSPECT_` prefixed environment variables:

| Variable | Default | Description |
| --- | --- | --- |
| `HOSTINSPECT_HOST` | `127.0.0.1` | Bind address |
| `HOSTINSPECT_PORT` | `8090` | Bind port (1–65535) |
| `HOSTINSPECT_DEBUG` | `0` | Debug mode (`1/true/yes/on` to enable) |
| `HOSTINSPECT_SECRET_KEY` | random | Flask `SECRET_KEY`; generated randomly per start if unset |
| `HOSTINSPECT_RESULT_TTL_MINUTES` | `60` | Report retention in minutes (1–1440) |
| `HOSTINSPECT_MAX_CONCURRENT` | `2` | Max concurrent inspections (1–8) |
| `HOSTINSPECT_SSH_CONNECT_TIMEOUT` | `5.0` | SSH connect timeout (seconds) |
| `HOSTINSPECT_SSH_COMMAND_TIMEOUT` | `10.0` | Per-command timeout (seconds) |
| `HOSTINSPECT_INSPECT_TOTAL_TIMEOUT` | `90.0` | Total inspection budget per host (seconds) |
| `HOSTINSPECT_RATE_LIMIT_PER_MINUTE` | `10` | Per-IP rate limit for `/api/inspect` (requests per minute; 0 disables) |
| `HOSTINSPECT_QUEUE_TIMEOUT` | `10.0` | Max wait in queue when concurrency is full (returns 429) |
| `HOSTINSPECT_MAX_RESULTS` | `200` | Max reports kept in memory (oldest evicted first) |
| `HOSTINSPECT_PASSWORD` | (empty) | SSH password for CLI `inspect` (overridden by `--password` / `--password-stdin`) |

## API Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Home page with the inspection form |
| `POST` | `/api/inspect` | Start an inspection (JSON: `address`, `port`, `username`, `password`, `project`); returns `id`, `url`, `report_url`, `summary`, `elapsed` |
| `GET` | `/reports/<rid>` | Report page (16 chapters) |
| `GET` | `/reports/<rid>/download/<fmt>` | Download report: `html` / `md` / `json` |
| `GET` | `/api/reports/<rid>` | Report content as JSON (same as the `json` download) |
| `GET` | `/healthz` / `/api/healthz` | Health check |

Error codes: `400` validation failure; `401` SSH authentication failed; `404` report not found/expired or unsupported format; `413` request body too large (limit 64 KB); `429` rate limited or queue timeout; `502` could not connect to target host; `500` unexpected error.

## Report Structure

Summary stat cards on top + 16 collapsible chapters:

1. Host & Identity
2. OS & Time
3. Hardware
4. Software Runtimes
5. Development Tools
6. Application Environment Variables
7. Network
8. Containers & Virtualization
9. Nginx & TLS
10. Databases
11. Deployed Services
12. Port Overview
13. Timers & Backups
14. Security Status
15. GB/T 22239-2019 Level-3 Compliance Check
16. Conclusions & Recommendations

Report naming: with a project name → `{project}-{YYYYMMDD}-{HHMMSS}`; without → `{hostname}巡检报告-{YYYYMMDD}-{HHMMSS}` (Asia/Shanghai time). All download formats share the same base name.

## Project Layout

```
Linux主机巡检工具/
├── app.py                       # Entry point (dev server / WSGI app)
├── requirements.txt             # Flask / Werkzeug / Jinja2 / waitress / paramiko
├── pyproject.toml               # ruff config
├── LICENSE                      # MIT
├── README.md / README.en.md / README.ja.md
├── docs/                        # Requirements, design, implementation, verification & review reports
├── inspect_web/
│   ├── __init__.py              # create_app, security headers, background cleanup thread
│   ├── config.py                # Settings and env loading
│   ├── routes.py                # Page and API routes
│   ├── cli.py                   # Command-line entry (inspect / serve)
│   ├── __main__.py              # python -m inspect_web entry
│   ├── core/
│   │   ├── errors.py            # Custom exceptions
│   │   ├── os_detect.py         # Distro family detection
│   │   ├── ssh_runner.py        # paramiko runner (password auth + sudo fallback + PTY auto-detect)
│   │   ├── collectors.py        # Read-only collectors for the 16 chapters (incl. compliance evidence)
│   │   ├── conclusions.py       # Rule-based inspection conclusions
│   │   ├── dengbao.py           # GB/T 22239-2019 level-3 rules and chapter blocks
│   │   ├── report_builder.py    # Report model shared by HTML/MD/JSON
│   │   └── renderers.py         # HTML / Markdown / JSON renderers (PDF via browser print)
│   ├── services/
│   │   ├── store.py             # In-memory TTL report store
│   │   └── inspection_service.py# Input validation + inspection orchestration
│   ├── templates/               # base / index / report / report_standalone / error
│   └── static/css/ js/          # cobalt.css (theme tokens) + app.css + app.js
└── tests/
    ├── test_core.py             # Core logic tests (83 checks)
    ├── test_web.py              # Web API tests (43 checks)
    └── test_cli.py              # CLI tests (9 checks)
```

## Testing

```bash
.venv/bin/python -W ignore tests/test_core.py
.venv/bin/python -W ignore tests/test_web.py
.venv/bin/python -W ignore tests/test_cli.py
```

- `test_core.py`: input validation, report naming, OS family detection, report model (16 chapters), renderers, in-memory store, compliance rules and thresholds, SSH helper logic.
- `test_web.py`: home/health check, validation error codes, full inspection flow (stubbed collector), HTML/MD/JSON download & print button, PDF 404, expiry 404, security headers, rate limit / 413 / 401 / 429, forwarded-prefix sanitisation, `/api/reports/<rid>` and `/api/healthz`.
- `test_cli.py`: `inspect` output formats and `-o` file write, password via `--password-stdin` / env var, exit code 1 on failure, exit code 2 on usage error.

Lint (optional):

```bash
ruff check .        # config in pyproject.toml (line-length 120, excludes .venv / instance / docs)
```

## Deployment Notes

- Reverse-proxy sub-path example (nginx):

```nginx
location /LinuxPatrol/ {
    proxy_pass http://127.0.0.1:8091/;
    proxy_set_header Host              $host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Prefix /LinuxPatrol;
    client_max_body_size 2m;
    proxy_read_timeout 330s;
}
location = /LinuxPatrol { return 301 /LinuxPatrol/; }
```

The app uses `ProxyFix` to honour `X-Forwarded-Prefix` and build prefixed URLs (invalid prefixes are ignored).

- Example systemd unit:

```ini
[Unit]
Description=LinuxPatrol Host Inspection Tool
After=network.target

[Service]
Type=simple
User=www-data
WorkingDirectory=/opt/linuxpatrol/app
EnvironmentFile=/opt/linuxpatrol/conf/linuxpatrol.env
ExecStart=/opt/linuxpatrol/venv/bin/waitress-serve --host=127.0.0.1 --port=8091 --threads=4 app:app
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

- Troubleshooting:
  - Sub-path 404 / static asset 404: make sure nginx sets `proxy_set_header X-Forwarded-Prefix` and the app runs with `ProxyFix`.
  - Port in use: `ss -lntp | grep 8091`; change port with `HOSTINSPECT_PORT` and update the nginx upstream.
  - Logs: `journalctl -u linuxpatrol -n 100 --no-pager`; health check: `curl http://127.0.0.1:8091/healthz`.

## Security & Privacy

- All inspection commands are read-only; target hosts are never modified.
- Passwords are kept in memory for the SSH session only; never logged, never written to disk. The sudo password is passed via stdin (not on the command line).
- Environment variables: only key names are collected, never values; reports contain no secrets.
- Results live in process memory only and expire automatically; a restart clears them.
- Request body limit 64 KB; `/api/inspect` is rate-limited per client IP; address validation rejects loopback / link-local / unspecified addresses.
- Response headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: no-referrer`; `/reports/` and `/api/` responses are `Cache-Control: no-store`.

## Known Limitations

- Linux / BSD-like systems only (relies on POSIX shell commands).
- PDF is generated via browser printing (report page 「打印 / 存为 PDF」 button → browser print dialog → Save as PDF). There is no server-side `/download/pdf` endpoint and no Chrome dependency.
- Items that cannot be collected with normal privileges are marked 「无权限 / 未检测」; the inspection still completes.
- No login/authentication (designed for internal networks); do not expose directly to the public internet.
- Reports are stored in memory only; a restart loses unexpired reports.

## Documentation

| Document | Description |
| --- | --- |
| [Requirements](docs/需求文档-四叶主机巡检工具.md) | Functional / non-functional requirements, acceptance criteria and limitations |
| [Design: Level-3 compliance check](docs/方案设计-等保三级2.0审核内容.md) | 40 checks, evidence collection and verdict rules |
| [Design: PDF generation](docs/方案设计-PDF生成方案.md) | Browser-print approach and alternatives compared |
| [Implementation](docs/功能实现文档-等保三级审核与浏览器打印.md) | Module layout, implementation details, tests and deployment |
| [Implementation: CLI & API](docs/功能实现文档-CLI与API.md) | CLI entry, REST API query endpoints, tests and compatibility notes |
| [Verification report](docs/校验报告-等保审核与浏览器打印.md) | Self-review, adversarial review and quantitative scoring |
| [Adversarial review](docs/审查报告-20261230.md) | Code & documentation findings and fix records |

## License

Released under the [MIT License](LICENSE). Issues and PRs are welcome.

---

Questions or suggestions? Please open an Issue or a PR.
