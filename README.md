# Zenith - Home SOC Lab SIEM

A lightweight, self-contained SIEM for a home security-operations lab, with
a Splunk-inspired search language, dashboards, and alerting. Single process,
SQLite storage, Flask web app, system tray icon - no external services
required.

## Running it as an application

Double-click **`Zenith.exe`** (or the **Zenith** shortcut on your Desktop).
No console window, no Python required - it:

- starts all collectors, the detection engine, and the web app in the
  background
- opens the app in your default browser automatically
- adds a **Zenith** icon to the system tray (bottom-right) with:
  - **Open Dashboard** - reopen http://127.0.0.1:5000 any time
  - **Exit** - shuts everything down cleanly

On first launch it writes `config.yaml`, `data/`, `logs/`, and `lookups/`
next to the exe - edit `config.yaml` there (collectors, syslog port, rule
thresholds) and relaunch to pick up changes.

- To read the **Security** Windows Event Log channel, run it as
  Administrator (right-click the shortcut → *Run as administrator*).
  System/Application don't need elevation.
- Sysmon collection only produces events once
  [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) is
  installed - the collector no-ops gracefully if it isn't.
- Point other lab devices' syslog forwarding at this machine's IP, UDP/TCP
  port 5514 (configurable in `config.yaml`).

## Features

- **Collectors**
  - Windows Event Log (Security, System, Application) - polled via the Evt* API
  - Sysmon (`Microsoft-Windows-Sysmon/Operational`)
  - Syslog listener (UDP + TCP, port 5514 by default) - RFC3164/5424, point
    your router/firewall/pfSense/Linux boxes at it
  - Generic file tailer - text or JSON-lines log files, resumable across restarts
- **Search** - a Splunk-SPL-inspired query language over all ingested events
  (see "Search language" below): filtering, `stats`, `timechart`, `sort`,
  `top`, `table`, `where`, `rename`, `dedup`, and CSV `lookup` enrichment,
  with automatic field extraction (`key=value` pairs and structured fields
  like `TargetUserName` or `CommandLine` are searchable directly)
- **Reports** - save any search by name and re-run it later
- **Alert Rules** - turn any search into a scheduled alert: it runs on an
  interval and fires a real alert when it matches enough results,
  generalizing the built-in detections below to anything expressible as a query
- **Dashboards** - custom panels (bar/line/pie/table) backed by saved
  searches, rendered with dependency-free inline-SVG charts; four panels are
  seeded by default (events over time, top sources, events by severity, top hosts)
- **Built-in detection rules** (`siem/rules/builtin.py`) - always-on,
  independent of the alert-rule system above:
  - Brute-force logon (Windows 4625 bursts / syslog "Failed password")
  - New admin / privileged group membership (4720/4728/4732/4756)
  - Suspicious process execution - encoded PowerShell, LOLBins, ransomware-ish
    commands (Sysmon EID 1 / 4688)
  - Port scan heuristic over syslog/firewall-style messages
  - Log source gone silent (dead collector / forwarder heartbeat)
- **System tray app** - runs windowless with a tray icon for control

## Search language

The Search page takes a pipeline: a filter stage, optionally piped into one
or more commands.

```
error OR failed                                          free-text search
source=syslog severity=warning                            field filters (AND by default)
host=192.168.1.* NOT severity=info                         wildcards, NOT
* | stats count by source                                  aggregate
* | timechart span=1h count by severity                    time-bucketed chart
* | top host limit=5                                       most frequent values
* | sort -count | head 10                                  sort + limit
source=syslog | table ts,host,message                      pick columns
* | dedup host                                              first-per-value
host=1.2.3.4 | lookup known_hosts.csv host AS ip OUTPUT hostname   CSV enrichment
```

Supported aggregate functions in `stats`/`timechart`: `count`, `count(field)`,
`sum(field)`, `avg(field)`, `min(field)`, `max(field)`, `dc(field)`
(distinct count). Fields are auto-extracted from `key=value` pairs in raw
log lines plus structured collector data (Windows EventData, Sysmon fields,
syslog tag/facility) - so `TargetUserName=admin` or `CommandLine=*encodedcommand*`
work without any setup.

CSV lookup tables live in `lookups/` (next to the exe) - drop in a `.csv`
and reference it by filename. An example, `known_hosts.csv`, ships by default.

## Running from source (for development)

```powershell
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python main.py
```

Then open http://127.0.0.1:5000 (also opens automatically).

## Generating test traffic

```powershell
.venv\Scripts\python scripts\generate_test_data.py all
```

Appends sample lines to the file-tail sources and fires simulated
brute-force-login and port-scan syslog bursts at `127.0.0.1:5514`, so you can
watch collectors and detections light up within a few seconds.

## Rebuilding Zenith.exe

```powershell
.venv\Scripts\pip install pyinstaller
.venv\Scripts\python scripts\make_icon.py   # regenerate assets\zenith.ico if changed
.venv\Scripts\python -m PyInstaller --noconfirm --clean --onefile --windowed `
  --name Zenith --icon assets\zenith.ico `
  --add-data "siem\web\templates;siem\web\templates" `
  --add-data "siem\web\static;siem\web\static" `
  --add-data "config.yaml;." `
  --add-data "lookups;lookups" `
  --hidden-import win32timezone `
  main.py
```

The result lands in `dist\Zenith.exe`; copy it wherever you want to run it from.

## Project layout

```
main.py                     entrypoint - collectors, rule engine, web UI, tray icon
Zenith.exe                  built standalone application (see "Rebuilding" above)
config.yaml                  all configuration
assets/zenith.ico             app/tray icon
lookups/                      CSV lookup tables for the `lookup` search command
siem/db.py                   SQLite storage (events, alerts, saved searches, alert defs, panels)
siem/normalize.py             common event schema
siem/collectors/              one module per log source
siem/search/spl.py             the search language: parsing, fields, commands
siem/search/lookups.py         CSV lookup table loading
siem/rules/builtin.py          always-on detection rules
siem/rules/scheduled.py        runs user-defined alert rules on their interval
siem/rules/engine.py           drives builtin.py against newly ingested events
siem/web/                     Flask app (templates/static)
siem/tray.py                  system tray icon (Open Dashboard / Exit)
scripts/generate_test_data.py synthetic test traffic generator
scripts/make_icon.py          regenerates assets/zenith.ico
```

## Extending

- **New collector**: add a module with a `run(db, cfg)` function that calls
  `db.insert_event(**normalize.make_event(...))`, wire it into `main.py`'s
  `polling_loop`, and add its config block to `config.yaml`.
- **New built-in detection rule**: add a `check(db, cfg, new_events)`
  function to `siem/rules/builtin.py` and register it in the `RULES` dict.
- **New search command**: add a `cmd_<name>(arg_text, result)` function to
  `siem/search/spl.py` and register it in the `COMMANDS` dict.
