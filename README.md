# HomeWatch

A small toolkit for checking **your own** home network. It is the companion code for the book *Your Home Is a Network Now*.

HomeWatch looks and reports. It never logs in to devices, never guesses passwords, and never changes a setting on any device. (One tool, `defend`, can add a site to your own Pi-hole's block list, and only after you type YES.)

## What is here

| Tool | Book chapter | What it does | Runs on |
| --- | --- | --- | --- |
| `inventory` | Chapter 10, *Know What You Own* | Lists every device on your network, saves a "known good" baseline, and flags new devices | Laptop or monitoring computer |
| `identify` | Chapter 10, *Know What You Own* | Gathers clues about what each device is (its broadcast name and model, signature ports, its web page title) and makes a best guess, with a tip on how to confirm it | Laptop or monitoring computer |
| `port_audit` | Chapter 11, *Find the Open Doors* | Checks each device for 12 risky open ports, led by Android debugging on port 5555, and explains each finding in plain English | Laptop or monitoring computer |
| `router_check` | Chapters 5 and 11 | Checks your router: its open doors, whether UPnP answers, which DNS servers this computer uses; then asks you about the ten router settings from Chapter 5. Never logs in | Laptop or monitoring computer |
| `dns_watch` | Chapter 12, *Watch the Conversations* | Reads your Pi-hole's diary of lookups and reports what each device asked about: new sites, night-time activity, clockwork check-ins, watch-list hits | A computer running Pi-hole |
| `watch` | Chapter 13, *Defend and Keep Defending* | Runs the checks on a schedule and alerts you only to what changed | Monitoring computer (or laptop) |
| `defend` | Chapter 13 | Turns the latest findings into a to-do list and walks you through it; every action needs a yes | Laptop or monitoring computer |
| `dashboard` | Chapter 13 | Writes everything to one web page | Laptop or monitoring computer |
| `explain` | Chapter 13 (optional) | Asks an AI model on your own computer (Ollama) to explain a report | Laptop |


## Before you start: the one rule

**Only scan networks you own, or have written permission to test.** Scanning other people's networks can be illegal. HomeWatch enforces this as far as software can:

- it refuses public internet addresses and only checks private home addresses (10.x.x.x, 172.16–31.x.x, 192.168.x.x);
- it refuses networks larger than 1,024 addresses;
- it asks you to type YES to confirm you have permission before every run.

## What you need

- **Python 3.10 or newer.** Check by opening Terminal (Mac) or Command Prompt (Windows) and typing `python3 --version` (on Windows, `python --version`).
- **Nothing else.** HomeWatch uses only Python's built-in libraries.
- **Optional:** to see device makers' names, install one extra package:

  ```
  python3 -m pip install mac-vendor-lookup
  ```

  **On Linux** (recent Ubuntu, Debian and Raspberry Pi OS) that command is refused with a message that begins `error: externally-managed-environment`. The system is protecting its own copy of Python. Give HomeWatch a private one instead. From the HomeWatch folder:

  ```
  python3 -m venv .venv
  .venv/bin/pip install mac-vendor-lookup
  .venv/bin/python -m homewatch.inventory
  ```

  The first line makes a private set of Python tools in a folder named `.venv`, inside the HomeWatch folder. The second installs the package there and nowhere else. From then on, type `.venv/bin/python` wherever these pages say `python3`. If the first line says that `venv` is missing, run `sudo apt install python3-venv` and try again.

## How to run it

Open Terminal (Mac) or Command Prompt (Windows), go to the HomeWatch folder, and run:

```
python3 -m homewatch.inventory
```

The first run becomes your baseline. Open `data/baseline.json` in any text editor and type a friendly name into each `"label"` (for example `"Living room TV"`). Use a plain-text editor and keep the straight quote marks: if a quote or comma goes astray, HomeWatch tells you which line to look at.

After that, every inventory run keeps the baseline's addresses up to date for the devices it already knows, because a router can lend a device a different address from one week to the next. It never adds a new device by itself. Accepting one is your decision, made with `--update-baseline`.

Not sure what a device is? Ask HomeWatch to gather clues:

```
python3 -m homewatch.identify
```

Then check for open doors:

```
python3 -m homewatch.port_audit
```

And give the router a check of its own. HomeWatch looks at what it can see, then asks you ten questions about the router's settings page (have it open):

```
python3 -m homewatch.router_check
```

Useful options:

```
python3 -m homewatch.inventory --update-baseline        # accept today's devices as known good
python3 -m homewatch.inventory --network 192.168.0.0/24 # if HomeWatch guesses your network wrongly
python3 -m homewatch.port_audit --target 192.168.1.40   # check one device
```

On Windows, type `python` instead of `python3`. Typing `python3 -m homewatch` on its own lists every tool.

## On the monitoring computer (Chapters 12 and 13)

The book uses a Raspberry Pi. Any always-on Linux computer that runs Pi-hole does the same job. Once one is running on your network (Chapter 12 walks through it):

```
python3 -m homewatch.dns_watch            # what did each device ask about in the last 24 hours?
python3 -m homewatch.watch --setup        # once: confirm permission for scheduled checks
python3 -m homewatch.watch                # run every check now; alert on what changed
python3 -m homewatch.watch --schedule     # show how to run it automatically every day
python3 -m homewatch.watch --test-alert   # send yourself a test alert
python3 -m homewatch.defend               # work through the to-do list
python3 -m homewatch.dashboard --serve    # read everything in a browser (Ctrl+C to stop)
```

Three optional files in your `data` folder tune this. Samples are in [`examples/`](examples/):

| File | What it is for |
| --- | --- |
| `quiet_devices.txt` | The gadgets that should be boring (TVs, cameras, boxes). `dns_watch` looks harder at them. |
| `watchlist.txt` | Site names to flag HIGH if any device asks about them. |
| `alert_settings.json` | Turns on short alerts to your phone. Off unless this file exists. |

The optional AI helper runs on a laptop with [Ollama](https://ollama.com) installed, never on a remote service:

```
python3 -m homewatch.explain
```

## Limits worth knowing

- **IPv4 only.** HomeWatch works with the ordinary four-number addresses (192.168.1.25). A device that puts its questions to Pi-hole over the newer IPv6 appears in the DNS watch under its IPv6 address as "(not in your inventory)", and its inventory entry may also be listed under "Devices Pi-hole did not hear from". That is one device shown twice, not two devices.
- **VPNs.** If this computer uses a VPN service such as Tailscale, the router check lists the VPN's DNS server (an address beginning 100.64 to 100.127) and says what it is. HomeWatch cannot see which servers the VPN uses beyond that.
- **Scheduled checks on Windows.** `watch --schedule` prints a line for the scheduler on Mac and Linux. On Windows it prints the steps for Task Scheduler instead. The scheduled checks are meant for an always-on computer; a laptop that sleeps at night will miss them.
- **A computer checking itself.** A door found open on the computer HomeWatch runs on may be shut to everything else, because the knock never passes through that computer's own firewall. The report says so on each such finding.

## Where results go

Everything is saved in the `data` folder:

| File | What it holds |
| --- | --- |
| `baseline.json` | Your known-good devices and your labels |
| `inventory_YYYYMMDD_HHMM.csv` | Each inventory run (opens in Excel or Sheets) |
| `identify_YYYYMMDD_HHMM.md` | Each identify run: clues and best guesses |
| `port_audit_YYYYMMDD_HHMM.md` | Each audit, readable in any text editor |
| `port_audit_YYYYMMDD_HHMM.json` | The same audit, for the other HomeWatch tools |
| `router_check_YYYYMMDD_HHMM.md` and `.json` | Each router check, with your answers to the ten questions |
| `dns_watch_YYYYMMDD_HHMM.md` and `.json` | Each DNS watch report |
| `dns_known_sites.json` | Which sites each device has asked about before |
| `alerts.jsonl` | Every alert from scheduled checks, one per line |
| `actions.json` | What you decided about each to-do item |
| `dashboard.html` | The dashboard page |
| `watch_settings.json`, `watch_state.json`, `watch.log` | Settings, last results and log for scheduled checks |

## Reading the port audit

| Answer | Meaning |
| --- | --- |
| **OPEN** | The device accepted a connection on that port. Something is listening. |
| **CLOSED** | The device refused. This *proves* the port is shut. |
| **NO ANSWER** | Nothing came back. The port may be shut, or a firewall is hiding it, or the device is off. This proves nothing. |

## Can I trust it?

You shouldn't have to take any security tool on trust. HomeWatch is built to be checked:

- **Small and commented.** About 4,900 lines, more than a third of them plain-English explanation.
- **No downloads.** It uses only Python's built-in libraries.
- **Nothing leaves your home by default.** The only tool that can send anything outside is `watch`, and only if you turn on phone alerts yourself.
- **It does not trust what devices tell it.** A device can answer HomeWatch's questions with anything. HomeWatch refuses to be redirected to another address, ignores malformed answers, strips hidden control characters from every name before showing or saving it, and disarms any name written to act as a link or picture in a saved report. [`SECURITY.md`](SECURITY.md) lists these assumptions.
- **Every network action is documented.** [`docs/WHAT_HOMEWATCH_SENDS.md`](docs/WHAT_HOMEWATCH_SENDS.md) lists everything HomeWatch sends and where, with commands to confirm it yourself.
- **Checksums.** `python3 tools/checksums.py` confirms your copy matches the published list in [`SHA256SUMS`](SHA256SUMS), and each release's checksum is also printed in the book (see [`SECURITY.md`](SECURITY.md)).
- **Tested automatically** on Mac, Windows and Linux on every change, including tests in which a pretend device misbehaves.

Only this repository and the book's website are official sources of HomeWatch.

## Checking that HomeWatch works

These tests never touch your network:

```
python3 -m unittest discover tests -v
```

## Folder layout

```
homewatch/
├── README.md            this file
├── LICENSE              MIT license
├── SECURITY.md          how to report a problem; how to verify your copy
├── CONTRIBUTING.md      house rules for changes
├── CHANGELOG.md         what changed in each version
├── SHA256SUMS           checksums of every file
├── docs/
│   └── WHAT_HOMEWATCH_SENDS.md   every network action, explained
├── homewatch/
│   ├── __main__.py      lists the tools if you type "python3 -m homewatch"
│   ├── common.py        safety rules and shared helpers
│   ├── inventory.py     Chapter 10
│   ├── identify.py      Chapter 10
│   ├── port_audit.py    Chapter 11
│   ├── router_check.py  Chapters 5 and 11
│   ├── dns_watch.py     Chapter 12
│   ├── watch.py         Chapter 13: scheduled checks and alerts
│   ├── defend.py        Chapter 13: the to-do list
│   ├── dashboard.py     Chapter 13: everything on one page
│   └── explain.py       Chapter 13: optional local AI helper
├── examples/            sample quiet_devices.txt, watchlist.txt, alert_settings.json
├── tools/
│   └── checksums.py     check your copy against SHA256SUMS
├── tests/
│   ├── test_homewatch.py
│   ├── test_part3.py
│   ├── test_router_check.py
│   ├── test_hardening.py      pretend devices that misbehave
│   └── test_second_review.py  the fixes in version 0.3.6
└── data/                created on first run; your results (never committed)
```

## Questions, corrections and contact

Send comments, corrections and questions about HomeWatch or the book, or a message for the author, to the book's support desk:

**<https://support.buildhi.org/hesk/>**

One exception: if you have found a **security problem** in HomeWatch, please do not describe it at the support desk. Report it privately as [`SECURITY.md`](SECURITY.md) explains.

## License

MIT. See [`LICENSE`](LICENSE).
