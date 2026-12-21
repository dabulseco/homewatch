# HomeWatch

A small, read-only toolkit for checking **your own** home network. It is the companion code for the book *Your Home Is a Network Now*.

HomeWatch looks and reports. It never logs in to devices, never guesses passwords, and never changes settings.

## What is here so far

| Tool | Book chapter | What it does | Runs on |
| --- | --- | --- | --- |
| `inventory` | Chapter 10, *Know What You Own* | Lists every device on your network, saves a "known good" baseline, and flags new devices | Laptop (later also the Raspberry Pi) |
| `identify` | Chapter 10, *Know What You Own* | Gathers clues about what each device is (its broadcast name and model, signature ports, its web page title) and makes a best guess, with a tip on how to confirm it | Laptop |
| `port_audit` | Chapter 11, *Find the Open Doors* | Checks each device for 12 risky open ports, led by Android debugging on port 5555, and explains each finding in plain English | Laptop (later also the Raspberry Pi) |

Still to come: `router_check`, `report`, `dns_watch`, `defend`, scheduled checks with alerts, `dashboard` and the optional `explain` AI helper.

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

## How to run it

Open Terminal (Mac) or Command Prompt (Windows), go to the HomeWatch folder, and run:

```
python3 -m homewatch.inventory
```

The first run becomes your baseline. Open `data/baseline.json` in any text editor and type a friendly name into each `"label"` (for example `"Living room TV"`).

Not sure what a device is? Ask HomeWatch to gather clues:

```
python3 -m homewatch.identify
```

Then check for open doors:

```
python3 -m homewatch.port_audit
```

Useful options:

```
python3 -m homewatch.inventory --update-baseline        # accept today's devices as known good
python3 -m homewatch.inventory --network 192.168.0.0/24 # if HomeWatch guesses your network wrongly
python3 -m homewatch.port_audit --target 192.168.1.40   # check one device
```

On Windows, type `python` instead of `python3`.

## Where results go

Everything is saved in the `data` folder:

| File | What it holds |
| --- | --- |
| `baseline.json` | Your known-good devices and your labels |
| `inventory_YYYYMMDD_HHMM.csv` | Each inventory run (opens in Excel or Sheets) |
| `identify_YYYYMMDD_HHMM.md` | Each identify run: clues and best guesses |
| `port_audit_YYYYMMDD_HHMM.md` | Each audit, readable in any text editor |
| `port_audit_YYYYMMDD_HHMM.json` | The same audit, for later HomeWatch tools |

## Reading the port audit

| Answer | Meaning |
| --- | --- |
| **OPEN** | The device accepted a connection on that port. Something is listening. |
| **CLOSED** | The device refused. This *proves* the port is shut. |
| **NO ANSWER** | Nothing came back. The port may be shut, or a firewall is hiding it, or the device is off. This proves nothing. |

## Can I trust it?

You shouldn't have to take any security tool on trust. HomeWatch is built to be checked:

- **Small and commented.** About 1,400 lines, roughly half of them plain-English explanation.
- **No downloads.** It uses only Python's built-in libraries.
- **Every network action is documented.** [`docs/WHAT_HOMEWATCH_SENDS.md`](docs/WHAT_HOMEWATCH_SENDS.md) lists everything HomeWatch sends and where, with commands to confirm it yourself.
- **Checksums.** [`SHA256SUMS`](SHA256SUMS) lets you confirm your copy matches the published one (see [`SECURITY.md`](SECURITY.md)).
- **Tested automatically** on Mac, Windows and Linux on every change.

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
├── LICENSE              MIT licence
├── SECURITY.md          how to report a problem; how to verify your copy
├── CONTRIBUTING.md      house rules for changes
├── CHANGELOG.md         what changed in each version
├── SHA256SUMS           checksums of every file
├── docs/
│   └── WHAT_HOMEWATCH_SENDS.md   every network action, explained
├── homewatch/
│   ├── common.py        safety rules and shared helpers
│   ├── inventory.py     Chapter 10
│   ├── identify.py      Chapter 10
│   └── port_audit.py    Chapter 11
├── tests/
│   └── test_homewatch.py
└── data/                created on first run; your results (never committed)
```

## Licence

MIT. See [`LICENSE`](LICENSE).
