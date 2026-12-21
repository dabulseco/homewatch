# Changelog

All notable changes to HomeWatch. Dates are in year-month-day form.

## 0.1.0 (2026-12-21) - first preview, for expert review

- `inventory`: lists every device on the home network, saves a baseline, flags new devices; includes the computer running HomeWatch.
- `identify`: gathers clues (names, broadcast names and model codes, signature ports, web page titles) and makes a best guess about each device, with a tip on how to confirm it.
- `port_audit`: checks each device for 12 risky open ports, led by Android debugging on port 5555, and explains each finding in plain English.
- `common`: shared safety rules (private addresses only, 1,024-address limit, permission question).
- 20 self-checks that never touch a real network, run automatically on Mac, Windows and Linux.
- Requires Python 3.10 or newer.
- `docs/WHAT_HOMEWATCH_SENDS.md`: every network action HomeWatch takes.
