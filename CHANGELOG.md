# Changelog

All notable changes to HomeWatch. Dates are in year-month-day form.

## 0.2.0 (2026-12-21) - Part III tools, for expert review

- `dns_watch`: reads Pi-hole's query database (read-only) and reports, per device, lookups, blocked lookups, new sites, night-time activity, clockwork check-ins and watch-list hits; learns for seven days before reporting anything as new; lists devices the Pi never heard from.
- `watch`: runs inventory, port audit and DNS watch without questions (after a one-time `--setup`), alerts only on changes, and can push a short alert to a phone if the owner turns that on.
- `defend`: builds a to-do list from the latest findings and walks through it; re-checks a door the owner says is closed; can block a site on the owner's own Pi-hole after a typed YES.
- `dashboard`: writes every result to one self-contained web page; `--serve` shows it to other devices in the home until Ctrl+C.
- `explain` (optional): asks an AI model running on the same computer (Ollama) to explain a report; refuses any helper that is not on this computer; warns if the explanation mentions an address that is not in the report.
- `examples/`: sample `quiet_devices.txt`, `watchlist.txt` and `alert_settings.json`.
- 30 more self-checks (50 in all). None touches a real network.
- `docs/WHAT_HOMEWATCH_SENDS.md` updated for every new network action.

## 0.1.0 (2026-12-21) - first preview, for expert review

- `inventory`: lists every device on the home network, saves a baseline, flags new devices; includes the computer running HomeWatch.
- `identify`: gathers clues (names, broadcast names and model codes, signature ports, web page titles) and makes a best guess about each device, with a tip on how to confirm it.
- `port_audit`: checks each device for 12 risky open ports, led by Android debugging on port 5555, and explains each finding in plain English.
- `common`: shared safety rules (private addresses only, 1,024-address limit, permission question).
- 20 self-checks that never touch a real network, run automatically on Mac, Windows and Linux.
- Requires Python 3.10 or newer.
- `docs/WHAT_HOMEWATCH_SENDS.md`: every network action HomeWatch takes.
