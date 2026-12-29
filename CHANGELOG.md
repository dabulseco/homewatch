# Changelog

All notable changes to HomeWatch. Dates are in year-month-day form.

## 0.3.6 (2026-12-28) - a second code review, and the first night of scheduled checks

Two sources: a second review of the code, and the first full run of `watch` on a Linux laptop. Each finding was reproduced before it was fixed.

**Found by running it**

- **The baseline's addresses now follow the devices.** The baseline kept the IP address each device had on the day it was saved. A router can lend a device a different address later, so the port audit was knocking on out-of-date addresses: nothing answered where a laptop used to be, and a door could be credited to the wrong device. Every inventory run (by hand, or inside `watch`) now brings the addresses of known devices up to date. It never adds a new device; that still takes `--update-baseline`.
- **Where two baseline entries show the same address, the device seen most recently is used.** Before, the port audit knocked on that address twice, and the DNS watch and `identify` could name the wrong device.
- **The computer HomeWatch runs on is never reported as a new device.** With a baseline copied from another computer, the monitoring computer raised an alert about itself, and would have every night. It is now added to the baseline quietly.

**Timers, lookups and the diary**

- **`dns_watch`: paired lookups no longer hide a timer.** A device nearly always looks a name up twice at the same moment (once for each kind of address). That made the gaps between lookups read 0, 600, 0, 600 seconds, which is as uneven as gaps can be, so almost no real timer was reported under "Clockwork check-ins". Lookups of a name within five seconds of each other now count as one check-in.
- `dns_watch` now tries its second way of opening Pi-hole's diary if the first is refused at the moment of opening, and says so plainly if a read lands in the middle of one of Pi-hole's writes.

**Hardening**

- **`dashboard --serve` answers at most eight visitors at a time.** Without a limit, a hostile device could open thousands of connections and make a small computer run out of memory. The browser's own request for a tab picture is now answered quietly, so an ordinary visit is no longer followed by a line saying it "was refused".
- **`explain`: a marker hidden inside a marker is removed too.** A device name built from the report's end-marker wrapped around itself could leave a working marker behind after one pass of removal. Removal now repeats until none is left.
- **The example alert address is refused.** If `alert_settings.json` still holds the address printed in the book, nothing is sent and you are told why: every reader knows that address.
- **Saved reports: names are disarmed.** In the Markdown reports, text that a device chose (its name, a page title, a site name) can no longer act as a link, a picture, a web-page tag or a table column when the report is opened in a program that displays Markdown.
- `identify` follows up at most five of the names a device gives itself, so a device answering with fifty cannot hold up the scan.
- Web addresses only: the one function that fetches addresses refuses anything that does not start with http or https. `tools/checksums.py` now reports an unlisted program file in `tools/` and `tests/` as well as in `homewatch/`.

**Smaller fixes**

- `defend`: marking a device's door "done" is no longer undone by a later router check, which looks only at the router. Blocking a site now lets Pi-hole's own command speak to you directly, so if it asks for a password you see the question; if Pi-hole refuses, HomeWatch prints the command to run yourself.
- `inventory` waits a second after knocking before it reads the table of neighbors, so phones and other dozing Wi-Fi devices are not missed and then reported as new.
- `router_check`: reads the "Global" line of DNS servers on Linux; counts only a proper "200 OK" answer as "UPnP is on"; and no longer calls a VPN's or provider's shared address (100.64 to 100.127) an unrecognized server on the internet.
- `identify`: a page title written as `AT&amp;T` is now shown as `AT&T`.
- `watch`: checks devices several at a time, as the port audit does; keeps last night's router record if the router cannot be found tonight; and `--schedule` prints Task Scheduler steps on Windows instead of a line Windows cannot use.
- The dashboard lists devices in address order (192.168.1.2 before 192.168.1.10).

**Plain messages**

- **A typing slip in a file you edited by hand gets an explanation.** A curly quote or missing comma in `baseline.json` or `alert_settings.json` used to stop every tool with a page of Python error text. You are now told which file, which line, and the usual causes.
- **Not connected to a network:** one sentence instead of a page of error text.
- `python3 -m homewatch` on its own now lists the tools.
- Running the self-checks prints only their result; the tools' own output is no longer mixed in.

Files saved by earlier versions keep working. 52 new self-checks, 200 in all. None touches a real network.

## 0.3.5 (2026-12-28) - found by testing on Linux and Windows

Everything here came from running 0.3.4 on real machines: a Linux laptop set up as the monitoring computer, and a Windows 11 laptop.

- **Windows: the inventory recorded the wrong hardware address for the computer it runs on.** A Windows computer that has virtual network adapters (from virtual machines or Linux tools) was listed under one of those, an address beginning `00:15:5d`, which no other device on the network ever sees. HomeWatch now asks the system for its list of adapters and uses the one that holds this computer's address on the home network. The same method is used on Mac and Linux.
- **This computer keeps its label when its hardware address changes.** If your baseline holds this computer under an earlier address (the Windows mistake above, or a private Wi-Fi address that has since been replaced), the inventory no longer reports the computer you are sitting at as NEW. Your label moves to the new entry and the out-of-date entry is removed the next time the baseline is saved.
- **Port audit: a note on doors found on this computer itself.** A computer checking itself is not stopped by its own firewall, so a door can answer here and still be shut to every other device. Findings on the computer HomeWatch ran on now carry a note saying so, on screen, in the report, in the to-do list and on the dashboard. The true test is an audit run from another computer.
- **Port 8080 is no longer called a web page for certain.** HomeWatch only knocks on the door and names it from its number. The report now says "Something answers on this port. It is often a second web page" and tells you to open it in a browser to see; if nothing appears, it is a service meant for the device's own use.
- **`watch`: the first run says "is open", not "is now open".** On its first run there is nothing to compare with, so nothing has changed. Risky doors found then are listed once, as your starting point, and you are alerted again only if something changes. Later runs still say "is now open" for a door that was shut last time.
- **Wording: "the Raspberry Pi" is now "the computer that runs Pi-hole" or "the monitoring computer".** Any always-on Linux computer does the job. The DNS watch report's section "Devices the Pi did not hear from" is now "Devices Pi-hole did not hear from".
- **README: installing the optional maker list on Linux.** Recent Ubuntu, Debian and Raspberry Pi OS refuse the plain `pip install` command. The README now gives three lines that use a private environment instead.
- Reports saved by earlier versions keep working. 16 new self-checks, 148 in all. None touches a real network.

## 0.3.4 (2026-12-24) - identify uses what you already know

- `identify --target <address>` used to look at the address alone. It ignored your baseline, so a device you had already named still came back as "(no name)" and "not sure yet". It now looks the device up in your baseline whichever way you ask, and shows the name you typed on a line that starts "You named it:".
- Your label follows the device, not the address. HomeWatch first checks which hardware address is at each IP address right now (it reads this computer's own table of neighbors, which sends nothing new). If your router has handed that address to a different device, identify says so and does not lend it the old label.
- A device that tells identify nothing now gets an explanation. Either it is switched on but answered none of the questions, which is normal for a Windows computer with its firewall on, or nothing answered at that address at all, so it may be off, asleep or away.
- If the optional `mac-vendor-lookup` package is installed, the maker of the device's network part is shown as one more clue. It is a hint, never proof.
- Asked about the computer it is running on, identify says "this computer" instead of guessing.
- 12 new self-checks, 132 in all. None touches a real network.

## 0.3.3 (2026-12-23) - American spelling throughout

- Every message HomeWatch prints, every comment and every document now uses American spelling, to match the book. For example, the inventory now says "private (randomized) address" and asks "do I recognize it?".
- Nothing HomeWatch does has changed, and the files in your `data` folder from earlier versions keep working. Reports saved by an earlier version keep the wording they were written with.
- For anyone reading or changing the code: three helpers were renamed to match (`normalize_mac` and `is_randomized_mac` in `inventory.py`, `summarize` in `dns_watch.py`).
- The same 120 self-checks, all passing. None touches a real network.

## 0.3.2 (2026-12-23) - the inventory recognizes the computer it runs on

- `inventory`: the computer running HomeWatch is now always labeled "this computer". Before, that only happened when the computer was missing from its own table of neighbors. A Mac lists itself there, with no name, so the author's own laptop appeared in his inventory as an unnamed device with risky open doors (the story is in Chapter 10 of the book).
- 3 more self-checks (120 in all). None touches a real network.

## 0.3.1 (2026-12-23) - security hardening after a code review

A code review of version 0.3.0 recommended the changes below. From this version on, HomeWatch treats every answer from a device as possibly hostile (see "What HomeWatch assumes" in `SECURITY.md`).

Security:

- **Redirects are refused.** Every web request now goes through one function, `common.open_web_address`, which follows no redirect and (for anything inside the home) uses no proxy. Before, a device could answer the web-title request with a redirect and make the computer contact any address, including one on the internet. A device's page may still point to another page on the same device (a login page); a redirect anywhere else is shown as a clue and not followed. Applies to `identify`, `router_check` and `explain`.
- **Phone alerts:** a redirected alert is no longer reported as sent. Nothing is sent to the second address, and HomeWatch says the alert failed.
- **Malformed name-service answers are skipped.** A cut-off or nonsense reply to the "what is your name?" question could stop `identify` with an error. Replies are now checked at every step, only the device that was asked is listened to, and names no real device could have are refused.
- **A slow answer cannot hold up a scan.** Reading a device's web page now has an overall time limit of 10 seconds. Before, a device answering one byte at a time could keep `identify` waiting indefinitely.
- **Hidden control characters are removed** from every name, page title, site name and AI-helper answer before it is shown or saved (`common.clean_text`). Before, a device could put terminal control codes into its page title.
- **Dashboard `--serve`:** answers only when the browser asked for the computer by its own address or name (this defeats "DNS rebinding"); tells the browser to run no scripts and load nothing else; handles visitors separately, with a time limit.
- **Spreadsheet file:** a device name beginning with `=`, `+`, `-` or `@` is saved as plain text, so a spreadsheet program cannot run it as a formula.
- **The `data` folder is private** to your account on Mac, Linux and the Raspberry Pi.
- **AI helper:** the report is marked off as information, not instructions, and the helper's answer is cleaned. The on-screen caution now says that device names can be written to mislead it.

Fixes:

- An IPv6 network now gets a plain message, not a Python error.
- An item marked "done" in the same minute as its report no longer comes straight back. (The two times are compared with a few seconds' margin, because the clock that stamps files and the clock that times your decision do not tick in step, least of all on Windows.)
- With `router_check --no-questions`, UPnP found switched on now reaches the to-do list.
- The router is found on Linux systems that have only the older `route -n` command.
- The `watch --schedule` line now works when HomeWatch lives in a folder whose name contains a space.
- Pi-hole's database is closed properly when it cannot be read; name lookups share a few helper threads.

Housekeeping:

- `tools/checksums.py` checks a copy against `SHA256SUMS` on Mac, Windows and Linux; the automatic tests now run it, so the list cannot go stale. `.gitattributes` keeps line endings the same everywhere, so the checksums also match after a `git clone` on Windows.
- The test workflow names its building blocks by exact commit, and Dependabot proposes updates to them.
- 49 more self-checks (117 in all), in which pretend devices misbehave. None touches a real network.
- These changes have been tested with pretend devices only, not yet on a real home network.

## 0.3.0 (2026-12-22) - router check

- `router_check`: finds the router; checks it for the 12 risky ports; asks its UPnP service one question (a single SSDP M-SEARCH for an Internet Gateway Device, sent only to the router); lists the DNS servers this computer uses and explains each; then asks the owner about the ten router settings from Chapter 5. Never logs in, never asks for a password, changes nothing.
- `defend` now reads the router check's to-do items, and shows a door reported by both the port audit and the router check once.
- `watch` has a fourth check: a HIGH alert if this computer's DNS servers change, a MEDIUM alert if the router's UPnP service starts answering again.
- 18 more self-checks (68 in all). None touches a real network.
- Not yet run against a real router.

## 0.2.0 (2026-12-21) - Part III tools

- `dns_watch`: reads Pi-hole's query database (read-only) and reports, per device, lookups, blocked lookups, new sites, night-time activity, clockwork check-ins and watch-list hits; learns for seven days before reporting anything as new; lists devices the Pi never heard from.
- `watch`: runs inventory, port audit and DNS watch without questions (after a one-time `--setup`), alerts only on changes, and can push a short alert to a phone if the owner turns that on.
- `defend`: builds a to-do list from the latest findings and walks through it; re-checks a door the owner says is closed; can block a site on the owner's own Pi-hole after a typed YES.
- `dashboard`: writes every result to one self-contained web page; `--serve` shows it to other devices in the home until Ctrl+C.
- `explain` (optional): asks an AI model running on the same computer (Ollama) to explain a report; refuses any helper that is not on this computer; warns if the explanation mentions an address that is not in the report.
- `examples/`: sample `quiet_devices.txt`, `watchlist.txt` and `alert_settings.json`.
- 30 more self-checks (50 in all). None touches a real network.
- `docs/WHAT_HOMEWATCH_SENDS.md` updated for every new network action.

## 0.1.0 (2026-12-21) - first preview

- `inventory`: lists every device on the home network, saves a baseline, flags new devices; includes the computer running HomeWatch.
- `identify`: gathers clues (names, broadcast names and model codes, signature ports, web page titles) and makes a best guess about each device, with a tip on how to confirm it.
- `port_audit`: checks each device for 12 risky open ports, led by Android debugging on port 5555, and explains each finding in plain English.
- `common`: shared safety rules (private addresses only, 1,024-address limit, permission question).
- 20 self-checks that never touch a real network, run automatically on Mac, Windows and Linux.
- Requires Python 3.10 or newer.
- `docs/WHAT_HOMEWATCH_SENDS.md`: every network action HomeWatch takes.
