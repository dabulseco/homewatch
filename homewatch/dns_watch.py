"""
dns_watch.py - "Watch the conversations" (Chapter 12).

WHAT IT DOES
------------
Before a device can talk to anything on the internet, it almost always
asks a question first: "what is the address for this name?" That
question is called a DNS lookup. If a computer running Pi-hole answers
those questions for your home, it also keeps a diary of them: which
device asked for which name, and when. (The book uses a Raspberry Pi;
any always-on Linux computer that runs Pi-hole does the same job.)

This tool reads that diary and tells you, in plain English:

    - how talkative each device was, and how many lookups were blocked;
    - which sites each device asked about for the FIRST time;
    - which devices were busy in the middle of the night;
    - which devices check in with the same site like clockwork;
    - whether any device asked about a site on YOUR watch list.

HOW TO RUN IT (on the computer that runs Pi-hole, from the HomeWatch folder)
----------------------------------------------------------------------------
    python3 -m homewatch.dns_watch              # the last 24 hours
    python3 -m homewatch.dns_watch --hours 72   # the last three days
    python3 -m homewatch.dns_watch --database /path/to/a/copy.db

THE FIRST WEEK IS FOR LEARNING
------------------------------
You cannot spot something unusual until you know what usual looks
like. For the first seven days, dns_watch quietly learns which sites
each device talks to and flags nothing as "new". After that, a site a
device has never asked about before is reported once, then remembered.

TWO SMALL FILES YOU CAN EDIT (both optional, both in the data folder)
---------------------------------------------------------------------
    quiet_devices.txt  One device per line (its address or its label
                       from baseline.json). These are the gadgets that
                       SHOULD be boring: TVs, cameras, plugs, boxes.
                       dns_watch looks harder at them.
    watchlist.txt      One site per line (for example bad-example.com).
                       Any lookup of a listed site, or anything ending
                       in it, is flagged HIGH.

WHAT IT CANNOT SEE
------------------
Only devices that ask Pi-hole are in the diary. A device that has its
own DNS server built in, or that hides its lookups inside encrypted
web traffic, never asks Pi-hole. dns_watch lists the devices it did
NOT hear from, so you know where the blind spots are.

IT IS READ-ONLY. It reads one file on the computer it runs on and
sends nothing over the network at all.
"""

import argparse
import json
import sqlite3
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional

from homewatch import common


# ---------------------------------------------------------------------------
# Settings you can read and, if you wish, change
# ---------------------------------------------------------------------------

# Where Pi-hole keeps its diary of lookups (Pi-hole version 6).
PIHOLE_DATABASE = Path("/etc/pihole/pihole-FTL.db")

# Pi-hole gives every lookup a status number. These are the numbers that
# mean "one of your block lists stopped this lookup".
# (Source: docs.pi-hole.net/database/query-database)
BLOCKED_STATUSES = {1, 4, 5, 6, 7, 8, 9, 10, 11, 18}

# How long dns_watch learns before it starts reporting new sites.
LEARNING_DAYS = 7

# "The middle of the night": from 1 o'clock up to (not including) 5 o'clock.
NIGHT_HOURS = range(1, 5)

# A QUIET device that asks about this many different sites in one day is
# unusually busy. (A laptop does this easily. A camera should not.)
BUSY_SITE_COUNT = 100

# Clockwork check-ins: we only look at names a device checked in with at
# least this many times in the period...
CLOCKWORK_MINIMUM_LOOKUPS = 12
# ...and call it clockwork when the gaps between lookups barely vary.
# 0.15 means "the gaps differ from their average by about 15% or less".
CLOCKWORK_EVENNESS = 0.15

# Lookups of the same name this close together count as ONE check-in.
#
# WHY: when a device wants to reach a name, it nearly always asks twice at
# the same moment: once for the older kind of address (IPv4) and once for
# the newer kind (IPv6). So a device checking in every ten minutes leaves
# lookups at 0s, 0s, 600s, 600s, 1200s, 1200s ... The gaps between those
# are 0, 600, 0, 600: as uneven as gaps can be. Before this rule, that
# hid almost every real timer from the clockwork check below.
SAME_CHECK_IN_SECONDS = 5

KNOWN_SITES_FILE = "dns_known_sites.json"
QUIET_DEVICES_FILE = "quiet_devices.txt"
WATCHLIST_FILE = "watchlist.txt"


# ---------------------------------------------------------------------------
# Small records
# ---------------------------------------------------------------------------

@dataclass
class Lookup:
    """One question a device asked: 'what is the address for this name?'"""
    when: int        # The moment it was asked, in seconds (Unix time).
    device: str      # The address of the device that asked.
    name: str        # The name it asked about, e.g. "api.example.com".
    blocked: bool    # True if a block list stopped it.


@dataclass
class DeviceSummary:
    """What one device did during the period we looked at."""
    address: str
    label: str
    is_quiet_device: bool = False
    lookups: int = 0
    blocked: int = 0
    site_count: int = 0
    busiest_sites: List[str] = field(default_factory=list)
    new_sites: List[str] = field(default_factory=list)
    night_lookups: int = 0
    clockwork: List[str] = field(default_factory=list)
    watchlist_hits: List[str] = field(default_factory=list)


@dataclass
class Flag:
    """Something worth a human look."""
    level: str       # "HIGH", "MEDIUM" or "INFO"
    address: str
    label: str
    title: str
    detail: str


# ---------------------------------------------------------------------------
# Step 1: read the diary
# ---------------------------------------------------------------------------

def open_read_only(database_path: Path) -> sqlite3.Connection:
    """
    Open Pi-hole's diary so that we can read it but can never change it.

    "mode=ro" tells the database engine this is a read-only visit. If
    that is refused (it can be, while Pi-hole is busy writing), we try
    once more with "immutable=1", which reads the file as a snapshot.
    Either way, HomeWatch has no ability to write to the diary.
    """
    address = database_path.resolve().as_uri()
    last_problem = None
    for way in ("mode=ro", "immutable=1"):
        connection = None
        try:
            # Opening the file is inside the "try" as well as reading it: a
            # refusal can come at either step, and either one should lead
            # to the second way being tried.
            connection = sqlite3.connect(f"{address}?{way}", uri=True, timeout=10)
            connection.execute("SELECT 1 FROM queries LIMIT 1")
            return connection
        except sqlite3.Error as problem:
            if connection is not None:
                connection.close()   # Tidy up before trying the other way.
            last_problem = problem
    raise last_problem


def read_lookups(database_path: Path, since: int) -> List[Lookup]:
    """Read every lookup made at or after the moment `since`."""
    if not database_path.exists():
        raise SystemExit(
            f"\nCannot find Pi-hole's diary at {database_path}.\n"
            "dns_watch runs on the computer that runs Pi-hole (Chapter 12).\n"
            "If you copied the diary somewhere else, use --database to point to it."
        )
    try:
        connection = open_read_only(database_path)
    except sqlite3.Error as problem:
        raise SystemExit(
            f"\nCould not read {database_path} ({problem}).\n"
            "Your user probably isn't allowed to read Pi-hole's files yet. Run this once:\n"
            "    sudo usermod -aG pihole $USER\n"
            "then log out, log back in, and try again."
        )
    try:
        rows = connection.execute(
            "SELECT timestamp, client, domain, status FROM queries "
            "WHERE timestamp >= ? ORDER BY timestamp", (since,)
        ).fetchall()
    except sqlite3.Error as problem:
        # Pi-hole writes to its diary all day. Very occasionally a read
        # lands in the middle of a write and is refused.
        raise SystemExit(
            f"\nPi-hole's diary could not be read just now ({problem}).\n"
            "Pi-hole was probably writing to it at that moment. Wait a minute and run this again."
        )
    finally:
        connection.close()
    # The site names in the diary were chosen by whichever device asked,
    # so each one is cleaned of hidden control characters as it is read.
    return [Lookup(when=row[0], device=common.clean_text(row[1], 64),
                   name=common.clean_text((row[2] or "").lower().rstrip("."), 253),
                   blocked=row[3] in BLOCKED_STATUSES) for row in rows]


# ---------------------------------------------------------------------------
# Step 2: small helpers
# ---------------------------------------------------------------------------

# Short endings that are shared by many unrelated organizations, such as
# the "co" in "bbc.co.uk". When we see one, the site name needs three parts.
SHARED_ENDINGS = {"co", "com", "org", "net", "ac", "gov", "edu"}


def site_of(name: str) -> str:
    """
    Shorten a full name to the site that owns it.

        site_of("api.eu.example.com")  -> "example.com"
        site_of("news.bbc.co.uk")      -> "bbc.co.uk"
        site_of("printer.lan")         -> "printer.lan"

    This is a rule of thumb, not a perfect answer: it keeps the last two
    parts of the name, or the last three for endings like ".co.uk".
    """
    parts = [part for part in name.lower().rstrip(".").split(".") if part]
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts[-1]) == 2 and parts[-2] in SHARED_ENDINGS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def read_list_file(file_name: str) -> List[str]:
    """
    Read one of the optional text files from the data folder: one entry
    per line, blank lines and lines starting with # ignored.
    """
    path = common.DATA_FOLDER / file_name
    if not path.exists():
        return []
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            entries.append(line.lower())
    return entries


def is_on_watchlist(name: str, watchlist: List[str]) -> bool:
    """True if `name` is a listed site or ends with one (sub.bad.com matches bad.com)."""
    return any(name == site or name.endswith("." + site) for site in watchlist)


def load_baseline_by_address() -> Dict[str, dict]:
    """
    Read the inventory baseline (Chapter 10) and index it by IP address.
    Where two entries show the same address, the device seen there most
    recently is used (see common.newest_at_each_address).
    """
    baseline = common.read_json_file(common.DATA_FOLDER / "baseline.json", if_missing={})
    return common.newest_at_each_address(baseline)


def check_in_times(times: List[int]) -> List[int]:
    """
    Turn a list of lookup times into a list of check-in times, by counting
    lookups made within SAME_CHECK_IN_SECONDS of each other as one.

        check_in_times([0, 0, 600, 601, 1200])  ->  [0, 600, 1200]
    """
    check_ins: List[int] = []
    for moment in sorted(times):
        if not check_ins or moment - check_ins[-1] > SAME_CHECK_IN_SECONDS:
            check_ins.append(moment)
    return check_ins


def find_clockwork(times_by_name: Dict[str, List[int]]) -> List[str]:
    """
    Find names a device asks about at very regular intervals.

    HOW IT WORKS: for each name, we measure the gaps between one check-in
    and the next. (Lookups made in the same few seconds count as one
    check-in; see SAME_CHECK_IN_SECONDS for why.) If the gaps are all
    nearly the same length, the device is checking in on a timer. Many
    honest devices do this (to set their clock, or to ask their maker's
    service "any news?"), so clockwork is a clue, not an accusation. It
    matters when you don't recognize the name.
    """
    found = []
    for name, lookup_times in times_by_name.items():
        times = check_in_times(lookup_times)
        if len(times) < CLOCKWORK_MINIMUM_LOOKUPS:
            continue
        gaps = [later - earlier for earlier, later in zip(times, times[1:])]
        average_gap = statistics.mean(gaps)
        if average_gap < 60:
            continue  # Faster than once a minute is a burst, not a timer.
        if statistics.pstdev(gaps) / average_gap <= CLOCKWORK_EVENNESS:
            minutes = round(average_gap / 60)
            found.append(f"{name} (about every {minutes} minute{'s' if minutes != 1 else ''})")
    return sorted(found)


# ---------------------------------------------------------------------------
# Step 3: what each device has asked about before
# ---------------------------------------------------------------------------

def load_known_sites() -> dict:
    """Load dns_watch's memory of which sites each device has asked about."""
    fresh_start = {"started": datetime.now().isoformat(timespec="minutes"), "devices": {}}
    return common.read_json_file(common.DATA_FOLDER / KNOWN_SITES_FILE, if_missing=fresh_start)


def save_known_sites(known: dict) -> None:
    """Save dns_watch's memory."""
    path = common.ensure_data_folder() / KNOWN_SITES_FILE
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(known, handle, indent=1, sort_keys=True)


def still_learning(known: dict, now: datetime) -> bool:
    """True during the first LEARNING_DAYS after dns_watch first ran."""
    started = datetime.fromisoformat(known["started"])
    return now < started + timedelta(days=LEARNING_DAYS)


# ---------------------------------------------------------------------------
# Step 4: summarize each device and raise flags
# ---------------------------------------------------------------------------

def summarize(lookups: List[Lookup], baseline_by_address: Dict[str, dict], known: dict,
              quiet_devices: List[str], watchlist: List[str], learning: bool) -> List[DeviceSummary]:
    """
    Turn the raw list of lookups into one summary per device.
    Also updates `known` (dns_watch's memory) with any sites seen for the first time.
    """
    by_device: Dict[str, List[Lookup]] = defaultdict(list)
    for lookup in lookups:
        by_device[lookup.device].append(lookup)

    today = datetime.now().date().isoformat()
    summaries = []
    for address, device_lookups in sorted(by_device.items()):
        record = baseline_by_address.get(address, {})
        label = common.clean_text(record.get("label") or record.get("hostname") or "(not in your inventory)")
        # We remember sites per hardware address (MAC) when we know it,
        # because a device's IP address can change from week to week.
        identity = record.get("mac", address)

        summary = DeviceSummary(address=address, label=label)
        summary.is_quiet_device = (address in quiet_devices or label.lower() in quiet_devices
                                   or identity in quiet_devices)
        summary.lookups = len(device_lookups)
        summary.blocked = sum(1 for lookup in device_lookups if lookup.blocked)

        site_counts = Counter(site_of(lookup.name) for lookup in device_lookups)
        summary.site_count = len(site_counts)
        summary.busiest_sites = [site for site, _ in site_counts.most_common(5)]

        remembered = known["devices"].setdefault(identity, {})
        for site in sorted(site_counts):
            if site not in remembered:
                remembered[site] = today
                if not learning:
                    summary.new_sites.append(site)

        summary.night_lookups = sum(
            1 for lookup in device_lookups
            if datetime.fromtimestamp(lookup.when).hour in NIGHT_HOURS)

        times_by_name: Dict[str, List[int]] = defaultdict(list)
        for lookup in device_lookups:
            times_by_name[lookup.name].append(lookup.when)
        summary.clockwork = find_clockwork(times_by_name)

        summary.watchlist_hits = sorted({lookup.name for lookup in device_lookups
                                         if is_on_watchlist(lookup.name, watchlist)})
        summaries.append(summary)
    return summaries


def raise_flags(summaries: List[DeviceSummary]) -> List[Flag]:
    """Decide which findings deserve a human look, and how urgently."""
    flags = []
    for s in summaries:
        if s.watchlist_hits:
            flags.append(Flag("HIGH", s.address, s.label, "Asked about a site on your watch list",
                              "Sites: " + ", ".join(s.watchlist_hits[:10])))
        if s.is_quiet_device and s.new_sites:
            flags.append(Flag("MEDIUM", s.address, s.label,
                              f"A quiet device asked about {len(s.new_sites)} new site(s)",
                              "New: " + ", ".join(s.new_sites[:10])))
        if s.is_quiet_device and s.site_count >= BUSY_SITE_COUNT:
            flags.append(Flag("MEDIUM", s.address, s.label,
                              f"A quiet device asked about {s.site_count} different sites",
                              "A TV, camera or box normally talks to a handful of sites. Hundreds of unrelated "
                              "sites can mean other people's traffic is passing through it (Chapter 2)."))
        if s.is_quiet_device and s.night_lookups:
            flags.append(Flag("INFO", s.address, s.label,
                              f"{s.night_lookups} lookup(s) between 1 and 5 in the morning",
                              "Often just updates. Worth a look if the sites are unfamiliar."))
        if not s.is_quiet_device and len(s.new_sites) > 0:
            flags.append(Flag("INFO", s.address, s.label, f"{len(s.new_sites)} new site(s)",
                              "Normal for phones and computers people browse on."))
    order = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
    return sorted(flags, key=lambda flag: (order[flag.level], flag.address))


def find_silent_devices(summaries: List[DeviceSummary], baseline_by_address: Dict[str, dict]) -> List[str]:
    """List inventory devices that never asked Pi-hole anything: the blind spots."""
    heard_from = {s.address for s in summaries}
    silent = []
    for address, record in sorted(baseline_by_address.items()):
        if address and address not in heard_from:
            silent.append(common.clean_text(f"{address} {record.get('label') or record.get('hostname') or ''}"))
    return silent


# ---------------------------------------------------------------------------
# Step 5: the report
# ---------------------------------------------------------------------------

def write_report(summaries: List[DeviceSummary], flags: List[Flag], silent: List[str],
                 hours: int, learning: bool, stamp: str) -> Path:
    """
    Save a readable Markdown report, and a JSON copy for the other HomeWatch tools.

    Device names and site names were chosen by devices, so in the
    Markdown file each one goes through common.markdown_safe() (`md` below).
    """
    md = common.markdown_safe
    folder = common.ensure_data_folder()
    with open(folder / f"dns_watch_{stamp}.json", "w", encoding="utf-8") as handle:
        json.dump({"hours": hours, "learning": learning, "silent": silent,
                   "flags": [asdict(f) for f in flags],
                   "devices": [asdict(s) for s in summaries]}, handle, indent=2)

    lines = [f"# HomeWatch DNS watch, {stamp}", "",
             f"Period: the last {hours} hours. Devices heard from: {len(summaries)}. Flags: {len(flags)}.", ""]
    if learning:
        lines += [f"**Still learning.** For the first {LEARNING_DAYS} days nothing is reported as new.", ""]
    lines += ["## Flags", ""]
    if not flags:
        lines += ["Nothing flagged.", ""]
    for f in flags:
        lines += [f"- **[{f.level}] {md(f.address, 64)} {md(f.label)}: {md(f.title)}.** {md(f.detail, 900)}"]
    lines += ["", "## Each device", "",
              "| Device | Lookups | Blocked | Different sites | Night | Busiest sites |",
              "| --- | --- | --- | --- | --- | --- |"]
    for s in sorted(summaries, key=lambda item: -item.lookups):
        quiet = " (quiet)" if s.is_quiet_device else ""
        lines.append(f"| {md(s.address, 64)} {md(s.label)}{quiet} | {s.lookups} | {s.blocked} | {s.site_count} "
                     f"| {s.night_lookups} | {', '.join(md(site, 253) for site in s.busiest_sites)} |")
    lines += ["", "## Clockwork check-ins", "",
              "Names a device asks about on a timer. Normal for many devices; look up any you don't recognize.", ""]
    any_clockwork = False
    for s in summaries:
        for entry in s.clockwork:
            lines.append(f"- {md(s.address, 64)} {md(s.label)}: {md(entry, 300)}")
            any_clockwork = True
    if not any_clockwork:
        lines.append("None found.")
    lines += ["", "## Devices Pi-hole did not hear from", "",
              "These are in your inventory but asked Pi-hole nothing. They may be switched off, "
              "or they may be using a different DNS server (a blind spot).", ""]
    lines += [f"- {md(entry, 300)}" for entry in silent] or ["None: every inventory device asked Pi-hole."]
    path = folder / f"dns_watch_{stamp}.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def run(hours: int = 24, database_path: Optional[Path] = None) -> List[Flag]:
    """Do the whole job once and return the flags. (The `watch` tool calls this.)"""
    now = datetime.now()
    since = int((now - timedelta(hours=hours)).timestamp())
    lookups = read_lookups(database_path or PIHOLE_DATABASE, since)

    baseline_by_address = load_baseline_by_address()
    known = load_known_sites()
    learning = still_learning(known, now)
    summaries = summarize(lookups, baseline_by_address, known,
                          read_list_file(QUIET_DEVICES_FILE), read_list_file(WATCHLIST_FILE), learning)
    save_known_sites(known)

    flags = raise_flags(summaries)
    silent = find_silent_devices(summaries, baseline_by_address)
    path = write_report(summaries, flags, silent, hours, learning, now.strftime("%Y%m%d_%H%M"))

    print(f"\nRead {len(lookups):,} lookups from {len(summaries)} device(s) over the last {hours} hours.")
    if learning:
        print(f"Still learning what is normal (first {LEARNING_DAYS} days). Nothing is reported as new yet.")
    for f in flags:
        if f.level != "INFO":
            print(f"  [{f.level}] {f.address} {f.label}: {f.title}")
    print(f"Report saved to {path}")
    return flags


def main() -> None:
    """Read the command-line options and run the DNS watch."""
    parser = argparse.ArgumentParser(description="Read Pi-hole's diary and report what each device asked about.")
    parser.add_argument("--hours", type=int, default=24, help="How far back to look (default: 24).")
    parser.add_argument("--database", type=Path, help="Path to Pi-hole's diary, or a copy of it.")
    options = parser.parse_args()

    common.print_banner("DNS watch", "Watch the conversations. Read-only: nothing is changed or sent.")
    run(hours=options.hours, database_path=options.database)


if __name__ == "__main__":
    common.run_tool(main)
