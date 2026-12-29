"""
defend.py - "Turn findings into fixes" (Chapter 13).

WHAT IT DOES
------------
The other HomeWatch tools find things. This one helps you DEAL with
them, one at a time, in order of importance:

    1. It gathers the latest findings: risky open doors (port audit),
       router settings (router check), new devices (inventory) and
       flags from the DNS watch.
    2. It turns them into a to-do list, most serious first.
    3. It walks you through each item: what it means, what to do, and
       how to prove the fix worked.
    4. It remembers what you decided, so next time it only shows what
       is still open.

HOW TO RUN IT (from the HomeWatch folder)
-----------------------------------------
    python3 -m homewatch.defend                     # walk through the to-do list
    python3 -m homewatch.defend --list              # just print the list, ask nothing
    python3 -m homewatch.defend --block example.com # block one site on your Pi-hole

EVERY ACTION NEEDS A YES
------------------------
defend.py never fixes anything behind your back. Almost all fixes are
things YOU do (in a device's settings, or in your router's app), and
defend only records your answer. It can do exactly two things itself,
and each one asks first:

    - RE-CHECK a door you say you closed (the same harmless knock the
      port audit uses), so "done" means "proven", not "I think so".
    - BLOCK A SITE on your own Pi-hole, by running Pi-hole's own
      command `pihole deny <site>`. You must type YES. You can undo it
      with `pihole deny remove <site>`.

It never touches any other device.
"""

import argparse
import csv
import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional

from homewatch import common, port_audit


ACTIONS_FILE = "actions.json"   # What you decided about each to-do item.


@dataclass
class TodoItem:
    """One thing on the to-do list."""
    key: str                # A fixed name for this item, so we can remember your answer.
    level: str              # "HIGH", "MEDIUM" or "INFO"
    title: str
    why: str                # What it means, in plain English.
    steps: List[str]        # What to do about it.
    address: str = ""       # The device concerned, if any.
    port: int = 0           # The door concerned, if any (lets us re-check it).
    sites: List[str] = field(default_factory=list)  # Sites that could be blocked, if any.


# ---------------------------------------------------------------------------
# Step 1: gather the latest findings
# ---------------------------------------------------------------------------

def newest_file(pattern: str) -> Optional[Path]:
    """
    Return the most recent file in the data folder matching `pattern`.
    File names contain the date and time, so the last name in
    alphabetical order is also the newest.
    """
    matches = sorted(common.DATA_FOLDER.glob(pattern))
    return matches[-1] if matches else None


def todo_from_open_doors() -> List[TodoItem]:
    """Turn the latest port audit into to-do items."""
    path = newest_file("port_audit_*.json")
    if not path:
        return []
    items = []
    for finding in common.read_json_file(path, if_missing=[]):
        items.append(TodoItem(
            key=f"door|{finding['address']}|{finding['port']}",
            level=finding["level"],
            title=f"Port {finding['port']} ({finding['door_name']}) is open on "
                  f"{finding['address']} {finding['device_name']}".strip(),
            # Reports saved before version 0.3.5 have no "note", hence .get().
            why=" ".join(part for part in (finding["meaning"], finding.get("note", "")) if part),
            steps=[finding["advice"]],
            address=finding["address"], port=finding["port"]))
    return items


def read_cell(text: str) -> str:
    """
    Read one cell from an inventory CSV: take off the quote that protects
    spreadsheets (see common.spreadsheet_safe) and clean the text, in case
    the file was saved by an older version of HomeWatch.
    """
    return common.clean_text(common.undo_spreadsheet_safe(text or ""))


def todo_from_new_devices() -> List[TodoItem]:
    """
    Turn 'NEW' rows in the latest inventory into to-do items.

    A device you have since accepted into your baseline (with
    `inventory --update-baseline`) is no longer new, so it is left out.
    """
    path = newest_file("inventory_*.csv")
    if not path:
        return []
    accepted = common.read_json_file(common.DATA_FOLDER / "baseline.json", if_missing={})
    items = []
    with open(path, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            if not row.get("notes", "").startswith("NEW") or row["mac"] in accepted:
                continue
            items.append(TodoItem(
                key=f"new|{row['mac']}",
                level="MEDIUM",
                title=f"Unrecognized device {row['ip']} ({read_cell(row['hostname']) or 'no name'})",
                why="A device joined your network that is not in your baseline of known devices.",
                steps=[
                    f"Find out what it is:  python3 -m homewatch.identify --target {row['ip']}  (Chapter 10).",
                    "If it is yours, accept it:  python3 -m homewatch.inventory --update-baseline",
                    "If you cannot identify it, cut it off: block it in your router's app, or change the "
                    "Wi-Fi password and reconnect only the devices you know (Chapter 5).",
                    "If it is a gadget you want to keep but do not fully trust, move it to the "
                    "smart-device or guest network (Chapter 6)."],
                address=row["ip"]))
    return items


def todo_from_dns_flags() -> List[TodoItem]:
    """Turn HIGH and MEDIUM flags from the latest DNS watch into to-do items."""
    path = newest_file("dns_watch_*.json")
    if not path:
        return []
    report = common.read_json_file(path, if_missing={})
    sites_by_address = {d["address"]: d.get("watchlist_hits", []) for d in report.get("devices", [])}
    items = []
    for flag in report.get("flags", []):
        if flag["level"] == "INFO":
            continue
        items.append(TodoItem(
            key=f"dns|{flag['address']}|{flag['title']}",
            level=flag["level"],
            title=f"{flag['title']}: {flag['address']} {flag['label']}".strip(),
            why=flag["detail"],
            steps=[
                "Look up each unfamiliar site name in a search engine before deciding anything.",
                "If the device is an unbranded box showing the FBI's warning signs, unplug it (Chapter 7).",
                "If a site is clearly unwanted, block it on your Pi-hole (this tool can do that for you).",
                "If the device may be compromised, follow the playbook in Chapter 14."],
            address=flag["address"],
            sites=sites_by_address.get(flag["address"], []) if flag["level"] == "HIGH" else []))
    return items


def todo_from_router_check() -> List[TodoItem]:
    """Turn the to-do items from the latest router check (Chapters 5 and 11) into to-do items here."""
    path = newest_file("router_check_*.json")
    if not path:
        return []
    report = common.read_json_file(path, if_missing={})
    return [TodoItem(key=entry["key"], level=entry["level"], title=entry["title"], why=entry["why"],
                     steps=entry["steps"], address=entry.get("address", ""), port=entry.get("port", 0))
            for entry in report.get("todo", [])]


def load_actions() -> Dict[str, dict]:
    """Load your earlier decisions."""
    return common.read_json_file(common.DATA_FOLDER / ACTIONS_FILE, if_missing={})


def save_action(actions: Dict[str, dict], item: TodoItem, status: str) -> None:
    """Remember what you decided about one item."""
    # The time is saved exactly (to a fraction of a second), because
    # is_settled() below compares it with the exact time each report was
    # written. Rounding it to the minute once made an item marked "done"
    # in the same minute as its report come straight back.
    actions[item.key] = {"status": status, "title": item.title,
                         "when": datetime.now().isoformat()}
    path = common.ensure_data_folder() / ACTIONS_FILE
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(actions, handle, indent=2, sort_keys=True)


def build_todo_list(include_settled: bool = False) -> List[TodoItem]:
    """
    Build the to-do list, most serious first.

    Items you marked "done" or "accepted" are left out unless
    `include_settled` is True. The list is rebuilt from the LATEST
    findings every time, so an item you marked "done" comes back by
    itself if a later check finds the same problem again.
    (See `is_settled` for the exact rule.)
    """
    found = (todo_from_open_doors() + todo_from_router_check()
             + todo_from_new_devices() + todo_from_dns_flags())
    # The port audit and the router check can both report the same open
    # door on the router. Keep the first report of each item only.
    items, seen = [], set()
    for item in found:
        if item.key not in seen:
            seen.add(item.key)
            items.append(item)
    if not include_settled:
        actions = load_actions()
        items = [item for item in items if not is_settled(item, actions)]
    order = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
    return sorted(items, key=lambda item: (order.get(item.level, 3), item.key))


# For each kind of to-do item (the first part of its key), the reports
# that would show the same problem again if it has not really gone away.
# Two clocks are compared in is_settled() below: the time you made a decision
# and the time the computer stamped on a report file. They do not tick in
# step. On Windows the first can lag the second by a few hundredths of a
# second, and some USB sticks stamp files only to the nearest 2 seconds. So
# a report counts as "newer than your decision" only if it is newer by more
# than this margin. (Running a check again always takes longer than that.)
CLOCK_MARGIN = timedelta(seconds=5)

REPORTS_BY_KIND = {
    "door": ["port_audit_*.json"],        # ...and, for the router's own doors, the router check (see below).
    "new": ["inventory_*.csv"],
    "dns": ["dns_watch_*.json"],
    "router": ["router_check_*.json"],
}


def reports_that_would_show(item: TodoItem) -> List[Path]:
    """
    The newest report(s) that would show this item again if the problem
    has not really gone away.

    An open door is found by the port audit. The router check also knocks
    on doors, but ONLY the router's. So a newer router check says nothing
    about a door on your TV. (Before this rule, marking the TV's door
    "done" and then running the router check brought the TV's door back,
    although nothing had looked at the TV again.)
    """
    kind = item.key.split("|")[0]
    reports = [newest_file(pattern) for pattern in REPORTS_BY_KIND[kind]]
    if kind == "door":
        # A door's key looks like  door|192.168.1.20|5555  : the middle part is the device.
        device = item.key.split("|")[1] if item.key.count("|") >= 2 else item.address
        router_report = newest_file("router_check_*.json")
        if router_report and common.read_json_file(router_report, if_missing={}).get("router") == device:
            reports.append(router_report)
    return [report for report in reports if report]


def is_settled(item: TodoItem, actions: Dict[str, dict]) -> bool:
    """
    True if you have already dealt with this item.

    "accepted" (you looked and decided it is fine) hides the item for good.
    "done" hides it only while every report that could show it again is
    OLDER than your decision; if a newer check still shows the problem,
    it returns. (See reports_that_would_show for which reports count.)
    """
    decision = actions.get(item.key)
    if not decision:
        return False
    if decision["status"] == "accepted":
        return True
    if decision["status"] == "done":
        decided = datetime.fromisoformat(decision["when"])
        return all(datetime.fromtimestamp(report.stat().st_mtime) <= decided + CLOCK_MARGIN
                   for report in reports_that_would_show(item))
    return False


# ---------------------------------------------------------------------------
# Step 2: the two things defend can do itself (each asks first)
# ---------------------------------------------------------------------------

# A site name: letters, digits and hyphens in dot-separated parts, ending
# in letters. Anything else (spaces, slashes, quotes...) is refused, so a
# mistyped or malicious "name" can never be passed to a command.
SITE_NAME_PATTERN = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def is_valid_site_name(name: str) -> bool:
    """True if `name` looks like an ordinary site name such as ads.example.com."""
    return bool(SITE_NAME_PATTERN.match(name.strip().lower()))


def block_site(name: str, ask=input) -> bool:
    """
    Block one site on your own Pi-hole, after you type YES.
    Returns True if Pi-hole accepted it.

    Pi-hole's own command does the work, and what it prints goes straight
    to your screen. That matters when your user is not allowed to change
    Pi-hole's lists without a password: Pi-hole then stops and ASKS for
    the password. Earlier versions of HomeWatch collected Pi-hole's words
    to print afterwards, so that question was never shown and the command
    sat waiting for a minute before failing.
    """
    name = name.strip().lower()
    if not is_valid_site_name(name):
        print(f"'{name}' does not look like a site name (for example ads.example.com). Nothing was changed.")
        return False
    if not shutil.which("pihole"):
        print("Pi-hole's command was not found on this computer. Run this on the computer that runs Pi-hole (Chapter 12).")
        return False
    print(f"\nThis will add {name} to your Pi-hole's block list. Every device using Pi-hole")
    print(f"will stop being able to reach it. To undo:  pihole deny remove {name}")
    if ask("Type YES to block it: ").strip().upper() != "YES":
        print("Nothing was changed.")
        return False
    # The command and the name are passed as a list, never as one line of
    # text, so nothing in the name can be read as an extra command.
    try:
        result = subprocess.run(["pihole", "deny", name], timeout=300)
    except (OSError, subprocess.TimeoutExpired):
        result = None
    if result is None or result.returncode != 0:
        print("\nPi-hole did not confirm the change. If it asked for a password you do not have, or said")
        print(f"you are not allowed, run the command yourself with administrator rights:  sudo pihole deny {name}")
        return False
    return True


def recheck_door(item: TodoItem) -> str:
    """
    Knock on the door again. Returns "OPEN", "CLOSED" or "NO ANSWER"
    (the same three answers as the port audit in Chapter 11).
    """
    if not common.is_private_home_address(item.address):
        return port_audit.NO_ANSWER
    return port_audit.check_door(item.address, item.port)


# What each answer proves, in plain English.
RECHECK_MEANING = {
    port_audit.CLOSED: "CLOSED - proven shut. Well done.",
    port_audit.OPEN: "still OPEN, so this stays on your list. (Try restarting the device, then run the port audit again.)",
    port_audit.NO_ANSWER: "NO ANSWER - probably shut, but not proven. Is the device switched on?",
}


# ---------------------------------------------------------------------------
# Step 3: walk through the list
# ---------------------------------------------------------------------------

def show_item(number: int, total: int, item: TodoItem) -> None:
    """
    Print one to-do item. Titles and reasons can contain names that
    devices chose, so each line is cleaned before it reaches the screen.
    """
    print(f"\n[{number} of {total}]  [{common.clean_text(item.level, 10)}]  {common.clean_text(item.title, 300)}")
    print(f"  Why it matters: {common.clean_text(item.why, 600)}")
    for step_number, step in enumerate(item.steps, start=1):
        print(f"  {step_number}. {common.clean_text(step, 600)}")


def walk_through(items: List[TodoItem], ask=input) -> None:
    """Show each item and record what you decide."""
    actions = load_actions()
    for number, item in enumerate(items, start=1):
        show_item(number, len(items), item)
        if item.sites:
            for site in item.sites:
                site = common.clean_text(site, 253)
                if ask(f"  Block {site} on your Pi-hole? (y/n) ").strip().lower() == "y":
                    block_site(site, ask)
        answer = ask("  [d]one   [a]ccept as it is   [l]ater   [q]uit : ").strip().lower()
        if answer == "q":
            break
        if answer == "d":
            status = "done"
            if item.port:
                door_answer = recheck_door(item)
                print(f"  Re-checking port {item.port} on {item.address}: {RECHECK_MEANING[door_answer]}")
                if door_answer == port_audit.OPEN:
                    status = "later"   # Not fixed yet, so it is not "done".
            save_action(actions, item, status)
        elif answer == "a":
            save_action(actions, item, "accepted")
        else:
            save_action(actions, item, "later")
    print("\nYour decisions are saved in data/actions.json.")


def main() -> None:
    """Read the command-line options and run."""
    parser = argparse.ArgumentParser(description="Turn HomeWatch's findings into a to-do list and work through it.")
    parser.add_argument("--list", action="store_true", help="Print the to-do list without asking anything.")
    parser.add_argument("--block", metavar="SITE", help="Block one site on your Pi-hole (asks for YES).")
    options = parser.parse_args()

    common.print_banner("Defend", "Turn findings into fixes. Every action needs a yes.")
    if options.block:
        block_site(options.block)
        return

    items = build_todo_list()
    if not items:
        print("\nNothing on the to-do list. Run the checks again after any change to your network.")
        return
    if options.list:
        for number, item in enumerate(items, start=1):
            show_item(number, len(items), item)
        return
    walk_through(items)


if __name__ == "__main__":
    common.run_tool(main)
