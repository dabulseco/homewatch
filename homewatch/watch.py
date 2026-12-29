"""
watch.py - "Keep watching" (Chapter 13): scheduled checks and alerts.

WHAT IT DOES
------------
Runs HomeWatch's checks one after another, without asking
questions, and tells you only about what CHANGED:

    1. Inventory   - is there a device that is not in your baseline?
    2. Port audit  - has a risky door opened that was shut last time?
    3. DNS watch   - did a device do something flagged HIGH or MEDIUM?
                     (Only on a computer running Pi-hole.)
    4. Router      - have this computer's DNS servers changed, or has
                     the router's UPnP service come back on?

Anything new becomes an ALERT. Alerts are always written to a file in
your data folder. If you choose, a short alert can also be pushed to
your phone.

HOW TO USE IT (from the HomeWatch folder)
-----------------------------------------
    python3 -m homewatch.watch --setup        # once: confirm permission, save your network
    python3 -m homewatch.watch                # run the checks now
    python3 -m homewatch.watch --test-alert   # send yourself a test alert
    python3 -m homewatch.watch --schedule     # show the line that runs this every day

WHY --setup COMES FIRST
-----------------------
Every HomeWatch scan asks you to confirm that you own the network.
A scheduled run has nobody to ask, so you confirm ONCE during setup.
HomeWatch saves that answer, with the date, next to your network's
address. Without it, watch refuses to run.

ALERTS TO YOUR PHONE (optional, off unless you turn it on)
----------------------------------------------------------
To get alerts on your phone, create the file data/alert_settings.json:

    {
      "push_address": "https://ntfy.sh/a-long-random-name-only-you-know",
      "include_details": false
    }

HomeWatch then sends each alert as a short message to that address.
This is the ONE place where HomeWatch sends anything outside your home,
so it is strict about it:
    - it is off unless that file exists;
    - the address must be encrypted (https), unless it is a server
      inside your own home;
    - by default the message holds only counts ("1 new device"), never
      addresses or names. Set "include_details" to true to change that;
    - if the address answers "send it somewhere else instead" (a
      redirect), HomeWatch does not, and tells you the alert failed.

IT IS READ-ONLY on your devices: the checks are the same ones you have
already run by hand in Chapters 10 to 12.
"""

import argparse
import json
import platform
import shlex
import sys
import urllib.parse
import urllib.request
from datetime import datetime
from typing import List

from homewatch import common, dns_watch, inventory, port_audit, router_check


SETTINGS_FILE = "watch_settings.json"      # Your network and your permission.
STATE_FILE = "watch_state.json"            # What the last run found, for comparison.
ALERTS_FILE = "alerts.jsonl"               # Every alert, one per line.
ALERT_SETTINGS_FILE = "alert_settings.json"  # Optional: where to push alerts.


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------

def record_alert(level: str, title: str, detail: str) -> dict:
    """
    Write one alert to the alerts file and return it.

    Alert text often includes a device's name, which the device chose,
    so it is cleaned of hidden control characters here: every alert
    passes through this one function before it is saved, shown or sent.
    """
    alert = {"when": datetime.now().isoformat(timespec="minutes"), "level": common.clean_text(level, 10),
             "title": common.clean_text(title, 200), "detail": common.clean_text(detail, 600)}
    path = common.ensure_data_folder() / ALERTS_FILE
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(alert) + "\n")
    return alert


def load_alerts(limit: int = 50) -> List[dict]:
    """Read the most recent alerts (newest first). Used by the dashboard."""
    path = common.DATA_FOLDER / ALERTS_FILE
    if not path.exists():
        return []
    alerts = []
    for line in reversed(path.read_text(encoding="utf-8").splitlines()[-limit:]):
        try:
            alerts.append(json.loads(line))
        except json.JSONDecodeError:
            continue  # A blank or damaged line: skip it and keep the rest.
    return alerts


# Pieces of the EXAMPLE alert addresses printed in the book, in this file
# and in examples/alert_settings.json. Every reader has seen them, so an
# alert sent to one of them could be read by any other reader who tried it.
EXAMPLE_ADDRESS_WORDS = ("replace-this", "a-long-random-name-only-you-know")


def check_push_address(address: str) -> str:
    """
    Check that the address for phone alerts is acceptable, and return it.

    Rule 1: it must not be the example address from the book. On a
    service such as ntfy.sh the name at the end of the address is the
    only lock: whoever knows it can read what is sent there.
    Rule 2: it must start with https:// (encrypted). The only exception is
    a server inside your own home (a private address), where http:// is allowed.
    Raises ValueError with a plain-English reason otherwise.
    """
    if any(words in address.lower() for words in EXAMPLE_ADDRESS_WORDS):
        raise ValueError(
            "the alert address in data/alert_settings.json is still the example from the book. "
            "Replace the last part with a long random name that only you know. Nothing was sent."
        )
    parts = urllib.parse.urlsplit(address)
    if parts.scheme == "https" and parts.hostname:
        return address
    if parts.scheme == "http" and parts.hostname and common.is_private_home_address(parts.hostname):
        return address
    raise ValueError(
        f"'{address}' is not an acceptable alert address. It must start with https:// "
        "(or http:// followed by a private address inside your home)."
    )


def load_alert_settings() -> dict:
    """Read the optional phone-alert settings. An empty answer means 'phone alerts are off'."""
    return common.read_json_file(common.DATA_FOLDER / ALERT_SETTINGS_FILE, if_missing={})


def build_push_message(alerts: List[dict], include_details: bool) -> str:
    """
    Write the short message that goes to your phone.

    By default it holds only counts, so nothing about your home network
    (no addresses, no device names) leaves the house.
    """
    high = sum(1 for alert in alerts if alert["level"] == "HIGH")
    message = f"{len(alerts)} new alert(s), {high} high. Open your HomeWatch dashboard for details."
    if include_details:
        message += "\n" + "\n".join(f"[{a['level']}] {a['title']}: {a['detail']}" for a in alerts[:10])
    return message


def send_push(alerts: List[dict]) -> bool:
    """
    Push a short message to your phone, IF you have set that up.
    Returns True if a message was sent.
    """
    settings = load_alert_settings()
    if not settings.get("push_address"):
        return False
    try:
        address = check_push_address(settings["push_address"])
        message = build_push_message(alerts, bool(settings.get("include_details")))
        request = urllib.request.Request(address, data=message.encode("utf-8"), method="POST",
                                         headers={"Title": "HomeWatch"})
        # use_proxy=True: this is the one message meant to leave your home, so
        # it may use this computer's normal route to the internet. A redirect
        # is still refused: the alert goes to the address you chose or nowhere.
        with common.open_web_address(request, timeout=10, use_proxy=True):
            pass
        return True
    except common.RedirectRefused as problem:
        print(f"Could not send the phone alert: {problem}. HomeWatch does not follow redirects, "
              "so nothing was sent there. Check the address in data/alert_settings.json.")
        return False
    except (ValueError, OSError) as problem:
        # A failed phone alert must never stop the checks. Say so and carry on.
        print(f"Could not send the phone alert: {problem}")
        return False


# ---------------------------------------------------------------------------
# Setup and saved state
# ---------------------------------------------------------------------------

def load_json(file_name: str) -> dict:
    """Read a JSON file from the data folder, or return {} if it isn't there."""
    return common.read_json_file(common.DATA_FOLDER / file_name, if_missing={})


def save_json(file_name: str, content: dict) -> None:
    """Save a JSON file in the data folder."""
    path = common.ensure_data_folder() / file_name
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(content, handle, indent=2, sort_keys=True)


def set_up() -> None:
    """Ask for permission once, check the network, and save both for scheduled runs."""
    common.confirm_permission()
    guess = common.guess_home_network()
    typed = input(f"Your home network looks like {guess}. Press Enter to accept, or type the right one: ").strip()
    network = common.check_network_is_safe_to_scan(typed or guess)
    save_json(SETTINGS_FILE, {"network": str(network),
                              "permission_confirmed": datetime.now().isoformat(timespec="minutes")})
    print(f"\nSaved. Scheduled checks will look at {network}.")
    print("Next: run   python3 -m homewatch.watch --schedule   to see how to run it every day.")


def schedule_line() -> str:
    """
    Build the line that tells the built-in scheduler ("cron") to run
    the checks every day at 03:17. (An odd minute, so it doesn't collide
    with the many jobs that run on the hour.)

    shlex.quote() wraps a path in quotes when it contains a space or any
    other character the scheduler would otherwise misread, so the line
    still works if HomeWatch lives in a folder such as "My Projects".
    """
    folder = shlex.quote(str(common.PROJECT_FOLDER))
    python = shlex.quote(sys.executable)
    log = shlex.quote(str(common.DATA_FOLDER / "watch.log"))
    return f"17 3 * * * cd {folder} && {python} -m homewatch.watch >> {log} 2>&1"


def schedule_instructions() -> str:
    """
    What --schedule prints: how to make this computer run the checks
    every day by itself.

    Mac and Linux have a scheduler called "cron" that reads one line of
    text, so HomeWatch prints that line. Windows has no cron. It has
    Task Scheduler, which is set up by filling in a short form, so on
    Windows HomeWatch prints what to type into each box instead.
    """
    if platform.system() == "Windows":
        return (
            "\nWindows runs daily jobs with Task Scheduler. To run the checks every day at 03:17:\n\n"
            "  1. Open the Start menu, type  Task Scheduler  and open it.\n"
            "  2. Choose \"Create Basic Task\". Name it  HomeWatch.\n"
            "  3. For the trigger choose  Daily,  and set the time to 03:17.\n"
            "  4. For the action choose  Start a program,  and fill in the three boxes:\n\n"
            f"       Program/script:  {sys.executable}\n"
            "       Add arguments:   -m homewatch.watch\n"
            f"       Start in:        {common.PROJECT_FOLDER}\n\n"
            "  5. Finish. The computer must be switched on and awake at that time.\n"
        )
    return ("\nTo run the checks every day at 03:17, type   crontab -e   and add this one line:\n\n"
            + schedule_line())


# ---------------------------------------------------------------------------
# The checks, compared with last time
# ---------------------------------------------------------------------------

def find_new_devices(network: str) -> List[dict]:
    """
    Check 1: take an inventory and return alerts for devices not in the baseline.

    The computer HomeWatch runs on never raises an alert (you are running
    HomeWatch on it, so it is not a stranger). And the baseline's saved
    addresses are brought up to date for the devices it already knows, so
    that check 2 knocks where each device is TODAY, not where it was on
    the day the baseline was saved. New devices are not added: accepting
    one stays your decision (inventory --update-baseline).
    """
    devices = inventory.take_inventory(network)
    baseline = inventory.load_baseline()
    if not baseline:
        inventory.save_baseline(devices, baseline)
        print("No baseline yet: today's devices became the baseline.")
        return []
    new_devices = inventory.compare_with_baseline(devices, baseline)
    inventory.save_inventory_csv(devices, datetime.now().strftime("%Y%m%d_%H%M"))
    inventory.refresh_baseline(devices, baseline)
    return [{"level": "MEDIUM", "title": "New device on your network",
             "detail": f"{d.ip} {d.mac} {d.hostname or '(no name)'} {d.maker}".strip()}
            for d in new_devices]


def find_newly_open_doors(old_state: dict) -> tuple:
    """
    Check 2: audit every baseline device, and return (alerts, doors_open_now).

    Only doors rated HIGH or MEDIUM that were NOT open last time become
    alerts, so you are told about changes, not reminded of the same
    finding every day. (The full list is always in the port audit report.)

    The first run is the exception: it lists every HIGH or MEDIUM door
    once, worded "is open", as the starting point for later comparisons.
    """
    targets = [(address, name) for address, name in port_audit.load_targets_from_baseline()
               if common.is_private_home_address(address)]
    findings = port_audit.audit_devices(targets)   # Several devices at a time, as the port audit itself does.
    port_audit.write_report(findings, len(targets), datetime.now().strftime("%Y%m%d_%H%M"))

    # On the very first run there is no earlier list to compare with, so
    # nothing has "changed". Saying "is now open" would be untrue: the door
    # may have been open for years. The first run reports what it found and
    # says plainly that this is the starting point.
    first_run = "open_doors" not in old_state
    open_before = set(old_state.get("open_doors", []))
    open_now = sorted({f"{f.address}|{f.port}" for f in findings if f.level in ("HIGH", "MEDIUM")})
    alerts = []
    for f in findings:
        if f.level not in ("HIGH", "MEDIUM") or f"{f.address}|{f.port}" in open_before:
            continue
        detail = f"{f.address} {f.device_name}".strip()
        if f.note:
            detail += " (the computer HomeWatch runs on; see the note in the port audit report)"
        if first_run:
            title = f"Port {f.port} ({f.door_name}) is open"
            detail += ". First check: recorded as your starting point. You will be alerted again only if this changes."
        else:
            title = f"Port {f.port} ({f.door_name}) is now open"
        alerts.append({"level": f.level, "title": title, "detail": detail})
    return alerts, open_now


def find_dns_flags() -> List[dict]:
    """Check 3: run the DNS watch if this computer runs Pi-hole; return HIGH and MEDIUM flags as alerts."""
    if not dns_watch.PIHOLE_DATABASE.exists():
        print("\nNo Pi-hole diary on this computer: skipping the DNS watch.")
        return []
    try:
        flags = dns_watch.run(hours=24)
    except SystemExit as problem:
        print(problem)
        return []
    return [{"level": f.level, "title": f.title, "detail": f"{f.address} {f.label}. {f.detail}"}
            for f in flags if f.level in ("HIGH", "MEDIUM")]


def find_router_changes(old_state: dict) -> tuple:
    """
    Check 4: has the "phone book" changed, or has UPnP come back on?

    Returns (alerts, state_now). Two things are compared with last time:
      - the DNS servers this computer has been told to use. A change you
        did not make is the sign of a hijacked router (Chapter 3), so it
        is a HIGH alert;
      - whether the router's UPnP service answers. If it was silent and
        now answers, something switched it back on (MEDIUM).
    The first run only records what it sees; there is nothing to compare yet.
    If the router cannot be found on some later run, last time's record is kept.
    """
    # What was recorded last time, so it can be kept if this run learns nothing new.
    remembered = {key: old_state[key] for key in ("dns_servers", "upnp") if key in old_state}
    router = router_check.find_router_address()
    if not common.is_private_home_address(router):
        # The router could not be found this time (the network may be down
        # for a moment). Keep last time's record: forgetting it would mean
        # the NEXT run had nothing to compare with, and a real change
        # could pass without an alert.
        return [], remembered
    upnp_now, _ = router_check.ask_about_upnp(router)
    dns_now = sorted(router_check.find_dns_servers())

    alerts = []
    dns_before = old_state.get("dns_servers")
    if dns_before is not None and dns_now and dns_now != dns_before:
        alerts.append({"level": "HIGH", "title": "The DNS servers this computer uses have changed",
                       "detail": f"Before: {', '.join(dns_before) or 'none'}. Now: {', '.join(dns_now)}. "
                                 "If you did not change them, see Chapter 14."})
    if old_state.get("upnp") == router_check.UPNP_NO_ANSWER and upnp_now == router_check.UPNP_ON:
        alerts.append({"level": "MEDIUM", "title": "Your router's UPnP service is answering again",
                       "detail": f"Router {router}. Chapter 5 recommends switching UPnP off."})
    # If DNS could not be read this time, keep the last known list.
    return alerts, {"dns_servers": dns_now or dns_before, "upnp": upnp_now}


def run_checks() -> List[dict]:
    """Run all four checks, record alerts for what changed, and return them."""
    settings = load_json(SETTINGS_FILE)
    if not settings.get("permission_confirmed"):
        raise SystemExit("Not set up yet. Run this first:  python3 -m homewatch.watch --setup")

    old_state = load_json(STATE_FILE)
    found = find_new_devices(settings["network"])
    door_alerts, open_now = find_newly_open_doors(old_state)
    found += door_alerts
    found += find_dns_flags()
    router_alerts, router_state = find_router_changes(old_state)
    found += router_alerts

    alerts = [record_alert(a["level"], a["title"], a["detail"]) for a in found]
    save_json(STATE_FILE, {"last_run": datetime.now().isoformat(timespec="minutes"),
                           "open_doors": open_now, **router_state})

    print(f"\nChecks finished: {len(alerts)} new alert(s).")
    for alert in alerts:
        print(f"  [{alert['level']}] {alert['title']}: {alert['detail']}")
    if alerts and send_push(alerts):
        print("A short alert was pushed to your phone.")
    return alerts


def main() -> None:
    """Read the command-line options and do what was asked."""
    parser = argparse.ArgumentParser(description="Run HomeWatch's checks without questions and alert on changes.")
    parser.add_argument("--setup", action="store_true", help="Confirm permission and save your network (do this once).")
    parser.add_argument("--schedule", action="store_true", help="Show the line that runs the checks every day.")
    parser.add_argument("--test-alert", action="store_true", help="Record a test alert and push it if phone alerts are on.")
    options = parser.parse_args()

    common.print_banner("Watch", "Scheduled checks and alerts. Read-only on your devices.")
    if options.setup:
        set_up()
    elif options.schedule:
        print(schedule_instructions())
    elif options.test_alert:
        alert = record_alert("INFO", "Test alert", "If you can read this, HomeWatch alerts are working.")
        print(f"\nTest alert written to {common.DATA_FOLDER / ALERTS_FILE}")
        if send_push([alert]):
            print("And pushed to your phone.")
        elif load_alert_settings().get("push_address"):
            print("Phone alerts are on, but this one could not be sent (see the reason above).")
        else:
            print("Phone alerts are off (no data/alert_settings.json), so nothing left your home.")
    else:
        run_checks()


if __name__ == "__main__":
    common.run_tool(main)
