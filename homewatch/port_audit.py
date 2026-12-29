"""
port_audit.py - "Find the open doors" (Chapter 11).

WHAT IT DOES
------------
Every device on a network has numbered "doors" called ports. A program
on the device can listen at a door and accept connections there. Most
doors on most home devices are shut, which is good. A few open doors
are normal (a printer listens for print jobs). Some open doors are
risky, above all port 5555, where Android TVs and streaming boxes
accept debugging commands (the subject of Chapters 1 and 7).

This tool knocks on a short list of risky doors on each of your devices
and tells you, in plain English, which ones are open and what to do.

HOW TO RUN IT (from the HomeWatch folder)
-----------------------------------------
    python3 -m homewatch.port_audit                         # every device in your baseline
    python3 -m homewatch.port_audit --target 192.168.1.40   # one device
    python3 -m homewatch.port_audit --target 192.168.1.40 --target 192.168.1.41

Run inventory.py first, so HomeWatch knows which devices you own.

WHAT THE ANSWERS MEAN
---------------------
For each door, the device answers in one of three ways:

    OPEN       The device accepted the connection. Something is listening.
    CLOSED     The device actively said "no" (connection refused).
               This PROVES the door is shut.
    NO ANSWER  Nothing came back in time. The door may be shut, or a
               firewall may be silently dropping the knock, or the device
               may be off. This does NOT prove the door is shut.

That distinction matters. The CleanYourTV project makes the same point
about its own check: only "connection refused" proves port 5555 is closed.

IT IS READ-ONLY. It opens a connection, closes it right away, and
sends nothing else. It never logs in, guesses passwords or changes settings.
"""

import argparse
import concurrent.futures
import json
import socket
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import List

from homewatch import common


# ---------------------------------------------------------------------------
# The doors we check, and what each one means
# ---------------------------------------------------------------------------

@dataclass
class DoorInfo:
    """What a port is for, how worried to be, and what to do."""
    port: int
    name: str
    level: str      # "HIGH", "MEDIUM" or "INFO"
    meaning: str    # What it means if this door is open
    advice: str     # What to do about it


DOORS_TO_CHECK = [
    DoorInfo(5555, "Android debugging (ADB)", "HIGH",
             "Anyone on your network may be able to install software on this device and control it. "
             "This is how the Kimwolf botnet spread to about two million devices.",
             "On the device: Settings > Developer options > turn OFF USB, network/ADB and wireless "
             "debugging. Restart it, then run this audit again. It should now say CLOSED. "
             "If you cannot find the setting, unplug the device and see Chapter 7."),
    DoorInfo(23, "Telnet (old remote control)", "HIGH",
             "Telnet sends passwords as plain text and is a favorite target of botnets.",
             "Look for Telnet in the device's settings and turn it off. If you can't, "
             "check for a firmware update, or replace the device."),
    DoorInfo(3389, "Windows Remote Desktop", "HIGH",
             "Someone could try to sign in to this computer remotely.",
             "If you don't use Remote Desktop, turn it off in Windows Settings > System > Remote Desktop."),
    DoorInfo(5900, "Screen sharing (VNC)", "HIGH",
             "Someone could try to view or control this device's screen.",
             "Turn off screen sharing unless you use it, and make sure it has a strong password."),
    DoorInfo(7547, "Provider remote management (TR-069)", "MEDIUM",
             "Internet providers use this to manage routers. Old versions have been attacked by botnets.",
             "Normal on many provider routers. Make sure the router is still supported and updated (Chapter 3)."),
    DoorInfo(21, "File transfer (FTP)", "MEDIUM",
             "Files and passwords may travel unprotected.",
             "Turn off FTP or file sharing on this device unless you need it."),
    DoorInfo(445, "Windows / network file sharing (SMB)", "MEDIUM",
             "Shared folders are reachable from other devices on your network.",
             "Fine on a trusted computer or storage drive. Check which folders are shared and turn off anything you don't use."),
    DoorInfo(554, "Video stream (RTSP)", "MEDIUM",
             "Usually a camera or video recorder. Some let anyone on the network watch without a password.",
             "Check the camera's settings for a stream password, update its firmware, and keep cameras on a separate network (Chapter 6)."),
    DoorInfo(22, "Secure remote login (SSH)", "INFO",
             "Someone can try to log in remotely. Normal on computers, storage drives and a monitoring computer you set up.",
             "If you didn't expect it, find out why it is on. If you did, use a strong password or a key."),
    DoorInfo(80, "Web page (unencrypted)", "INFO",
             "The device has a web page, often its settings page.",
             "Normal for routers and printers. Make sure the device's admin password is not the default."),
    DoorInfo(443, "Web page (encrypted)", "INFO",
             "The device has a secure web page, often its settings page.",
             "Normal for routers and many devices. Make sure the admin password is not the default."),
    DoorInfo(8080, "Web page (alternative port)", "INFO",
             "Something answers on this port. It is often a second web page, such as a settings or camera page.",
             "Open it in a browser to see. If nothing appears, it is a service meant for the device's own use. "
             "If a page does appear, make sure its admin password is not the default."),
]


# ---------------------------------------------------------------------------
# Knocking on one door
# ---------------------------------------------------------------------------

OPEN, CLOSED, NO_ANSWER = "OPEN", "CLOSED", "NO ANSWER"


def check_door(address: str, port: int, wait_seconds: float = 1.0) -> str:
    """
    Try to open a connection to `address` on `port`, then close it at once.

    Returns:
        "OPEN"       - the device accepted the connection
        "CLOSED"     - the device refused it (proves the door is shut)
        "NO ANSWER"  - nothing came back in time (proves nothing)
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(wait_seconds)
    try:
        sock.connect((address, port))
        return OPEN
    except ConnectionRefusedError:
        return CLOSED
    except (socket.timeout, OSError):
        return NO_ANSWER
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Auditing devices
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """One open door on one device."""
    address: str
    device_name: str
    port: int
    door_name: str
    level: str
    meaning: str
    advice: str
    note: str = ""  # Something the reader should know before acting on this finding.


# Added to every finding on the computer HomeWatch itself runs on.
#
# WHY: a firewall stands between a computer and OTHER devices. When a
# computer knocks on its own doors, the knock never passes through the
# firewall, so a door can answer here and still be shut to everyone
# else. (Seen in testing: a Windows laptop reported its own file-sharing
# door open, while the same door was shut when checked from another
# computer.) The finding is still worth showing, but it must not be
# read as proof that the rest of the network can reach that door.
THIS_COMPUTER_NOTE = ("This is the computer HomeWatch ran on. A computer checking itself is not stopped by its own "
                      "firewall, so this door may be shut to every other device. To be sure, run the audit "
                      "from another computer.")


def this_computers_address() -> str:
    """This computer's address on the home network, or "" if it has none just now."""
    try:
        return common.find_this_computers_address()
    except OSError:
        return ""


def audit_device(address: str, device_name: str = "") -> List[Finding]:
    """Check every door in DOORS_TO_CHECK on one device; return the open ones."""
    findings = []
    adb_answer = None
    note = THIS_COMPUTER_NOTE if address == this_computers_address() else ""
    for door in DOORS_TO_CHECK:
        answer = check_door(address, door.port)
        if door.port == 5555:
            adb_answer = answer
        if answer == OPEN:
            findings.append(Finding(address, device_name, door.port, door.name,
                                    door.level, door.meaning, door.advice, note))
    # Port 5555 gets an extra line either way, because it is the book's main example.
    if adb_answer == CLOSED:
        print(f"   {address}: Android debugging (5555) is CLOSED - proven shut.")
    elif adb_answer == NO_ANSWER:
        print(f"   {address}: Android debugging (5555) gave NO ANSWER - probably shut, but not proven.")
    return findings


def load_targets_from_baseline() -> List[tuple]:
    """
    Read (address, name) pairs from the baseline saved by inventory.py.

    Each address appears once. If two baseline entries show the same
    address, the device seen there most recently is the one named
    (see common.newest_at_each_address for why that can happen).
    """
    baseline = common.read_json_file(common.DATA_FOLDER / "baseline.json")
    if baseline is None:
        raise SystemExit("No baseline found. Run inventory first:  python3 -m homewatch.inventory")
    targets = []
    for address, record in common.newest_at_each_address(baseline).items():
        # Cleaned here too, in case the baseline was saved by an older version.
        name = common.clean_text(record.get("label") or record.get("hostname") or record.get("maker", ""))
        targets.append((address, name))
    return targets


def audit_devices(targets: List[tuple]) -> List[Finding]:
    """
    Audit several devices and return every open door found.
    `targets` is a list of (address, name) pairs.

    Up to 16 devices are checked at the same time, so a home with many
    devices still finishes in a minute or two. Each device's own doors
    are checked one after another, so no single device is flooded with
    connections.
    """
    findings = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        for device_findings in pool.map(lambda target: audit_device(target[0], target[1]), targets):
            findings.extend(device_findings)
    return findings


def write_report(findings: List[Finding], checked: int, stamp: str) -> None:
    """
    Save the findings as a readable Markdown report and a JSON file for later tools.

    A device's name is the one part of the report the device chose, so in
    the Markdown file it goes through common.markdown_safe().
    """
    folder = common.ensure_data_folder()

    with open(folder / f"port_audit_{stamp}.json", "w", encoding="utf-8") as handle:
        json.dump([asdict(f) for f in findings], handle, indent=2)

    order = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
    lines = [f"# HomeWatch port audit, {stamp}", "",
             f"Devices checked: {checked}. Open doors found: {len(findings)}.", ""]
    for f in sorted(findings, key=lambda item: (order[item.level], item.address)):
        lines += [f"## [{f.level}] {f.address} {common.markdown_safe(f.device_name)} - port {f.port}: {f.door_name}", "",
                  f"**What it means:** {f.meaning}", "",
                  f"**What to do:** {f.advice}", ""]
        if f.note:
            lines += [f"**Note:** {f.note}", ""]
    report_path = folder / f"port_audit_{stamp}.md"
    report_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"\nReport saved to {report_path}")


def main() -> None:
    """Read the command-line options and run the audit."""
    parser = argparse.ArgumentParser(description="Check your own devices for risky open ports.")
    parser.add_argument("--target", action="append",
                        help="A device address to check (can be repeated). Default: every device in your baseline.")
    parser.add_argument("--yes", action="store_true",
                        help="Skip the permission question (for scheduled runs you set up yourself).")
    options = parser.parse_args()

    common.print_banner("Port audit", "Find the open doors. Read-only: nothing is changed.")
    common.confirm_permission(skip_question=options.yes)

    targets = [(address, "") for address in options.target] if options.target else load_targets_from_baseline()

    # Safety rule: only private home-network addresses.
    allowed = [(a, n) for a, n in targets if common.is_private_home_address(a)]
    for address, _ in targets:
        if not common.is_private_home_address(address):
            print(f"Skipping {address}: not a private home-network address.")

    if not allowed:
        raise SystemExit("\nNothing to check: no private home-network addresses were given.")

    print(f"\nChecking {len(allowed)} device(s) for {len(DOORS_TO_CHECK)} risky doors each ...\n")
    findings = audit_devices(allowed)

    high = [f for f in findings if f.level == "HIGH"]
    print(f"\nOpen doors found: {len(findings)} ({len(high)} high-risk).")
    for f in high:
        print(f"\n  !! {f.address} {f.device_name}: port {f.port} ({f.door_name}) is OPEN")
        print(f"     {f.meaning}")
        print(f"     What to do: {f.advice}")

    on_this_computer = [f for f in findings if f.note]
    if on_this_computer:
        print(f"\nNote: {len(on_this_computer)} of these open doors are on this computer itself.")
        print(f"      {THIS_COMPUTER_NOTE}")

    write_report(findings, len(allowed), datetime.now().strftime("%Y%m%d_%H%M"))


if __name__ == "__main__":
    common.run_tool(main)
