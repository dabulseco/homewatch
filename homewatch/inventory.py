"""
inventory.py - "Know what you own" (Chapter 10).

WHAT IT DOES
------------
Lists every device currently on your home network, with:
    - its IP address   (its current address on your network, e.g. 192.168.1.25)
    - its MAC address  (a hardware ID that usually stays the same)
    - its hostname     (the name it gives itself, if any, e.g. "Living-Room-TV")
    - its maker        (worked out from the MAC address, when possible)

Then it compares what it found with your saved "baseline" (your list of
known, trusted devices) and flags anything NEW.

HOW TO RUN IT (from the HomeWatch folder)
-----------------------------------------
    python3 -m homewatch.inventory                    # scan and compare
    python3 -m homewatch.inventory --update-baseline  # accept what is there now as "known good"
    python3 -m homewatch.inventory --network 192.168.0.0/24   # if the guess is wrong

HOW IT WORKS, STEP BY STEP
--------------------------
1. Work out your home network (for example 192.168.1.0/24).
2. "Knock" gently on every address by sending one tiny, harmless message
   to each. We do not care about replies. The point is that your computer
   has to look up each device's hardware address to send the message,
   and it remembers the answers in a table called the ARP table.
3. Read the ARP table, which the operating system already keeps.
4. Look up names and makers for each device.
5. Compare with the baseline and save the results.

IT IS READ-ONLY. It changes nothing on any device.

Only Python's built-in standard library is required. If you install the
optional package `mac-vendor-lookup`, maker names are filled in too:
    python3 -m pip install mac-vendor-lookup
"""

import argparse
import concurrent.futures
import csv
import json
import platform
import re
import socket
import subprocess
import uuid
from dataclasses import dataclass, asdict, field
from datetime import datetime
from typing import Dict, List, Optional

from homewatch import common


# ---------------------------------------------------------------------------
# A simple record for one device
# ---------------------------------------------------------------------------

@dataclass
class Device:
    """Everything HomeWatch knows about one device on the network."""
    ip: str                      # Current address, e.g. "192.168.1.25"
    mac: str                     # Hardware ID, e.g. "a4:2b:b0:12:34:56"
    hostname: str = ""           # Name the device reports, if any
    maker: str = ""              # Manufacturer guessed from the MAC address
    label: str = ""              # YOUR name for it, e.g. "Kitchen speaker" (you edit this)
    first_seen: str = ""         # When HomeWatch first saw it
    last_seen: str = ""          # When HomeWatch last saw it
    notes: List[str] = field(default_factory=list)  # Plain-English remarks


# ---------------------------------------------------------------------------
# Step 2: knock on every address
# ---------------------------------------------------------------------------

def knock(address: str) -> None:
    """
    Send one tiny UDP message to `address` on port 9 (the "discard" port,
    which exists to throw messages away). We ignore any reply or error.

    Why: to send anything, this computer must first learn the device's
    hardware (MAC) address, and it stores what it learns in its ARP table.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(0.2)
        sock.sendto(b"homewatch", (address, 9))
    except OSError:
        pass  # Nobody there, or the network refused: that's fine.
    finally:
        sock.close()


def knock_on_every_address(network) -> None:
    """Knock on every usable address in the network, 64 at a time."""
    addresses = [str(host) for host in network.hosts()]
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
        list(pool.map(knock, addresses))


# ---------------------------------------------------------------------------
# Step 3: read the ARP table
# ---------------------------------------------------------------------------

# A pattern that matches an IPv4 address such as 192.168.1.25.
IP_PATTERN = r"(\d{1,3}(?:\.\d{1,3}){3})"
# A pattern that matches a MAC address written with ":" or "-" between parts.
MAC_PATTERN = r"([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})"


def normalise_mac(raw_mac: str) -> str:
    """
    Write every MAC address the same way: lowercase, two digits per part,
    separated by colons. Different systems print them differently:
        macOS:    a4:2b:b0:1:2:3
        Windows:  A4-2B-B0-01-02-03
    Both become:  a4:2b:b0:01:02:03
    """
    parts = re.split(r"[:-]", raw_mac.strip().lower())
    return ":".join(part.zfill(2) for part in parts)


def is_real_device_mac(mac: str) -> bool:
    """
    Skip entries that are not real devices:
        ff:ff:ff:ff:ff:ff  = "broadcast" (a message to everyone)
        01:00:5e:...       = "multicast" (a message to a group)
        00:00:00:00:00:00  = an unfinished lookup
    """
    if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        return False
    if mac.startswith("01:00:5e") or mac.startswith("33:33"):
        return False
    return True


def parse_arp_output(text: str) -> Dict[str, str]:
    """
    Turn the text printed by the operating system's ARP command into a
    dictionary of {ip_address: mac_address}.

    It understands the three common layouts:
        macOS / Linux `arp -an`:
            ? (192.168.1.1) at a4:2b:b0:1:2:3 on en0 ifscope [ethernet]
        Windows `arp -a`:
            192.168.1.1          a4-2b-b0-01-02-03     dynamic
        Linux `ip neigh`:
            192.168.1.1 dev eth0 lladdr a4:2b:b0:01:02:03 REACHABLE
    """
    found = {}
    for line in text.splitlines():
        ip_match = re.search(IP_PATTERN, line)
        mac_match = re.search(MAC_PATTERN, line)
        if not ip_match or not mac_match:
            continue  # Lines such as "(incomplete)" or headers.
        mac = normalise_mac(mac_match.group(1))
        if is_real_device_mac(mac):
            found[ip_match.group(1)] = mac
    return found


def read_arp_table() -> Dict[str, str]:
    """
    Ask the operating system for its ARP table and parse it.
    Tries the right command for Windows, macOS or Linux.
    """
    system = platform.system()
    if system == "Windows":
        commands = [["arp", "-a"]]
    else:
        commands = [["arp", "-an"], ["ip", "neigh"]]

    for command in commands:
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=15)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue  # That command isn't available here; try the next one.
        table = parse_arp_output(result.stdout)
        if table:
            return table
    return {}


# ---------------------------------------------------------------------------
# Step 4: names and makers
# ---------------------------------------------------------------------------

# Name lookups can be slow, so they run on a few helper threads that are
# shared by the whole inventory (made on first use). Sharing them means a
# large network cannot make HomeWatch start hundreds of threads at once.
_LOOKUP_HELPERS = None


def lookup_hostname(address: str, wait_seconds: float = 2.0) -> str:
    """
    Ask the network for the device's name (a "reverse DNS" lookup).
    Many home routers answer with the name the device gave itself.
    Gives up after `wait_seconds` and returns "" if there is no name.

    The device chose the name, so it is cleaned of hidden control
    characters before HomeWatch uses it (see common.clean_text).
    """
    global _LOOKUP_HELPERS
    if _LOOKUP_HELPERS is None:
        _LOOKUP_HELPERS = concurrent.futures.ThreadPoolExecutor(max_workers=8)
    future = _LOOKUP_HELPERS.submit(socket.gethostbyaddr, address)
    try:
        return common.clean_text(future.result(timeout=wait_seconds)[0], 253)
    except Exception:
        future.cancel()  # Don't wait for a slow lookup; just move on.
        return ""


def is_randomised_mac(mac: str) -> bool:
    """
    Many phones and laptops now use a *random* MAC address on each Wi-Fi
    network, for privacy. Those addresses have a special marker: the
    second hexadecimal digit is 2, 6, A or E. They cannot be traced to a
    maker, and they can change, so we point that out to the reader.
    """
    return len(mac) >= 2 and mac[1] in "26ae"


def lookup_maker(mac: str) -> str:
    """
    Guess the device's manufacturer from the first half of its MAC
    address, which is assigned to manufacturers by the IEEE.

    Uses the optional `mac-vendor-lookup` package if it is installed;
    otherwise returns a helpful note.
    """
    if is_randomised_mac(mac):
        return "private (randomised) address - often a phone, tablet or laptop"
    try:
        from mac_vendor_lookup import MacLookup  # Optional package.
        return common.clean_text(MacLookup().lookup(mac), 80)
    except ImportError:
        return "unknown (install mac-vendor-lookup to see makers)"
    except Exception:
        return "unknown maker"


# ---------------------------------------------------------------------------
# Step 5: baseline comparison and saving
# ---------------------------------------------------------------------------

BASELINE_FILE = "baseline.json"


def load_baseline() -> Dict[str, dict]:
    """Load the saved baseline: a dictionary of {mac_address: device_details}."""
    path = common.DATA_FOLDER / BASELINE_FILE
    if not path.exists():
        return {}
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def save_baseline(devices: List[Device], old_baseline: Dict[str, dict]) -> None:
    """
    Save today's devices as the new baseline, KEEPING any labels you typed
    into the old baseline file, and keeping devices that are simply
    switched off today.
    """
    merged = dict(old_baseline)
    for device in devices:
        record = asdict(device)
        previous = old_baseline.get(device.mac, {})
        record["label"] = previous.get("label", "")
        record["first_seen"] = previous.get("first_seen", device.first_seen)
        record["notes"] = []  # Notes are recalculated on every run.
        merged[device.mac] = record

    path = common.ensure_data_folder() / BASELINE_FILE
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(merged, handle, indent=2, sort_keys=True)
    print(f"\nBaseline saved to {path}")
    print("Tip: open that file and type a friendly name into each \"label\".")


def save_inventory_csv(devices: List[Device], stamp: str) -> None:
    """
    Save today's list as a spreadsheet-friendly CSV file.

    Every cell goes through common.spreadsheet_safe(), so a device that
    names itself like a spreadsheet formula is saved as plain text.
    """
    path = common.ensure_data_folder() / f"inventory_{stamp}.csv"
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["ip", "mac", "hostname", "maker", "label", "notes"])
        for d in devices:
            row = [d.ip, d.mac, d.hostname, d.maker, d.label, " | ".join(d.notes)]
            writer.writerow([common.spreadsheet_safe(cell) for cell in row])
    print(f"Today's list saved to {path}")


# ---------------------------------------------------------------------------
# Putting it together
# ---------------------------------------------------------------------------

# What HomeWatch writes in the "Maker" column for the computer it is running on.
THIS_COMPUTER = "this computer (running HomeWatch)"


def take_inventory(network_text: Optional[str] = None) -> List[Device]:
    """
    Run steps 1-4 and return a list of Device records.

    ONE LINE IN THE LIST IS THE COMPUTER RUNNING HOMEWATCH, and it is
    easy to mistake for a stranger. Some systems (Macs among them) list
    their own address in their table of neighbours, usually with no name;
    others leave themselves out. Either way, HomeWatch finds its own
    address and labels that line "this computer", so you are never left
    wondering about the laptop in front of you.
    """
    network = common.check_network_is_safe_to_scan(network_text or common.guess_home_network())
    print(f"\nLooking for devices on {network} ...")

    knock_on_every_address(network)
    arp_table = read_arp_table()
    my_address = common.find_this_computers_address()
    my_name = common.clean_text(socket.gethostname(), 253)

    now = datetime.now().isoformat(timespec="minutes")
    addresses_in_network = {str(host) for host in network.hosts()}
    devices = []
    for ip, mac in sorted(arp_table.items(), key=lambda item: tuple(int(p) for p in item[0].split("."))):
        if not common.is_private_home_address(ip) or ip not in addresses_in_network:
            continue  # Ignore entries from other networks (e.g. a VPN).
        if ip == my_address:
            # This computer, listed in its own table (as a Mac does).
            devices.append(Device(ip=ip, mac=mac, hostname=my_name, maker=THIS_COMPUTER,
                                  first_seen=now, last_seen=now))
            continue
        devices.append(Device(
            ip=ip, mac=mac,
            hostname=lookup_hostname(ip),
            maker=lookup_maker(mac),
            first_seen=now, last_seen=now,
        ))

    # This computer, when its own table leaves it out (as Windows and Linux do): add it by hand.
    if my_address in addresses_in_network and my_address not in arp_table:
        devices.append(Device(ip=my_address, mac=this_computers_mac(), hostname=my_name,
                              maker=THIS_COMPUTER, first_seen=now, last_seen=now))
    return devices


def this_computers_mac() -> str:
    """
    This computer's own hardware address, as Python reports it.
    (If the computer uses a private Wi-Fi address, this may be a different
    one; that's fine, it is only used to recognise this computer next time.)
    """
    number = uuid.getnode()
    return ":".join(f"{(number >> shift) & 0xff:02x}" for shift in range(40, -1, -8))


def compare_with_baseline(devices: List[Device], baseline: Dict[str, dict]) -> List[Device]:
    """
    Add labels from the baseline, and a note to every device that is NEW.
    On the very first run there is no baseline yet, so nothing is "new":
    everything simply becomes the starting list.
    """
    new_devices = []
    for device in devices:
        known = baseline.get(device.mac)
        if known:
            device.label = known.get("label", "")
            device.first_seen = known.get("first_seen", device.first_seen)
        elif baseline:
            device.notes.append("NEW - not in your baseline. Find out what this is.")
            new_devices.append(device)
        if is_randomised_mac(device.mac):
            device.notes.append("Randomised address: it may show as 'new' after it reconnects.")
    return new_devices


def print_table(devices: List[Device]) -> None:
    """Print the devices as a simple table on screen."""
    print(f"\nFound {len(devices)} device(s):\n")
    print(f"{'IP address':<16} {'MAC address':<18} {'Label / name':<28} Maker")
    print("-" * 96)
    for d in devices:
        name = d.label or d.hostname or "(no name)"
        flag = "  <-- NEW" if any(n.startswith("NEW") for n in d.notes) else ""
        print(f"{d.ip:<16} {d.mac:<18} {name[:27]:<28} {d.maker[:40]}{flag}")


def main() -> None:
    """Read the command-line options and run the inventory."""
    parser = argparse.ArgumentParser(description="List the devices on your home network and spot new ones.")
    parser.add_argument("--network", help="Your home network, e.g. 192.168.1.0/24 (guessed if left out).")
    parser.add_argument("--update-baseline", action="store_true",
                        help="Accept the devices found now as your 'known good' list.")
    parser.add_argument("--yes", action="store_true",
                        help="Skip the permission question (for scheduled runs you set up yourself).")
    options = parser.parse_args()

    common.print_banner("Inventory", "Know what you own. Read-only: nothing is changed.")
    common.confirm_permission(skip_question=options.yes)

    try:
        devices = take_inventory(options.network)
    except ValueError as problem:
        # A safety rule said no. Show the plain-English reason, not a crash.
        raise SystemExit(f"\nStopped: {problem}")
    baseline = load_baseline()

    if not baseline:
        print("\nNo baseline yet. This first list will become your baseline.")
        options.update_baseline = True

    new_devices = compare_with_baseline(devices, baseline)
    print_table(devices)

    stamp = datetime.now().strftime("%Y%m%d_%H%M")
    save_inventory_csv(devices, stamp)

    if baseline and new_devices:
        print(f"\n{len(new_devices)} new device(s). For each one, ask: do I recognise it?")
        print("If yes, run again with --update-baseline. If not, see Chapter 10.")
    elif baseline:
        print("\nNo new devices since your baseline.")

    if options.update_baseline:
        save_baseline(devices, baseline)


if __name__ == "__main__":
    main()
