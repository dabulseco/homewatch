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
6. Bring the baseline's ADDRESSES up to date for the devices it already
   knows (a router can lend a device a different address from one week
   to the next). A device that is NEW is never added this way: that
   takes --update-baseline, which is your decision.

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
import time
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


# How long to wait, after the last knock, before reading the ARP table.
#
# WHY: a knock is sent in a few thousandths of a second, but the device's
# answer to "what is your hardware address?" can take much longer. Phones
# and other battery-powered Wi-Fi devices doze between messages and wake
# only every few tenths of a second. Reading the table at once missed
# them, and the next run then reported them as NEW.
SETTLE_SECONDS = 1.0


def knock_on_every_address(network) -> None:
    """Knock on every usable address in the network, 64 at a time, then wait a moment for the answers."""
    addresses = [str(host) for host in network.hosts()]
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
        list(pool.map(knock, addresses))
    time.sleep(SETTLE_SECONDS)


# ---------------------------------------------------------------------------
# Step 3: read the ARP table
# ---------------------------------------------------------------------------

# A pattern that matches an IPv4 address such as 192.168.1.25.
IP_PATTERN = r"(\d{1,3}(?:\.\d{1,3}){3})"
# A pattern that matches a MAC address written with ":" or "-" between parts.
MAC_PATTERN = r"([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})"


def normalize_mac(raw_mac: str) -> str:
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
        mac = normalize_mac(mac_match.group(1))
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


def is_randomized_mac(mac: str) -> bool:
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
    if is_randomized_mac(mac):
        return "private (randomized) address - often a phone, tablet or laptop"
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
    """
    Load the saved baseline: a dictionary of {mac_address: device_details}.

    This is the file you edit by hand to type in labels, so a typing
    slip in it gets a plain explanation (see common.read_json_file).
    """
    return common.read_json_file(common.DATA_FOLDER / BASELINE_FILE, if_missing={})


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
        earlier_mac = earlier_address_of_this_computer(device, old_baseline)
        if earlier_mac:
            # This computer, under the hardware address it had before:
            # carry its label over and drop the out-of-date entry.
            previous = old_baseline[earlier_mac]
            merged.pop(earlier_mac, None)
        record["label"] = previous.get("label", "")
        record["first_seen"] = previous.get("first_seen", device.first_seen)
        record["notes"] = []  # Notes are recalculated on every run.
        merged[device.mac] = record

    path = common.ensure_data_folder() / BASELINE_FILE
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(merged, handle, indent=2, sort_keys=True)
    print(f"\nBaseline saved to {path}")
    print("Tip: open that file and type a friendly name into each \"label\".")


def refresh_baseline(devices: List[Device], baseline: Dict[str, dict]) -> Dict[str, dict]:
    """
    Bring the baseline up to date with today's inventory WITHOUT accepting
    any new device, save it if anything changed, and return it.

    For each device seen today that the baseline already knows, the
    address, name, maker and "last seen" time are replaced with today's.
    Your label and the "first seen" date are kept.

    WHY: the baseline used to keep the IP address a device had on the day
    the baseline was saved. A router can lend the device a different
    address later, and lend the old one to something else. The port audit
    then knocked on out-of-date addresses: it found nothing at the old
    address of a laptop that had moved, and could have credited one
    device's open door to another.

    ONE DEVICE IS ADDED: the computer HomeWatch is running on, if the
    baseline does not hold it yet (for example, a baseline copied from
    another computer). You are sitting at it, so it is not a stranger.

    A device that is NEW is left out on purpose. Accepting a device is
    your decision, made with --update-baseline.
    """
    refreshed = dict(baseline)
    for device in devices:
        earlier_mac = earlier_address_of_this_computer(device, baseline)
        known = baseline.get(device.mac) or baseline.get(earlier_mac)
        if known is None and device.maker != THIS_COMPUTER:
            continue  # A new device: not ours to accept.
        record = asdict(device)
        record["label"] = (known or {}).get("label", "")
        record["first_seen"] = (known or {}).get("first_seen", device.first_seen)
        record["notes"] = []  # Notes are recalculated on every run.
        # If today's run could not name the maker (the optional maker list is
        # not installed on this computer) but an earlier run could, keep the name.
        earlier_maker = (known or {}).get("maker", "")
        if device.maker.startswith("unknown") and earlier_maker and earlier_maker != THIS_COMPUTER:
            record["maker"] = earlier_maker
        refreshed.pop(earlier_mac, None)   # This computer under an out-of-date hardware address, if any.
        refreshed[device.mac] = record

    # A known device that was NOT seen today may have lost its address to a
    # device that WAS. It is no longer at that address, so the address is
    # taken off its entry (the entry and its label stay). Otherwise the port
    # audit would knock there and credit whatever it found to the absent device.
    holder_today = {device.ip: device.mac for device in devices}
    for mac, record in list(refreshed.items()):
        holder = holder_today.get(record.get("ip"))
        if holder and holder != mac:
            refreshed[mac] = dict(record, ip="")

    if refreshed != baseline:
        path = common.ensure_data_folder() / BASELINE_FILE
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(refreshed, handle, indent=2, sort_keys=True)
    return refreshed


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
    their own address in their table of neighbors, usually with no name;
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
        devices.append(Device(ip=my_address, mac=this_computers_mac(my_address), hostname=my_name,
                              maker=THIS_COMPUTER, first_seen=now, last_seen=now))
    return devices


# A hardware address standing on its own: six two-digit parts joined by ":"
# or "-", with nothing longer attached. (The system listings also contain
# longer codes built the same way, and those must not be mistaken for one.)
WHOLE_MAC_PATTERN = r"(?<![0-9A-Fa-f:-])((?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})(?![0-9A-Fa-f:-])"


def find_adapter_mac(listing: str, my_address: str) -> str:
    """
    Read the operating system's list of network adapters and return the
    hardware address of the adapter that holds `my_address`.

    Returns "" if no adapter in the listing holds that address.

    All three systems print the list the same general way: one block per
    adapter, where the block's first line starts at the left edge and
    its detail lines are indented. Inside a block, the hardware address
    comes before the addresses the adapter holds:

        Windows `ipconfig /all`:
            Wireless LAN adapter Wi-Fi:
               Physical Address. . . . . . . . . : 4C-0F-3E-3C-71-C5
               IPv4 Address. . . . . . . . . . . : 192.168.1.37(Preferred)
        macOS `ifconfig`:
            en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500
                ether a4:2b:b0:01:02:03
                inet 192.168.1.37 netmask 0xffffff00 broadcast 192.168.1.255
        Linux `ip addr`:
            2: wlan0: <BROADCAST,MULTICAST,UP> mtu 1500
                link/ether a4:2b:b0:01:02:03 brd ff:ff:ff:ff:ff:ff
                inet 192.168.1.37/24 brd 192.168.1.255 scope global wlan0

    So we do not need to understand the words (which differ by system
    and by language). We only split the text into blocks, find the block
    that mentions our address, and take the first hardware address in it.
    """
    if not my_address:
        return ""
    # Our address as a whole: "192.168.1.3" must not match inside "192.168.1.37".
    address_pattern = r"(?<![\d.])" + re.escape(my_address) + r"(?![\d.]*\d)"

    blocks, current = [], []
    for line in listing.splitlines():
        starts_a_block = bool(line) and not line[0].isspace()
        if starts_a_block and current:
            blocks.append("\n".join(current))
            current = []
        current.append(line)
    if current:
        blocks.append("\n".join(current))

    for block in blocks:
        if not re.search(address_pattern, block):
            continue
        for raw_mac in re.findall(WHOLE_MAC_PATTERN, block):
            mac = normalize_mac(raw_mac)
            if is_real_device_mac(mac):
                return mac
    return ""


def this_computers_mac(my_address: str = "") -> str:
    """
    The hardware address of the network adapter this computer uses on
    the home network.

    WHY THIS NEEDS CARE: a computer can have several network adapters,
    and not all of them are real. A laptop has Wi-Fi and often a cable
    socket; a Windows computer that runs virtual machines or Linux tools
    also has "virtual" adapters that exist only in software. Python's
    quick answer (uuid.getnode) returns whichever adapter it meets
    first. On Windows that is often a virtual one, so the inventory
    recorded an address no other device on the network could see.

    So we ask the operating system to list its adapters and pick the one
    that holds `my_address`, this computer's address on the home
    network. If the list cannot be read, we fall back to Python's quick
    answer. Either way the address is only used to recognize this
    computer next time; nothing is sent anywhere.
    """
    if platform.system() == "Windows":
        commands = [["ipconfig", "/all"]]
    else:
        commands = [["ip", "addr"], ["ifconfig"]]   # Linux first, then macOS (and older Linux).

    for command in commands:
        try:
            result = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            continue  # That command isn't available here; try the next one.
        mac = find_adapter_mac(result.stdout, my_address)
        if mac:
            return mac

    # Fallback: Python's quick answer, written the same way as every other address.
    number = uuid.getnode()
    return ":".join(f"{(number >> shift) & 0xff:02x}" for shift in range(40, -1, -8))


def earlier_address_of_this_computer(device: Device, baseline: Dict[str, dict]) -> str:
    """
    If `device` is this computer and the baseline holds this computer
    under a DIFFERENT hardware address, return that earlier address.
    Otherwise return "".

    WHY: a computer's hardware address can change. Phones and laptops
    use "private" Wi-Fi addresses that are replaced from time to time,
    and versions of HomeWatch before 0.3.5 could record a Windows
    computer under a virtual adapter's address. Without this check, the
    computer you are sitting at would be reported as a NEW device.

    The earlier entry must be marked "this computer" AND share this
    computer's name or network address, so that an entry written by
    some other computer is never taken for this one.
    """
    if device.maker != THIS_COMPUTER or device.mac in baseline:
        return ""
    for mac, record in baseline.items():
        if record.get("maker") != THIS_COMPUTER:
            continue
        same_name = bool(device.hostname) and record.get("hostname") == device.hostname
        same_place = record.get("ip") == device.ip
        if same_name or same_place:
            return mac
    return ""


def compare_with_baseline(devices: List[Device], baseline: Dict[str, dict]) -> List[Device]:
    """
    Add labels from the baseline, and a note to every device that is NEW.
    On the very first run there is no baseline yet, so nothing is "new":
    everything simply becomes the starting list. The computer HomeWatch
    runs on is never reported as new.
    """
    new_devices = []
    for device in devices:
        known = baseline.get(device.mac) or baseline.get(earlier_address_of_this_computer(device, baseline))
        if known:
            device.label = known.get("label", "")
            device.first_seen = known.get("first_seen", device.first_seen)
        elif device.maker == THIS_COMPUTER:
            # The computer HomeWatch is running on is never a stranger, even
            # when the baseline has not met it (a baseline copied from another
            # computer, say). It is added to the baseline by refresh_baseline().
            pass
        elif baseline:
            device.notes.append("NEW - not in your baseline. Find out what this is.")
            new_devices.append(device)
        if is_randomized_mac(device.mac):
            device.notes.append("Randomized address: it may show as 'new' after it reconnects.")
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
        print(f"\n{len(new_devices)} new device(s). For each one, ask: do I recognize it?")
        print("If yes, run again with --update-baseline. If not, see Chapter 10.")
    elif baseline:
        print("\nNo new devices since your baseline.")

    if options.update_baseline:
        save_baseline(devices, baseline)
    else:
        # Not accepting anything new, but keep the known devices' addresses current.
        refresh_baseline(devices, baseline)


if __name__ == "__main__":
    common.run_tool(main)
