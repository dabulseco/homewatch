"""
common.py - Shared helpers and safety rules for the HomeWatch toolkit.

WHAT THIS FILE DOES
-------------------
Every HomeWatch tool imports this file. It holds three kinds of things:

1. SAFETY RULES. HomeWatch only ever looks at *private* home-network
   addresses (the kind your router hands out, such as 192.168.1.25).
   It refuses to scan anything on the public internet, and it refuses
   to scan very large networks. These rules live here so that every
   tool follows the same ones.

2. NETWORK HELPERS. Small functions that work out "what is my home
   network?" and "is this address allowed?".

3. FILE LOCATIONS. Where results are saved (a folder called "data"
   next to the tools).

WHY THE SAFETY RULES MATTER
---------------------------
Scanning a network you do not own, or do not have permission to test,
can be illegal (in the United States, under the Computer Fraud and
Abuse Act and state laws). HomeWatch is built for ONE job: checking
your own home. The rules below make it hard to use it for anything
else by accident.

This file uses only Python's built-in standard library, so nothing
extra needs to be installed.
"""

import ipaddress   # Built-in: understands IP addresses and networks.
import socket      # Built-in: low-level network connections.
from pathlib import Path  # Built-in: handles file and folder paths.


# ---------------------------------------------------------------------------
# File locations
# ---------------------------------------------------------------------------

# The folder that contains the HomeWatch project (one level above this file).
PROJECT_FOLDER = Path(__file__).resolve().parent.parent

# Results (inventories, baselines, audit reports) are saved here.
DATA_FOLDER = PROJECT_FOLDER / "data"


def ensure_data_folder() -> Path:
    """Create the 'data' folder if it does not exist yet, and return it."""
    DATA_FOLDER.mkdir(parents=True, exist_ok=True)
    return DATA_FOLDER


# ---------------------------------------------------------------------------
# Safety rules
# ---------------------------------------------------------------------------

# The three blocks of addresses that are reserved for private networks
# (defined in the internet standard RFC 1918). Home routers always hand
# out addresses from one of these. Nothing on the public internet uses them.
PRIVATE_HOME_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]

# The largest network HomeWatch will scan in one go. A "/22" network holds
# 1,024 addresses, far more than any home needs. Typical homes use a "/24"
# (256 addresses). Refusing anything bigger keeps scans quick and polite.
SMALLEST_ALLOWED_PREFIX = 22


def is_private_home_address(address: str) -> bool:
    """
    Return True if `address` is a private home-network address.

    Example:
        is_private_home_address("192.168.1.20")  -> True
        is_private_home_address("8.8.8.8")       -> False (public internet)
        is_private_home_address("127.0.0.1")     -> False (this computer only)
    """
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        # Not a valid IP address at all (for example, a typo).
        return False
    return any(ip in network for network in PRIVATE_HOME_NETWORKS)


def check_network_is_safe_to_scan(network_text: str) -> ipaddress.IPv4Network:
    """
    Check that a network (written like "192.168.1.0/24") is one HomeWatch
    is allowed to scan. Return it as a network object if it is.

    Raises ValueError with a plain-English message if it is not allowed.
    """
    try:
        network = ipaddress.ip_network(network_text, strict=False)
    except ValueError:
        raise ValueError(
            f"'{network_text}' is not a valid network. "
            "Write it like 192.168.1.0/24."
        )

    # Rule 1: the whole network must sit inside one of the private ranges.
    if not any(network.subnet_of(private) for private in PRIVATE_HOME_NETWORKS):
        raise ValueError(
            f"{network} is not a private home network. HomeWatch only scans "
            "private addresses (10.x.x.x, 172.16-31.x.x or 192.168.x.x)."
        )

    # Rule 2: the network must not be unreasonably large.
    if network.prefixlen < SMALLEST_ALLOWED_PREFIX:
        raise ValueError(
            f"{network} contains {network.num_addresses:,} addresses, which is "
            f"more than a home network needs. Use /{SMALLEST_ALLOWED_PREFIX} "
            "or smaller (for example 192.168.1.0/24)."
        )

    return network


def confirm_permission(skip_question: bool = False) -> None:
    """
    Ask the person running the tool to confirm they own this network or
    have permission to test it. Stops the program if they do not agree.

    `skip_question=True` is used by scheduled runs on a Raspberry Pi,
    where the owner already confirmed when setting it up.
    """
    if skip_question:
        return

    print()
    print("HomeWatch only checks networks you own or have permission to test.")
    answer = input("Do you own this network or have permission to test it? Type YES to continue: ")
    if answer.strip().upper() != "YES":
        raise SystemExit("Stopped. Nothing was scanned.")


# ---------------------------------------------------------------------------
# Network helpers
# ---------------------------------------------------------------------------

def find_this_computers_address() -> str:
    """
    Work out this computer's private address on the home network.

    HOW IT WORKS: we ask the operating system which local address it
    *would* use to reach a public address (here 192.0.2.1, an address
    reserved for documentation). No data is actually sent; a UDP socket
    only picks a route when you call connect(), it does not transmit.
    """
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))
        return probe.getsockname()[0]
    finally:
        probe.close()


def guess_home_network() -> str:
    """
    Guess the home network from this computer's address.

    Almost every home router uses a "/24" network: the first three parts
    of the address are shared by every device, and the last part (0-255)
    is different for each one. So if this computer is 192.168.1.37, the
    home network is probably 192.168.1.0/24.

    If your router uses a different layout, pass --network explicitly.
    """
    my_address = find_this_computers_address()
    network = ipaddress.ip_network(f"{my_address}/24", strict=False)
    return str(network)


def print_banner(tool_name: str, purpose: str) -> None:
    """Print a short, friendly header at the start of each tool."""
    line = "=" * 64
    print(line)
    print(f" HomeWatch - {tool_name}")
    print(f" {purpose}")
    print(line)
