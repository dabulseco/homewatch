"""
common.py - Shared helpers and safety rules for the HomeWatch toolkit.

WHAT THIS FILE DOES
-------------------
Every HomeWatch tool imports this file. It holds four kinds of things:

1. SAFETY RULES. HomeWatch only ever looks at *private* home-network
   addresses (the kind your router hands out, such as 192.168.1.25).
   It refuses to scan anything on the public internet, and it refuses
   to scan very large networks. These rules live here so that every
   tool follows the same ones.

2. NETWORK HELPERS. Small functions that work out "what is my home
   network?" and "is this address allowed?".

3. FILE LOCATIONS. Where results are saved (a folder called "data"
   next to the tools), kept private to your account on this computer.

4. TWO GUARDS FOR ANYTHING A DEVICE SAYS. Devices on your network are
   not all trustworthy; that is the reason this toolkit exists. So:
     - clean_text() strips hidden control characters out of any name,
       page title or other text a device supplied, before HomeWatch
       shows it or saves it.
     - open_web_address() fetches a web address WITHOUT following a
       redirect and (by default) without using a proxy, so a device
       cannot bounce HomeWatch to an address you never chose.

WHY THE SAFETY RULES MATTER
---------------------------
Scanning a network you do not own, or do not have permission to test,
can be illegal (in the United States, under the Computer Fraud and
Abuse Act and state laws). HomeWatch is built for ONE job: checking
your own home. The rules below make it hard to use it for anything
else by accident.

5. PLAIN MESSAGES FOR EVERYDAY PROBLEMS. A file you edited by hand that
   has a typing slip in it, or a computer that is not connected to any
   network, should produce one clear sentence, not a page of Python
   error text. read_json_file() and run_tool() see to that.

This file uses only Python's built-in standard library, so nothing
extra needs to be installed.
"""

import ipaddress   # Built-in: understands IP addresses and networks.
import json        # Built-in: reads and writes the files HomeWatch saves.
import os          # Built-in: file permissions.
import socket      # Built-in: low-level network connections.
import ssl         # Built-in: encrypted (https) connections.
import threading   # Built-in: lets one task run while another keeps time.
import unicodedata  # Built-in: knows what kind of character each character is.
import urllib.parse    # Built-in: takes a web address apart.
import urllib.request  # Built-in: fetches web addresses.
from pathlib import Path  # Built-in: handles file and folder paths.


# ---------------------------------------------------------------------------
# File locations
# ---------------------------------------------------------------------------

# The folder that contains the HomeWatch project (one level above this file).
PROJECT_FOLDER = Path(__file__).resolve().parent.parent

# Results (inventories, baselines, audit reports) are saved here.
DATA_FOLDER = PROJECT_FOLDER / "data"


def ensure_data_folder() -> Path:
    """
    Create the 'data' folder if it does not exist yet, and return it.

    The folder holds a map of your home (device names, addresses, your
    alert address), so it is made private: only your own account on this
    computer may open it. "0o700" is the standard code for "the owner may
    read, write and enter; nobody else may do anything". On Windows this
    setting has no effect: there, keep HomeWatch inside your own user
    folder, which Windows already keeps private to your account.
    """
    DATA_FOLDER.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(DATA_FOLDER, 0o700)
    except OSError:
        pass  # Some file systems (a USB stick, a network drive) have no such setting.
    return DATA_FOLDER


# ---------------------------------------------------------------------------
# Guard 1: clean any text a device supplied
# ---------------------------------------------------------------------------

def clean_text(value, limit: int = 200, keep_line_breaks: bool = False) -> str:
    """
    Make text that came from a device safe to show and to save.

    A device chooses its own name, its web page's title and the names it
    looks up. A hostile device could hide "control characters" in them:
    invisible codes that can clear your terminal window, recolor text,
    or make a line read differently from what was really sent. This
    function removes every such character and keeps the visible text.

    - `limit` cuts very long text (no real device name needs 200 characters).
    - `keep_line_breaks=True` keeps new lines and tabs, for longer text
      such as the AI helper's summary.

    Example:
        clean_text("Living Room TV" + chr(27) + "[2J")  ->  "Living Room TV [2J"
        (chr(27) is the invisible "escape" code; "[2J" after it means
        "clear the screen". With the code gone, the rest is harmless text.)
    """
    text = "" if value is None else str(value)
    if text.isprintable():
        # The usual case: nothing hidden in it. (Python's isprintable() is
        # False if even one control or invisible character is present.)
        return (text if keep_line_breaks else " ".join(text.split()))[:limit]
    kept = []
    for character in text:
        if keep_line_breaks and character in "\n\t":
            kept.append(character)
        elif unicodedata.category(character).startswith("C"):
            # Category "C" covers control codes, invisible formatting marks
            # (including the ones that reverse the direction of text) and
            # characters with no meaning. Replace each with a space.
            kept.append(" ")
        else:
            kept.append(character)
    cleaned = "".join(kept)
    if not keep_line_breaks:
        cleaned = " ".join(cleaned.split())  # Tidy runs of spaces into one.
    return cleaned[:limit]


# Spreadsheet programs treat a cell that starts with one of these characters
# as a FORMULA to run, not as text to show.
FORMULA_STARTERS = ("=", "+", "-", "@")


def spreadsheet_safe(value) -> str:
    """
    Make one value safe to save in a CSV file that will be opened in a
    spreadsheet program (Excel, Numbers, Google Sheets).

    A device could name itself something like  =HYPERLINK("http://...")
    and a spreadsheet would treat that as a formula. Putting a single
    quote in front tells every spreadsheet program "this is plain text".

    Example:
        spreadsheet_safe("=SUM(A1)")   ->  "'=SUM(A1)"
        spreadsheet_safe("epson.lan")  ->  "epson.lan"   (unchanged)
    """
    text = clean_text(value, limit=500)
    return "'" + text if text.startswith(FORMULA_STARTERS) else text


def undo_spreadsheet_safe(text: str) -> str:
    """Take off the quote that spreadsheet_safe() added, when reading a CSV back."""
    return text[1:] if text.startswith("'") and text[1:].startswith(FORMULA_STARTERS) else text


# HomeWatch's reports are saved as Markdown (.md) files: plain text in
# which a few characters carry instructions for programs that display it
# ("this is a link", "this is a picture", "this is a table column").
MARKDOWN_SPECIALS = "\\`[]<>|"


def markdown_safe(value, limit: int = 200) -> str:
    """
    Make text that came from a device safe to place in a Markdown report.

    Opened in a plain text editor, a report is just text. Opened in a
    program that DISPLAYS Markdown (many note-taking and code editors
    do), a device that named itself

        ![x](http://tracker.example/pixel.png)

    would have that picture fetched from the internet the moment you
    looked at the report, and a name containing "|" would break a table
    apart. Putting a backslash in front of the few characters that make
    links, pictures, web-page tags, code and table columns tells every
    such program "show this character; do not act on it".

    Example:
        markdown_safe("[click](http://x.example)")  ->  "\\[click\\](http://x.example)"
        markdown_safe("Living-Room_TV.lan")         ->  "Living-Room_TV.lan"   (unchanged)

    Hidden control characters are removed first (see clean_text).
    """
    text = clean_text(value, limit)
    return "".join("\\" + character if character in MARKDOWN_SPECIALS else character for character in text)


# ---------------------------------------------------------------------------
# Guard 2: fetch a web address without being sent somewhere else
# ---------------------------------------------------------------------------

class RedirectRefused(OSError):
    """
    Raised when a web address answers "go to this other address instead".
    HomeWatch never follows such a redirect by itself. `target` holds the
    address it was told to go to, so the caller can decide what to do.
    """

    def __init__(self, code: int, target: str):
        super().__init__(f"the address answered with a redirect ({code}) to {clean_text(target)}")
        self.code = code
        self.target = target


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Tells Python's web library to stop, instead of following a redirect."""

    def redirect_request(self, request, response, code, message, headers, new_address):
        response.close()
        raise RedirectRefused(code, new_address)


def open_web_address(request, timeout: float, use_proxy: bool = False, check_certificate: bool = True):
    """
    Open one web address and return the response, with two safety rules
    that Python's ordinary urlopen() does not apply:

    1. NO REDIRECTS. If the address answers "go somewhere else", this
       raises RedirectRefused. Without this rule, a device in your home
       could answer a harmless question with "ask this internet address
       instead", and your computer would obey.

    2. NO PROXY, unless `use_proxy=True`. A proxy is a middleman that some
       computers are set up to send web traffic through. Questions to
       devices in your home, or to a program on this computer, must go
       straight there, never via a middleman. Only the optional phone
       alert, which is meant to leave your home, may use one.

    3. WEB ADDRESSES ONLY. The address must start with http:// or
       https://. Python's web library can also open files on this
       computer ("file://...") and a few older kinds of address. No
       HomeWatch tool needs those, so they are refused here, once, for
       every tool.

    `request` is a web address or a urllib Request. `check_certificate=False`
    is for home devices, which use self-made certificates; use it only to
    read a page, never to send anything private.
    """
    address = request.full_url if isinstance(request, urllib.request.Request) else str(request)
    if urllib.parse.urlsplit(address).scheme.lower() not in ("http", "https"):
        raise ValueError(f"HomeWatch only opens web addresses (http or https), not '{clean_text(address, 80)}'.")
    handlers = [_RefuseRedirects()]
    if not use_proxy:
        handlers.append(urllib.request.ProxyHandler({}))  # {} means "no proxy at all".
    if not check_certificate:
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    return urllib.request.build_opener(*handlers).open(request, timeout=timeout)


def give_up_after(seconds: float, task, otherwise):
    """
    Run `task()` and return its result, but wait no longer than `seconds`.
    If it has not finished by then (or it fails), return `otherwise`.

    WHY: Python's ordinary time limit on a network request applies to each
    small step, not to the whole request. A hostile device could answer
    one byte at a time, never quite slow enough to trip that limit, and
    keep HomeWatch waiting for hours. This puts a limit on the whole job.

    The task runs on a helper thread. If we give up on it, the helper is
    simply left behind (it is marked "daemon", which means it cannot keep
    the program alive) and HomeWatch moves on to the next device.
    """
    result = [otherwise]

    def work():
        try:
            result[0] = task()
        except Exception:
            pass  # A failed task counts the same as one that found nothing.

    helper = threading.Thread(target=work, daemon=True)
    helper.start()
    helper.join(seconds)
    return result[0]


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

    # HomeWatch works with the common "IPv4" addresses (four numbers with
    # dots). The newer, longer "IPv6" addresses are not supported.
    if network.version != 4:
        raise ValueError(
            f"'{network_text}' is an IPv6 network. HomeWatch only scans the "
            "ordinary kind, written like 192.168.1.0/24."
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

    `skip_question=True` is used by scheduled runs on the monitoring computer,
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

class NotConnected(OSError):
    """Raised when this computer has no network to look at (Wi-Fi off, cable out)."""


def find_this_computers_address() -> str:
    """
    Work out this computer's private address on the home network.

    HOW IT WORKS: we ask the operating system which local address it
    *would* use to reach a public address (here 192.0.2.1, an address
    reserved for documentation). No data is actually sent; a UDP socket
    only picks a route when you call connect(), it does not transmit.

    If the computer is not connected to any network, the operating
    system has no answer to give. That raises NotConnected, which
    run_tool() below turns into one plain sentence.
    """
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))
        return probe.getsockname()[0]
    except OSError:
        raise NotConnected("This computer does not seem to be connected to a network. "
                           "Turn Wi-Fi on (or plug the cable in), join your home network, and try again.") from None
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


# ---------------------------------------------------------------------------
# Plain messages for everyday problems
# ---------------------------------------------------------------------------

def read_json_file(path: Path, if_missing=None):
    """
    Read one of HomeWatch's saved files (they are in a format called
    JSON) and return what it holds. If the file is not there, return
    `if_missing`.

    WHY THIS NEEDS CARE: the book asks you to open data/baseline.json
    and type a friendly name for each device. JSON is strict. One
    missing comma, or one pair of "curly" quotes (which some text
    editors put in by themselves), and the file can no longer be read.
    Without this function, every tool would then stop with a page of
    Python error text. With it, you are told which file, which line,
    and what the usual causes are.
    """
    if not path.exists():
        return if_missing
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as problem:
        where = (f"near line {problem.lineno}, character {problem.colno}"
                 if isinstance(problem, json.JSONDecodeError) else "somewhere in the file")
        raise SystemExit(
            f"\nHomeWatch could not read {path}\n"
            f"The file has a typing slip in it, {where}.\n"
            "If you edited it by hand, the usual causes are:\n"
            "  - curly quotes where straight quotes (\") are needed. Some editors, such as TextEdit\n"
            "    on a Mac, swap them in as you type. Use a plain-text editor, or turn \"smart quotes\" off;\n"
            "  - a comma missing between two entries, or an extra one after the last entry;\n"
            "  - a quote mark or bracket deleted by accident.\n"
            "Correct that line and run the command again. HomeWatch changed nothing."
        ) from None


def newest_at_each_address(baseline: dict) -> dict:
    """
    Turn the baseline (filed by hardware address) into a dictionary filed
    by IP address: {ip_address: device_details}, with each device's
    hardware address added to its details as "mac".

    WHY THIS NEEDS CARE: a router lends each device an IP address and can
    lend the same address to a different device later. The baseline keeps
    devices that are switched off, so two entries can show the SAME IP
    address: an old phone that had it last month, and the TV that has it
    today. Where that happens we keep the one seen most recently, because
    that is the device at the address now. Without this rule the port
    audit knocked on such an address twice and could credit the TV's open
    door to the phone.
    """
    by_address = {}
    for mac, record in sorted(baseline.items()):
        if not isinstance(record, dict) or not record.get("ip"):
            continue  # Not a device entry, or one with no address: nothing to file.
        holder = by_address.get(record["ip"])
        if holder is None or str(record.get("last_seen", "")) > str(holder.get("last_seen", "")):
            by_address[record["ip"]] = dict(record, mac=mac)
    return by_address


def run_tool(main) -> None:
    """
    Run one tool's main() function. Every HomeWatch tool starts this way.

    If the computer turns out not to be connected to a network, the tool
    stops with one plain sentence instead of a page of Python error text.
    """
    try:
        main()
    except NotConnected as problem:
        raise SystemExit(f"\nStopped: {problem}") from None
