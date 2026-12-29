"""
identify.py - "What IS this device?" (Chapter 10).

WHAT IT DOES
------------
The inventory tells you a device's address. This tool helps you work out
what the device actually is, by collecting clues the way a detective
would, and then making a best guess. For each device it:

    1. Reads the NAME the device uses on your network
       (for example "epson4849ac.lan" or "iphone.lan").
    2. Asks the device for the name it BROADCASTS to other devices
       (Apple products and most printers announce names such as
       "Dylans-iPad.local", and sometimes their exact model).
    3. Knocks on a few "signature" doors that only certain kinds of
       device open (for example, iPhones and iPads listen on port 62078,
       printers on port 631 or 9100).
    4. Reads the TITLE of the device's settings web page, if it has one
       (printers and routers usually show their brand and model there).

It also uses what HomeWatch already knows. If you have typed a name for
the device into its "label" in data/baseline.json, that name is shown and
trusted. If the inventory could name the maker of its network part, that
is a clue too. This works whichever way you ask, for every device or for
one address.

It then prints a best guess, the clues behind it, and the simplest way to
confirm it yourself. When a device tells it nothing, it says why: either
the device is there but keeps quiet (a Windows computer with its firewall
on does this), or nothing answered at that address at all.

HOW TO RUN IT (from the HomeWatch folder)
-----------------------------------------
    python3 -m homewatch.identify                          # every device in your baseline
    python3 -m homewatch.identify --target 192.168.1.44    # one device

Run inventory first, so HomeWatch has a list of your devices.

IT IS READ-ONLY. It asks questions and reads answers. It never logs in,
changes settings, or sends anything beyond a name query, a connection
"knock", and a request for a web page's front page.

IT DOES NOT TRUST THE ANSWERS. A device can answer with anything. So:
  - every name and title is cleaned of hidden control characters;
  - a malformed answer is ignored, it cannot stop the scan;
  - if a device's web page says "go to this other address instead",
    HomeWatch does not go (unless it is the same device), and tells you.
"""

import argparse
import concurrent.futures
import html
import re
import socket
import struct
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List

from homewatch import common, inventory


# ---------------------------------------------------------------------------
# A record of what we learn about one device
# ---------------------------------------------------------------------------

@dataclass
class Clue:
    """One piece of evidence, e.g. 'port 62078 is open'."""
    source: str      # Where the clue came from: "name", "broadcast", "port", "web page"
    detail: str      # What we found, in plain English
    suggests: str    # What kind of device it points to ("" if it doesn't point anywhere)
    strength: int    # 3 = strong clue, 2 = good clue, 1 = hint


@dataclass
class Identity:
    """Everything identify.py learned about one device, and its best guess."""
    address: str
    mac: str = ""
    known_name: str = ""             # The name the device has on the network, if any.
    label: str = ""                  # The name YOU typed into data/baseline.json, if any.
    is_this_computer: bool = False   # True for the computer HomeWatch is running on.
    clues: List[Clue] = field(default_factory=list)
    best_guess: str = "not sure yet"
    how_to_confirm: str = ""


# ---------------------------------------------------------------------------
# Clue 1: patterns in names
# ---------------------------------------------------------------------------
# Each line: (a word to look for in a name, what it suggests, how strong).
# Names are chosen by manufacturers or owners, so a name is a good clue,
# never proof. Add your own lines if your devices use other names.

NAME_PATTERNS = [
    ("iphone", "Apple iPhone", 3),
    ("ipad", "Apple iPad", 3),
    ("macbook", "Apple Mac laptop", 3),
    ("imac", "Apple iMac", 3),
    ("mac-mini", "Apple Mac mini", 3),
    ("appletv", "Apple TV", 3),
    ("apple-tv", "Apple TV", 3),
    ("watch", "smart watch", 1),
    ("epson", "Epson printer", 3),
    ("brother", "Brother printer", 3),
    ("canon", "Canon printer or camera", 2),
    ("hp", "HP printer or computer", 1),
    ("printer", "printer", 3),
    ("android", "Android phone or tablet", 2),
    ("galaxy", "Samsung Galaxy phone or tablet", 3),
    ("pixel", "Google Pixel phone", 2),
    ("chromecast", "Google Chromecast", 3),
    ("google-home", "Google smart speaker", 3),
    ("nest", "Google Nest device", 2),
    ("echo", "Amazon Echo speaker", 2),
    ("amazon", "Amazon device (Echo, Fire TV or Kindle)", 2),
    ("fire-tv", "Amazon Fire TV", 3),
    ("firetv", "Amazon Fire TV", 3),
    ("roku", "Roku streaming device", 3),
    ("sonos", "Sonos speaker", 3),
    ("ring", "Ring doorbell or camera", 1),
    ("tv", "smart TV or streaming box", 1),
    ("desktop", "Windows computer", 2),
    ("laptop", "laptop computer", 2),
    ("raspberrypi", "Raspberry Pi", 3),
    ("router", "router", 3),
    ("gateway", "internet gateway or router", 3),
    ("tmo-", "T-Mobile home internet gateway", 3),
    ("xfinity", "Xfinity gateway", 3),
    ("fios", "Verizon Fios router", 3),
    ("eero", "eero mesh Wi-Fi unit", 3),
]


# Words that are also parts of everyday words ("ring" in "spring", "tv" in
# "atvalue") only count when they stand alone in the name.
STAND_ALONE_WORDS = {"hp", "tv", "ring", "nest", "echo", "watch", "mac"}


def clues_from_name(name: str, source: str) -> List[Clue]:
    """Look for known words in a device name and turn matches into clues."""
    clues = []
    lowered = name.lower()
    what = "your label" if source == "your label" else "name"   # Say whose words these are.
    for word, suggestion, strength in NAME_PATTERNS:
        if word in STAND_ALONE_WORDS:
            if re.search(rf"(^|[^a-z]){re.escape(word)}([^a-z]|$)", lowered):
                clues.append(Clue(source, f'{what} "{name}" contains "{word}"', suggestion, strength))
        elif word in lowered:
            clues.append(Clue(source, f'{what} "{name}" contains "{word}"', suggestion, strength))
    return clues


# ---------------------------------------------------------------------------
# Clue 1b: who made the device's network part
# ---------------------------------------------------------------------------
# The inventory can name the maker of a device's network part when the
# optional package `mac-vendor-lookup` is installed (see inventory.py).
# A maker is a hint, never proof: the same company's parts sit inside many
# brands of device. Each line: (a word in the maker's name, what it
# suggests, how strong). An empty suggestion means "show it, but draw no
# conclusion from it".

MAKER_PATTERNS = [
    ("intel", "Windows or Linux computer", 1),
    ("apple", "Apple device (iPhone, iPad, Mac, Apple TV or Watch)", 2),
    ("epson", "Epson printer", 2),
    ("brother", "Brother printer", 2),
    ("canon", "Canon printer or camera", 2),
    ("hewlett", "HP printer or computer", 1),
    ("raspberry", "Raspberry Pi", 3),
    ("roku", "Roku streaming device", 3),
    ("sonos", "Sonos speaker", 3),
    ("amazon", "Amazon device (Echo, Fire TV or Kindle)", 2),
    ("espressif", "smart-home gadget such as a plug, bulb or sensor", 2),
    ("tp-link", "", 1),
    ("sercomm", "", 1),
    ("samsung", "", 1),
    ("google", "", 1),
]


def clues_from_maker(maker: str) -> List[Clue]:
    """Turn the maker of the device's network part into one clue (or none)."""
    lowered = maker.lower()
    if not maker or lowered.startswith(("unknown", "private (", "this computer")):
        return []       # No maker is known for this device.
    for word, suggestion, strength in MAKER_PATTERNS:
        if word in lowered:
            return [Clue("maker", f"its network part was made by {maker}", suggestion, strength)]
    return [Clue("maker", f"its network part was made by {maker}", "", 1)]


# ---------------------------------------------------------------------------
# Clue 2: names devices broadcast (multicast DNS, also called Bonjour)
# ---------------------------------------------------------------------------
# Apple devices, most printers and many smart speakers answer a simple
# question: "what is your name?". We send that question straight to the
# device on port 5353, the standard port for this kind of name service.
# The question and answer use the format of DNS, the internet's phone book,
# so we build and read that format by hand below.

class BadReply(ValueError):
    """A device's answer did not follow the DNS format. We ignore such answers."""


# Limits from the DNS standard (RFC 1035): each part of a name is at most
# 63 bytes, and a whole name at most 253 characters.
LONGEST_NAME_PART = 63
LONGEST_NAME = 253

# The most records HomeWatch will read from one answer. Real answers hold
# a handful; the limit stops a device from keeping us busy.
MOST_RECORDS = 50
# ...and how many of the names a device gives itself are followed up with a
# second question. A real device has one name, occasionally two. Without a
# limit, a device that answered with fifty names would be asked fifty more
# questions, and could hold up the scan for over a minute.
MOST_FOLLOW_UPS = 5


def build_dns_question(name: str, record_type: int) -> bytes:
    """
    Build a tiny DNS question asking for `name`.
    record_type 12 = "PTR" (what is the name for this address?)
    record_type 16 = "TXT" (tell me your extra details, such as model)

    Raises ValueError if `name` could not be a real DNS name. (The second
    question HomeWatch asks is built from the name a device gave us, so
    this check matters: a device must not be able to hand us a name that
    breaks the question.)
    """
    parts = [part.encode("utf-8") for part in name.strip(".").split(".")]
    if len(name) > LONGEST_NAME or any(not part or len(part) > LONGEST_NAME_PART for part in parts):
        raise ValueError(f"'{common.clean_text(name, 60)}' is not a usable DNS name.")
    header = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)  # id, flags, 1 question, 0 answers...
    labels = b"".join(bytes([len(part)]) + part for part in parts)
    # 0x8001 = "class IN" plus a flag asking the device to answer us directly.
    return header + labels + b"\x00" + struct.pack("!HH", record_type, 0x8001)


def read_dns_name(packet: bytes, offset: int):
    """
    Read a name such as "Dylans-iPad.local" from a DNS packet, starting at
    `offset`. DNS saves space by pointing back to names it already wrote,
    so this follows those pointers. Returns (name, offset after the name).

    Raises BadReply if the packet ends early or a pointer leads nowhere.
    """
    parts = []
    jumped = False
    end_offset = offset
    for _ in range(64):  # A safety limit against pointers that go around in circles.
        if offset >= len(packet):
            raise BadReply("the name runs past the end of the answer")
        length = packet[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:  # A pointer to a name written earlier.
            if offset + 1 >= len(packet):
                raise BadReply("a pointer is cut short")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if pointer >= len(packet):
                raise BadReply("a pointer leads outside the answer")
            if not jumped:
                end_offset = offset + 2
            jumped = True
            offset = pointer
            continue
        if length > LONGEST_NAME_PART or offset + 1 + length > len(packet):
            raise BadReply("a part of the name is too long for the answer")
        offset += 1
        parts.append(packet[offset:offset + length].decode("utf-8", errors="replace"))
        offset += length
    else:
        raise BadReply("the name never ends")
    if not jumped:
        end_offset = offset
    # A device chose this name, so clean it before anyone sees it.
    return common.clean_text(".".join(parts), LONGEST_NAME), end_offset


def read_dns_answers(packet: bytes) -> List[tuple]:
    """
    Read the answers out of a DNS reply.
    Returns a list of (record_type, value) pairs, where value is a name for
    PTR records and a list of "key=value" strings for TXT records.

    If the reply is malformed, this returns whatever was read correctly
    before the fault (often nothing). It never raises an error: a device
    must not be able to stop HomeWatch by sending garbage.
    """
    results = []
    try:
        if len(packet) < 12:
            return []
        _, _, questions, answers, authority, extra = struct.unpack("!HHHHHH", packet[:12])
        offset = 12
        for _ in range(min(questions, MOST_RECORDS)):  # Skip the copy of our question.
            _, offset = read_dns_name(packet, offset)
            offset += 4
        for _ in range(min(answers + authority + extra, MOST_RECORDS)):
            if offset >= len(packet):
                break
            _, offset = read_dns_name(packet, offset)
            if offset + 10 > len(packet):
                raise BadReply("a record's header is cut short")
            record_type, _, _, data_length = struct.unpack("!HHIH", packet[offset:offset + 10])
            offset += 10
            if offset + data_length > len(packet):
                raise BadReply("a record claims more data than the answer holds")
            data = packet[offset:offset + data_length]
            if record_type == 12:    # PTR: a name
                value, _ = read_dns_name(packet, offset)
                results.append((12, value))
            elif record_type == 16:  # TXT: a list of short strings
                strings, position = [], 0
                while position < len(data):
                    size = data[position]
                    text = data[position + 1:position + 1 + size].decode("utf-8", errors="replace")
                    strings.append(common.clean_text(text))
                    position += 1 + size
                results.append((16, strings))
            offset += data_length
    except (BadReply, struct.error, IndexError):
        pass  # A malformed answer: keep what was read before the fault.
    return results


def ask_device(address: str, name: str, record_type: int, wait_seconds: float = 1.5,
               port: int = 5353) -> List[tuple]:
    """
    Send one DNS question to the device on port 5353 and read its answers.
    (The `port` setting exists only so the self-checks can use a pretend device.)

    connect() on this kind of socket sends nothing. It tells the operating
    system "this conversation is with `address` only", so a reply from
    any OTHER device is thrown away before HomeWatch ever sees it.
    """
    try:
        question = build_dns_question(name, record_type)
    except ValueError:
        return []  # The name can't be asked about; nothing was sent.
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(wait_seconds)
    try:
        sock.connect((address, port))
        sock.send(question)
        return read_dns_answers(sock.recv(9000))
    except OSError:
        return []  # No answer: many devices don't use this service.
    finally:
        sock.close()


def reverse_name_for(address: str) -> str:
    """192.168.1.44 -> 44.1.168.192.in-addr.arpa (the DNS way to ask 'who has this address?')."""
    return ".".join(reversed(address.split("."))) + ".in-addr.arpa"


def clues_from_broadcast(address: str) -> List[Clue]:
    """Ask the device for its broadcast name, and then for its model if it shares one."""
    clues = []
    names = [value for kind, value in ask_device(address, reverse_name_for(address), 12) if kind == 12]
    for broadcast_name in names[:MOST_FOLLOW_UPS]:
        clues.append(Clue("broadcast", f'the device calls itself "{broadcast_name}"', "", 2))
        clues.extend(clues_from_name(broadcast_name, "broadcast"))

        # Apple devices (and some others) also share a model code such as "iPad13,1".
        short_name = broadcast_name.split(".")[0]
        for kind, value in ask_device(address, f"{short_name}._device-info._tcp.local", 16):
            if kind != 16:
                continue
            for entry in value:
                if entry.lower().startswith("model="):
                    model = entry.split("=", 1)[1][:40]
                    clues.append(Clue("broadcast", f"it reports model code {model}", describe_model_code(model), 3))
    return clues


def describe_model_code(model: str) -> str:
    """Turn an Apple-style model code into plain words, e.g. 'iPad13,1' -> 'Apple iPad'."""
    known = [("ipad", "Apple iPad"), ("iphone", "Apple iPhone"), ("macbook", "Apple Mac laptop"),
             ("imac", "Apple iMac"), ("macmini", "Apple Mac mini"), ("mac", "Apple Mac"),
             ("appletv", "Apple TV"), ("audioaccessory", "Apple HomePod"), ("watch", "Apple Watch")]
    lowered = model.lower().replace(" ", "")
    for word, description in known:
        if lowered.startswith(word):
            return description
    return ""


# ---------------------------------------------------------------------------
# Clue 3: signature doors
# ---------------------------------------------------------------------------
# Some kinds of device open a door that almost nothing else opens.
# (port, what it usually means, strength)

SIGNATURE_PORTS = [
    (62078, "Apple iPhone or iPad", 3),            # Apple's sync service on iOS / iPadOS
    (7000, "AirPlay receiver (Apple TV, Mac or smart TV)", 2),
    (88, "Apple Mac (macOS runs a sign-in service here)", 2),
    (548, "Apple Mac or storage drive with file sharing", 2),
    (631, "printer (Internet Printing Protocol)", 3),
    (9100, "printer (direct printing)", 3),
    (515, "printer (older print protocol)", 2),
    (8008, "Google Chromecast or Google TV", 2),
    (8009, "Google Chromecast or Google TV", 2),
    (1400, "Sonos speaker", 3),
    (5555, "Android device with debugging switched ON (see Chapter 11)", 2),
    (554, "camera or video recorder", 2),
    (445, "computer or storage drive with file sharing", 1),
    (5900, "computer with screen sharing switched on", 1),
    (22, "computer, storage drive or Raspberry Pi", 1),
]


def knock(address: str, port: int, wait_seconds: float = 0.8) -> bool:
    """Return True if the device accepts a connection on `port` (then hang up at once)."""
    try:
        with socket.create_connection((address, port), timeout=wait_seconds):
            return True
    except OSError:
        return False


def clues_from_ports(address: str) -> List[Clue]:
    """Knock on each signature door and record the ones that open."""
    open_ports = [entry for entry in SIGNATURE_PORTS if knock(address, entry[0])]
    clues = [Clue("port", f"port {port} is open", meaning, strength) for port, meaning, strength in open_ports]

    # A common combination: remote login + file sharing + screen sharing = a computer
    # with its sharing features switched on (on a Mac: System Settings > General > Sharing).
    numbers = {port for port, _, _ in open_ports}
    if {22, 445, 5900} <= numbers:
        clues.append(Clue("port", "remote login, file sharing and screen sharing are all on",
                          "computer with sharing features on (very often a Mac)", 3))
    return clues


# ---------------------------------------------------------------------------
# Clue 4: the title of the device's own web page
# ---------------------------------------------------------------------------

# How much of a page HomeWatch reads when looking for its title, and how many
# times it will follow a device from one of its own pages to another.
MOST_PAGE_BYTES = 65536
MOST_HOPS = 3

# The longest HomeWatch will spend on one device's web page, start to finish,
# however slowly the device answers (see common.give_up_after).
LONGEST_PAGE_WAIT = 10.0


def read_front_page(address: str, port: int, use_https: bool = False, wait_seconds: float = 2.0):
    """
    Ask for the front page of the device's built-in web page.

    Returns two things:
        title          the page's <title>, which usually names the brand
                       and model ("" if there is none)
        sent_elsewhere "" normally. If the device answered "go to this
                       OTHER address instead", the address it named.

    THE RULE ABOUT REDIRECTS. Many devices answer the first request with
    "go to my login page", and that is fine: HomeWatch follows, as long
    as the new address is on the SAME device. If the device points
    anywhere else (another device, this computer, or the internet),
    HomeWatch stops and reports where it was pointed. Otherwise any
    gadget on your network could make your computer contact an internet
    address of the gadget's choosing.

    The request goes straight to the device, never through a proxy. For
    HTTPS we skip certificate checks: home devices use self-made
    certificates, and we only read the title. We never send a password.

    The whole job is given LONGEST_PAGE_WAIT seconds at most, so a device
    that answers a byte at a time cannot hold up the scan.
    """
    return common.give_up_after(LONGEST_PAGE_WAIT,
                                lambda: _read_front_page(address, port, use_https, wait_seconds),
                                otherwise=("", ""))


def _read_front_page(address: str, port: int, use_https: bool, wait_seconds: float):
    """The work of read_front_page, without the overall time limit."""
    current = f"{'https' if use_https else 'http'}://{address}:{port}/"
    for _ in range(MOST_HOPS):
        try:
            with common.open_web_address(current, timeout=wait_seconds, check_certificate=False) as response:
                page = response.read(MOST_PAGE_BYTES).decode("utf-8", errors="replace")
            return extract_title(page), ""
        except common.RedirectRefused as redirect:
            # Work out the full address the device named, then check it.
            target = urllib.parse.urljoin(current, redirect.target)
            parts = urllib.parse.urlsplit(target)
            if parts.scheme in ("http", "https") and parts.hostname == address:
                current = target      # Same device: follow.
                continue
            return "", common.clean_text(target, 120)
        except Exception:
            return "", ""             # No page, or not a web page at all.
    return "", ""                     # Too many hops: give up quietly.


def read_web_title(address: str, port: int, use_https: bool = False, wait_seconds: float = 2.0) -> str:
    """The title of the device's front page, or "" if there is none. See read_front_page."""
    return read_front_page(address, port, use_https, wait_seconds)[0]


def extract_title(page: str) -> str:
    """
    Pull the text between <title> and </title>, cleaned and tidied up.

    Web pages write some characters as codes: "AT&amp;T" for "AT&T".
    html.unescape() turns the codes back into the characters. It runs
    BEFORE clean_text, because a code can also stand for a hidden
    character ("&#x202E;" is the invisible mark that makes text read
    backwards), and those must be removed after they have been decoded,
    not before.
    """
    match = re.search(r"<title[^>]*>(.*?)</title>", page, flags=re.IGNORECASE | re.DOTALL)
    return common.clean_text(html.unescape(match.group(1)), 80) if match else ""


def clues_from_web(address: str) -> List[Clue]:
    """Read web page titles on the usual ports and turn them into clues."""
    clues = []
    for port, https in [(80, False), (443, True), (8080, False)]:
        title, sent_elsewhere = read_front_page(address, port, https)
        if title:
            clues.append(Clue("web page", f'its web page on port {port} is titled "{title}"', "", 2))
            clues.extend(clues_from_name(title, "web page"))
        if sent_elsewhere:
            clues.append(Clue("web page", f"its web page on port {port} sends visitors to {sent_elsewhere} "
                                          "(HomeWatch did not follow)", "", 1))
    return clues


# ---------------------------------------------------------------------------
# Weighing the clues
# ---------------------------------------------------------------------------

HOW_TO_CONFIRM = [
    ("iphone", "On the iPhone: Settings > Wi-Fi > tap (i) next to your network. Compare 'IP Address' and 'Wi-Fi Address'."),
    ("ipad", "On the iPad: Settings > Wi-Fi > tap (i) next to your network. Compare 'IP Address' and 'Wi-Fi Address'."),
    ("printer", "Open http://{address} in a web browser, or print a 'network configuration' page from the printer's menu."),
    ("mac", "On the Mac: System Settings > Wi-Fi > Details next to your network. Compare the IP address."),
    ("computer", "On each computer, look up its IP address in its network settings and compare."),
    ("gateway", "Open http://{address} in a web browser; a router or gateway shows its settings page."),
    ("router", "Open http://{address} in a web browser; a router shows its settings page."),
]


# Clues that point to the same KIND of device are added together, even when
# they are worded differently ("Epson printer" and "printer (direct printing)").
# Each kind is recognized by words in the clue. The order matters: the first
# kind whose word appears wins.
DEVICE_KINDS = [
    ("printer", ["printer"]),
    ("Apple phone or tablet", ["iphone", "ipad"]),
    ("router or gateway", ["router", "gateway"]),
    ("Google Cast device", ["chromecast", "google tv"]),
    ("TV or streaming device", ["tv", "airplay", "roku"]),
    ("Mac", ["mac"]),
    ("camera", ["camera", "doorbell", "video recorder"]),
    ("speaker", ["speaker", "sonos", "homepod", "echo"]),
    ("Android device", ["android", "galaxy", "pixel"]),
    ("computer", ["computer", "raspberry", "laptop"]),
]


def kind_of(suggestion: str) -> str:
    """Sort a clue's suggestion into one of the DEVICE_KINDS above."""
    lowered = suggestion.lower()
    for kind, words in DEVICE_KINDS:
        if any(word in lowered for word in words):
            return kind
    return suggestion


def weigh_clues(identity: Identity) -> None:
    """
    Add up the strength of the clues for each kind of device and pick the
    kind with the most support. The guess is then worded using the single
    strongest clue of that kind (for example "Epson printer").
    Also choose a 'how to confirm' tip.
    """
    scores, best_wording = {}, {}
    for clue in identity.clues:
        if not clue.suggests:
            continue
        kind = kind_of(clue.suggests)
        scores[kind] = scores.get(kind, 0) + clue.strength
        if kind not in best_wording or clue.strength > best_wording[kind][1]:
            best_wording[kind] = (clue.suggests, clue.strength)
    if scores:
        best_kind, score = max(scores.items(), key=lambda item: item[1])
        certainty = "very likely" if score >= 5 else "probably" if score >= 3 else "possibly"
        identity.best_guess = f"{certainty} {best_wording[best_kind][0]}"
    elif identity.label:
        # No clue points anywhere, but you have already told HomeWatch what
        # this is. Your own knowledge beats "not sure yet".
        identity.best_guess = f'"{identity.label}" (the name you gave it; no clue contradicts it)'

    if identity.is_this_computer:
        identity.best_guess = "this computer, the one running HomeWatch"

    guess = identity.best_guess.lower()
    tip = "Try the off-and-on test: switch one device off, run the inventory again, and see which line disappears."
    for word, advice in HOW_TO_CONFIRM:
        if word in guess:
            tip = advice
            break
    if identity.is_this_computer:
        tip = "Nothing to confirm: this is the computer you are typing on."
    elif identity.label:
        tip = ("You named this device yourself. If a clue above does not fit that name, do the off-and-on test: "
               "switch the device off, run the inventory again, and see which line disappears.")
    identity.how_to_confirm = tip.replace("{address}", identity.address)


def identify(address: str, mac: str = "", known_name: str = "", label: str = "", maker: str = "",
             is_present: bool = True, is_this_computer: bool = False, extra_notes: tuple = ()) -> Identity:
    """
    Collect every kind of clue for one device and make a best guess.

    `label` is the name you typed into data/baseline.json, `known_name` the
    name the device has on the network, and `maker` the maker of its
    network part; all three come from what_is_known() below and may be
    empty. `is_present` says whether anything answered at that address
    during the roll call. `extra_notes` are plain-English remarks to show
    with the clues.
    """
    identity = Identity(address=address, mac=mac, known_name=known_name, label=label,
                        is_this_computer=is_this_computer)
    if label:
        identity.clues.extend(clues_from_name(label, "your label"))
        if known_name and known_name != label:
            identity.clues.append(Clue("name", f'on the network it is called "{known_name}"', "", 1))
    if known_name:
        identity.clues.extend(clues_from_name(known_name, "name"))
    identity.clues.extend(clues_from_maker(maker))

    answers = clues_from_broadcast(address) + clues_from_ports(address) + clues_from_web(address)
    identity.clues.extend(answers)
    if mac and len(mac) >= 2 and mac[1] in "26ae":
        identity.clues.append(Clue("name", "it uses a private (randomized) hardware address",
                                   "", 1))
    for note in extra_notes:
        identity.clues.append(Clue("note", note, "", 0))

    # Say plainly WHY there is nothing to report, instead of leaving a blank.
    if is_this_computer:
        identity.clues.append(Clue("note", "this is the computer HomeWatch is running on", "", 3))
    elif not answers and is_present:
        identity.clues.append(Clue("note", "it is switched on, but it answered none of HomeWatch's questions. "
                                           "That is normal for a Windows computer with its firewall on, "
                                           "and it is good behavior, not a fault", "", 0))
    elif not answers:
        identity.clues.append(Clue("note", "nothing answered at this address just now. "
                                           "The device may be switched off, asleep or away from home", "", 0))
    weigh_clues(identity)
    return identity


# ---------------------------------------------------------------------------
# What HomeWatch already knows about a device
# ---------------------------------------------------------------------------
# Your baseline (data/baseline.json) is filed by hardware address, because
# a device keeps its hardware address while your router may hand it a
# different IP address next week. So before using the baseline we find out
# which hardware address is at each IP address RIGHT NOW. Your computer
# keeps that list itself (its "table of neighbors"); reading it sends nothing.

def take_roll_call(addresses: List[str]) -> Dict[str, str]:
    """
    Find out which hardware address is at each IP address right now.

    Knocking once on a device makes this computer look up its hardware
    address, whether or not the door opens. Then we read this computer's
    own table of neighbors. Returns {ip_address: hardware_address} for
    every address where something answered.
    """
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda address: knock(address, 80), addresses))
    return inventory.read_arp_table()


def what_is_known(address: str, baseline: Dict[str, dict], neighbors: Dict[str, str], my_address: str = "") -> dict:
    """
    Gather what HomeWatch already knows about the device at `address`:
    the label you typed, its name on the network, and who made it.

    Returns the keyword arguments for identify(). Three cases:

      1. Something answered at the address. We use the baseline entry for
         THAT hardware address, so your label follows the device even if
         its IP address has changed.
      2. Nothing answered. We fall back to the device your baseline last
         saw at this address, and identify() says it may be off or asleep.
      3. The address now belongs to a different device than the one in
         your baseline. We describe what is there now, and say so.
    """
    if address == my_address:
        return {"mac": neighbors.get(address, ""), "known_name": common.clean_text(socket.gethostname(), 253),
                "is_this_computer": True}

    mac = neighbors.get(address, "")
    # If two baseline entries show this address, the one seen most recently counts.
    last_seen_here = common.newest_at_each_address(baseline).get(address)
    notes = []
    if mac:
        record = baseline.get(mac, {})
        if last_seen_here and last_seen_here.get("mac") != mac:
            earlier = last_seen_here.get("label") or last_seen_here.get("hostname") or "another device"
            notes.append(f'your baseline last saw "{common.clean_text(earlier)}" at this address; '
                         "a different device has it now. Run the inventory to bring the baseline up to date")
    else:
        record = last_seen_here or {}
        mac = record.get("mac", "")

    return {"mac": mac,
            "known_name": common.clean_text(record.get("hostname", "")),
            "label": common.clean_text(record.get("label", "")),
            "maker": inventory.lookup_maker(mac) if mac else "",
            "is_present": address in neighbors,
            "extra_notes": tuple(notes)}


# ---------------------------------------------------------------------------
# Running it
# ---------------------------------------------------------------------------

def print_identity(identity: Identity) -> None:
    """Show one device's clues and best guess on screen."""
    title = identity.label or identity.known_name or "(no name)"
    print(f"\n{identity.address}  {title}")
    if identity.label:
        print(f"   You named it: {identity.label}")
    print(f"   Best guess: {identity.best_guess}")
    for clue in sorted(identity.clues, key=lambda c: -c.strength):
        print(f"   - {clue.detail}")
    print(f"   To confirm: {identity.how_to_confirm}")


def write_report(identities: List[Identity], stamp: str) -> None:
    """
    Save the results as a readable Markdown file in the data folder.

    Names, page titles and clues contain text that devices chose, so each
    goes through common.markdown_safe() (`md` below) on its way into the file.
    """
    md = common.markdown_safe
    lines = [f"# HomeWatch identify, {stamp}", ""]
    for item in identities:
        lines += [f"## {md(item.address, 64)} {md(item.label or item.known_name)}".rstrip(), ""]
        if item.label:
            lines += [f"**You named it:** {md(item.label)}", ""]
        lines += [f"**Best guess:** {md(item.best_guess, 600)}", "", "**Clues:**", ""]
        lines += [f"- {md(c.detail, 600)}" for c in sorted(item.clues, key=lambda c: -c.strength)] or ["- none found"]
        lines += ["", f"**To confirm:** {md(item.how_to_confirm, 600)}", ""]
    path = common.ensure_data_folder() / f"identify_{stamp}.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    print(f"\nReport saved to {path}")
    print('When you have confirmed a device, type its name into its "label" in data/baseline.json.')


def main() -> None:
    """Read the command-line options and identify each device."""
    parser = argparse.ArgumentParser(description="Gather clues about what each device on your network is.")
    parser.add_argument("--target", action="append", help="A device address to identify (can be repeated).")
    parser.add_argument("--yes", action="store_true", help="Skip the permission question.")
    options = parser.parse_args()

    common.print_banner("Identify", "What is each device? Read-only: nothing is changed.")
    common.confirm_permission(skip_question=options.yes)

    # Which addresses? The ones you named, or every address in your baseline.
    baseline = inventory.load_baseline()
    if options.target:
        addresses = options.target
    elif baseline:
        addresses = list(common.newest_at_each_address(baseline))
    else:
        raise SystemExit("No baseline found. Run inventory first:  python3 -m homewatch.inventory")
    addresses = [a for a in dict.fromkeys(addresses) if common.is_private_home_address(a)]   # no repeats
    if not addresses:
        raise SystemExit("\nNothing to identify: no private home-network addresses were given.")

    print(f"\nGathering clues about {len(addresses)} device(s). This takes about 10 seconds each ...")

    # First see who is there, and look each one up in your baseline, so the
    # names and labels you already have are used whichever way you ask.
    neighbors = take_roll_call(addresses)
    my_address = common.find_this_computers_address()
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        identities = list(pool.map(
            lambda address: identify(address, **what_is_known(address, baseline, neighbors, my_address)),
            addresses))

    for identity in identities:
        print_identity(identity)
    write_report(identities, datetime.now().strftime("%Y%m%d_%H%M"))


if __name__ == "__main__":
    common.run_tool(main)
