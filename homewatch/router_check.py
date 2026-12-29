"""
router_check.py - "Check the front door" (Chapters 5 and 11).

WHAT IT DOES
------------
Everything in your home reaches the internet through the router, so it
gets a check of its own. This tool does the part a program can do, and
then walks you through the part only you can do.

    PART 1 - WHAT HOMEWATCH CAN SEE FOR ITSELF
      1. Finds your router's address.
      2. Checks the router for the same 12 risky doors as the port
         audit (Chapter 11).
      3. Asks the router one question: "is your UPnP service on?"
         (UPnP lets gadgets open doors in your firewall without asking
         you. Chapter 5 recommends turning it off.)
      4. Lists the DNS servers this computer has been told to use: the
         "phone book" from Chapter 3. An unexpected phone book is the
         sign of the router hijacking described in that chapter.

    PART 2 - WHAT ONLY YOU CAN SEE
      Asks you about the ten router settings from Chapter 5, one at a
      time. You look at your router's app or settings page and answer
      yes, no, or don't know. Anything that isn't a yes goes on your
      to-do list with the words to search for in the router's menus.

HOW TO RUN IT (from the HomeWatch folder)
-----------------------------------------
    python3 -m homewatch.router_check
    python3 -m homewatch.router_check --router 192.168.1.1   # if it guesses the wrong router
    python3 -m homewatch.router_check --no-questions         # Part 1 only

WHAT IT NEVER DOES
------------------
    - It never logs in to your router and never asks for a password.
    - It never changes a setting. You make every change yourself.
    - It talks only to your router, at a private home-network address.
    - It cannot test your router from the OUTSIDE (the internet side).
      That needs a computer outside your home, and HomeWatch uses no
      outside services. The questions in Part 2 cover that ground.

A NOTE ON "NO ANSWER"
---------------------
As everywhere in HomeWatch, silence proves nothing. If the router does
not answer the UPnP question, UPnP is PROBABLY off, but only the
router's own settings page can confirm it.
"""

import argparse
import ipaddress
import json
import platform
import re
import socket
import subprocess
from dataclasses import dataclass, asdict, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List

from homewatch import common, identify, port_audit


# ---------------------------------------------------------------------------
# Part 1, step 1: find the router
# ---------------------------------------------------------------------------

def parse_default_route(text: str) -> str:
    """
    Find the router's address in what the operating system prints about
    its "default route" (where it sends traffic bound for the internet).

    Each system words it differently:
        macOS:    "    gateway: 192.168.1.1"
        Linux:    "default via 192.168.1.1 dev wlan0 ..."            (the `ip route` command)
        Linux:    "0.0.0.0         192.168.1.1     0.0.0.0         UG ..."  (the older `route -n`)
        Windows:  "          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.23     25"

    Returns "" if no address is found.
    """
    patterns = [
        r"gateway:\s*(\d+\.\d+\.\d+\.\d+)",                    # macOS
        r"default via (\d+\.\d+\.\d+\.\d+)",                   # Linux, `ip route`
        # Linux, `route -n`: destination 0.0.0.0, then the router, then mask 0.0.0.0.
        r"^\s*0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+0\.0\.0\.0\s",
        r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)",  # Windows
    ]
    for pattern in patterns:
        match = re.search(pattern, text, flags=re.MULTILINE)
        # "0.0.0.0" in the router's place means "no router on this line".
        if match and match.group(1) != "0.0.0.0":
            return match.group(1)
    return ""


def run_system_command(command: List[str]) -> str:
    """
    Run one fixed, built-in system command and return what it printed.
    Returns "" if the command isn't available on this computer.
    (The commands are written out in full below; nothing typed by a
    person or read from the network is ever passed to them.)
    """
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=15).stdout
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""


def find_router_address() -> str:
    """
    Ask the operating system where it sends internet traffic: that is
    the router. If it can't say, fall back to the commonest arrangement,
    which is the first address on your network (ending in .1).
    """
    system = platform.system()
    if system == "Windows":
        commands = [["route", "print", "-4", "0.0.0.0"]]
    elif system == "Darwin":  # "Darwin" is what macOS calls itself.
        commands = [["route", "-n", "get", "default"]]
    else:
        commands = [["ip", "route", "show", "default"], ["route", "-n"]]

    for command in commands:
        address = parse_default_route(run_system_command(command))
        if address:
            return address

    # Fallback: 192.168.1.23 -> 192.168.1.1
    my_address = common.find_this_computers_address()
    return ".".join(my_address.split(".")[:3] + ["1"])


# ---------------------------------------------------------------------------
# Part 1, step 3: is UPnP switched on?
# ---------------------------------------------------------------------------

# The standard "is anyone there?" message for UPnP. We ask specifically for
# an "Internet Gateway Device": the part of UPnP that lets gadgets open
# doors in the router's firewall. Only a router with that service on replies.
UPNP_QUESTION = (
    "M-SEARCH * HTTP/1.1\r\n"
    "HOST: {address}:1900\r\n"
    'MAN: "ssdp:discover"\r\n'
    "MX: 1\r\n"
    "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
    "\r\n"
)

UPNP_ON, UPNP_NO_ANSWER = "ON", "NO ANSWER"


def parse_upnp_reply(reply: str) -> Dict[str, str]:
    """
    Turn a UPnP reply into a dictionary of its header lines.

        "HTTP/1.1 200 OK\\r\\nSERVER: Linux UPnP/1.0 MiniUPnPd/2.1\\r\\n..."
        -> {"server": "Linux UPnP/1.0 MiniUPnPd/2.1", ...}
    """
    headers = {}
    for line in reply.splitlines()[1:]:
        if ":" in line:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
    return headers


def ask_about_upnp(router: str, wait_seconds: float = 3.0, port: int = 1900) -> tuple:
    """
    Send the router ONE small question on port 1900 and wait briefly.
    (The `port` setting exists only so the self-checks can use a pretend router.)

    Returns (UPNP_ON, description) if the router's UPnP service answers,
    or (UPNP_NO_ANSWER, "") if nothing comes back (which proves nothing).
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(wait_seconds)
    try:
        sock.sendto(UPNP_QUESTION.format(address=router).encode("ascii"), (router, port))
        reply, sender = sock.recvfrom(4096)
        if sender[0] != router:
            return UPNP_NO_ANSWER, ""   # Something else answered; not our router.
        text = reply.decode("utf-8", errors="replace")
        # A router whose UPnP service is on answers "HTTP/1.1 200 OK" followed
        # by a description. Any other message from the router's address is
        # not that answer, and must not be reported as "UPnP is on".
        first_words = text.split("\n", 1)[0].split()
        if len(first_words) < 2 or not first_words[0].upper().startswith("HTTP/") or first_words[1] != "200":
            return UPNP_NO_ANSWER, ""
        headers = parse_upnp_reply(text)
        # The description comes from the router, so clean it before use.
        return UPNP_ON, common.clean_text(headers.get("server", ""), 80)
    except (socket.timeout, OSError):
        return UPNP_NO_ANSWER, ""
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Part 1, step 4: which phone book (DNS) is this computer using?
# ---------------------------------------------------------------------------

# A short list of large, well-known public DNS services. This is NOT a
# list of "safe" servers, and a server missing from it is not "unsafe":
# most internet providers run their own. It only lets HomeWatch say
# "this one is a service many people choose on purpose".
WELL_KNOWN_DNS = {
    "1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare",
    "8.8.8.8": "Google", "8.8.4.4": "Google",
    "9.9.9.9": "Quad9", "149.112.112.112": "Quad9",
    "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS",
}


def parse_dns_servers(text: str) -> List[str]:
    """
    Pull DNS server addresses out of what the operating system prints.

        Linux (/etc/resolv.conf):  "nameserver 192.168.1.1"
        Linux (resolvectl dns):    "Global: 1.1.1.1"
                                   "Link 2 (wlan0): 192.168.1.1"
        macOS (scutil --dns):      "  nameserver[0] : 192.168.1.1"
        Windows (ipconfig /all):   "   DNS Servers . . . . : 192.168.1.1"
                                   "                         8.8.8.8"   <- continuation line

    Returns each address once, in the order found. Text that isn't a
    real address is ignored. (On Windows set to a language other than
    English the label differs, and nothing will be found; the report
    then says so.)
    """
    found = []

    def keep_addresses(words: List[str]) -> int:
        """Add every word that is a real address to `found`; return how many were addresses."""
        count = 0
        for word in words:
            word = word.strip("[]():,").split("%")[0]      # "fe80::1%12" -> "fe80::1"
            try:
                address = str(ipaddress.ip_address(word))
            except ValueError:
                continue
            count += 1
            if address not in found:
                found.append(address)
        return count

    in_windows_list = False
    for line in text.splitlines():
        lowered = line.strip().lower()
        if lowered.startswith(("#", ";")):
            continue                                        # A comment line: ignore it.
        if "nameserver" in lowered or lowered.startswith(("link ", "global:")) or "dns servers" in lowered:
            keep_addresses(line.split())
            in_windows_list = "dns servers" in lowered
        elif in_windows_list and len(line.split()) == 1 and keep_addresses(line.split()):
            pass                                            # A Windows continuation line: one more address.
        else:
            in_windows_list = False
    return found


def find_dns_servers() -> List[str]:
    """Ask the operating system which DNS servers this computer is using."""
    system = platform.system()
    if system == "Windows":
        return parse_dns_servers(run_system_command(["ipconfig", "/all"]))
    if system == "Darwin":
        return parse_dns_servers(run_system_command(["scutil", "--dns"]))
    try:
        servers = parse_dns_servers(Path("/etc/resolv.conf").read_text(encoding="utf-8"))
    except OSError:
        servers = []
    # Many Linux systems list only a local helper (127.0.0.53) here.
    # If so, ask that helper which real servers it uses.
    if servers and all(ipaddress.ip_address(s).is_loopback for s in servers):
        servers = parse_dns_servers(run_system_command(["resolvectl", "dns"])) or servers
    return servers


# Addresses from 100.64.0.0 to 100.127.255.255 are set aside for networks
# that are shared but not public (internet standard RFC 6598). Two things
# use them: internet providers that put many customers behind one public
# address, and VPN services such as Tailscale, whose DNS server is
# 100.100.100.100. Nothing on the public internet has such an address.
SHARED_NOT_PUBLIC = ipaddress.ip_network("100.64.0.0/10")


def judge_dns_server(server: str, router: str) -> tuple:
    """
    Say, in plain English, what one DNS server is, and how much attention
    it deserves. Returns (level, explanation).
    """
    address = ipaddress.ip_address(server)
    if server == router:
        return "INFO", ("your router. Normal. The router then passes questions on to whichever servers "
                        "are set on ITS settings page (question 9 below).")
    if address.is_loopback:
        return "INFO", ("a helper program on this computer (often a VPN or security product). "
                        "HomeWatch cannot see which servers it uses.")
    if address.version == 6:
        return "INFO", "an IPv6 address. HomeWatch lists these but does not judge them."
    if common.is_private_home_address(server):
        return "INFO", "a device inside your home (for example a Pi-hole, Chapter 12). Fine if you set it up."
    if address in SHARED_NOT_PUBLIC:
        return "INFO", ("an address used inside a VPN service (Tailscale's DNS server is 100.100.100.100) or inside "
                        "your internet provider's own network. It is not a server on the public internet. "
                        "Fine if you use such a VPN or your provider assigned it.")
    if server in WELL_KNOWN_DNS:
        return "INFO", f"{WELL_KNOWN_DNS[server]}, a large public DNS service. Fine if you or your provider chose it."
    return "MEDIUM", ("a server on the internet that HomeWatch does not recognize. It is usually your internet "
                      "provider's own, but check: compare it with the DNS servers your provider publishes. "
                      "A DNS server nobody in your home chose is the sign of a hijacked router (Chapter 3).")


# ---------------------------------------------------------------------------
# Part 2: the ten settings from Chapter 5 (plus one question before them)
# ---------------------------------------------------------------------------

@dataclass
class Question:
    """One thing to check on the router's own settings page."""
    key: str         # A fixed short name, used to remember your answer.
    ask: str         # The question. "Yes" is always the safe answer.
    look_for: str    # Words to search for in the router's app or settings page.
    why: str         # Why it matters, in one sentence.
    level: str       # How serious it is if the answer is not yes.
    fix: str         # What to do if the answer is no, as a short instruction.


QUESTIONS = [
    Question("supported", "Is your router still supported by its maker (still receiving updates)?",
             "the model number on the router's label, then the maker's website",
             "No setting can fix flaws found after support ends. An unsupported router should be replaced.", "HIGH",
             "Replace the router: its maker no longer supports it"),
    Question("firmware", "1. Is the router's software up to date, or set to update automatically?",
             "Firmware, Software update, System",
             "Updates fix the flaws attackers scan for.", "HIGH",
             "Update the router's software and turn on automatic updates"),
    Question("admin_password", "2. Have you replaced the router's original admin password with a long, unique one?",
             "Administration, System, Router password",
             "Default passwords are published online by model.", "HIGH",
             "Set a long, unique admin password on the router"),
    Question("remote_management", "3. Is remote management switched OFF?",
             "Remote management, Remote access, Web access from WAN",
             "Left on, it lets anyone on the internet try to log in to your router.", "HIGH",
             "Switch remote management off"),
    Question("upnp", "4. Is UPnP switched OFF?",
             "UPnP, Universal Plug and Play, NAT-PMP",
             "UPnP lets devices inside your home open doors in the firewall without asking you.", "MEDIUM",
             "Switch UPnP off"),
    Question("wps", "5. Is WPS switched OFF?",
             "WPS, Wi-Fi Protected Setup, PIN",
             "A design flaw lets someone nearby work out its PIN in hours.", "MEDIUM",
             "Switch WPS off"),
    Question("wifi_security", "6. Is Wi-Fi security set to WPA3, or WPA2/WPA3 mixed?",
             "Security mode, Encryption",
             "This protects everything sent over the air.", "MEDIUM",
             "Set Wi-Fi security to WPA3, or WPA2/WPA3 mixed"),
    Question("wifi_password", "7. Is the Wi-Fi password at least 20 characters long?",
             "Passphrase, Network key",
             "A long password makes guessing it impractical.", "MEDIUM",
             "Change the Wi-Fi password to one of at least 20 characters"),
    Question("firewall", "8. Is the router's firewall switched ON (including for IPv6, if shown)?",
             "Firewall, Security, SPI",
             "The firewall blocks unrequested connections from the internet.", "HIGH",
             "Switch the router's firewall on"),
    Question("dns", "9. Are the router's DNS servers set to Automatic, or to a service you chose on purpose?",
             "DNS, Internet, WAN, DHCP",
             "DNS servers you did not choose can send you to fake websites (Chapter 3).", "HIGH",
             "Set the router's DNS servers back to Automatic, or to a service you chose"),
    Question("guest_network", "10. Is a guest or smart-device network switched ON and in use?",
             "Guest network, IoT network",
             "It keeps visitors and gadgets away from your computers (Chapter 6).", "MEDIUM",
             "Switch on a guest or smart-device network and move your gadgets to it"),
]

YES, NO, DONT_KNOW = "yes", "no", "don't know"


def read_answer(typed: str) -> str:
    """Turn what was typed into "yes", "no" or "don't know" (anything unclear counts as don't know)."""
    typed = typed.strip().lower()
    if typed in ("y", "yes"):
        return YES
    if typed in ("n", "no"):
        return NO
    return DONT_KNOW


def ask_questions(upnp_state: str, ask=input) -> Dict[str, str]:
    """
    Walk through the questions and return {key: answer}.

    If HomeWatch already heard the router's UPnP service answer, it does
    not ask question 4: it fills in "no" (UPnP is not off) itself.
    """
    print("\nPART 2 - Open your router's app or settings page (Chapter 3 shows how to log in).")
    print("Answer each question  y (yes)   n (no)   ? (don't know).  HomeWatch never asks for a password.\n")
    answers = {}
    for question in QUESTIONS:
        if question.key == "upnp" and upnp_state == UPNP_ON:
            print(f"{question.ask}\n   HomeWatch already knows: the router's UPnP service answered, so it is ON.\n")
            answers[question.key] = NO
            continue
        print(question.ask)
        print(f"   Look for: {question.look_for}")
        answers[question.key] = read_answer(ask("   y / n / ? : "))
        print()
    return answers


# ---------------------------------------------------------------------------
# Putting the results together
# ---------------------------------------------------------------------------

@dataclass
class RouterReport:
    """Everything one run of router_check found."""
    router: str
    page_title: str = ""
    page_sent_elsewhere: str = ""                          # Set if the settings page pointed to another address.
    doors: List[dict] = field(default_factory=list)        # Open doors, as in the port audit.
    upnp: str = UPNP_NO_ANSWER
    upnp_detail: str = ""
    dns_servers: List[dict] = field(default_factory=list)  # {"address", "level", "meaning"}
    answers: Dict[str, str] = field(default_factory=dict)
    todo: List[dict] = field(default_factory=list)         # {"key", "level", "title", "why", "steps"}


def automatic_checks(router: str) -> RouterReport:
    """Run Part 1 (everything HomeWatch can see for itself) and return the results."""
    if not common.is_private_home_address(router):
        raise ValueError(f"{router} is not a private home-network address, so HomeWatch will not check it.")

    report = RouterReport(router=router)
    report.doors = [asdict(finding) for finding in port_audit.audit_device(router, "your router")]
    open_ports = {door["port"] for door in report.doors}
    # Read the settings page's title. If the page answers "go to another
    # address", HomeWatch does not go there (see identify.read_front_page);
    # it only notes the address it was pointed to.
    if 80 in open_ports:
        report.page_title, report.page_sent_elsewhere = identify.read_front_page(router, 80)
    elif 443 in open_ports:
        report.page_title, report.page_sent_elsewhere = identify.read_front_page(router, 443, use_https=True)
    report.upnp, report.upnp_detail = ask_about_upnp(router)
    for server in find_dns_servers():
        level, meaning = judge_dns_server(server, router)
        report.dns_servers.append({"address": server, "level": level, "meaning": meaning})
    return report


def build_todo(report: RouterReport) -> List[dict]:
    """
    Turn the results into to-do items, in the shape the `defend` tool reads.
    Only HIGH and MEDIUM findings become items; INFO stays in the report.
    """
    todo = []
    for door in report.doors:
        if door["level"] in ("HIGH", "MEDIUM"):
            todo.append({"key": f"door|{door['address']}|{door['port']}", "level": door["level"],
                         "title": f"Port {door['port']} ({door['door_name']}) is open on your router",
                         "why": door["meaning"], "steps": [door["advice"]],
                         "address": door["address"], "port": door["port"]})
    for server in report.dns_servers:
        if server["level"] == "MEDIUM":
            todo.append({"key": f"router|dns-server|{server['address']}", "level": "MEDIUM",
                         "title": f"This computer uses a DNS server HomeWatch does not recognize: {server['address']}",
                         "why": "It is " + server["meaning"],
                         "steps": ["Find the DNS servers your internet provider publishes (their support pages, or call them).",
                                   "If it matches, accept this item. If it does not, follow 'If the router is the problem' in Chapter 14."]})
    for question in QUESTIONS:
        answer = report.answers.get(question.key)
        # If the router's UPnP service answered, UPnP is ON whatever was (or
        # was not) answered. This matters with --no-questions, where no
        # question is asked at all: the finding must still reach the list.
        if question.key == "upnp" and report.upnp == UPNP_ON:
            answer = NO
        if answer in (NO, DONT_KNOW):
            # "no" -> the instruction itself; "don't know" -> the question, to go and find out.
            title = question.fix if answer == NO else "find out - " + question.ask.lstrip("0123456789. ")
            todo.append({"key": f"router|{question.key}", "level": question.level,
                         "title": f"Router: {title}",
                         "why": question.why,
                         "steps": [f"In your router's app or settings page, look for: {question.look_for}.",
                                   "Chapter 5 explains this setting. If your provider's box hides it, ask your provider.",
                                   "Then run router_check again and answer yes."]})
    order = {"HIGH": 0, "MEDIUM": 1}
    return sorted(todo, key=lambda item: (order[item["level"]], item["key"]))


def write_report(report: RouterReport, stamp: str) -> Path:
    """
    Save a readable Markdown report and a JSON copy for the other HomeWatch tools.

    Three things in the report were supplied by the router itself (its
    page title, an address its page points to, and its UPnP description),
    so each goes through common.markdown_safe() (`md` below).
    """
    md = common.markdown_safe
    folder = common.ensure_data_folder()
    with open(folder / f"router_check_{stamp}.json", "w", encoding="utf-8") as handle:
        json.dump(asdict(report), handle, indent=2)

    lines = [f"# HomeWatch router check, {stamp}", "",
             f"Router: {report.router}" + (f" (its settings page calls itself: {md(report.page_title)})" if report.page_title else ""), "",
             *([f"The router's settings page sends visitors on to {md(report.page_sent_elsewhere, 300)}. HomeWatch did not "
                "follow. This is normal when the name is the maker's own setup address; if you do not "
                "recognize it, look it up before you type a password there.", ""]
               if report.page_sent_elsewhere else []),
             "## What HomeWatch could see for itself", "",
             "### Open doors on the router", ""]
    lines += [f"- **[{d['level']}] Port {d['port']} ({d['door_name']}).** {d['meaning']} {d['advice']}"
              for d in report.doors] or ["None of the 12 doors answered as open."]
    lines += ["", "### UPnP", ""]
    if report.upnp == UPNP_ON:
        lines.append(f"**ON.** The router's UPnP service answered ({md(report.upnp_detail) or 'no description given'}). "
                     "Chapter 5 recommends switching it off.")
    else:
        lines.append("No answer. UPnP is probably off, but silence is not proof: confirm it on the settings page.")
    lines += ["", "### DNS servers this computer uses", ""]
    lines += [f"- **{s['address']}** [{s['level']}]: {s['meaning']}" for s in report.dns_servers] \
        or ["HomeWatch could not read this computer's DNS servers."]
    if report.answers:
        lines += ["", "## What you told HomeWatch", "", "| Setting | Your answer |", "| --- | --- |"]
        lines += [f"| {q.ask} | {report.answers.get(q.key, '')} |" for q in QUESTIONS]
    lines += ["", "## To do", ""]
    lines += [f"- **[{item['level']}] {item['title']}** {item['why']}" for item in report.todo] \
        or ["Nothing. Check again every three months (Chapter 5)."]
    lines += ["", "HomeWatch did not log in to the router, change any setting, or test it from the internet side."]
    path = folder / f"router_check_{stamp}.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def main() -> None:
    """Read the command-line options and run the router check."""
    parser = argparse.ArgumentParser(description="Check your own router: what HomeWatch can see, then ten questions for you.")
    parser.add_argument("--router", help="Your router's address, if HomeWatch guesses wrongly (for example 192.168.1.1).")
    parser.add_argument("--no-questions", action="store_true", help="Only run the automatic checks (Part 1).")
    parser.add_argument("--yes", action="store_true",
                        help="Skip the permission question (for scheduled runs you set up yourself).")
    options = parser.parse_args()

    common.print_banner("Router check", "Check the front door. Read-only: no log-in, no password, no changes.")
    common.confirm_permission(skip_question=options.yes)

    router = options.router or find_router_address()
    print(f"\nPART 1 - Checking your router at {router} ...")
    try:
        report = automatic_checks(router)
    except ValueError as problem:
        raise SystemExit(f"\n{problem}\nUse --router to give your router's address.")

    print(f"  Open doors: {len(report.doors)} of {len(port_audit.DOORS_TO_CHECK)} checked.")
    if report.page_sent_elsewhere:
        print(f"  Its settings page points to {report.page_sent_elsewhere} (HomeWatch did not follow).")
    print(f"  UPnP: {'ON - the router answered' if report.upnp == UPNP_ON else 'no answer (probably off; not proof)'}")
    for server in report.dns_servers:
        print(f"  DNS server {server['address']}: {server['meaning']}")

    if not options.no_questions:
        report.answers = ask_questions(report.upnp)
    report.todo = build_todo(report)

    path = write_report(report, datetime.now().strftime("%Y%m%d_%H%M"))
    print(f"\nTo-do items: {len(report.todo)}. Report saved to {path}")
    if report.todo:
        print("Work through them with:  python3 -m homewatch.defend")


if __name__ == "__main__":
    common.run_tool(main)
