# What HomeWatch sends

*(Also printed in the book as Appendix C.)*

You should never have to take a security tool's word for what it does. This page lists **every** place in HomeWatch's code that touches the network, what it sends, and where. Each row names the function, so you can find it in the code and read it yourself.

## The short version

- HomeWatch only talks to **private home-network addresses** (10.x.x.x, 172.16–31.x.x, 192.168.x.x). The safety rules are in `homewatch/common.py`.
- It never sends passwords, never logs in, and never contacts the author.
- **Nothing leaves your home unless you turn on phone alerts yourself** (see `watch.py` below). That is the only place HomeWatch can send anything to the internet, and it is off by default.
- **A device cannot send HomeWatch somewhere else.** If a device or address answers "go to this other address instead" (a redirect), HomeWatch does not go. The one exception is a device's own web page pointing to another page on the *same* device. Requests to devices in your home, and to the AI helper on your own computer, never go through a proxy. This rule lives in one function, `open_web_address` in `homewatch/common.py`, which every web request in HomeWatch uses.
- It changes nothing on any device. It only asks questions and reads answers. The one change it can make is to your own Pi-hole's block list (`defend.py`), after you type YES.
- Everything it learns is saved only in the `data` folder on your own computer.

## Every network action, tool by tool

| Tool and function | What it sends | Sent to | Why |
| --- | --- | --- | --- |
| `common.py`, `find_this_computers_address` | **Nothing.** Opens a UDP socket "toward" 192.0.2.1 (an address reserved for documentation) without sending, just to learn which local address your computer would use | — | To work out your home network (for example 192.168.1.0/24) |
| `inventory.py`, `knock` | The 9 bytes `homewatch` over UDP to port 9, the "discard" port | Every address in your home network, once | Makes your computer learn each device's hardware address |
| `inventory.py`, `read_arp_table` | **Nothing over the network.** Runs your own computer's `arp -a` (or `ip neigh`) command and reads what it prints | — | Reads the list of neighbors your computer already keeps |
| `inventory.py`, `this_computers_mac` | **Nothing over the network.** Runs your own computer's `ipconfig /all` (Windows), `ip addr` or `ifconfig` command and reads what it prints | — | Finds the hardware address of the adapter this computer uses on your home network, so it can recognize itself next time |
| `inventory.py`, `lookup_hostname` | A standard reverse name lookup ("what is the name for 192.168.1.44?") | The name server your computer is set to use: normally your router | Shows device names such as `epson4849ac.lan` |
| `port_audit.py`, `check_door` | The opening of a TCP connection, closed at once. **No data is sent** | Each device you own, on the 12 ports listed in `DOORS_TO_CHECK` | Finds risky open ports |
| `identify.py`, `ask_device` | A small DNS-format question ("what is your name?" or "what is your model?") over UDP to port 5353: one name question, then at most five model questions. Only a reply from the device that was asked is read | Each device you own | Reads names that Apple devices and printers broadcast |
| `identify.py`, `knock` | The opening of a TCP connection, closed at once. **No data is sent** | Each device you own, on the ports in `SIGNATURE_PORTS`, after one first knock on port 80 (`take_roll_call`) | Recognizes device types by the ports they open. The first knock makes this computer note which hardware address is at that IP address, so your label is matched to the right device; that note is read from this computer's own table of neighbors, which sends nothing |
| `identify.py`, `read_front_page` | An ordinary web request for the front page (`GET /`), reading at most 64 KB. If the device points to another page **on itself** (often a login page), up to two more requests to that same device. A redirect to any other address is not followed; the address is shown to you as a clue. No proxy is used, and a device that has not finished answering after 10 seconds is abandoned | Each device you own, on ports 80, 443 and 8080 | Reads the page title, which usually names brand and model |

### The router check (Chapters 5 and 11)

| Tool and function | What it sends | Sent to | Why |
| --- | --- | --- | --- |
| `router_check.py`, `find_router_address` | **Nothing over the network.** Runs one built-in command on this computer (`route -n get default` on a Mac, `ip route show default` on Linux, `route print -4 0.0.0.0` on Windows) and reads the answer | — | Finds the router's address |
| `router_check.py`, `automatic_checks` | The same 12 TCP knocks as the port audit (it calls `port_audit.audit_device`), and, if the router has a web page, a request for its front page to read the title (`identify.read_front_page`, with the same rule about redirects) | Your router only | Finds open doors on the router |
| `router_check.py`, `ask_about_upnp` | One small UDP packet: the standard UPnP discovery question (`M-SEARCH`) asking for an "Internet Gateway Device" | Your router only, port 1900. It is sent to the router's own address, not broadcast to the whole network | Learns whether the router's UPnP service is switched on |
| `router_check.py`, `find_dns_servers` | **Nothing over the network.** Reads `/etc/resolv.conf` (Linux), or runs `scutil --dns` (Mac), `ipconfig /all` (Windows) or `resolvectl dns` (Linux) on this computer | — | Lists the DNS servers this computer has been told to use |
| `router_check.py`, `ask_questions` | **Nothing.** It asks *you* ten questions and records yes / no / don't know. It never asks for a password | — | Covers the settings only the owner can see |
| `watch.py`, `find_router_changes` | The UPnP question and the DNS-server reading above, once per scheduled run | Your router only | Alerts if the DNS servers change or UPnP comes back on |

The router check never logs in to the router, and it cannot test the router from the internet side: that would need a computer outside your home, and HomeWatch uses no outside services.

### The Part III tools (Chapters 12 and 13)

| Tool and function | What it sends | Sent to | Why |
| --- | --- | --- | --- |
| `dns_watch.py`, `open_read_only` | **Nothing over the network.** Opens Pi-hole's database file on the same computer, read-only (`sqlite3.connect` with `mode=ro`) | — | Reads the diary of DNS lookups |
| `watch.py`, `find_new_devices`, `find_newly_open_doors`, `find_dns_flags` | Exactly what `inventory`, `port_audit` and `dns_watch` send (their own rows in these tables). Nothing new | Your own devices | Runs the same checks on a schedule |
| `watch.py`, `send_push` | **Only if you created `data/alert_settings.json`:** one short message. By default it holds counts only ("2 new alert(s), 1 high"), with no addresses or names | The address you typed into that file (for example a topic at ntfy.sh). Must be `https://`, or a private address in your home. If that address answers with a redirect, nothing is sent on and the alert is reported as failed | Alerts on your phone |
| `defend.py`, `recheck_door` | The opening of a TCP connection, closed at once (it calls `port_audit.check_door`) | The one device and port you say you fixed | Proves the fix worked |
| `defend.py`, `block_site` | **Nothing over the network.** After you type YES, runs Pi-hole's own command `pihole deny <site>` on the same computer | — | Blocks a site on your own Pi-hole |
| `dashboard.py`, `serve` | **Sends nothing by itself; it listens.** Only with `--serve`, it answers browsers on port 8484 with the dashboard page, at most eight at a time, until you press Ctrl+C | Devices with private home addresses whose browser asked for this computer by its own address or name. Anything else is refused | Lets you read the dashboard from another device |
| `explain.py`, `ask_helper_program` | The text of the report you chose, plus instructions | An AI model on **the same computer** (`http://127.0.0.1:11434`, Ollama). Any other address is refused, proxies are ignored, and a redirect is not followed | Optional plain-English explanation |

### Five honest notes

1. **The name lookup** in `inventory.py` goes to whichever name server your computer uses. That is normally your router. If you have set your computer to use an outside service (for example 1.1.1.1 or 8.8.8.8), these lookups, which contain only your private device addresses, go there instead.
2. **The optional package `mac-vendor-lookup`**, if you choose to install it, is third-party code, not part of HomeWatch. It may download a list of manufacturer codes from the internet. HomeWatch works without it.
3. **Phone alerts use a third party.** If you turn them on, your short alert message passes through whichever service you chose (for example ntfy.sh). Anyone who knows or guesses your topic name can read those messages, which is why the default message contains no details, and why the topic name should be long and random. Pi-hole, Ollama and any alert service are separate programs with their own behavior; this page describes only HomeWatch.
4. **Phone alerts may use a proxy.** If your computer has been set up to reach the internet through a proxy (rare at home, common in offices), the phone alert goes through it, because that is this computer's normal route out. Nothing else in HomeWatch uses a proxy.
5. **Text from devices is cleaned, not trusted.** Names, page titles and site names come from devices. HomeWatch strips hidden control characters from them before showing or saving them, but the visible words are still whatever the device chose. A device can call itself "Kitchen speaker" and be something else, which is why `identify` gives clues and a best guess, never a verdict. The same goes for the optional AI helper: a device name can be worded to mislead it.

## How to check this yourself

- **Read the imports.** Every module HomeWatch uses ships with Python itself:

  ```
  grep -h "^import\|^from" homewatch/*.py | sort -u
  ```

- **Find every network call.** This search lists every line that sends anything:

  ```
  grep -n "sendto\|\.send(\|connect(\|create_connection\|open_web_address\|urlopen\|\.open(\|HTTPServer\|gethostbyaddr\|subprocess.run" homewatch/*.py
  ```

  It should match the table above, row for row. `urlopen`, Python's ordinary way to fetch a web address, should appear only in a comment: HomeWatch uses its own stricter `open_web_address` instead. If it doesn't, please report it (see `SECURITY.md`).

- **Watch it run.** A network monitor on your computer (for example LuLu, which is free, or Little Snitch on a Mac) shows every connection HomeWatch makes while it runs.

- **Check your copy is genuine.** Run `python3 tools/checksums.py`, and compare the release's checksum with the one printed in the book (see `SECURITY.md`).
