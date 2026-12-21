# What HomeWatch sends

*(Also printed in the book as Appendix C.)*

You should never have to take a security tool's word for what it does. This page lists **every** place in HomeWatch's code that touches the network, what it sends, and where. Each row names the function, so you can find it in the code and read it yourself.

## The short version

- HomeWatch only talks to **private home-network addresses** (10.x.x.x, 172.16–31.x.x, 192.168.x.x). The safety rules are in `homewatch/common.py`.
- It never sends passwords, never logs in, never uploads anything, and never contacts the author or any outside service.
- It changes nothing on any device. It only asks questions and reads answers.
- Everything it learns is saved only in the `data` folder on your own computer.

## Every network action, tool by tool

| Tool and function | What it sends | Sent to | Why |
| --- | --- | --- | --- |
| `common.py`, `find_this_computers_address` | **Nothing.** Opens a UDP socket "towards" 192.0.2.1 (an address reserved for documentation) without sending, just to learn which local address your computer would use | — | To work out your home network (for example 192.168.1.0/24) |
| `inventory.py`, `knock` | The 9 bytes `homewatch` over UDP to port 9, the "discard" port | Every address in your home network, once | Makes your computer learn each device's hardware address |
| `inventory.py`, `read_arp_table` | **Nothing over the network.** Runs your own computer's `arp -a` (or `ip neigh`) command and reads what it prints | — | Reads the list of neighbours your computer already keeps |
| `inventory.py`, `lookup_hostname` | A standard reverse name lookup ("what is the name for 192.168.1.44?") | The name server your computer is set to use: normally your router | Shows device names such as `epson4849ac.lan` |
| `port_audit.py`, `check_door` | The opening of a TCP connection, closed at once. **No data is sent** | Each device you own, on the 12 ports listed in `DOORS_TO_CHECK` | Finds risky open ports |
| `identify.py`, `ask_device` | A small DNS-format question ("what is your name?" or "what is your model?") over UDP to port 5353 | Each device you own | Reads names that Apple devices and printers broadcast |
| `identify.py`, `knock` | The opening of a TCP connection, closed at once. **No data is sent** | Each device you own, on the ports in `SIGNATURE_PORTS` | Recognises device types by the ports they open |
| `identify.py`, `read_web_title` | An ordinary web request for the front page (`GET /`), reading at most 64 KB | Each device you own, on ports 80, 443 and 8080 | Reads the page title, which usually names brand and model |

### Two honest notes

1. **The name lookup** in `inventory.py` goes to whichever name server your computer uses. That is normally your router. If you have set your computer to use an outside service (for example 1.1.1.1 or 8.8.8.8), these lookups, which contain only your private device addresses, go there instead.
2. **The optional package `mac-vendor-lookup`**, if you choose to install it, is third-party code, not part of HomeWatch. It may download a list of manufacturer codes from the internet. HomeWatch works without it.

## How to check this yourself

- **Read the imports.** Every module HomeWatch uses ships with Python itself:

  ```
  grep -h "^import\|^from" homewatch/*.py | sort -u
  ```

- **Find every network call.** This search lists every line that sends anything:

  ```
  grep -n "sendto\|connect\|create_connection\|urlopen\|gethostbyaddr\|subprocess.run" homewatch/*.py
  ```

  It should match the table above, row for row. If it doesn't, please report it (see `SECURITY.md`).

- **Watch it run.** A network monitor on your computer (for example LuLu, which is free, or Little Snitch on a Mac) shows every connection HomeWatch makes while it runs.

- **Check your copy is genuine.** Compare against the checksums in `SHA256SUMS` (see `SECURITY.md`).
