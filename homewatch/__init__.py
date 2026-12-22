"""
HomeWatch: a small toolkit for checking your own home network.

Companion code for the book "Your Home Is a Network Now".

Tools in this folder:
    inventory.py   - Chapter 10: list every device on your network and
                     spot new ones.
    identify.py    - Chapter 10: gather clues about what each device is
                     and make a best guess.
    port_audit.py  - Chapter 11: check your devices for risky open
                     "doors" (ports), starting with Android debugging
                     on port 5555.
    router_check.py - Chapters 5 and 11: check your router's doors, UPnP
                     and DNS, then walk you through its ten settings.
    dns_watch.py   - Chapter 12: read your Pi-hole's diary and report
                     what each device has been asking about.
    watch.py       - Chapter 13: run the checks on a schedule and alert
                     you to what changed.
    defend.py      - Chapter 13: turn findings into a to-do list and
                     work through it. Every action needs a yes.
    dashboard.py   - Chapter 13: everything on one web page.
    explain.py     - Chapter 13 (optional): ask an AI model on your own
                     computer to explain a report.
    common.py      - Shared safety rules and helpers used by every tool.

Every tool is read-only on your devices: it looks and reports. The one
change HomeWatch can make is to your own Pi-hole's block list, through
defend.py, and only after you type YES.
"""
