"""
HomeWatch: a small, read-only toolkit for checking your own home network.

Companion code for the book "Your Home Is a Network Now".

Tools in this folder:
    inventory.py   - Chapter 10: list every device on your network and
                     spot new ones.
    identify.py    - Chapter 10: gather clues about what each device is
                     and make a best guess.
    port_audit.py  - Chapter 11: check your devices for risky open
                     "doors" (ports), starting with Android debugging
                     on port 5555.
    common.py      - Shared safety rules and helpers used by every tool.

Every tool is read-only: it looks, it reports, and it changes nothing.
"""
