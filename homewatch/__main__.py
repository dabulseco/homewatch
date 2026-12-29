"""
__main__.py - What you see if you type  python3 -m homewatch  on its own.

HomeWatch is a set of separate tools, and each is run by its own name,
for example  python3 -m homewatch.inventory . Typing just "homewatch"
names no tool, so this file prints the list, with each tool's chapter.
It looks at nothing and changes nothing.
"""

TOOLS = [
    ("inventory", "10", "List the devices on your network and spot new ones."),
    ("identify", "10", "Gather clues about what each device is."),
    ("port_audit", "11", "Check your devices for risky open doors."),
    ("router_check", "5, 11", "Check your router, then ten questions for you."),
    ("dns_watch", "12", "Report what each device asked about (needs Pi-hole)."),
    ("defend", "13", "Turn the findings into a to-do list and work through it."),
    ("watch", "13", "Run the checks on a schedule and alert on changes."),
    ("dashboard", "13", "Put everything on one page."),
    ("explain", "13", "Optional: a local AI helper explains a report."),
]


def main() -> None:
    """Print the list of tools and how to run one."""
    print("HomeWatch is a set of tools. Run one by name, from the HomeWatch folder:\n")
    for name, chapter, purpose in TOOLS:
        print(f"    python3 -m homewatch.{name:<13} {purpose}  (Chapter {chapter})")
    print("\nAdd  --help  after any of them to see its options, for example:")
    print("    python3 -m homewatch.watch --help")


if __name__ == "__main__":
    main()
