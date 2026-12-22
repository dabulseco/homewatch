"""
dashboard.py - "See it all on one page" (Chapter 13).

WHAT IT DOES
------------
Gathers everything HomeWatch already knows (your devices, the open
doors, what each device asked about, recent alerts and your to-do
list) and writes it as ONE web page you can read in any browser:

    data/dashboard.html

The page is a plain file. It contains no scripts, loads nothing from
the internet and sends nothing anywhere.

HOW TO RUN IT (from the HomeWatch folder)
-----------------------------------------
    python3 -m homewatch.dashboard            # write the page, then open the file yourself
    python3 -m homewatch.dashboard --serve    # ALSO show it to other devices in your home

ABOUT --serve
-------------
On a laptop you can simply open data/dashboard.html. A Raspberry Pi
usually has no screen, so --serve makes the Pi hand the page to a
browser on another device in your home, at an address it prints, for
example http://192.168.1.50:8484

Be clear about what that means: while --serve is running, the Pi has
one extra open door (port 8484). HomeWatch keeps that door as small
as it can:
    - it answers only devices with private home addresses;
    - it hands out only this one page, read-only: no files, no settings;
    - it stops when you press Ctrl+C.
There is no password, so anyone on your home network can read the page
while it is being served. Stop it when you have finished reading.
"""

import argparse
import html
import http.server
import json
from datetime import datetime
from typing import List

from homewatch import common, defend, watch


DASHBOARD_FILE = "dashboard.html"
DEFAULT_PORT = 8484

# The page's appearance. Colours for the three levels, a readable width,
# and tables that scroll sideways on a phone instead of breaking the page.
PAGE_STYLE = """
body { font-family: system-ui, sans-serif; max-width: 62rem; margin: 2rem auto; padding: 0 1rem;
       color: #1b1f24; background: #fafafa; line-height: 1.45; }
h1 { margin-bottom: 0.2rem; }
h2 { margin-top: 2.2rem; border-bottom: 2px solid #d0d7de; padding-bottom: 0.3rem; }
.muted { color: #57606a; }
.cards { display: flex; flex-wrap: wrap; gap: 0.8rem; margin: 1rem 0; }
.card { background: #fff; border: 1px solid #d0d7de; border-radius: 8px; padding: 0.7rem 1.1rem; min-width: 8rem; }
.card b { display: block; font-size: 1.7rem; }
.scroll { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; background: #fff; }
th, td { border: 1px solid #d0d7de; padding: 0.4rem 0.6rem; text-align: left; vertical-align: top; }
th { background: #eef1f4; }
.HIGH { color: #b42318; font-weight: 700; }
.MEDIUM { color: #9a5b00; font-weight: 700; }
.INFO { color: #57606a; }
"""


def safe(value) -> str:
    """
    Make any piece of text safe to place in a web page.

    Device names and site names come from the network, so they are not
    trusted. html.escape turns characters like < and > into harmless
    text, so a device calling itself "<script>..." cannot run anything.
    """
    return html.escape(str(value if value is not None else ""))


def table(headings: List[str], rows: List[List[str]], empty_message: str) -> str:
    """Build one HTML table. Every cell must ALREADY be safe (see `safe`)."""
    if not rows:
        return f'<p class="muted">{safe(empty_message)}</p>'
    head = "".join(f"<th>{safe(heading)}</th>" for heading in headings)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f'<div class="scroll"><table><tr>{head}</tr>{body}</table></div>'


def level_cell(level: str) -> str:
    """A coloured cell for HIGH / MEDIUM / INFO."""
    level = level if level in ("HIGH", "MEDIUM", "INFO") else "INFO"
    return f'<span class="{level}">{level}</span>'


def read_newest_json(pattern: str, default):
    """Read the newest matching report in the data folder, or return `default`."""
    path = defend.newest_file(pattern)
    if not path:
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def build_page() -> str:
    """Gather the latest results and return the whole page as text."""
    baseline = watch.load_json("baseline.json")
    doors = read_newest_json("port_audit_*.json", [])
    dns_report = read_newest_json("dns_watch_*.json", {})
    alerts = watch.load_alerts(limit=20)
    todo = defend.build_todo_list()
    state = watch.load_json(watch.STATE_FILE)

    high_count = sum(1 for item in todo if item.level == "HIGH")
    cards = "".join(f'<div class="card"><b>{safe(number)}</b>{safe(label)}</div>' for number, label in [
        (len(baseline), "known devices"),
        (len(todo), "to-do items"),
        (high_count, "high-risk"),
        (len(alerts), "recent alerts"),
    ])

    todo_rows = [[level_cell(item.level), safe(item.title), safe(item.why)] for item in todo]
    device_rows = [[safe(record.get("ip")), safe(record.get("label") or record.get("hostname") or "(no name)"),
                    safe(record.get("maker")), safe(mac), safe(record.get("first_seen"))]
                   for mac, record in sorted(baseline.items(), key=lambda pair: pair[1].get("ip", ""))]
    door_rows = [[level_cell(f["level"]), safe(f"{f['address']} {f['device_name']}"),
                  safe(f"{f['port']} - {f['door_name']}"), safe(f["advice"])] for f in doors]
    dns_rows = [[safe(f"{d['address']} {d['label']}"), safe(d["lookups"]), safe(d["blocked"]),
                 safe(d["site_count"]), safe(len(d["new_sites"])), safe(", ".join(d["busiest_sites"]))]
                for d in sorted(dns_report.get("devices", []), key=lambda d: -d["lookups"])]
    alert_rows = [[safe(a["when"]), level_cell(a["level"]), safe(a["title"]), safe(a["detail"])] for a in alerts]

    last_run = state.get("last_run", "not yet (see Chapter 13)")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HomeWatch dashboard</title><style>{PAGE_STYLE}</style></head><body>
<h1>HomeWatch dashboard</h1>
<p class="muted">Page written {safe(datetime.now().strftime("%Y-%m-%d %H:%M"))}.
Last scheduled check: {safe(last_run)}. Everything here stays on your own network.</p>
<div class="cards">{cards}</div>

<h2>To do, most serious first</h2>
<p class="muted">Work through these with: python3 -m homewatch.defend</p>
{table(["Level", "What", "Why it matters"], todo_rows, "Nothing to do. Check again after any change to your network.")}

<h2>Recent alerts</h2>
{table(["When", "Level", "Alert", "Detail"], alert_rows, "No alerts yet.")}

<h2>Open doors (latest port audit)</h2>
{table(["Level", "Device", "Door", "What to do"], door_rows, "No open doors found, or no audit has run yet.")}

<h2>Conversations (latest DNS watch)</h2>
{table(["Device", "Lookups", "Blocked", "Different sites", "New sites", "Busiest sites"], dns_rows,
       "No DNS watch report yet. This needs the Raspberry Pi and Pi-hole (Chapter 12).")}

<h2>Known devices (your baseline)</h2>
{table(["Address", "Name", "Maker", "Hardware address", "First seen"], device_rows, "No baseline yet. Run the inventory (Chapter 10).")}
</body></html>
"""


def write_page() -> str:
    """Write the page to data/dashboard.html and return its text."""
    page = build_page()
    path = common.ensure_data_folder() / DASHBOARD_FILE
    path.write_text(page, encoding="utf-8")
    print(f"\nDashboard written to {path}")
    return page


class OnePageHandler(http.server.BaseHTTPRequestHandler):
    """
    A deliberately tiny web server: it answers ONE address ("/") with
    the dashboard, rebuilt fresh each time, and refuses everything else.
    """

    def do_GET(self):
        visitor = self.client_address[0]
        # Rule 1: only devices inside the home may read the page.
        if not (common.is_private_home_address(visitor) or visitor == "127.0.0.1"):
            self.send_error(403, "HomeWatch only answers devices on your home network.")
            return
        # Rule 2: only the dashboard itself. No other files, ever.
        if self.path not in ("/", "/index.html"):
            self.send_error(404, "HomeWatch serves only its dashboard.")
            return
        page = build_page().encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(page)

    def log_message(self, format, *args):
        """Print one short line per visit, so you can see who looked."""
        print(f"  {self.client_address[0]} read the dashboard")


def serve(port: int) -> None:
    """Hand the dashboard to browsers on the home network until Ctrl+C is pressed."""
    my_address = common.find_this_computers_address()
    if not common.is_private_home_address(my_address):
        raise SystemExit("This computer does not have a private home-network address, so HomeWatch will not serve the page.")
    server = http.server.HTTPServer((my_address, port), OnePageHandler)
    print(f"\nOpen this address in a browser on a device in your home:\n\n    http://{my_address}:{port}\n")
    print("Anyone on your home network can read the page while this runs. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped. The door is closed again.")
    finally:
        server.server_close()


def main() -> None:
    """Read the command-line options and run."""
    parser = argparse.ArgumentParser(description="Write HomeWatch's results as one web page.")
    parser.add_argument("--serve", action="store_true", help="Also show the page to other devices in your home (until Ctrl+C).")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Port for --serve (default {DEFAULT_PORT}).")
    options = parser.parse_args()

    common.print_banner("Dashboard", "Everything on one page. Nothing leaves your network.")
    write_page()
    if options.serve:
        serve(options.port)


if __name__ == "__main__":
    main()
