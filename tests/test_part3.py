"""
test_part3.py - Automatic checks for the Part III tools
(dns_watch, watch, defend, dashboard, explain).

HOW TO RUN (from the HomeWatch folder):
    python3 -m unittest discover tests -v

These tests never touch your real network, your real Pi-hole or your
real data folder. Each test works in a temporary folder that is thrown
away afterward, with a small pretend Pi-hole diary made on the spot.
"""

import contextlib
import io
import json
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from unittest import mock

from homewatch import common, dashboard, defend, dns_watch, explain, watch


class TemporaryDataFolder(unittest.TestCase):
    """Base class: point HomeWatch at an empty, throw-away data folder."""

    def setUp(self):
        self._folder = tempfile.TemporaryDirectory()
        self.data = Path(self._folder.name)
        patcher = mock.patch.object(common, "DATA_FOLDER", self.data)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._folder.cleanup)

        # The tools print as they work. Keep those lines out of the test
        # output, so that a run of the self-checks shows only its own result.
        quiet = contextlib.redirect_stdout(io.StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    def write_baseline(self):
        """A two-device baseline: a laptop and a TV."""
        (self.data / "baseline.json").write_text(json.dumps({
            "aa:aa:aa:aa:aa:01": {"ip": "192.168.1.10", "label": "Laptop", "hostname": "", "maker": "", "first_seen": "2026-12-01T10:00"},
            "aa:aa:aa:aa:aa:02": {"ip": "192.168.1.20", "label": "Living room TV", "hostname": "", "maker": "", "first_seen": "2026-12-01T10:00"},
        }))

    def make_diary(self, rows):
        """Make a pretend Pi-hole diary holding `rows` of (timestamp, device, name, status)."""
        path = self.data / "pretend-pihole.db"
        connection = sqlite3.connect(path)
        connection.execute("CREATE TABLE queries (id INTEGER PRIMARY KEY, timestamp INTEGER, type INTEGER, "
                           "status INTEGER, domain TEXT, client TEXT, forward TEXT)")
        connection.executemany("INSERT INTO queries (timestamp, client, domain, status) VALUES (?, ?, ?, ?)", rows)
        connection.commit()
        connection.close()
        return path


class DnsWatchTests(TemporaryDataFolder):

    def test_site_names_are_shortened_sensibly(self):
        self.assertEqual(dns_watch.site_of("api.eu.example.com"), "example.com")
        self.assertEqual(dns_watch.site_of("news.bbc.co.uk"), "bbc.co.uk")
        self.assertEqual(dns_watch.site_of("printer.lan"), "printer.lan")
        self.assertEqual(dns_watch.site_of("Example.COM."), "example.com")

    def test_watchlist_matches_site_and_its_subdomains_only(self):
        watchlist = ["bad-example.com"]
        self.assertTrue(dns_watch.is_on_watchlist("bad-example.com", watchlist))
        self.assertTrue(dns_watch.is_on_watchlist("cdn.bad-example.com", watchlist))
        self.assertFalse(dns_watch.is_on_watchlist("notbad-example.com", watchlist))

    def test_diary_is_read_and_blocked_lookups_are_counted(self):
        now = int(datetime.now().timestamp())
        diary = self.make_diary([
            (now - 100, "192.168.1.20", "tv.example.com", 2),     # allowed
            (now - 90, "192.168.1.20", "ads.example.net", 1),     # blocked by a list
            (now - 999999, "192.168.1.20", "old.example.org", 2), # too old to be read
        ])
        lookups = dns_watch.read_lookups(diary, since=now - 3600)
        self.assertEqual(len(lookups), 2)
        self.assertEqual([lookup.blocked for lookup in lookups], [False, True])

    def test_the_diary_cannot_be_changed(self):
        diary = self.make_diary([(1, "192.168.1.20", "tv.example.com", 2)])
        connection = dns_watch.open_read_only(diary)
        with self.assertRaises(sqlite3.OperationalError):
            connection.execute("DELETE FROM queries")
        connection.close()

    def test_clockwork_check_ins_are_found_and_bursts_are_not(self):
        every_ten_minutes = [1000 + 600 * n for n in range(20)]
        irregular = [1000, 1100, 5000, 5050, 9000, 20000, 20010, 30000, 41000, 41500, 60000, 61000]
        burst = [1000 + n for n in range(20)]
        found = dns_watch.find_clockwork({"timer.example.com": every_ten_minutes,
                                          "browse.example.com": irregular, "burst.example.com": burst})
        self.assertEqual(found, ["timer.example.com (about every 10 minutes)"])

    def test_nothing_is_new_while_learning_then_new_sites_are_reported_once(self):
        self.write_baseline()
        baseline = dns_watch.load_baseline_by_address()
        known = {"started": datetime.now().isoformat(), "devices": {}}
        first = [dns_watch.Lookup(1000, "192.168.1.20", "tv.example.com", False)]

        summaries = dns_watch.summarize(first, baseline, known, ["living room tv"], [], learning=True)
        self.assertEqual(summaries[0].new_sites, [])          # learning: stay quiet
        self.assertTrue(summaries[0].is_quiet_device)         # matched by its label

        second = first + [dns_watch.Lookup(2000, "192.168.1.20", "x.surprise.example.org", False)]
        summaries = dns_watch.summarize(second, baseline, known, ["living room tv"], [], learning=False)
        self.assertEqual(summaries[0].new_sites, ["example.org"])
        summaries = dns_watch.summarize(second, baseline, known, ["living room tv"], [], learning=False)
        self.assertEqual(summaries[0].new_sites, [])          # reported once, then remembered

    def test_flags_watchlist_is_high_and_quiet_device_news_is_medium(self):
        tv = dns_watch.DeviceSummary("192.168.1.20", "TV", is_quiet_device=True,
                                     new_sites=["example.org"], watchlist_hits=["bad-example.com"])
        laptop = dns_watch.DeviceSummary("192.168.1.10", "Laptop", new_sites=["example.org"])
        flags = dns_watch.raise_flags([laptop, tv])
        self.assertEqual([(f.level, f.address) for f in flags],
                         [("HIGH", "192.168.1.20"), ("MEDIUM", "192.168.1.20"), ("INFO", "192.168.1.10")])

    def test_whole_run_writes_reports_and_lists_silent_devices(self):
        self.write_baseline()
        now = int(datetime.now().timestamp())
        diary = self.make_diary([(now - 60, "192.168.1.20", "tv.example.com", 2)])
        dns_watch.run(hours=24, database_path=diary)
        report = json.loads(next(self.data.glob("dns_watch_*.json")).read_text())
        self.assertEqual(report["silent"], ["192.168.1.10 Laptop"])   # the laptop never asked Pi-hole
        self.assertTrue(report["learning"])
        self.assertTrue(next(self.data.glob("dns_watch_*.md")).exists())


class WatchTests(TemporaryDataFolder):

    def test_checks_refuse_to_run_before_setup(self):
        with self.assertRaises(SystemExit):
            watch.run_checks()

    def test_phone_alert_address_must_be_encrypted_or_inside_the_home(self):
        self.assertEqual(watch.check_push_address("https://ntfy.sh/my-topic"), "https://ntfy.sh/my-topic")
        self.assertEqual(watch.check_push_address("http://192.168.1.5/topic"), "http://192.168.1.5/topic")
        for bad in ["http://ntfy.sh/my-topic", "ftp://example.com/x", "ntfy.sh/topic", "http://8.8.8.8/x"]:
            with self.assertRaises(ValueError):
                watch.check_push_address(bad)

    def test_phone_message_holds_only_counts_unless_details_are_requested(self):
        alerts = [{"level": "HIGH", "title": "Port 5555 is now open", "detail": "192.168.1.20 TV"}]
        self.assertNotIn("192.168.1.20", watch.build_push_message(alerts, include_details=False))
        self.assertIn("192.168.1.20", watch.build_push_message(alerts, include_details=True))

    def test_no_phone_alert_is_sent_unless_switched_on(self):
        with mock.patch.object(common, "open_web_address") as network:
            self.assertFalse(watch.send_push([{"level": "INFO", "title": "t", "detail": "d"}]))
            network.assert_not_called()

    def test_alerts_are_recorded_and_read_back_newest_first(self):
        watch.record_alert("INFO", "first", "")
        watch.record_alert("HIGH", "second", "")
        self.assertEqual([alert["title"] for alert in watch.load_alerts()], ["second", "first"])

    def run_checks_with(self, open_doors: list) -> list:
        """Run the scheduled checks on a pretend network in which `open_doors` are the open doors found."""
        pretend_audit = lambda address, name="": [door for door in open_doors if door.address == address]
        with mock.patch.object(watch.inventory, "take_inventory", return_value=[]), \
             mock.patch.object(watch.port_audit, "audit_device", side_effect=pretend_audit), \
             mock.patch.object(watch.dns_watch, "PIHOLE_DATABASE", self.data / "no-pihole-here.db"), \
             mock.patch.object(watch, "find_router_changes", return_value=([], {})), \
             contextlib.redirect_stdout(io.StringIO()):
            return watch.run_checks()

    def test_the_first_run_says_open_not_now_open(self):
        """
        On the first run nothing has changed: a door found open may have been
        open for years. The alert must say so, not claim it has just opened.
        """
        self.write_baseline()
        watch.save_json(watch.SETTINGS_FILE, {"network": "192.168.1.0/24", "permission_confirmed": "2026-12-21T10:00"})
        open_door = watch.port_audit.Finding("192.168.1.20", "Living room TV", 445,
                                             "Windows / network file sharing (SMB)", "MEDIUM", "meaning", "advice")
        first = self.run_checks_with([open_door])
        self.assertEqual([alert["title"] for alert in first], ["Port 445 (Windows / network file sharing (SMB)) is open"])
        self.assertIn("starting point", first[0]["detail"])
        self.assertEqual(self.run_checks_with([open_door]), [])     # The next day: nothing changed, so no alert.

    def test_a_door_that_opens_later_says_now_open(self):
        self.write_baseline()
        watch.save_json(watch.SETTINGS_FILE, {"network": "192.168.1.0/24", "permission_confirmed": "2026-12-21T10:00"})
        self.assertEqual(self.run_checks_with([]), [])               # First run: every risky door shut.
        open_door = watch.port_audit.Finding("192.168.1.20", "Living room TV", 5555, "Android debugging (ADB)",
                                             "HIGH", "meaning", "advice")
        later = self.run_checks_with([open_door])
        self.assertEqual([alert["title"] for alert in later], ["Port 5555 (Android debugging (ADB)) is now open"])
        self.assertNotIn("starting point", later[0]["detail"])

    def test_an_alert_about_this_computer_says_so(self):
        self.write_baseline()
        watch.save_json(watch.SETTINGS_FILE, {"network": "192.168.1.0/24", "permission_confirmed": "2026-12-21T10:00"})
        own_door = watch.port_audit.Finding("192.168.1.10", "Laptop", 445, "Windows / network file sharing (SMB)",
                                            "MEDIUM", "meaning", "advice", watch.port_audit.THIS_COMPUTER_NOTE)
        first = self.run_checks_with([own_door])
        self.assertIn("the computer HomeWatch runs on", first[0]["detail"])

    def test_the_audit_report_carries_the_note_about_this_computer(self):
        own_door = watch.port_audit.Finding("192.168.1.10", "Laptop", 445, "Windows / network file sharing (SMB)",
                                            "MEDIUM", "meaning", "advice", watch.port_audit.THIS_COMPUTER_NOTE)
        other_door = watch.port_audit.Finding("192.168.1.20", "TV", 80, "Web page (unencrypted)", "INFO", "meaning", "advice")
        with contextlib.redirect_stdout(io.StringIO()):
            watch.port_audit.write_report([own_door, other_door], 2, "20261228_1700")
        report = (self.data / "port_audit_20261228_1700.md").read_text(encoding="utf-8")
        self.assertEqual(report.count("**Note:**"), 1)               # Only the finding on this computer has one.
        self.assertIn("run the audit from another computer", report)
        saved = json.loads((self.data / "port_audit_20261228_1700.json").read_text(encoding="utf-8"))
        self.assertEqual([bool(item["note"]) for item in saved], [True, False])

    def test_a_newly_open_door_is_alerted_once_not_every_day(self):
        """Run the scheduled checks twice with a pretend network: the open door alerts only the first time."""
        self.write_baseline()
        watch.save_json(watch.SETTINGS_FILE, {"network": "192.168.1.0/24", "permission_confirmed": "2026-12-21T10:00"})
        open_door = watch.port_audit.Finding("192.168.1.20", "Living room TV", 5555, "Android debugging (ADB)",
                                             "HIGH", "meaning", "advice")
        pretend_audit = lambda address, name="": [open_door] if address == "192.168.1.20" else []
        with mock.patch.object(watch.inventory, "take_inventory", return_value=[]), \
             mock.patch.object(watch.port_audit, "audit_device", side_effect=pretend_audit), \
             mock.patch.object(watch.dns_watch, "PIHOLE_DATABASE", self.data / "no-pihole-here.db"), \
             mock.patch.object(watch, "find_router_changes", return_value=([], {})):
            first = watch.run_checks()
            second = watch.run_checks()
        self.assertEqual([alert["title"] for alert in first], ["Port 5555 (Android debugging (ADB)) is open"])
        self.assertEqual(second, [])

    def test_schedule_line_runs_the_watch_tool_daily(self):
        line = watch.schedule_line()
        self.assertTrue(line.startswith("17 3 * * * "))
        self.assertIn("-m homewatch.watch", line)


class DefendTests(TemporaryDataFolder):

    def write_audit(self):
        (self.data / "port_audit_20261221_1409.json").write_text(json.dumps([
            {"address": "192.168.1.20", "device_name": "TV", "port": 5555, "door_name": "Android debugging (ADB)",
             "level": "HIGH", "meaning": "Anyone on the network may control it.", "advice": "Turn off debugging."},
            {"address": "192.168.1.1", "device_name": "Router", "port": 80, "door_name": "Web page",
             "level": "INFO", "meaning": "Settings page.", "advice": "Check the password."},
        ]))

    def test_todo_list_puts_the_most_serious_item_first(self):
        self.write_audit()
        (self.data / "inventory_20261221_1408.csv").write_text(
            "ip,mac,hostname,maker,label,notes\n"
            "192.168.1.77,aa:bb:cc:dd:ee:ff,mystery,,,NEW - not in your baseline. Find out what this is.\n"
            "192.168.1.10,aa:aa:aa:aa:aa:01,laptop,,Laptop,\n")
        items = defend.build_todo_list()
        self.assertEqual([item.level for item in items], ["HIGH", "MEDIUM", "INFO"])
        self.assertEqual(items[0].port, 5555)

    def test_a_device_accepted_into_the_baseline_is_no_longer_new(self):
        (self.data / "inventory_20261221_1408.csv").write_text(
            "ip,mac,hostname,maker,label,notes\n"
            "192.168.1.77,aa:bb:cc:dd:ee:ff,mystery,,,NEW - not in your baseline. Find out what this is.\n")
        self.assertEqual(len(defend.build_todo_list()), 1)
        (self.data / "baseline.json").write_text(json.dumps({"aa:bb:cc:dd:ee:ff": {"ip": "192.168.1.77"}}))
        self.assertEqual(defend.build_todo_list(), [])

    def test_accepted_items_disappear_and_later_items_stay(self):
        self.write_audit()
        items = defend.build_todo_list()
        actions = {}
        defend.save_action(actions, items[1], "accepted")   # the router's web page: fine
        defend.save_action(actions, items[0], "later")
        self.assertEqual([item.port for item in defend.build_todo_list()], [5555])

    def test_only_real_site_names_can_be_blocked(self):
        for good in ["ads.example.com", "bad-example.co.uk"]:
            self.assertTrue(defend.is_valid_site_name(good), good)
        for bad in ["", "example", "exa mple.com", "example.com; rm -rf /", "$(reboot).com", "-x.com", "a..com"]:
            self.assertFalse(defend.is_valid_site_name(bad), bad)

    def test_blocking_needs_a_typed_yes(self):
        with mock.patch("shutil.which", return_value="/usr/local/bin/pihole"), \
             mock.patch("subprocess.run") as command:
            self.assertFalse(defend.block_site("ads.example.com", ask=lambda question: "no"))
            command.assert_not_called()
            command.return_value = mock.Mock(returncode=0, stdout="added", stderr="")
            self.assertTrue(defend.block_site("ads.example.com", ask=lambda question: "YES"))
            command.assert_called_once()
            self.assertEqual(command.call_args[0][0], ["pihole", "deny", "ads.example.com"])

    def test_a_door_that_is_still_open_is_not_marked_done(self):
        self.write_audit()
        answers = iter(["d", "q"])
        with mock.patch.object(defend.port_audit, "check_door", return_value="OPEN"):
            defend.walk_through(defend.build_todo_list(), ask=lambda question: next(answers))
        saved = json.loads((self.data / "actions.json").read_text())
        self.assertEqual(saved["door|192.168.1.20|5555"]["status"], "later")


class DashboardTests(TemporaryDataFolder):

    def test_page_is_built_even_with_no_data(self):
        page = dashboard.build_page()
        self.assertIn("HomeWatch dashboard", page)
        self.assertNotIn("<script", page)

    def test_names_from_the_network_cannot_inject_code_into_the_page(self):
        (self.data / "baseline.json").write_text(json.dumps({
            "aa:aa:aa:aa:aa:03": {"ip": "192.168.1.30", "label": "", "hostname": "<script>alert(1)</script>",
                                   "maker": "", "first_seen": ""}}))
        page = dashboard.build_page()
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)

    def test_page_loads_nothing_from_the_internet(self):
        page = dashboard.build_page()
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)


    def test_served_dashboard_hands_out_one_page_and_nothing_else(self):
        """Start the tiny web server on this computer only, and ask it for two things."""
        server = dashboard.make_server("127.0.0.1", 0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        address = f"http://127.0.0.1:{server.server_address[1]}"
        # common.open_web_address goes straight to the test server, whatever
        # proxy the computer running these checks happens to be set up with.
        with common.open_web_address(address + "/", timeout=5) as answer:
            self.assertIn("HomeWatch dashboard", answer.read().decode("utf-8"))
        with self.assertRaises(urllib.error.HTTPError) as refused:
            common.open_web_address(address + "/baseline.json", timeout=5)
        self.assertEqual(refused.exception.code, 404)


class ExplainTests(TemporaryDataFolder):

    def test_helper_must_be_on_this_computer(self):
        self.assertEqual(explain.check_helper_is_local("http://127.0.0.1:11434"), "http://127.0.0.1:11434")
        self.assertEqual(explain.check_helper_is_local("http://localhost:11434/"), "http://localhost:11434")
        for elsewhere in ["http://192.168.1.50:11434", "https://api.example.com", "http://127.0.0.1.example.com"]:
            with self.assertRaises(ValueError):
                explain.check_helper_is_local(elsewhere)

    def test_nothing_is_sent_to_a_helper_elsewhere(self):
        with mock.patch("urllib.request.build_opener") as network:
            with self.assertRaises(ValueError):
                explain.ask_helper_program("/api/tags", address="http://203.0.113.9:11434")
            network.assert_not_called()

    def test_helper_is_asked_with_strict_instructions(self):
        """Pretend to be Ollama, and check what HomeWatch would send it."""
        with mock.patch.object(explain, "ask_helper_program", return_value={"response": " Close port 5555. "}) as helper:
            words = explain.explain("Port 5555 is open on 192.168.1.20.", model="any-model")
        self.assertEqual(words, "Close port 5555.")
        sent = helper.call_args[0][1]
        self.assertIn("Use ONLY facts that appear in the report", sent["prompt"])
        self.assertFalse(sent["stream"])

    def test_invented_addresses_are_caught(self):
        report = "Port 5555 is open on 192.168.1.20."
        self.assertEqual(explain.invented_addresses(report, "Fix 192.168.1.20 first."), set())
        self.assertEqual(explain.invented_addresses(report, "Also check 10.0.0.99."), {"10.0.0.99"})

    def test_newest_reports_are_gathered(self):
        (self.data / "port_audit_20261220_0900.md").write_text("old audit")
        (self.data / "port_audit_20261221_0900.md").write_text("new audit")
        self.assertEqual(explain.gather_report(), "new audit")


if __name__ == "__main__":
    unittest.main()
