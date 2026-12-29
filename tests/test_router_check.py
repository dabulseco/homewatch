"""
test_router_check.py - Automatic checks for the router check tool.

HOW TO RUN (from the HomeWatch folder):
    python3 -m unittest discover tests -v

These tests never touch your real router. Where a router is needed, a
tiny pretend one is started on this computer only (address 127.0.0.1).
"""

import contextlib
import io
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from homewatch import common, defend, router_check, watch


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


class FindingTheRouterTests(unittest.TestCase):

    def test_router_address_is_read_on_mac_linux_and_windows(self):
        mac = "   route to: default\n    gateway: 192.168.12.1\n  interface: en0\n"
        linux = "default via 192.168.1.254 dev wlan0 proto dhcp metric 600\n"
        windows = ("Network Destination        Netmask          Gateway       Interface  Metric\n"
                   "          0.0.0.0          0.0.0.0      10.0.0.1      10.0.0.23     25\n")
        self.assertEqual(router_check.parse_default_route(mac), "192.168.12.1")
        self.assertEqual(router_check.parse_default_route(linux), "192.168.1.254")
        self.assertEqual(router_check.parse_default_route(windows), "10.0.0.1")
        self.assertEqual(router_check.parse_default_route("nothing useful here"), "")

    def test_a_public_address_is_never_checked(self):
        with mock.patch.object(router_check.port_audit, "audit_device") as knock:
            with self.assertRaises(ValueError):
                router_check.automatic_checks("8.8.8.8")
            knock.assert_not_called()


class DnsServerTests(unittest.TestCase):

    def test_dns_servers_are_read_on_linux(self):
        resolv_conf = "# nameserver 9.9.9.9 (an old, commented-out line)\nnameserver 192.168.1.1\nsearch lan\n"
        self.assertEqual(router_check.parse_dns_servers(resolv_conf), ["192.168.1.1"])
        resolvectl = "Global:\nLink 2 (wlan0): 192.168.1.50 fe80::1%2\n"
        self.assertEqual(router_check.parse_dns_servers(resolvectl), ["192.168.1.50", "fe80::1"])

    def test_dns_servers_are_read_on_mac(self):
        scutil = "resolver #1\n  nameserver[0] : 192.168.12.1\n  nameserver[1] : 192.168.12.1\n  if_index : 14 (en0)\n"
        self.assertEqual(router_check.parse_dns_servers(scutil), ["192.168.12.1"])   # listed once

    def test_dns_servers_are_read_on_windows_including_continuation_lines(self):
        ipconfig = ("   Default Gateway . . . . . . . . . : 192.168.1.1\n"
                    "   DNS Servers . . . . . . . . . . . : 192.168.1.1\n"
                    "                                       8.8.8.8\n"
                    "   NetBIOS over Tcpip. . . . . . . . : Enabled\n"
                    "   Lease Obtained. . . . . . . . . . : 10.1.1.1\n")
        self.assertEqual(router_check.parse_dns_servers(ipconfig), ["192.168.1.1", "8.8.8.8"])

    def test_each_kind_of_dns_server_is_explained(self):
        judge = lambda server: router_check.judge_dns_server(server, router="192.168.1.1")
        self.assertEqual(judge("192.168.1.1")[0], "INFO")           # the router itself
        self.assertIn("inside your home", judge("192.168.1.50")[1]) # e.g. a Pi-hole
        self.assertIn("Cloudflare", judge("1.1.1.1")[1])
        self.assertIn("helper program", judge("127.0.0.53")[1])
        self.assertEqual(judge("fe80::1")[0], "INFO")
        level, meaning = judge("203.0.113.77")                      # an unknown server on the internet
        self.assertEqual(level, "MEDIUM")
        self.assertIn("hijacked router", meaning)


class PretendRouter:
    """A tiny pretend router on this computer that answers one UPnP question."""

    def __init__(self):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.settimeout(5)
        self.port = self.socket.getsockname()[1]
        self.question = ""
        self.thread = threading.Thread(target=self.answer_once, daemon=True)
        self.thread.start()

    def answer_once(self):
        try:
            question, sender = self.socket.recvfrom(4096)
            self.question = question.decode("ascii")
            self.socket.sendto(b"HTTP/1.1 200 OK\r\nSERVER: Pretend/1.0 UPnP/1.0 TestRouter/1\r\n"
                               b"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n", sender)
        except OSError:
            pass

    def close(self):
        self.thread.join()
        self.socket.close()


class UpnpTests(unittest.TestCase):

    def test_upnp_reply_headers_are_read(self):
        reply = "HTTP/1.1 200 OK\r\nSERVER: Linux UPnP/1.0 MiniUPnPd/2.1\r\nLocation: http://192.168.1.1:5000/root.xml\r\n\r\n"
        headers = router_check.parse_upnp_reply(reply)
        self.assertEqual(headers["server"], "Linux UPnP/1.0 MiniUPnPd/2.1")
        self.assertEqual(headers["location"], "http://192.168.1.1:5000/root.xml")

    def test_a_router_that_answers_is_reported_as_upnp_on(self):
        router = PretendRouter()
        self.addCleanup(router.close)
        state, detail = router_check.ask_about_upnp("127.0.0.1", wait_seconds=5, port=router.port)
        self.assertEqual(state, router_check.UPNP_ON)
        self.assertIn("TestRouter", detail)
        self.assertIn("InternetGatewayDevice", router.question)     # we asked the right question

    def test_silence_is_reported_as_no_answer_not_as_off(self):
        quiet = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)    # listens but never replies
        quiet.bind(("127.0.0.1", 0))
        self.addCleanup(quiet.close)
        state, _ = router_check.ask_about_upnp("127.0.0.1", wait_seconds=0.3, port=quiet.getsockname()[1])
        self.assertEqual(state, router_check.UPNP_NO_ANSWER)


class QuestionTests(TemporaryDataFolder):

    def test_answers_are_read_and_anything_unclear_means_dont_know(self):
        self.assertEqual(router_check.read_answer(" Y "), router_check.YES)
        self.assertEqual(router_check.read_answer("no"), router_check.NO)
        for unclear in ["?", "", "maybe", "password123"]:
            self.assertEqual(router_check.read_answer(unclear), router_check.DONT_KNOW)

    def test_there_is_one_question_for_each_of_the_ten_settings_plus_support(self):
        self.assertEqual(len(router_check.QUESTIONS), 11)
        self.assertEqual(len({question.key for question in router_check.QUESTIONS}), 11)

    def test_upnp_question_is_not_asked_when_the_router_already_answered(self):
        asked = []
        answers = router_check.ask_questions(router_check.UPNP_ON, ask=lambda prompt: asked.append(prompt) or "y")
        self.assertEqual(len(asked), 10)                             # eleven questions, one skipped
        self.assertEqual(answers["upnp"], router_check.NO)           # UPnP is not off

    def test_only_what_is_not_a_yes_goes_on_the_todo_list_most_serious_first(self):
        report = router_check.RouterReport(router="192.168.1.1")
        report.doors = [{"address": "192.168.1.1", "device_name": "your router", "port": 23, "door_name": "Telnet",
                         "level": "HIGH", "meaning": "m", "advice": "a"},
                        {"address": "192.168.1.1", "device_name": "your router", "port": 80, "door_name": "Web page",
                         "level": "INFO", "meaning": "m", "advice": "a"}]
        report.dns_servers = [{"address": "203.0.113.77", "level": "MEDIUM", "meaning": "a server ..."}]
        report.answers = {question.key: router_check.YES for question in router_check.QUESTIONS}
        report.answers["wps"] = router_check.NO
        report.answers["firmware"] = router_check.DONT_KNOW
        todo = router_check.build_todo(report)
        self.assertEqual([item["key"] for item in todo],
                         ["door|192.168.1.1|23", "router|firmware", "router|dns-server|203.0.113.77", "router|wps"])
        self.assertEqual(todo[1]["title"], "Router: find out - Is the router's software up to date, or set to update automatically?")
        self.assertEqual(todo[3]["title"], "Router: Switch WPS off")

    def test_report_is_written_and_defend_picks_up_the_items_without_duplicates(self):
        open_telnet = router_check.port_audit.Finding("192.168.1.1", "your router", 23, "Telnet", "HIGH", "m", "a")
        with mock.patch.object(router_check.port_audit, "audit_device", return_value=[open_telnet]), \
             mock.patch.object(router_check, "ask_about_upnp", return_value=(router_check.UPNP_ON, "TestRouter")), \
             mock.patch.object(router_check, "find_dns_servers", return_value=["192.168.1.1"]):
            report = router_check.automatic_checks("192.168.1.1")
        report.answers = router_check.ask_questions(report.upnp, ask=lambda prompt: "y")
        report.todo = router_check.build_todo(report)
        path = router_check.write_report(report, "20261222_0900")
        self.assertIn("**ON.**", path.read_text())

        # The port audit found the same open door. It must appear once, not twice.
        (self.data / "port_audit_20261222_0800.json").write_text(json.dumps([
            {"address": "192.168.1.1", "device_name": "Router", "port": 23, "door_name": "Telnet",
             "level": "HIGH", "meaning": "m", "advice": "a"}]))
        keys = [item.key for item in defend.build_todo_list()]
        self.assertEqual(keys, ["door|192.168.1.1|23", "router|upnp"])


class ScheduledRouterCheckTests(TemporaryDataFolder):

    def run_with(self, old_state, dns, upnp):
        with mock.patch.object(watch.router_check, "find_router_address", return_value="192.168.1.1"), \
             mock.patch.object(watch.router_check, "ask_about_upnp", return_value=(upnp, "")), \
             mock.patch.object(watch.router_check, "find_dns_servers", return_value=dns):
            return watch.find_router_changes(old_state)

    def test_first_run_records_what_it_sees_and_alerts_on_nothing(self):
        alerts, state = self.run_with({}, ["192.168.1.1"], router_check.UPNP_ON)
        self.assertEqual(alerts, [])
        self.assertEqual(state, {"dns_servers": ["192.168.1.1"], "upnp": router_check.UPNP_ON})

    def test_changed_dns_servers_are_a_high_alert(self):
        alerts, _ = self.run_with({"dns_servers": ["192.168.1.1"], "upnp": "NO ANSWER"},
                                  ["203.0.113.77"], router_check.UPNP_NO_ANSWER)
        self.assertEqual([(alert["level"], alert["title"]) for alert in alerts],
                         [("HIGH", "The DNS servers this computer uses have changed")])

    def test_upnp_coming_back_on_is_a_medium_alert_and_unchanged_dns_is_quiet(self):
        alerts, _ = self.run_with({"dns_servers": ["192.168.1.1"], "upnp": "NO ANSWER"},
                                  ["192.168.1.1"], router_check.UPNP_ON)
        self.assertEqual([alert["level"] for alert in alerts], ["MEDIUM"])

    def test_unreadable_dns_keeps_the_last_known_list_and_does_not_alert(self):
        alerts, state = self.run_with({"dns_servers": ["192.168.1.1"], "upnp": "NO ANSWER"},
                                      [], router_check.UPNP_NO_ANSWER)
        self.assertEqual(alerts, [])
        self.assertEqual(state["dns_servers"], ["192.168.1.1"])


if __name__ == "__main__":
    unittest.main()
