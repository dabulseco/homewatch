"""
test_homewatch.py - Automatic checks that HomeWatch works as described.

HOW TO RUN (from the HomeWatch folder):
    python3 -m unittest discover tests -v

These tests never touch your real network. They use sample text and a
tiny "pretend device" that listens on this computer only (127.0.0.1).
"""

import contextlib
import io
import json
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import http.server
import struct

from homewatch import common, identify, inventory, port_audit


class SafetyRuleTests(unittest.TestCase):
    """The safety rules must refuse anything that is not a private home network."""

    def test_private_addresses_are_allowed(self):
        for address in ["192.168.1.20", "10.0.0.5", "172.20.1.1"]:
            self.assertTrue(common.is_private_home_address(address), address)

    def test_public_and_special_addresses_are_refused(self):
        for address in ["8.8.8.8", "1.1.1.1", "127.0.0.1", "172.32.0.1", "not-an-ip"]:
            self.assertFalse(common.is_private_home_address(address), address)

    def test_normal_home_network_is_allowed(self):
        self.assertEqual(str(common.check_network_is_safe_to_scan("192.168.1.0/24")), "192.168.1.0/24")

    def test_public_network_is_refused(self):
        with self.assertRaises(ValueError):
            common.check_network_is_safe_to_scan("8.8.8.0/24")

    def test_huge_network_is_refused(self):
        with self.assertRaises(ValueError):
            common.check_network_is_safe_to_scan("10.0.0.0/8")


class ArpParsingTests(unittest.TestCase):
    """The ARP table looks different on each operating system; all must parse."""

    MACOS = (
        "? (192.168.1.1) at a4:2b:b0:1:2:3 on en0 ifscope [ethernet]\n"
        "? (192.168.1.40) at (incomplete) on en0 ifscope [ethernet]\n"
        "? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]\n"
    )
    WINDOWS = (
        "Interface: 192.168.1.37 --- 0xb\n"
        "  Internet Address      Physical Address      Type\n"
        "  192.168.1.1           a4-2b-b0-01-02-03     dynamic\n"
        "  224.0.0.22            01-00-5e-00-00-16     static\n"
    )
    LINUX = "192.168.1.1 dev eth0 lladdr a4:2b:b0:01:02:03 REACHABLE\n"

    def test_all_formats_give_the_same_router(self):
        for sample in (self.MACOS, self.WINDOWS, self.LINUX):
            table = inventory.parse_arp_output(sample)
            self.assertEqual(table.get("192.168.1.1"), "a4:2b:b0:01:02:03")

    def test_incomplete_broadcast_and_multicast_are_skipped(self):
        table = inventory.parse_arp_output(self.MACOS + self.WINDOWS)
        self.assertNotIn("192.168.1.40", table)
        self.assertNotIn("192.168.1.255", table)
        self.assertNotIn("224.0.0.22", table)

    def test_randomized_mac_is_recognized(self):
        self.assertTrue(inventory.is_randomized_mac("da:11:22:33:44:55"))
        self.assertFalse(inventory.is_randomized_mac("a4:2b:b0:01:02:03"))


class BaselineTests(unittest.TestCase):
    """New devices must be flagged; known ones must keep their labels."""

    def test_new_and_known_devices(self):
        known = inventory.Device(ip="192.168.1.10", mac="a4:2b:b0:01:02:03")
        stranger = inventory.Device(ip="192.168.1.99", mac="00:11:22:33:44:55")
        baseline = {"a4:2b:b0:01:02:03": {"label": "Router", "first_seen": "2026-12-01T10:00"}}
        new = inventory.compare_with_baseline([known, stranger], baseline)
        self.assertEqual(new, [stranger])
        self.assertEqual(known.label, "Router")


class FirstRunTests(unittest.TestCase):
    """On the very first run there is no baseline, so nothing should be flagged NEW."""

    def test_nothing_is_new_without_a_baseline(self):
        device = inventory.Device(ip="192.168.1.10", mac="a4:2b:b0:01:02:03")
        self.assertEqual(inventory.compare_with_baseline([device], {}), [])
        self.assertEqual(device.notes, [])


class IdentifyNameTests(unittest.TestCase):
    """Names like 'epson4849ac.lan' should point to the right kind of device."""

    def guesses(self, name):
        return {clue.suggests for clue in identify.clues_from_name(name, "name")}

    def test_common_names(self):
        self.assertIn("Epson printer", self.guesses("epson4849ac.lan"))
        self.assertIn("Apple iPhone", self.guesses("iphone.lan"))
        self.assertIn("T-Mobile home internet gateway", self.guesses("tmo-g4se.lan"))

    def test_short_words_must_stand_alone(self):
        # "ring" inside "spring" and "hp" inside "php" must NOT count.
        self.assertEqual(self.guesses("spring-php-server"), set())
        self.assertIn("HP printer or computer", self.guesses("HP-LaserJet"))

    def test_best_guess_weighs_clues(self):
        item = identify.Identity(address="192.168.1.5")
        item.clues = [identify.Clue("port", "port 62078 is open", "Apple iPhone or iPad", 3),
                      identify.Clue("port", "port 22 is open", "computer, storage drive or Raspberry Pi", 1)]
        identify.weigh_clues(item)
        self.assertEqual(item.best_guess, "probably Apple iPhone or iPad")
        self.assertIn("Settings > Wi-Fi", item.how_to_confirm)

    def test_differently_worded_clues_add_up(self):
        # A printer's name plus two printer ports should be "very likely", worded by the strongest clue.
        item = identify.Identity(address="192.168.1.44")
        item.clues = identify.clues_from_name("epson4849ac.lan", "name") + [
            identify.Clue("port", "port 631 is open", "printer (Internet Printing Protocol)", 3),
            identify.Clue("port", "port 9100 is open", "printer (direct printing)", 3)]
        identify.weigh_clues(item)
        self.assertEqual(item.best_guess, "very likely Epson printer")
        self.assertIn("http://192.168.1.44", item.how_to_confirm)


class BroadcastNameTests(unittest.TestCase):
    """The hand-built DNS question and answer reader must work on a realistic reply."""

    def test_question_layout(self):
        question = identify.build_dns_question("44.1.168.192.in-addr.arpa", 12)
        self.assertEqual(question[:12], struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0))
        self.assertTrue(question.endswith(struct.pack("!HH", 12, 0x8001)))

    def test_reading_a_reply_with_a_pointer_and_a_txt_record(self):
        def name(text):
            return b"".join(bytes([len(p)]) + p.encode() for p in text.split(".")) + b"\x00"
        header = struct.pack("!HHHHHH", 0, 0x8400, 0, 2, 0, 0)
        owner = name("44.1.168.192.in-addr.arpa")
        target = name("Dylans-iPad.local")
        ptr = owner + struct.pack("!HHIH", 12, 1, 120, len(target)) + target
        # The TXT record's owner name is a pointer (0xC00C) back to the first name.
        txt_data = bytes([len("model=iPad13,1")]) + b"model=iPad13,1"
        txt = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 120, len(txt_data)) + txt_data
        answers = identify.read_dns_answers(header + ptr + txt)
        self.assertEqual(answers[0], (12, "Dylans-iPad.local"))
        self.assertEqual(answers[1], (16, ["model=iPad13,1"]))
        self.assertEqual(identify.describe_model_code("iPad13,1"), "Apple iPad")


class QuietHandler(http.server.BaseHTTPRequestHandler):
    """A pretend device web page, like a printer's settings page."""

    def do_GET(self):
        body = b"<html><head><title> EPSON  ET-2850 Series </title></head></html>"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass  # Keep the test output tidy.


class WebTitleTests(unittest.TestCase):
    """identify.py must read a device's web page title."""

    def test_title_is_read_and_tidied(self):
        server = http.server.HTTPServer(("127.0.0.1", 0), QuietHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            title = identify.read_web_title("127.0.0.1", server.server_address[1])
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(title, "EPSON ET-2850 Series")


class PretendDevice:
    """A tiny listener on this computer that accepts connections on one port."""

    def __init__(self, port):
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", port))
        self.server.listen()
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    def _accept(self):
        try:
            while True:
                connection, _ = self.server.accept()
                connection.close()
        except OSError:
            pass

    def stop(self):
        # Wake up the waiting thread, then release the port for the next test.
        try:
            self.server.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.server.close()
        self.thread.join(timeout=2)


class PortCheckTests(unittest.TestCase):
    """OPEN must mean open, and CLOSED must mean the device refused."""

    def test_open_door_is_reported_open(self):
        device = PretendDevice(5555)
        try:
            self.assertEqual(port_audit.check_door("127.0.0.1", 5555), port_audit.OPEN)
        finally:
            device.stop()

    def test_shut_door_is_reported_closed(self):
        # Nothing listens on this port, so this computer refuses the connection.
        # (Windows waits a moment before refusing, so allow up to 5 seconds.)
        self.assertEqual(port_audit.check_door("127.0.0.1", 5556, wait_seconds=5), port_audit.CLOSED)

    def test_audit_flags_android_debugging_as_high_risk(self):
        device = PretendDevice(5555)
        try:
            findings = port_audit.audit_device("127.0.0.1", "pretend TV")
        finally:
            device.stop()
        adb = [f for f in findings if f.port == 5555]
        self.assertEqual(len(adb), 1)
        self.assertEqual(adb[0].level, "HIGH")

    def audit_pretend_device(self, this_computer_is: str) -> list:
        """Audit a pretend device at 127.0.0.1 while HomeWatch believes its own address is `this_computer_is`."""
        device = PretendDevice(5555)
        try:
            with mock.patch.object(port_audit, "this_computers_address", return_value=this_computer_is):
                return port_audit.audit_device("127.0.0.1", "pretend TV")
        finally:
            device.stop()

    def test_a_door_on_this_computer_carries_a_note(self):
        """A computer checking itself is not stopped by its own firewall; the finding must say so."""
        findings = self.audit_pretend_device(this_computer_is="127.0.0.1")
        self.assertTrue(findings)
        self.assertTrue(all(f.note == port_audit.THIS_COMPUTER_NOTE for f in findings))

    def test_a_door_on_another_device_carries_no_note(self):
        findings = self.audit_pretend_device(this_computer_is="192.168.1.23")
        self.assertTrue(findings)
        self.assertTrue(all(f.note == "" for f in findings))

    def test_port_8080_is_not_called_a_web_page_for_certain(self):
        """HomeWatch only knocks on the door. An open port 8080 is often a web page, but not always."""
        door = next(d for d in port_audit.DOORS_TO_CHECK if d.port == 8080)
        self.assertTrue(door.meaning.startswith("Something answers on this port."))
        self.assertIn("If nothing appears", door.advice)


class IdentifyUsesWhatYouAlreadyKnowTests(unittest.TestCase):
    """
    The identify tool must use the baseline: the label you typed, the
    device's name and its maker. And when a device says nothing, the tool
    must say why instead of printing an empty "not sure yet".
    """

    LAPTOP = "4c:0f:3e:00:00:01"
    PRINTER = "a4:d7:3c:00:00:02"
    BASELINE = {
        LAPTOP: {"ip": "192.168.12.239", "mac": LAPTOP, "hostname": "ai-as-ra.lan", "label": "Win11 GPU Laptop"},
        PRINTER: {"ip": "192.168.12.171", "mac": PRINTER, "hostname": "epson4849ac.lan", "label": ""},
    }

    def silent_device(self):
        """Pretend the device answers none of the questions identify asks."""
        stack = contextlib.ExitStack()
        for name in ("clues_from_broadcast", "clues_from_ports", "clues_from_web"):
            stack.enter_context(mock.patch.object(identify, name, return_value=[]))
        self.addCleanup(stack.close)

    def known(self, address, neighbors, my_address="192.168.12.128"):
        with mock.patch.object(inventory, "lookup_maker", return_value="Intel Corporate"):
            return identify.what_is_known(address, self.BASELINE, neighbors, my_address)

    # --- what_is_known --------------------------------------------------

    def test_a_target_address_brings_its_label_and_name(self):
        known = self.known("192.168.12.239", {"192.168.12.239": self.LAPTOP})
        self.assertEqual(known["label"], "Win11 GPU Laptop")
        self.assertEqual(known["known_name"], "ai-as-ra.lan")
        self.assertEqual(known["maker"], "Intel Corporate")
        self.assertTrue(known["is_present"])

    def test_the_label_follows_the_device_to_a_new_address(self):
        # The router gave the laptop a different address; the baseline still says .239.
        known = self.known("192.168.12.50", {"192.168.12.50": self.LAPTOP})
        self.assertEqual(known["label"], "Win11 GPU Laptop")
        self.assertEqual(known["extra_notes"], ())

    def test_a_device_that_is_off_is_looked_up_by_its_last_address(self):
        known = self.known("192.168.12.239", {})
        self.assertEqual(known["label"], "Win11 GPU Laptop")
        self.assertFalse(known["is_present"])

    def test_a_different_device_at_the_address_does_not_borrow_the_label(self):
        known = self.known("192.168.12.239", {"192.168.12.239": "aa:bb:cc:00:00:09"})
        self.assertEqual(known["label"], "")
        self.assertIn("Win11 GPU Laptop", known["extra_notes"][0])
        self.assertIn("different device", known["extra_notes"][0])

    def test_this_computer_is_recognized(self):
        known = self.known("192.168.12.128", {})
        self.assertTrue(known["is_this_computer"])
        self.silent_device()
        item = identify.identify("192.168.12.128", **known)
        self.assertIn("this computer", item.best_guess)

    # --- the guess and the explanation ------------------------------------

    def test_a_label_you_typed_is_never_answered_with_not_sure_yet(self):
        self.silent_device()
        item = identify.identify("192.168.12.239", mac=self.LAPTOP, label="Win11 GPU Laptop")
        self.assertNotEqual(item.best_guess, "not sure yet")
        self.assertIn("Win11 GPU Laptop", item.best_guess + " ".join(c.detail for c in item.clues))
        self.assertIn("You named this device yourself", item.how_to_confirm)

    def test_a_quiet_device_that_is_there_is_explained(self):
        self.silent_device()
        item = identify.identify("192.168.12.239", mac=self.LAPTOP, is_present=True)
        self.assertTrue(any("answered none of HomeWatch's questions" in c.detail for c in item.clues))

    def test_an_address_where_nothing_answers_is_explained(self):
        self.silent_device()
        item = identify.identify("192.168.12.239", is_present=False)
        self.assertTrue(any("nothing answered at this address" in c.detail for c in item.clues))

    def test_a_device_that_answers_gets_no_such_remark(self):
        self.silent_device()
        with mock.patch.object(identify, "clues_from_ports",
                               return_value=[identify.Clue("port", "port 631 is open", "printer", 3)]):
            item = identify.identify("192.168.12.171", is_present=True)
        self.assertFalse(any(c.source == "note" for c in item.clues))

    def test_the_maker_is_a_hint(self):
        (clue,) = identify.clues_from_maker("Intel Corporate")
        self.assertEqual(clue.suggests, "Windows or Linux computer")
        self.assertEqual(identify.clues_from_maker("Seiko Epson Corporation")[0].suggests, "Epson printer")
        self.assertEqual(identify.clues_from_maker("Some Unlisted Company")[0].suggests, "")

    def test_no_maker_means_no_clue(self):
        for text in ("", "unknown (install mac-vendor-lookup to see makers)", "unknown maker",
                     "private (randomized) address - often a phone, tablet or laptop",
                     inventory.THIS_COMPUTER):
            self.assertEqual(identify.clues_from_maker(text), [], text)

    # --- the whole tool, asked about one address ----------------------------

    def test_asking_about_one_address_shows_your_label(self):
        self.silent_device()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        (Path(folder.name) / "baseline.json").write_text(json.dumps(self.BASELINE), encoding="utf-8")
        screen = io.StringIO()
        with mock.patch.object(common, "DATA_FOLDER", Path(folder.name)), \
             mock.patch.object(identify, "take_roll_call", return_value={"192.168.12.239": self.LAPTOP}), \
             mock.patch.object(common, "find_this_computers_address", return_value="192.168.12.128"), \
             mock.patch.object(inventory, "lookup_maker", return_value="Intel Corporate"), \
             mock.patch.object(sys, "argv", ["identify", "--target", "192.168.12.239", "--yes"]), \
             contextlib.redirect_stdout(screen):
            identify.main()
        printed = screen.getvalue()
        self.assertIn("192.168.12.239  Win11 GPU Laptop", printed)
        self.assertIn("You named it: Win11 GPU Laptop", printed)
        self.assertIn("Best guess: probably laptop computer", printed)      # the label and the maker agree
        self.assertIn('your label "Win11 GPU Laptop" contains "laptop"', printed)
        self.assertIn("its network part was made by Intel Corporate", printed)
        self.assertNotIn("not sure yet", printed)
        report = next(Path(folder.name).glob("identify_*.md")).read_text(encoding="utf-8")
        self.assertIn("**You named it:** Win11 GPU Laptop", report)


if __name__ == "__main__":
    unittest.main()
