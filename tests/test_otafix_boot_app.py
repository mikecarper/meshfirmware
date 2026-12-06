"""Identity and one-shot serial control regressions; no hardware is accessed."""

import binascii
import contextlib
import errno
import importlib.util
import io
import json
from pathlib import Path
import re
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("otafix_boot_app", ROOT / "tools" / "otafix_boot_app.py")
boot = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(boot)


def usb_port(name="COM8", serial_number="TEST-123", location="1-4:1.0", vid=0x239A, pid=0x0071):
    return SimpleNamespace(device=name, serial_number=serial_number, location=location, vid=vid, pid=pid)


def app_port(name="COM9", **kwargs):
    return usb_port(name, vid=0x239A, pid=0x8029, **kwargs)


class RequestTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.events = []
        self.writes = []
        self.inventory = [usb_port()]
        self.poll_inventory = [app_port()]
        self.enumerations = 0
        self.serial = None

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds

    def ports(self):
        self.enumerations += 1
        return self.inventory if self.enumerations <= 3 else self.poll_inventory

    def factory(self):
        owner = self

        class Connection:
            is_open = False
            exclusive = False

            def __setattr__(self, name, value):
                owner.events.append((name, value, self.is_open))
                object.__setattr__(self, name, value)

            def open(self):
                owner.events.append("open")
                if getattr(owner, "open_error", None):
                    raise owner.open_error
                self.is_open = True

            def close(self):
                owner.events.append("close")
                self.is_open = False

            def write(self, data):
                owner.writes.append(bytes(data))
                if getattr(owner, "write_error", None):
                    raise owner.write_error
                return getattr(owner, "write_length", len(data))

            def read(self, *_):
                raise AssertionError("DFU acknowledgement must not be read or treated as success")

            def flush(self):
                raise AssertionError("No unbounded flush")

        self.serial = Connection()
        return self.serial

    def request(self, **kwargs):
        return boot.request_boot_app("COM8", "TEST-123", serial_factory=self.factory,
            list_ports=self.ports, wait_seconds=0.3, clock=self.clock, sleep=self.sleep, **kwargs)

    def test_explicit_slot_issues_one_request_and_never_confirms_slot_from_usb_alone(self):
        for slot in ("A", "B"):
            with self.subTest(slot=slot):
                self.setUp()
                result = self.request(slot=slot)
                self.assertEqual(self.writes, [boot.exit_packet(slot)])
                body = self.writes[0][1:-1].replace(b"\xdb\xdc", b"\xc0").replace(b"\xdb\xdd", b"\xdb")
                self.assertEqual(body[4:-2], b"\x06\0\0\0OTAFIX-SLOT" + slot.encode("ascii"))
                self.assertEqual(int.from_bytes(body[-2:], "little"), binascii.crc_hqx(body[:-2], 0xFFFF))
                self.assertTrue(result["ok"])
                self.assertEqual(result["requested_slot"], slot)
                self.assertFalse(result["slot_verified"])
        with self.assertRaises(boot.BootAppError):
            self.request(slot="C")

    def test_packet_has_reliable_sequence_zero_exact_magic_and_real_crc(self):
        packet = boot.exit_packet()
        self.assertEqual(packet.hex(), "c0c80e0129060000004f54414649582d45584954318bedc0")
        body = packet[1:-1]
        self.assertEqual(sum(body[:4]) & 255, 0)
        self.assertEqual(body[0] & 7, 0)
        self.assertEqual(body[0] & 0xC0, 0xC0)
        self.assertEqual(body[1] & 15, 14)
        self.assertEqual((body[1] >> 4) | (body[2] << 4), 16)
        self.assertEqual(body[4:-2], bytes.fromhex("060000004f54414649582d4558495431"))
        self.assertEqual(int.from_bytes(body[-2:], "little"), binascii.crc_hqx(body[:-2], 0xFFFF))

    def test_dfu_usb_inventory_matches_authoritative_web_list(self):
        source = (ROOT / "web" / "src" / "nrf-usb-ids.js").read_text(encoding="utf-8")
        values = source.split("nrfDfuUsbIds=Object.freeze([", 1)[1].split("]);", 1)[0]
        ids = {(int(vid, 16), int(pid, 16)) for vid, pid in re.findall(r"'([0-9a-f]{4}):([0-9a-f]{4})'", values)}
        self.assertEqual(boot.NRF_DFU_USB_IDS, ids)

    def test_one_shot_configures_false_lines_before_open_and_confirms_same_radio(self):
        result = self.request()
        self.assertEqual(result, {"ok": True, "state": "application", "port": "COM9", "ports": ["COM9"],
                                 "serial_number": "TEST-123", "location": "1-4"})
        self.assertEqual(self.events.count("open"), 1)
        open_index = self.events.index("open")
        self.assertIn(("dtr", False, False), self.events[:open_index])
        self.assertIn(("rts", False, False), self.events[:open_index])
        self.assertIn(("baudrate", 115200, False), self.events[:open_index])
        self.assertIn(("write_timeout", 1, False), self.events[:open_index])
        self.assertEqual(self.writes, [boot.exit_packet()])
        self.assertFalse(self.serial.is_open)

    def test_wrong_identity_missing_serial_and_unknown_usb_never_open(self):
        for port in (usb_port(serial_number="OTHER"), usb_port(serial_number=None), usb_port(pid=0x9999)):
            with self.subTest(port=port):
                self.inventory = [port]
                with self.assertRaises(boot.BootAppError):
                    self.request()
                self.assertNotIn("open", self.events)
                self.assertEqual(self.writes, [])

    def test_recycled_port_between_initial_inventory_and_open_is_refused(self):
        def changing_ports():
            self.enumerations += 1
            return [usb_port(serial_number="TEST-123" if self.enumerations == 1 else "OTHER")]
        self.ports = changing_ports
        with self.assertRaisesRegex(boot.BootAppError, "serial changed"):
            self.request()
        self.assertNotIn("open", self.events)
        self.assertEqual(self.writes, [])

    def test_opened_port_recheck_prevents_write_to_recycled_identity(self):
        def changing_ports():
            self.enumerations += 1
            return [usb_port(serial_number="OTHER" if self.enumerations == 3 else "TEST-123")]
        self.ports = changing_ports
        with self.assertRaises(boot.BootAppError):
            self.request()
        self.assertEqual(self.events.count("open"), 1)
        self.assertEqual(self.writes, [])
        self.assertFalse(self.serial.is_open)

    def test_captured_location_is_corroborated_and_interface_suffix_is_ignored(self):
        self.poll_inventory = [app_port(location="1-4:1.2")]
        self.assertTrue(self.request(expected_location="1-4:1.0")["ok"])
        self.enumerations = 0
        self.poll_inventory = [app_port(location="1-5:1.0")]
        self.assertFalse(self.request()["ok"])

    def test_expected_location_mismatch_refused_before_open(self):
        with self.assertRaisesRegex(boot.BootAppError, "location changed"):
            self.request(expected_location="1-99:1.0")
        self.assertNotIn("open", self.events)
        self.assertEqual(self.writes, [])

    def test_serial_is_case_insensitive_without_punctuation_or_prefix_normalization(self):
        self.poll_inventory = [app_port(serial_number="test-123")]
        self.assertTrue(self.request()["ok"])
        self.enumerations = 0
        self.poll_inventory = [app_port(serial_number="TEST123"), app_port("COM10", serial_number="TEST-1234")]
        self.assertFalse(self.request()["ok"])

    def test_same_usb_ids_other_serial_and_same_serial_other_location_never_confirm(self):
        self.poll_inventory = [app_port(serial_number="OTHER"), app_port("COM10", location="1-5:1.0")]
        result = self.request()
        self.assertEqual(result["state"], "unconfirmed")
        self.assertFalse(result["ok"])
        self.assertEqual(result["ports"], [])
        self.assertEqual(self.writes, [boot.exit_packet()])

    def test_timeout_with_only_dfu_does_not_claim_support_or_retransmit(self):
        self.poll_inventory = [usb_port()]
        result = self.request()
        self.assertFalse(result["ok"])
        self.assertEqual(result["state"], "unconfirmed")
        self.assertNotIn("supported", result)
        self.assertEqual(self.writes, [boot.exit_packet()])
        self.assertEqual(self.events.count("open"), 1)

    def test_write_disconnect_is_uncertain_until_application_appears(self):
        self.write_error = OSError(errno.ENODEV, "device disconnected")
        self.assertTrue(self.request()["ok"])
        self.assertEqual(self.writes, [boot.exit_packet()])
        self.enumerations = 0
        self.writes.clear()
        self.poll_inventory = []
        self.assertFalse(self.request()["ok"])
        self.assertEqual(self.writes, [boot.exit_packet()])

    def test_short_write_is_never_retried_and_does_not_confirm_without_app(self):
        self.write_length = 3
        self.poll_inventory = []
        self.assertFalse(self.request()["ok"])
        self.assertEqual(self.writes, [boot.exit_packet()])

    def test_open_permission_failure_and_write_permission_failure_never_retry(self):
        self.open_error = PermissionError(errno.EACCES, "busy")
        with self.assertRaises(PermissionError):
            self.request()
        self.assertEqual(self.events.count("open"), 1)
        self.assertEqual(self.writes, [])
        self.open_error = None
        self.enumerations = 0
        self.write_error = PermissionError(errno.EACCES, "denied")
        with self.assertRaisesRegex(boot.BootAppError, "Permission"):
            self.request()
        self.assertEqual(len(self.writes), 1)

    def test_multiple_cdc_interfaces_are_reported_without_selecting_one(self):
        self.poll_inventory = [app_port("COM10", location="1-4:1.2"), app_port("COM9", location="1-4:1.0")]
        result = self.request()
        self.assertTrue(result["ok"])
        self.assertIsNone(result["port"])
        self.assertEqual(result["ports"], ["COM10", "COM9"])

    def test_invalid_wait_and_identity_fail_before_import_or_serial_access(self):
        for seconds in (0, -1, float("nan"), float("inf"), 121, True):
            with self.subTest(seconds=seconds), self.assertRaises(boot.BootAppError):
                boot.request_boot_app("COM8", "TEST-123", wait_seconds=seconds)
        with self.assertRaises(boot.BootAppError):
            boot.request_boot_app("COM8", "")


class CliTests(unittest.TestCase):
    def test_missing_arguments_return_nonzero_json(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = boot.main([])
        self.assertEqual(result, 1)
        self.assertEqual(json.loads(output.getvalue())["state"], "unconfirmed")

    def test_success_and_permission_error_have_json_only(self):
        for value, code in (({"ok": True, "state": "application", "port": "COM9"}, 0),
                            (PermissionError("PRIVATE DETAIL"), 1)):
            output = io.StringIO()
            with mock.patch.object(boot, "request_boot_app", side_effect=value if isinstance(value, Exception) else None,
                                   return_value=value), contextlib.redirect_stdout(output):
                self.assertEqual(boot.main(["--port", "COM8", "--expected-serial", "TEST-123"]), code)
            data = json.loads(output.getvalue())
            self.assertEqual(data["ok"], code == 0)
            self.assertNotIn("PRIVATE DETAIL", output.getvalue())


if __name__ == "__main__":
    unittest.main()
