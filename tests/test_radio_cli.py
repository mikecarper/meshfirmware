"""Hardware-free USB, Bluetooth, recovery and archive menu regressions."""
import asyncio
import binascii
from contextlib import redirect_stdout
from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import otafix_uf2 as uf2
import radio_ble as ble
import radio_cli as cli
import radio_dfu as dfu
import radio_hint
import radio_usb as usb
import sync_radio_cli as sync

VERSION = dfu.packed((2, 4, 16))
NEXT = dfu.packed((2, 4, 17))
INFO = struct.pack("<4BII", 1, 55, 1, 0, 409600, VERSION)
PROFILE = struct.pack("<BBHI4B", 1, 129, 182, zlib.crc32(b"heltec_t096"), 4, 1, 5, 0)
REPORT = dfu.parse_report(INFO, PROFILE)
PORT = usb.Port("COM7", "ABCDE", "port1", 0x239A, 0x0071)
APP = replace(PORT, device="COM4", pid=0x8029)
IMAGE = struct.pack("<II", 0x20030000, 0xF4101) + bytes(40952)


class Serial:
    def __init__(self, replies):
        self.replies = iter(replies)
        self.incoming = io.BytesIO()
        self.writes = []

    def write(self, data):
        self.writes.append(data)
        self.incoming = io.BytesIO(next(self.replies))
        return len(data)

    def read(self, count):
        return self.incoming.read(count)


class USB(unittest.TestCase):
    def test_reports_and_rollback(self):
        def frame(data):
            return b"\xc0" + data.replace(b"\xdb", b"\xdb\xdd").replace(b"\xc0", b"\xdb\xdc") + b"\xc0"
        detail = struct.pack("<4BII", 1, 0, 0, 0, 0xC0, 0xDB)
        link = Serial([frame(bytes.fromhex("508d0122") + INFO + detail), frame(bytes.fromhex("51cd00e2") + PROFILE)])
        report = dfu.usb_report(link)
        self.assertEqual([x.hex() for x in link.writes], ["c02c0d00c7c0", "c02d0d00c6c0"])
        self.assertEqual(report, REPORT)
        self.assertEqual(report.slots, ["current", "A", "B"])
        self.assertEqual(report.loader(0x239A0071), uf2.Loader("heltec_t096", (2, 4, 16), 182))
        with redirect_stdout(io.StringIO()) as log:
            report.show()
        self.assertIn("rolled back startup not confirmed", log.getvalue())
        self.assertEqual(replace(report, state=5).slots, ["current"])
        self.assertEqual(replace(report, state=0).slots, [])

    def test_incompatible_profiles_stop(self):
        with self.assertRaises(ValueError):
            REPORT.loader(0x28860044)
        for change in [dict(state=0), dict(version=VERSION-1), dict(storage=0), dict(hardware=0),
                       dict(flags=128), dict(options=2), dict(state=5), dict(fwid=0), dict(state=3)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                replace(REPORT, **change).loader()
        with self.assertRaises(ValueError):
            dfu.parse_report(INFO, PROFILE[:-1] + b"\x01", bluetooth=True)
        with self.assertRaises(ValueError):
            dfu.usb_report(Serial([bytes.fromhex("c0400d00b3c0"), b""]))

    def test_no_touch_when_checking_or_when_identity_changes(self):
        with patch.object(usb, "ports", return_value=[APP]), patch.object(usb, "touch") as touch:
            with self.assertRaises(ValueError):
                usb.select_usb(False, True, cli.choose, True)
            touch.assert_not_called()
        for observed in [[replace(APP, location="elsewhere")], [APP, replace(APP, device="COM2")]]:
            with patch.object(usb, "ports", side_effect=[[APP], observed]), patch.object(usb, "touch") as touch:
                with self.assertRaises(ValueError):
                    usb.select_usb(False, False, cli.choose, True)
                touch.assert_not_called()

    def test_touch_follows_one_serial_and_never_a_different_drive(self):
        wrong = uf2.Drive(Path("/other"), 0x239A0071, "other", "OTHER")
        right = wrong._replace(root=Path("/right"), serial=APP.serial)
        with patch.object(usb, "ports", return_value=[APP]), patch.object(usb, "touch") as touch, \
                patch.object(uf2, "drives", side_effect=[[], [wrong], [right, wrong]]), \
                patch("builtins.input", return_value="y"), patch.object(usb.time, "sleep"):
            self.assertEqual(usb.select_usb(True, False, cli.choose, True), right)
            touch.assert_called_once_with(APP)

    def test_native_usb_open_signals_presence_only_for_application(self):
        for port, expected in [(APP, True), (PORT, False)]:
            link = Mock()
            with patch.dict(sys.modules, {"serial": SimpleNamespace(Serial=lambda **kwargs: link)}), \
                    patch.object(usb, "ports", return_value=[port]):
                with usb.opened(port) as connection:
                    self.assertIs(connection.dtr, expected)
                    self.assertIs(connection.rts, False)
                link.close.assert_called_once()

    def test_verify_requires_installed_version_after_dfu_not_just_reappearance(self):
        with patch.object(usb, "ports", return_value=[PORT]), patch.object(uf2, "drives", return_value=[]), \
                patch.object(usb.time, "sleep"), patch.object(usb, "read_report") as probe:
            probe.side_effect = [REPORT, replace(REPORT, version=NEXT)]
            usb.verify(PORT.serial, (2, 4, 17), "heltec_t096")
            self.assertEqual(probe.call_count, 2)

    def test_version_and_app_are_different_evidence(self):
        def frame(data):
            return b">" + struct.pack("<H", len(data)) + data
        for answer, expected in [(b"> v0.11.0-OTAFIX2.4.17", True), (b"OTAFIX2.4.16", False),
                                 (b"OTAFIX2.4.17-test", False), (b"OTAFIX2.4.17\nother", False)]:
            link = Serial([frame(bytes([13, 14]) + bytes(78)), frame(bytes([29]) + answer)])
            with patch.object(usb, "opened") as opened:
                opened.return_value.__enter__.return_value = link
                self.assertEqual(usb.application(APP, (2, 4, 17)), expected)
                self.assertEqual(link.writes[0], b"<\x02\x00\x16\x03")
                self.assertTrue(link.writes[1].endswith(b"\x42get bootloader.ver"))
        with patch.object(usb, "ports", return_value=[replace(APP, serial="OTHER")]), \
                patch.object(usb, "application") as query, patch.object(usb.time, "sleep"), \
                patch.object(usb.time, "monotonic", side_effect=[0, 1, 26]), self.assertRaises(ValueError):
            usb.verify(APP.serial)
        query.assert_not_called()

    def test_recovery_rechecks_available_slots(self):
        with patch.object(usb, "select_usb", return_value=PORT), \
                patch.object(usb, "read_report", side_effect=[REPORT, replace(REPORT, flags=1)]), \
                patch.object(usb.boot, "request_boot_app") as start, self.assertRaises(ValueError):
            usb.run("recover", "usb", False, cli.choose, lambda *_: "A", True)
        start.assert_not_called()

    def test_bootloader_only_package_checks_image_and_crc(self):
        tag = "v0.11.0-OTAFIX2.4.23"
        loader = REPORT.loader(0x239A0071)
        stem = loader.board + "_bootloader-" + tag
        profile = {"files": {"bootloaderZip": {"name": stem + "-bl.zip"}}}
        for image, corrupt in [(IMAGE, False), (IMAGE, True), (bytes(40960), False), (b"stack" + IMAGE, False)]:
            data = io.BytesIO()
            with zipfile.ZipFile(data, "w") as archive:
                record = {"bin_file": stem + ".bin", "dat_file": stem + ".dat"}
                archive.writestr("manifest.json", json.dumps({"manifest": {"dfu_version": 0.5, "bootloader": record}}))
                archive.writestr(record["bin_file"], image)
                crc = binascii.crc_hqx(image, 0xFFFF) ^ int(corrupt)
                archive.writestr(record["dat_file"], struct.pack("<HHIHHH", 82, 52840, 0xFFFFFFFF, 1, 0xFFFE, crc))
            with patch.object(uf2, "asset", return_value=data.getvalue()) as asset:
                if corrupt or image != IMAGE:
                    with self.assertRaises(ValueError):
                        dfu.serial_package({"tag_name": tag}, profile, loader, IMAGE)
                else:
                    self.assertEqual(dfu.serial_package({"tag_name": tag}, profile, loader, IMAGE), data.getvalue())
                    asset.assert_called_once_with({"tag_name": tag}, stem + "-bl.zip", profile["files"]["bootloaderZip"])

    def test_combined_package_requires_stack_crc_and_exact_bootloader(self):
        stack = b"fixture"
        loader = REPORT.loader(0x239A0071)
        profile = {"files": {"zip": {}}}

        def package(sd, image, crc):
            data = io.BytesIO()
            with zipfile.ZipFile(data, "w") as archive:
                record = {"bin_file": "sd_bl.bin", "dat_file": "sd_bl.dat", "sd_size": len(sd), "bl_size": len(image)}
                archive.writestr("manifest.json", json.dumps({"manifest": {"dfu_version": 0.5, "softdevice_bootloader": record}}))
                archive.writestr("sd_bl.bin", sd + image)
                archive.writestr("sd_bl.dat", struct.pack("<HHIHHH", 82, 52840, 0xFFFFFFFF, 1, 0xFFFE, crc))
            return data.getvalue()

        crc = binascii.crc_hqx(stack + IMAGE, 0xFFFF)
        with patch.dict(dfu.STACK_DIGEST, {182: hashlib.sha256(stack).hexdigest()}), patch.object(uf2, "asset") as asset:
            asset.return_value = package(stack, IMAGE, crc)
            self.assertEqual(dfu.serial_package({"tag_name": "test"}, profile, loader, IMAGE), asset.return_value)
            for sd, image, checksum in [(stack, IMAGE, crc ^ 1), (b"x", IMAGE, None), (stack, bytes(40960), None)]:
                asset.return_value = package(sd, image, checksum or binascii.crc_hqx(sd + image, 0xFFFF))
                with self.assertRaises(ValueError):
                    dfu.serial_package({"tag_name": "test"}, profile, loader, IMAGE)

    def test_serial_requires_confirmation_and_rechecks(self):
        with patch.object(uf2, "catalog", return_value=({}, {}, (2, 4, 17))), \
                patch.object(uf2, "download", return_value=({}, b"", IMAGE)), \
                patch.object(usb, "serial_package", return_value=b"data"), \
                patch.object(usb, "read_report", side_effect=[replace(REPORT, state=0), REPORT]), \
                patch("builtins.input", side_effect=["UPDATE", "REINSTALL heltec_t096", "REINSTALL heltec_t096"]), \
                patch.object(usb.subprocess, "run") as write, patch.object(usb, "verify") as verify:
            usb.serial_update(PORT, REPORT, True)
            usb.serial_update(PORT, REPORT, False)
            with self.assertRaises(ValueError):
                usb.serial_update(PORT, REPORT, False)
            write.assert_not_called()
            usb.serial_update(PORT, REPORT, False)
            write.assert_called_once()
            verify.assert_called_once_with(PORT.serial, (2, 4, 17), "heltec_t096")


class FakeBluetooth:
    """Emulate Nordic objects, cumulative receipt offsets and OTAFIX read controls."""
    def __init__(self, corrupt=False, pending=False):
        self.kind = 0
        self.objects = {1: bytearray(), 2: bytearray(b"old" if pending else b"")}
        self.corrupt = corrupt
        self.commands = []

    def reply(self, op, data=b""):
        self.link.replies.put_nowait(bytes([0x60, op, 1]) + data)

    def receipt(self):
        data = self.objects[self.kind]
        self.reply(3, struct.pack("<II", len(data), zlib.crc32(data) ^ int(self.corrupt and self.kind == 2)))

    async def write_gatt_char(self, uuid, data, response):
        if uuid == ble.PACKET:
            assert not response and len(data) <= 20
            self.objects[self.kind].extend(data)
            self.count += 1
            if self.interval and self.count % self.interval == 0:
                self.receipt()
            return
        assert response and uuid == ble.CONTROL
        op = data[0]
        self.commands.append(op)
        if op == 6:
            obj = self.objects[data[1]]
            self.reply(op, struct.pack("<III", 256 if data[1] == 1 else 4096, len(obj), zlib.crc32(obj)))
        elif op == 1:
            self.kind = data[1]
            self.reply(op)
        elif op == 2:
            self.interval, self.count = data[1], 0
            self.reply(op)
        elif op == 3:
            self.receipt()
        else:
            self.reply(op, {0xD0: b"\x01\x00\x00\xa0", 0xD2: INFO, 0xD4: PROFILE, 4: b""}[op])


class Bluetooth(unittest.TestCase):
    def transfer(self, client, report=REPORT):
        async def start():
            client.link = ble.Link(client)
            await client.link.update(report, IMAGE, NEXT)
        asyncio.run(start())

    def test_simulated_new_release_sends_only_40k(self):
        client = FakeBluetooth()
        self.transfer(client)
        self.assertEqual(client.commands.count(4), 11)
        self.assertEqual(client.objects[2], IMAGE)
        self.assertIn(hashlib.sha256(IMAGE).digest()[::-1], client.objects[1])
        self.assertIn(ble.varint(NEXT), client.objects[1])
        self.assertIn(ble.varint(REPORT.hardware), client.objects[1])

    def test_bad_receipt_existing_transfer_and_changed_device_stop(self):
        for client, report, commits in [(FakeBluetooth(True), REPORT, 1), (FakeBluetooth(pending=True), REPORT, 0),
                                        (FakeBluetooth(), replace(REPORT, hardware=123), 0)]:
            with self.assertRaises(ValueError):
                self.transfer(client, report)
            self.assertEqual(client.commands.count(4), commits)


class Menus(unittest.TestCase):
    def test_backup_rechecks_device_and_verifies_archive(self):
        with patch.object(usb, "ports", return_value=[APP]), patch.object(cli, "choose", return_value=0), \
                patch.object(cli.backup, "create_backup", return_value=SimpleNamespace(
                    path=Path("test.json"), completeness="partial", safe_for_wipe=False)) as save, \
                patch.object(cli.backup, "verify_archive_file") as verify, patch("builtins.input", return_value="y"):
            with redirect_stdout(io.StringIO()) as log:
                cli.archives("backup", None)
            self.assertIn("Backup saved and verified", log.getvalue())
            self.assertIn("Partial backup", log.getvalue())
            self.assertIn("Do not wipe", log.getvalue())
            save.return_value.completeness = "api-snapshot-complete"
            with redirect_stdout(io.StringIO()) as log:
                cli.archives("backup", None)
            self.assertIn("Do not wipe", log.getvalue())
            self.assertNotIn("Partial backup", log.getvalue())
            self.assertEqual(save.call_args.args[0].usb_serial, APP.serial)
            self.assertEqual(verify.call_count, 2)
            verify.assert_called_with(Path("test.json"))

    def test_board_table_and_catalog_guards(self):
        self.assertIn(sync.tables(), (ROOT / "tools/radio_hint.py").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as folder:
            info = Path(folder, uf2.INFO)
            catalog = Path(folder, "config.json")
            name = "RAK WisBlock / WisMesh (RAK 4631)"
            item = {"type": "nrf52", "name": name}
            catalog.write_text(json.dumps({"device": [item]}), encoding="utf-8-sig")
            content = b"UF2 Bootloader 0.11.0\r\nModel: RAK4631\r\nBoard-ID: 4631A\r\n"
            info.write_bytes(content)
            self.assertEqual(radio_hint.hint(info, catalog, "239A", "0029"), name)
            self.assertIsNone(radio_hint.hint(info, catalog, "239A", "0071"))
            for wrong in [content[:-1], content.replace(b"0.11.0", b"TEST_0x020410FE"),
                          content + b"Model: duplicate\n", content.replace(b"4631A", b"4631")]:
                info.write_bytes(wrong)
                self.assertIsNone(radio_hint.hint(info, catalog))
            info.write_bytes(content)
            catalog.write_text(json.dumps({"device": [item, item]}))
            self.assertIsNone(radio_hint.hint(info, catalog))

    def test_recovery_never_defaults_to_writes(self):
        for replies, result in [([""], None), (["2", ""], None), (["2", "START"], "A")]:
            with patch("builtins.input", side_effect=replies):
                self.assertEqual(cli.recovery_action(REPORT, False), result)

    def test_restore_probe_required_and_archive_must_not_change(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(usb, "ports", return_value=[APP]), \
                patch.object(cli.backup, "verify_archive_file", return_value=dict(role="companion", completeness="complete", safe_for_wipe=True)), \
                patch.object(cli.restore, "load_backup", return_value=(None, None, APP.serial)), \
                patch.object(cli.restore, "main", return_value=0) as run, patch.object(cli, "choose", return_value=0):
            path = Path(folder, "archive.json")
            path.write_bytes(b"original")
            with patch("builtins.input", return_value=""):
                cli.archives("restore", path)
                self.assertEqual([call.args[0][0] for call in run.call_args_list], ["probe"])
            with patch("builtins.input", side_effect=lambda *_: path.write_bytes(b"edited") and "RESTORE"):
                with self.assertRaises(ValueError):
                    cli.archives("restore", path)
                self.assertEqual(run.call_count, 2)
            with patch("builtins.input", return_value="RESTORE"):
                cli.archives("restore", path)
                self.assertEqual([call.args[0][0] for call in run.call_args_list], ["probe"] * 3 + ["restore"])
                self.assertIn("--confirmed", run.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
