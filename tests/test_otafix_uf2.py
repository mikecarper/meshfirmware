"""Hardware-free tests for the guided nRF52 bootloader updater."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import otafix_uf2 as tool

TAG = "v0.11.0-OTAFIX2.4.16"
RELEASE = f"{tool.RELEASES}/tag/{TAG}"
INFO = (b"UF2 Bootloader v0.11.0-OTAFIX2.4.15\r\nModel: HT-n5262G\r\n"
        b"Board-ID: HT-n5262G\r\nDate: Dec 13 2026\r\nSoftDevice: S140 0x00B6\r\n")


def fixture_uf2():
    image = bytearray(0xA000)
    image[-76:] = struct.pack("<8sHHIII16sI8sHHIHHIHHI", b"BLMFCRC1", 1, 44, 0xF4000,
                              0xA000, 0x239A0071, b"T096_DFU", 0, b"BLM2SOFT", 2, 32,
                              0x020410FF, 140, 0xB6, 0x26000, 1, 0, 0)
    struct.pack_into("<I", image, 0x9FDC, zlib.crc32(image))
    result = bytearray()
    for i in range(172):
        address = i * 256 if i < 11 else 0xF4000 + (i - 11) * 256 if i < 171 else 0x10001000
        block = struct.pack("<8I", 0x0A324655, 0x9E5D5157, 0x2000, address, 256, i, 172, 0xD663823C)
        payload = image[(i-11)*256:(i-10)*256] if 11 <= i < 171 else bytes(256)
        result.extend(block + payload + bytes(220) + struct.pack("<I", 0x0AB16F30))
    return bytes(result)


class MenuLaunchers(unittest.TestCase):
    def setUp(self):
        shell = (ROOT / "mcfirmware.sh").read_text(encoding="utf-8")
        windows = (ROOT / "firmware.cmd").read_text(encoding="utf-8")
        self.launcher = shell.split("<<'PY_OTAFIX_UF2'\n", 1)[1].split("PY_OTAFIX_UF2\n", 1)[0]
        self.assertEqual(self.launcher.rstrip(), windows.split("function Invoke-RadioCli {", 1)[1]
                         .split("$launcher = @'\n", 1)[1].split("\n'@", 1)[0])
        for entry in (shell, windows):
            for label in ("Install/update firmware", "Update bootloader", "Backup/restore", "Recovery and diagnostics"):
                self.assertIn(label, entry)
        self.assertLess(windows.index("if ($operation.Index -eq 4)"), windows.index("\ncheck_requirements\n"))
        self.assertLess(shell.index("--update-bootloader"), shell.index("\ninitialize_privilege_mode\n"))
        from sync_radio_cli import SOURCES, TEMPLATE
        self.files = {name + ".py": (ROOT / "tools" / (name + ".py")).read_bytes().replace(b"\r\n", b"\n")
                      for name in SOURCES}
        pins = "\n".join(f"    '{name}': '{hashlib.sha256(data).hexdigest()}'," for name, data in self.files.items())
        revision = re.search(r"meshfirmware/([0-9a-f]{40})/tools/", self.launcher)[1]
        self.assertEqual(self.launcher, TEMPLATE.replace("PINS", pins).replace("REVISION", revision))
        self.original = sys.path[:]
        self.addCleanup(setattr, sys, "path", self.original)

    def test_single_file_launch_downloads_checks_and_forwards_check_flag(self):
        def download(url, timeout):
            return io.BytesIO(self.files[url.rsplit("/", 1)[1]])

        def launch(path, run_name):
            for name, data in self.files.items():
                if name != "radio_hint.py":
                    self.assertEqual((Path(path).parent / name).read_bytes(), data)
            self.assertEqual(Path(path).name, "radio_cli.py")
            self.assertEqual(run_name, "__main__")
            self.assertEqual(sys.argv[1:], ["update", "--check"])
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(sys, "argv", ["launcher", folder, "update", "--check"]), \
                patch("urllib.request.urlopen", side_effect=download), \
                patch("runpy.run_path", side_effect=launch) as run, contextlib.redirect_stdout(io.StringIO()):
            exec(self.launcher, {})
            run.assert_called_once()
            self.assertFalse(Path(run.call_args[0][0]).exists())

    def test_modified_local_and_remote_helpers_do_not_execute(self):
        with tempfile.TemporaryDirectory() as folder:
            tools = Path(folder, "tools")
            tools.mkdir()
            for local in (False, True):
                if local:
                    for name, data in self.files.items():
                        (tools / name).write_bytes(data)
                    (tools / "radio_usb.py").write_bytes(b"corrupt")
                with patch.object(sys, "argv", ["launcher", folder, "update"]), \
                        patch("urllib.request.urlopen", side_effect=lambda *a, **k: io.BytesIO(b"corrupt")), \
                        patch("runpy.run_path") as run, contextlib.redirect_stdout(io.StringIO()), \
                        self.assertRaisesRegex(SystemExit, "checksum mismatch"):
                    exec(self.launcher, {})
                run.assert_not_called()


class BootloaderUpdate(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.drive = tool.Drive(self.root, 0x239A0071, "usb-1")
        self.info = self.root / tool.INFO
        self.info.write_bytes(INFO)
        self.output = self.root / "UPDATE.UF2"
        self.data = fixture_uf2()
        self.files = {}
        self.release = dict(tag_name=TAG, draft=False, prerelease=False, html_url=RELEASE, assets=[])
        name = f"update-heltec_t096_bootloader-{TAG}_mbr.uf2"
        self.profile = dict(id="heltec_t096", label="Heltec T096", deviceName="T096_DFU",
                            files={"uf2": self.add_asset(name, self.data),
                                   "zip": {"name": f"heltec_t096_bootloader-{TAG}_s140_6.1.1.zip"}})
        self.manifest = dict(schemaVersion=1, repository=tool.REPO, tag=TAG, version="2.4.16",
                             releaseUrl=RELEASE, prerelease=False, profiles=[self.profile])
        self.add_asset("bootloader-manifest.json", json.dumps(self.manifest).encode())
        self.files[tool.LATEST] = json.dumps(self.release).encode()

    def add_asset(self, name, data):
        url = f"{tool.RELEASES}/download/{TAG}/{name}"
        self.files[url] = data
        sha = hashlib.sha256(data).hexdigest()
        self.release["assets"].append(dict(name=name, browser_download_url=url, digest="sha256:" + sha, size=len(data)))
        return dict(name=name, url=url, size=len(data), sha256=sha)

    def guided(self, answers=(), scans=None, check=False):
        def fetch(url, limit):
            return self.files[url]
        with patch.object(tool, "drives", side_effect=scans or [[self.drive], [self.drive]]), \
                patch.object(tool, "fetch", side_effect=fetch), patch("builtins.input", side_effect=answers), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            tool.run(check)
            return out.getvalue()

    def test_t096_upgrade_requires_exact_standalone_zip_from_2_4_23(self):
        loader = tool.Loader("heltec_t096", (2, 4, 16), 182)
        self.manifest.update(version="2.4.23", tag="v0.11.0-OTAFIX2.4.23")
        prefix = "heltec_t096_bootloader-" + self.manifest["tag"]
        self.profile["files"]["zip"]["name"] = prefix + "_s140_6.1.1.zip"
        for wrong in (None, "R_" + prefix + "-bl.zip", prefix + "_s140_6.1.1.zip"):
            if wrong:
                self.profile["files"]["bootloaderZip"] = {"name": wrong}
            with self.assertRaisesRegex(ValueError, "bootloader-only"):
                tool.target(self.manifest, loader)
        self.profile["files"]["bootloaderZip"] = {"name": prefix + "-bl.zip"}
        self.assertEqual(tool.target(self.manifest, loader), self.profile)

    def test_only_the_selected_drive_receives_the_verified_bootloader(self):
        other = tool.Drive(self.root / "missing", 0x239A0071, "usb-2")
        text = self.guided(["2", "UPDATE"], [[other, self.drive], [self.drive, other]])
        self.assertIn("Installation has not been verified", text)
        self.assertEqual(self.output.read_bytes(), self.data)
        self.assertEqual(self.info.read_bytes(), INFO)

    def test_cancel_dry_run_and_up_to_date_do_not_write(self):
        for answer in ("", "yes", "1", "update"):
            self.assertIn("Cancelled", self.guided([answer]))
        self.assertIn("Cancelled", self.guided(["0"], [[]]))
        self.assertIn("Check only", self.guided(check=True))
        for new in (b"2.4.16", b"2.4.17", b"2.10.0"):
            self.info.write_bytes(INFO.replace(b"2.4.15", new))
            self.assertIn("Already current or newer", self.guided())
        self.assertFalse(self.output.exists())

    def test_disconnect_or_replacement_does_not_write(self):
        for rescan in ([], [self.drive._replace(instance="other")], [self.drive, self.drive]):
            with self.assertRaisesRegex(ValueError, "changed"):
                self.guided(["UPDATE"], [[self.drive], rescan])
        self.assertFalse(self.output.exists())
        self.output.write_bytes(b"keep")
        with self.assertRaises(OSError):
            self.guided(["UPDATE"])
        self.assertEqual(self.output.read_bytes(), b"keep")

    def test_rechecks_info_after_confirmation(self):
        previous = tool.identify(self.drive)
        self.info.write_bytes(INFO.replace(b"HT-n5262G", b"HT-n5262"))
        with patch.object(tool, "drives", return_value=[self.drive]), self.assertRaisesRegex(ValueError, "changed"):
            tool.write_update(self.drive, previous, self.data)
        self.assertFalse(self.output.exists())

    def test_unknown_partial_mismatched_and_nonstandard_loaders_stop(self):
        for bad in (INFO[:-1], INFO * 2, INFO + b"Model: HT-n5262G\n", INFO.replace(b"2.4.15", b"2.4.11"),
                    INFO.replace(b"HT-n5262G", b"HT-n5262", 1), INFO.replace(b"0x00B6", b"0x0123"),
                    INFO.replace(b"v0.11.0-", b"R_"), INFO.replace(b"v0.11.0-", b"TEST_")):
            self.info.write_bytes(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.guided(["UPDATE"])
        self.info.write_bytes(INFO.replace(b"v0.11.0-OTAFIX2.4.15", b"BL_0x02040FFF"))
        self.assertEqual(tool.identify(self.drive).version, (2, 4, 15))
        with self.assertRaises(ValueError):
            tool.identify(self.drive._replace(usb=0x239A0029))
        self.assertFalse(self.output.exists())

    def test_untrusted_downloads_are_not_written(self):
        original = self.files.copy()
        for url in original:
            self.files[url] = original[url].replace(b'"draft": false', b'"draft": true') if url == tool.LATEST else b"X" + original[url][1:]
            with self.assertRaises(ValueError):
                self.guided(["UPDATE"])
            self.files.update(original)
        self.release["assets"][0]["browser_download_url"] = "https://example.org/other.uf2"
        self.files[tool.LATEST] = json.dumps(self.release).encode()
        with self.assertRaises(ValueError):
            self.guided(["UPDATE"])
        self.assertFalse(self.output.exists())

    def test_uf2_layout_family_crc_and_board_binding(self):
        for offset in (0, 12, 20, 28, 508, 512 * 14 + 45):
            bad = bytearray(self.data)
            bad[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                tool.verify_uf2(bad, self.profile, (2, 4, 16), 182)
        for profile, available, fwid in ((dict(self.profile, id="heltec_t114"), (2, 4, 16), 182),
                                         (self.profile, (2, 4, 17), 182), (self.profile, (2, 4, 16), 291)):
            with self.assertRaises(ValueError):
                tool.verify_uf2(self.data, profile, available, fwid)

    def test_profile_must_be_unique_and_available(self):
        loader = tool.identify(self.drive)
        for change in (dict(profiles=[]), dict(profiles=[self.profile] * 2), dict(unavailableProfiles=[self.profile])):
            with self.assertRaises(ValueError):
                tool.target(dict(self.manifest, **change), loader)

    def test_shared_xiao_needs_both_declared_aliases(self):
        loader = tool.Loader("xiao_nrf52840_ble_sense", (2, 4, 15), 291)
        shared = dict(id="xiao_nrf52840_ble", meshcoreHardware=["Xiao_nrf52"],
                      files={"zip": {"name": f"xiao_nrf52840_ble_bootloader-{TAG}_s140_7.3.0.zip"}})
        self.manifest["profiles"] = [shared]
        with self.assertRaises(ValueError):
            tool.target(self.manifest, loader)
        shared["meshcoreHardware"].append("Xiao_nrf52_Sense")
        self.assertEqual(tool.target(self.manifest, loader), shared)

    def test_linux_mount_belongs_to_the_usb_parent(self):
        mount = self.root / "mountinfo"
        usb = self.root / "usb-1"
        block = usb / "lun" / "sda"
        block.mkdir(parents=True)
        for name, value in (("idVendor", "239a"), ("idProduct", "0071"), ("devnum", "42")):
            (usb / name).write_text(value + "\n")
        mount.write_text("35 20 8:0 / /media/BOOT\\040UF2 rw - vfat /dev/sda rw\n"
                         "36 20 8:0 /subdir /other rw - vfat /dev/sda rw\n"
                         "37 20 8:0 / /wrong rw - ext4 /dev/sda rw\n")
        with patch.object(tool, "Path", side_effect=lambda *args: {
                "/proc/self/mountinfo": mount, "/sys/dev/block": block}.get(args[0], Path(*args))):
            self.assertEqual(list(tool.linux_drives()), [
                tool.Drive(Path("/media/BOOT UF2"), 0x239A0071, f"35:{block.resolve()}:42")])

    def test_windows_volume_identity_includes_the_disk_and_usb_instance(self):
        row = json.dumps(["E:", "239A0071", "USB-parent", "disk", "0123"])
        with patch.dict(tool.os.environ, SystemRoot="C:\\Windows"), \
                patch.object(tool.subprocess, "run") as scan:
            scan.return_value.stdout = row.encode()
            self.assertEqual(list(tool.windows_drives()), [
                tool.Drive(Path("E:\\"), 0x239A0071, "USB-parent:disk:0123")])

    def test_desktop_and_web_loader_identities_stay_in_sync(self):
        js = (ROOT / "web/src/bootloader-selection.js").read_text(encoding="utf-8")
        rows = re.findall(r"\['(\w+)', '([0-9a-f]{4}:[0-9a-f]{4})', '([^']+)', '([^']+)', ", js)
        self.assertEqual({(int(usb.replace(":", ""), 16), model, board_id): name
                          for name, usb, model, board_id in rows},
                         {key: value[0] for key, value in tool.PROFILES.items()})


if __name__ == "__main__":
    unittest.main()
