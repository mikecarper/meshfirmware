"""OTAFIX USB and Bluetooth reports. Keep in sync with web/src/dfu-recovery.js."""
import binascii
from dataclasses import dataclass
import hashlib
import io
import json
import re
import struct
import time
import zipfile
import zlib

import otafix_uf2 as uf2

PROFILE_VERSION = 0x020410FF
STORAGE_FLAGS = {
    "gat562": 0x81, "heltec_mesh_pocket": 0x81, "heltec_mesh_tower_v2_sdcard": 0xA5,
    "heltec_t096": 0x81, "heltec_t1": 0x81, "heltec_t114": 0x81, "keepteen_lt1": 0x81,
    "lilygo_techo": 0x22, "lilygo_techo_lite": 0x22, "meshtracker_x1": 0xB1,
    "minewsemi_mx25le01": 0x81, "pca10056": 0x22, "promicro_nrf52840": 0x81,
    "sensecap_solar_p1": 0x22, "t1000_e": 0xB1, "thinknode_m1": 0x22,
    "thinknode_m3": 0x81, "thinknode_m6": 0x22, "wio_tracker_l1": 0x22,
    "wiscore_rak3401_auto": 0xAB, "wiscore_rak4631_auto": 0xAF,
    "wismesh_tag": 0x81, "xiao_nrf52840_ble": 0x22,
}
STACK_DIGEST = {
    0xB6: "1cba9a699dbc1629f9a8073a7bad0328afbdd53c192a8c4c707f6cfef613d23e",
    0x123: "fbd42f29af8f95309e7aaef9f60994e4749526c3e0c08cb30a8bf44bbda78663",
}
OUTCOMES = ("none recorded", "transfer saved", "interrupted", "failed", "rolled back",
            "cancelled before erase", "bootloader copy requested", "trial installed",
            "startup confirmed", "bootloader installed")
ROLLBACK = {1: "startup not confirmed", 2: "installation interrupted", 3: "trial could not start"}
FAILURES = {2: "timed out", 3: "image rejected", 4: "Bluetooth disconnected", 5: "Bluetooth startup failed",
            6: "insufficient space", 7: "checksum failed", 8: "Bluetooth stalled"}
SLOTS = ("current", "A", "B")


def display(parts):
    return ".".join(map(str, parts))


def packed(parts):
    return int.from_bytes(bytes((*parts, 255)), "big")


def require(condition, message):
    if not condition:
        raise ValueError(message)


@dataclass(frozen=True)
class Report:
    flags: int
    state: int
    version: int
    storage: int = 0
    fwid: int = 0
    hardware: int = 0
    result: int = 0
    reason: int = 0
    method: int = 0
    options: int = 0
    failure: int = 0

    @property
    def slots(self):
        if not self.state & 1:
            return []
        return [name for i, name in enumerate(SLOTS) if self.flags & (1 << i) and not (i and self.state & 4)]

    def board(self):
        matches = [name for name, flags in STORAGE_FLAGS.items()
                   if zlib.crc32(name.encode()) == self.hardware and self.storage == flags]
        return matches[0] if len(matches) == 1 else None

    def loader(self, usb=None):
        name = self.board()
        require(self.state == 1 and not self.options and not self.flags & 128,
                "DFU is busy, signed-only, in recovery, low on power or reporting startup failures.")
        require(self.flags & (32 if usb is not None else 16), "The requested update transport is unavailable.")
        require(self.version >= PROFILE_VERSION and self.version & 255 == 255 and name and self.fwid in uf2.STACKS,
                "No compatible live OTAFIX 2.4.16+ board profile. Use the mounted USB UF2 drive if supported.")
        if usb is not None:
            require(any(key[0] == usb and row[0] == name for key, row in uf2.PROFILES.items()),
                    "The DFU profile disagrees with the selected USB identity.")
        return uf2.Loader(name, tuple(self.version.to_bytes(4, "big")[:3]), self.fwid)

    def show(self):
        version = display(self.version.to_bytes(4, "big")[:3]) if self.version else "unknown"
        print(f"Installed profile: {self.board() or 'unknown'}   OTAFIX: {version}")
        if self.hardware:
            storage = ["internal", "QSPI", "SD", "adaptive", "tracker slots", "dual boot", "dual bank", "RAM"]
            print(f"SoftDevice: 0x{self.fwid:04X}   Storage: " +
                  ", ".join(s for i, s in enumerate(storage) if self.storage & (1 << i)))
        print("DFU:", "idle" if self.state & 1 else "busy",
              *[msg for bit, msg in [(self.flags & 128, "signed-only"), (self.state & 4, "low voltage"),
                                     (self.state & 2, "startup failures"), (self.options & 2, "recovery"),
                                     (self.options & 1, "cancellable")] if bit])
        print("Start options:", ", ".join(self.slots) or "none reported")
        if self.result:
            reason = ROLLBACK if self.method == 5 and self.result == 4 else FAILURES if self.method != 5 else {}
            print("Last update:", OUTCOMES[self.result], reason.get(self.reason, f"code {self.reason}") if self.reason else "")
        if self.failure:
            print("Last DFU error:", FAILURES.get(self.failure, self.failure))


def parse_report(info, profile=None, failure=0, *, bluetooth=False):
    require(len(info) == 12, "Incomplete DFU information.")
    schema, flags, state, reserved, capacity, version = struct.unpack("<4BII", info)
    require(schema == 1 and not reserved and state < 8 and capacity <= 1048576, "Invalid DFU information.")
    if profile is None:
        return Report(flags, state, version, failure=failure)
    require(version >= PROFILE_VERSION and len(profile) == 12, "Unexpected DFU profile.")
    schema, storage, fwid, hw, result, reason, method, options = struct.unpack("<BBHI4B", profile)
    require(schema == 1 and hw and result < len(OUTCOMES) and method <= 5 and options <= 3 and
            (result or not (reason or method)) and not (options & 1 and (state & 1 or not bluetooth)),
            "Invalid DFU profile.")
    return Report(flags, state, version, storage, fwid, hw, result, reason, method, options, failure)


def usb_query(link, selector, header, length):
    # Unsequenced, read-only type 13 probes. A normal transport ACK is never a report.
    request = bytes((0xC0, selector, 13, 0, (-selector - 13) & 255, 0xC0))
    require(link.write(request) == len(request), "Incomplete USB status request.")
    frame = bytearray()
    end = time.monotonic() + 1.2
    for _ in range(256):
        if time.monotonic() >= end:
            break
        byte = link.read(1)
        if byte == b"\xc0":
            if frame:
                require(not re.search(rb"\xdb(?![\xdc\xdd])", frame), "Invalid USB escape.")
                raw = bytes(frame).replace(b"\xdb\xdc", b"\xc0").replace(b"\xdb\xdd", b"\xdb")
                if len(raw) == length and raw.startswith(header) and sum(raw[:4]) % 256 == 0:
                    return raw
                frame.clear()
        else:
            frame.extend(byte)
    return None


def usb_report(link):
    raw = usb_query(link, 0x2C, b"\x50\x8d\x01\x22", 28)
    if not raw:
        legacy = usb_query(link, 0x2B, b"", 4)
        if legacy and 0x40 <= legacy[0] <= 0x47 and legacy[1:3] == b"\x0d\x00":
            # Older controls advertise slot support, not which images are present.
            return Report(legacy[0] & 1, 1, 0)
        raise ValueError("No idle OTAFIX report. Check DFU mode or use the mounted UF2 drive.")
    schema, failure, method, phase, received, total = struct.unpack("<4BII", raw[16:])
    require(schema == 1 and method <= 4 and phase in (0, 1, 9, 10, 11, 12, 13)
            and received <= total <= 1048576, "Invalid USB diagnostic record.")
    info = parse_report(raw[4:16], failure=failure)
    if info.version < PROFILE_VERSION:
        return info
    profile = usb_query(link, 0x2D, b"\x51\xcd\x00\xe2", 16)
    return parse_report(raw[4:16], profile[4:] if profile else None, raw[17])


def serial_package(release, profile, loader, image):
    stack = uf2.STACKS[loader.fwid][0]
    prefix = f"{loader.board}_bootloader-{release['tag_name']}"
    preserve = "bootloaderZip" in profile["files"]
    name = prefix + ("-bl.zip" if preserve else f"_s140_{stack}.zip")
    data = uf2.asset(release, name, profile["files"]["bootloaderZip" if preserve else "zip"])
    kind = "bootloader" if preserve else "softdevice_bootloader"
    stem = prefix if preserve else "sd_bl"
    bin_file, dat_file = stem + ".bin", stem + ".dat"
    with zipfile.ZipFile(io.BytesIO(data)) as package:
        require(sorted(package.namelist()) == sorted(["manifest.json", bin_file, dat_file]) and
                all(i.file_size <= 1 << 20 for i in package.infolist()), "Unexpected serial DFU ZIP files.")
        manifest = json.loads(package.read("manifest.json"))["manifest"]
        require(set(manifest) == {"dfu_version", kind} and manifest["dfu_version"] == 0.5,
                "Unexpected serial DFU package type.")
        record = manifest[kind]
        binary = package.read(bin_file)
        init = struct.pack("<HHIHHH", 82, 52840, 0xFFFFFFFF, 1, 0xFFFE, binascii.crc_hqx(binary, 0xFFFF))
        require(package.read(dat_file) == init and record["bin_file"] == bin_file and record["dat_file"] == dat_file
                and len(image) == 40960 and binary.endswith(image), "Serial ZIP does not match the verified bootloader.")
        if preserve:
            require(binary == image and "sd_size" not in record and "bl_size" not in record,
                    "Expected a bootloader-only ZIP without a SoftDevice.")
        else:
            require(record["bl_size"] == len(image) and record["sd_size"] == len(binary) - len(image)
                    and hashlib.sha256(binary[:-len(image)]).hexdigest() == STACK_DIGEST[loader.fwid],
                    "Serial ZIP does not match the installed SoftDevice.")
    return data
