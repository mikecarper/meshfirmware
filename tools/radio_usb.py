"""USB selection, one-shot DFU entry, serial update and restart checks."""
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from functools import partial
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time

import otafix_boot_app as boot
import otafix_uf2 as uf2
from radio_dfu import Report, display, packed, require, serial_package, usb_report

APP_IDS = {(0x239A, 0x8029), (0x239A, 0x802A), (0x239A, 0xCAFE),
           (0x2886, 0x8044), (0x2886, 0x8045), (0x2886, 0x8064), (0x2886, 0x8065)}


@dataclass(frozen=True)
class Port:
    device: str
    serial: str
    location: str
    vid: int
    pid: int

    @property
    def dfu(self):
        return (self.vid, self.pid) in boot.NRF_DFU_USB_IDS

    @property
    def label(self):
        return f"{self.device}  {self.vid:04x}:{self.pid:04x}  {self.serial}  {'DFU' if self.dfu else 'application'}"


def ports():
    from serial.tools.list_ports import comports
    result = []
    for p in comports():
        if not (p.vid and p.pid is not None and p.serial_number and p.device):
            continue
        if not re.fullmatch(r"[\x20-\x7e]{1,128}", p.serial_number) or (os.name == "nt" and "&" in p.serial_number):
            continue
        # Exclude secondary Linux logging interfaces.
        if re.search(r":\d+\.[1-9]\d*$", p.location or ""):
            continue
        result.append(Port(p.device, p.serial_number, boot.physical_location(p.location) or "", p.vid, p.pid))
    return result


def unique(items, serial):
    matches = [p for p in items if boot.same_serial(p.serial, serial)]
    require(len(matches) <= 1, "Duplicate USB serial. Disconnect the other radios and try again.")
    return matches[0] if matches else None


def recheck(port):
    require(unique(ports(), port.serial) == port, "The USB radio or port changed. Reselect it.")


@contextmanager
def opened(port, baud=115200):
    import serial
    recheck(port)
    link = serial.Serial(port=None, baudrate=baud, timeout=.1, write_timeout=1)
    # Native application CDC may wait for host presence before answering.
    # Keep both lines low on DFU and never signal a generic UART bridge.
    link.port, link.rts, link.dtr = port.device, False, (port.vid, port.pid) in APP_IDS
    if os.name != "nt":
        link.exclusive = True
    link.open()
    try:
        recheck(port)
        yield link
    finally:
        link.close()


def touch(port):
    require((port.vid, port.pid) in APP_IDS, "Not a recognized nRF52 application port.")
    recheck(port)
    if sys.platform.startswith("linux"):
        import meshcore_serial_touch as entry
        identity = entry.usb.inspect_port(port.device).identity()
        require(boot.same_serial(identity["usb_serial"], port.serial) and
                (int(identity["vendor_id"], 16), int(identity["product_id"], 16)) == (port.vid, port.pid),
                "USB identity changed before entry.")
        inspect_as_root = os.geteuid() != 0 and Path("/usr/bin/sudo").exists()
        if inspect_as_root:
            print("The Linux serial-owner check needs sudo to inspect all open ports.")
            if input("Allow the read-only owner check? [y/N] ").strip().lower() not in ("y", "yes"):
                raise ValueError("Use physical DFU entry and reselect the radio.")
            subprocess.run(["/usr/bin/sudo", "-v"], check=True)
        try:
            entry.touch(port.device, identity, qualifier=partial(entry.qualify, owner_sudo=inspect_as_root))
        except entry.usb.ResetError as exc:
            raise ValueError(str(exc)) from exc
    else:
        try:
            with opened(port, 1200) as link:
                time.sleep(.15)
                recheck(port)
                link.dtr = False
        except PermissionError:
            raise
        except OSError:
            # A reboot may detach USB before Windows acknowledges DTR-low.
            # Never retry the touch. Only the same serial in DFU can proceed.
            print("USB touch unconfirmed. Checking for the selected radio.")


def select_usb(mounted, check_only, choose, use_serial):
    """Offer the live drives and eligible application ports together."""
    while True:
        drives = uf2.drives() if mounted else []
        candidates = [p for p in ports() if (p.dfu and not mounted) or
                      (not check_only and (p.vid, p.pid) in APP_IDS)] if use_serial else []
        options = drives + candidates
        if not options:
            message = "Mount the radio's UF2 drive" if mounted else "Connect a recognized nRF52 serial DFU port"
            require(not check_only, message + " first. Check mode never resets a radio.")
            if input(message + " (usually double reset). Enter rescans, 0 cancels: ").strip():
                return None
            continue
        labels = [f"{d.root}  UF2  {d.serial}" for d in drives] + [p.label for p in candidates]
        index = choose("Select the USB radio", labels) if len(options) > 1 else 0
        if index is None:
            return None
        selected = options[index]
        if isinstance(selected, uf2.Drive):
            return selected
        recheck(selected)
        if selected.dfu:
            return selected
        print("Requesting DFU restarts the radio. Close other serial applications first.")
        if input(f"Enter DFU on {selected.label}? [y/N] ").strip().lower() not in ("y", "yes"):
            return None
        touch(selected)
        print("Waiting for the same radio in DFU mode...")
        end = time.monotonic() + 25
        while time.monotonic() < end:
            time.sleep(.6)
            target = unique(uf2.drives() if mounted else ports(), selected.serial)
            if target and (mounted or (target.dfu and (not selected.location or
                                                       selected.location == target.location))):
                return target
        raise ValueError("Same USB serial did not return in DFU. Double reset, mount the drive if needed and reselect.")


def read_report(port):
    require(port.dfu, "Expected a USB DFU port.")
    with opened(port) as link:
        return usb_report(link)


def matches_version(text, expected):
    pattern = r">? *(?:v?0\.11\.0-)?OTAFIX" + re.escape(display(expected)) + r"(?:\.0)?"
    return bool(re.fullmatch(pattern, text.strip(), re.I))


def companion_query(link, command, response):
    frame = b"<" + struct.pack("<H", len(command)) + command
    require(link.write(frame) == len(frame), "Incomplete MeshCore query.")
    end = time.monotonic() + 2
    while time.monotonic() < end:
        if link.read(1) != b">":
            continue
        header = link.read(2)
        if len(header) != 2:
            break
        size = int.from_bytes(header, "little")
        if not 1 <= size <= 512:
            break
        data = link.read(size)
        if len(data) == size and data[0] == response:
            return data
    return b""


def application(port, expected):
    with opened(port) as link:
        reply = companion_query(link, bytes([22, 3]), 13)
        if len(reply) < 80 or reply[1] < 3:
            return False
        print("MeshCore Companion startup verified.")
        if not expected:
            return True
        if reply[1] >= 14:
            version = companion_query(link, b"\x42get bootloader.ver", 29)
            return matches_version(version[1:].decode("ascii", "replace"), expected)
        return False


def verify(serial, expected=None, board=None, *, use_serial=True, seconds=25):
    """Distinguish a returning port, a running app and an installed version."""
    require(serial, "No USB serial available to verify restart.")
    print("Waiting for the same USB radio to restart...")
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        time.sleep(.8)
        port = unique(ports(), serial) if use_serial else None
        drive = unique(uf2.drives(), serial) if expected and (not port or port.dfu) else None
        try:
            if port and (port.vid, port.pid) in APP_IDS:
                print(f"Application USB returned on {port.device}.")
                if not application(port, expected):
                    break
            elif drive:
                loader = uf2.identify(drive)
                if loader.board != board or loader.version != expected:
                    continue
                print("UF2 drive returned. Application startup is unconfirmed.")
            elif expected and port and port.dfu:
                report = read_report(port)
                if report.board() != board or report.version != packed(expected):
                    continue
                print("Radio remains in DFU. Application startup is unconfirmed.")
            else:
                continue
        except (OSError, ValueError):
            continue  # USB can be enumerated before it is ready.
        if expected:
            print("Verified OTAFIX", display(expected))
        return
    if expected:
        raise ValueError(f"OTAFIX {display(expected)} unconfirmed. Check 'get bootloader.ver' or reconnect in UF2 mode.")
    raise ValueError("Application startup unconfirmed. Check the selected radio.")


def serial_send():
    """Run inside the isolated, time-bounded worker. Bind the actual open handle."""
    from nordicsemi.dfu.dfu import Dfu
    from nordicsemi.dfu.dfu_transport_serial import DfuTransportSerial
    path, identity, expected = sys.argv[1:]
    port, report = Port(**json.loads(identity)), Report(**json.loads(expected))
    require(port.dfu, "Expected DFU.")
    report.loader((port.vid << 16) | port.pid)

    class BoundTransport(DfuTransportSerial):
        def open(self):
            recheck(port)
            super().open()
            recheck(port)
            timeout = self.serial_port.timeout
            self.serial_port.timeout = .1
            require(usb_report(self.serial_port) == report, "DFU state changed before programming.")
            self.serial_port.timeout = timeout

    DfuTransportSerial.ACK_PACKET_TIMEOUT = 10
    transport = BoundTransport(port.device, 115200, False, True, 0)
    Dfu(path, dfu_transport=transport).dfu_send_images()


def serial_update(port, report, check_only):
    loader = report.loader((port.vid << 16) | port.pid)
    release, manifest, expected = uf2.catalog()
    print("Latest stable OTAFIX", display(expected))
    if loader.version >= expected:
        print("Already current or newer. Nothing was sent.")
        return
    profile, _, image = uf2.download(release, manifest, expected, loader)
    data = serial_package(release, profile, loader, image)
    preserve = "bootloaderZip" in profile.get("files", {})
    print("Verified bootloader-only package. The installed S140 stays in place." if preserve else
          "Verified combined serial package. This replaces the SoftDevice and requires reinstalling firmware.")
    if check_only:
        return
    print("Back up settings first and keep power connected." +
          ("" if preserve else " Use USB UF2 to preserve the application."))
    confirm = "REINSTALL " + loader.board
    if input(f"Type {confirm} for {port.label} [Enter cancels]: ").strip() != confirm:
        return
    require(read_report(port) == report, "DFU state changed. Nothing sent.")
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, "serial.zip")
        path.write_bytes(data)
        print("Programming serial package. Keep power connected...")
        worker = "import sys;sys.path.insert(0,sys.argv.pop(1));import radio_usb;radio_usb.serial_send()"
        subprocess.run([sys.executable, "-I", "-c", worker, str(Path(__file__).parent), str(path),
                        json.dumps(asdict(port)), json.dumps(asdict(report))], timeout=240, check=True)
    print("Serial transfer finished." + ("" if preserve else " Use Install/update firmware to reinstall the application."))
    verify(port.serial, expected, loader.board)


def run(action, transport, check_only, choose, recovery_action, use_serial):
    mounted = transport == "usb" and action == "update"
    target = select_usb(mounted, check_only, choose, use_serial)
    if not target:
        return
    if mounted:
        def after(drive, loader, version):
            print("UF2 copied. Keep power connected.")
            verify(drive.serial, version, loader.board.removesuffix("_sense"), use_serial=use_serial)
        return uf2.run(check_only, selected=target, after_write=after)
    print(target.label)
    report = read_report(target)
    report.show()
    if action == "update":
        return serial_update(target, report, check_only)
    slot = recovery_action(report, False)
    if slot:
        require(slot in report.slots and read_report(target) == report, "Available firmware changed.")
        result = boot.request_boot_app(target.device, target.serial, target.location or None, slot=slot)
        require(result["ok"], result.get("message", "Application return unconfirmed."))
        print(result.get("message", "Application USB returned."))
        verify(target.serial, seconds=8)
