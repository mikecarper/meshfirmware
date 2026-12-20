#!/usr/bin/env python3
"""Ask one identified OTAFIX serial DFU device to start its existing application.

This sends one control packet, never a firmware transfer. A serial write or HCI
acknowledgement does not establish support or success: only the same USB serial
returning on a non-DFU USB port confirms application mode. Pyserial is imported
only when a real request is made.
"""

from __future__ import annotations

import argparse
import errno
import json
import math
import os
import re
import sys
import time


# Keep in sync with web/src/nrf-usb-ids.js. These identify DFU mode, not a board.
NRF_DFU_USB_IDS = frozenset({
    (0x2886, 0x0044), (0x2886, 0x0045), (0x2886, 0x0057),
    (0x2886, 0x0064), (0x2886, 0x0065), (0x2886, 0x1667),
    (0x239A, 0x0029), (0x239A, 0x002A), (0x239A, 0x0071), (0x239A, 0x0081),
    (0x239A, 0x00B3), (0x239A, 0x00DA), (0x4251, 0x8695),
})
EXIT_PAYLOAD = bytes.fromhex("060000004f54414649582d4558495431")


class BootAppError(RuntimeError):
    """An unconfirmed request with a bounded, non-secret explanation."""


def crc16(data):
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ (0x1021 if crc & 0x8000 else 0)) & 0xFFFF
    return crc


def exit_packet(slot="current"):
    # Sequence zero is deliberately outside the initial legacy sequence one.
    # New OTAFIX recognizes this exact control message without advancing its
    # update sequence; an older idle bootloader discards it without mutation.
    header = bytearray((0xC8, 0x0E, 1, 0))
    header[3] = -sum(header) & 0xFF
    if slot not in ("current", "A", "B"):
        raise BootAppError("Choose current, A or B.")
    payload = EXIT_PAYLOAD if slot == "current" else b"\x06\0\0\0OTAFIX-SLOT" + slot.encode("ascii")
    body = header + payload
    checksum = crc16(body)
    body.extend((checksum & 0xFF, checksum >> 8))
    escaped = bytearray((0xC0,))
    for byte in body:
        escaped.extend({0xC0: b"\xdb\xdc", 0xDB: b"\xdb\xdd"}.get(byte, bytes((byte,))))
    escaped.append(0xC0)
    return bytes(escaped)


def identity_text(value, label):
    if not isinstance(value, str) or not value or len(value) > 512 or any(ord(c) < 32 for c in value):
        raise BootAppError(f"Missing or invalid {label}.")
    return value


def physical_location(value):
    # Linux pyserial appends the configuration/interface to composite ports,
    # e.g. 1-4:1.0 and 1-4:1.2. Only that documented suffix is normalized.
    return re.sub(r":\d+\.\d+$", "", value) if isinstance(value, str) and value else None


def port_name(value):
    return os.path.normcase(os.path.normpath(value))


def same_serial(left, right):
    return isinstance(left, str) and left.casefold() == right.casefold()


def usb_ids(port):
    return getattr(port, "vid", None), getattr(port, "pid", None)


def selected_port(ports, name, serial_number, location=None):
    matches = [p for p in ports if isinstance(getattr(p, "device", None), str)
               and port_name(p.device) == port_name(name)]
    if len(matches) != 1:
        raise BootAppError("The selected USB port is missing or ambiguous; reselect the radio.")
    selected = matches[0]
    if not same_serial(getattr(selected, "serial_number", None), serial_number):
        raise BootAppError("The selected USB serial changed; reselect the intended radio.")
    if usb_ids(selected) not in NRF_DFU_USB_IDS:
        raise BootAppError("The selected USB port is not a recognized nRF52 DFU interface.")
    if location is not None and physical_location(getattr(selected, "location", None)) != location:
        raise BootAppError("The selected USB location changed; reselect the intended radio.")
    return selected


def application_ports(ports, serial_number, location):
    result = []
    for port in ports:
        vendor, product = usb_ids(port)
        if (not same_serial(getattr(port, "serial_number", None), serial_number)
                or not isinstance(vendor, int) or not 1 <= vendor <= 0xFFFF
                or not isinstance(product, int) or not 0 <= product <= 0xFFFF
                or (vendor, product) in NRF_DFU_USB_IDS
                or not isinstance(getattr(port, "device", None), str) or not port.device):
            continue
        if location is not None and physical_location(getattr(port, "location", None)) != location:
            continue
        result.append(port)
    return sorted(result, key=lambda port: port.device)


def unconfirmed(message):
    return {"ok": False, "state": "unconfirmed", "port": None, "ports": [], "message": message}


def request_boot_app(port, expected_serial, expected_location=None, wait_seconds=15,
                     *, slot="current", serial_factory=None, list_ports=None, clock=time.monotonic, sleep=time.sleep):
    """Send once and observe USB enumeration; injected dependencies support tests."""
    packet = exit_packet(slot)
    identity_text(port, "selected port")
    identity_text(expected_serial, "expected USB serial")
    if expected_location is not None:
        identity_text(expected_location, "expected USB location")
    if (not isinstance(wait_seconds, (int, float)) or isinstance(wait_seconds, bool)
            or not math.isfinite(wait_seconds) or not 0 < wait_seconds <= 120):
        raise BootAppError("Application wait must be greater than zero and at most 120 seconds.")
    if list_ports is None:
        from serial.tools import list_ports as serial_ports
        list_ports = serial_ports.comports
    location = physical_location(expected_location)
    selected = selected_port(list(list_ports()), port, expected_serial, location)
    location = location or physical_location(getattr(selected, "location", None))
    initial_ids = usb_ids(selected)
    if serial_factory is None:
        import serial
        serial_factory = serial.Serial
    connection = serial_factory()
    try:
        connection.baudrate = 115200
        connection.timeout = 0
        connection.write_timeout = 1
        connection.dtr = False
        connection.rts = False
        connection.port = port
        if os.name != "nt" and hasattr(connection, "exclusive"):
            connection.exclusive = True
        # Recheck after setup and again after open, before the single payload.
        checked = selected_port(list(list_ports()), port, expected_serial, location)
        if usb_ids(checked) != initial_ids:
            raise BootAppError("The selected DFU USB identity changed before opening.")
        connection.open()
        checked = selected_port(list(list_ports()), port, expected_serial, location)
        if usb_ids(checked) != initial_ids:
            raise BootAppError("The selected DFU USB identity changed before the request.")
        try:
            # No retries, reads, reset/flush operations or firmware commands.
            # A short write is uncertain too; returning app identity is still
            # the only evidence that can establish success.
            connection.write(packet)
        except PermissionError as exc:
            raise BootAppError("Permission was denied for the DFU exit request.") from exc
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EPERM):
                raise BootAppError("Permission was denied for the DFU exit request.") from exc
            # USB can disappear before the write reports completion. Observe
            # the same device, but never resend the uncertain request.
    finally:
        try:
            connection.close()
        except OSError:
            pass
    until = clock() + wait_seconds
    while True:
        observed = application_ports(list(list_ports()), expected_serial, location)
        if observed:
            names = sorted({entry.device for entry in observed})
            result = {"ok": True, "state": "application", "port": names[0] if len(names) == 1 else None,
                    "ports": names, "serial_number": observed[0].serial_number,
                    "location": physical_location(getattr(observed[0], "location", None))}
            if slot != "current":
                result.update(requested_slot=slot, slot_verified=False,
                              message="Application USB returned. Run 'ota slots' on the radio to verify the running slot.")
            return result
        remaining = until - clock()
        if remaining <= 0:
            return unconfirmed("The same radio's application USB port was not observed. Reset or eject the radio, then reselect it.")
        sleep(min(0.1, remaining))


class JsonArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise BootAppError("Invalid arguments: " + message)


def main(argv=None):
    parser = JsonArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True)
    parser.add_argument("--expected-serial", required=True)
    parser.add_argument("--expected-location")
    parser.add_argument("--slot", choices=("current", "A", "B"), default="current",
                        help="Start the installed application or restore saved firmware A or B.")
    parser.add_argument("--wait-seconds", type=float, default=15)
    try:
        args = parser.parse_args(argv)
        result = request_boot_app(args.port, args.expected_serial, args.expected_location, args.wait_seconds, slot=args.slot)
    except BootAppError as exc:
        result = unconfirmed(str(exc))
    except ImportError:
        result = unconfirmed("Pyserial is required for the DFU exit request.")
    except (OSError, RuntimeError):
        result = unconfirmed("The selected DFU interface could not be accessed. Close other serial clients and reselect it.")
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
