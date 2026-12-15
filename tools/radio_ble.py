"""OTAFIX Secure DFU. The Bluetooth transport sends only the verified bootloader."""
import asyncio
import hashlib
import re
import struct
import zlib

import otafix_uf2 as uf2
from radio_dfu import PROFILE_VERSION, SLOTS, display, packed, parse_report, require

SERVICE = "0000fe59-0000-1000-8000-00805f9b34fb"
CONTROL = "8ec90001-f315-4f60-9fb8-838830daea50"
PACKET = "8ec90002-f315-4f60-9fb8-838830daea50"
UART = "6e400001-b5a3-f393-e0a9-e50e24dcca9e"


def varint(n):
    result = bytearray()
    while n > 127:
        result.append((n & 127) | 128)
        n >>= 7
    return bytes(result) + bytes([n])


def field(index, data):
    if isinstance(data, int):
        return bytes([index * 8]) + varint(data)
    return bytes([index * 8 + 2]) + varint(len(data)) + data


def init_command(image, report, version):
    # See web/src/secure-ble-package.js securePacket, Nordic image type 2.
    require(len(image) == 40960 and version > report.version and version & 255 == 255,
            "A newer stable bootloader is required.")
    sp, reset = struct.unpack_from("<II", image)
    require(0x20000000 < sp <= 0x20040000 and sp % 8 == 0 and reset & 1 and 0xF4000 <= reset < 0xFE000,
            "Invalid bootloader vectors.")
    digest = field(1, 3) + field(2, hashlib.sha256(image).digest()[::-1])
    init = (field(1, version) + field(2, report.hardware) + field(3, varint(report.fwid)) +
            field(4, 2) + field(6, len(image)) + field(8, digest))
    return field(1, field(1, 1) + field(2, init))


class Link:
    def __init__(self, client):
        self.client = client
        self.replies = asyncio.Queue(maxsize=16)

    async def open(self):
        service = self.client.services.get_service(SERVICE)
        require(service and service.get_characteristic(CONTROL) and service.get_characteristic(PACKET),
                "The selected device has no Secure DFU service.")
        await self.client.start_notify(CONTROL, lambda _, data: self.replies.put_nowait(bytes(data)))

    async def response(self, op, length):
        raw = await asyncio.wait_for(self.replies.get(), 30)
        require(len(raw) == length + 3 and raw[:3] == bytes((0x60, op, 1)),
                f"Unexpected Bluetooth DFU reply for operation {op:#x}. No success was assumed.")
        return raw[3:]

    async def request(self, op, body=b"", length=0):
        require(self.replies.empty(), "Unexpected outstanding Bluetooth response.")
        await asyncio.wait_for(self.client.write_gatt_char(CONTROL, bytes([op]) + body, response=True), 15)
        return await self.response(op, length)

    async def report(self):
        status = await self.request(0xD0, length=4)
        require(status[0] == 1, "Unsupported OTAFIX status.")
        info = await self.request(0xD2, length=12)
        version = parse_report(info).version
        profile = await self.request(0xD4, length=12) if version >= PROFILE_VERSION else None
        return parse_report(info, profile, status[1], bluetooth=True), int.from_bytes(status[2:], "little")

    async def select(self, kind):
        maximum, offset, crc = struct.unpack("<III", await self.request(6, bytes([kind]), 12))
        require(maximum and not offset and not crc, "A transfer is already pending. Check recovery before updating.")
        return maximum

    async def send_object(self, kind, data, start, end):
        await self.request(1, struct.pack("<BI", kind, end - start))
        # Conservative 20-byte packets, maximum eight outstanding. Verify every
        # receipt against the complete prefix, including previous objects.
        interval = 8 if kind == 2 else 0
        if interval:
            await self.request(2, struct.pack("<H", interval))
        for index, pos in enumerate(range(start, end, 20), 1):
            stop = min(pos + 20, end)
            await asyncio.wait_for(self.client.write_gatt_char(PACKET, data[pos:stop], response=False), 15)
            if interval and index % interval == 0:
                self.check(await self.response(3, 8), data, stop)
        self.check(await self.request(3, length=8), data, end)
        await self.request(4)

    @staticmethod
    def check(receipt, data, end):
        require(struct.unpack("<II", receipt) == (end, zlib.crc32(data[:end])),
                "Bluetooth offset or CRC mismatch. Transfer stopped.")

    async def update(self, expected, image, version):
        report, capacity = await self.report()
        report.loader()
        require(expected == report and capacity >= len(image), "Radio state changed or staging space is insufficient.")
        command = init_command(image, report, version)
        require(len(command) <= await self.select(1), "Command object is too large.")
        await self.select(2)
        await self.request(2, bytes(2))
        await self.select(1)
        await self.send_object(1, command, 0, len(command))
        size = await self.select(2)
        for start in range(0, len(image), size):
            end = min(start + size, len(image))
            await self.send_object(2, image, start, end)
            print(f"Bluetooth bootloader transfer: {end * 100 // len(image)}%")


async def verify(address, expected, board):
    from bleak import BleakClient, BleakScanner

    print("Waiting for the same Bluetooth device to restart...")
    await asyncio.sleep(4)
    device = await BleakScanner.find_device_by_address(address, timeout=20)
    if device is None or device.address.casefold() != address.casefold():
        return False
    async with BleakClient(device, timeout=15) as client:
        if client.services.get_service(SERVICE):
            link = Link(client)
            await link.open()
            report, _ = await link.report()
            if expected and report.version == packed(expected) and report.board() == board:
                print("Bootloader version verified. The radio is still in DFU mode.")
                return True
        elif client.services.get_service(UART):
            from meshcore import MeshCore
            core = await MeshCore.create_ble(client=client, default_timeout=5, only_error=True)
            if core:
                try:
                    event = await core.commands.send_device_query()
                    if event.type.name.lower() == "device_info":
                        print("MeshCore application startup verified over Bluetooth.")
                        if not expected:
                            return True
                        reply = await core.commands.run_cli_command("get bootloader.ver")
                        if reply.type.name.lower() == "cli_reply":
                            from radio_usb import matches_version
                            return matches_version(reply.payload.get("text", ""), expected)
                finally:
                    await core.disconnect()
    return False


async def run(action, check_only, choose, recovery_action):
    from bleak import BleakClient, BleakScanner

    print("Put the radio in Bluetooth DFU mode. Scanning for OTAFIX...")
    found = await BleakScanner.discover(timeout=7, return_adv=True)
    names = {name for _, name in uf2.PROFILES.values()}
    candidates = [(device, ad.local_name or device.name or "DFU") for device, ad in found.values()
                  if SERVICE in ad.service_uuids or ad.local_name in names]
    require(candidates, "No Bluetooth DFU radio found. Check Bluetooth permissions and DFU mode.")
    labels = [f"{re.sub('[^a-zA-Z0-9_. -]', '?', name)}  {device.address}" for device, name in candidates]
    selected = await asyncio.to_thread(choose, "Select the physical Bluetooth radio", labels)
    if selected is None:
        return
    device, name = candidates[selected]
    expected = None
    async with BleakClient(device, timeout=20) as client:
        link = Link(client)
        await link.open()
        report, capacity = await link.report()
        report.show()
        if action == "recover":
            choice = await asyncio.to_thread(recovery_action, report, True)
            if not choice:
                return
            require((await link.report())[0] == report, "Bluetooth state changed. Read diagnostics again.")
            if choice == "cancel":
                await link.request(0xD5, bytes([1, 0, 0xA5]))
                print("Cancellation acknowledged. Reconnect to check the radio state.")
                return
            else:
                await link.request(0xD3, bytes([1, SLOTS.index(choice), 0xA5]))
                if choice != "current":
                    print("Use 'ota slots' on the radio to verify which slot starts.")
        else:
            loader = report.loader()
            release, manifest, expected = await asyncio.to_thread(uf2.catalog)
            print("Latest stable OTAFIX", display(expected))
            if loader.version >= expected:
                print("Already current or newer. Nothing was sent.")
                return
            require(capacity >= 40960, "Insufficient Bluetooth staging space. Use USB.")
            profile, _, image = await asyncio.to_thread(uf2.download, release, manifest, expected, loader)
            require(name == profile["deviceName"], "The advertised DFU name disagrees with the bootloader profile.")
            if check_only:
                return
            print("Back up settings and keep the radio powered. Only the bootloader will be sent.")
            answer = await asyncio.to_thread(input, f"Type UPDATE for {name} at {device.address} [Enter cancels]: ")
            if answer.strip() != "UPDATE":
                return
            await link.update(report, image, packed(expected))
    try:
        if await asyncio.wait_for(verify(device.address, expected, report.board()), 55):
            if expected:
                print("Verified OTAFIX", display(expected))
            return
    except Exception:
        pass  # Disconnect or a changed BLE address is not evidence of success.
    raise ValueError("Restart unconfirmed. Reconnect to the same radio and check 'get bootloader.ver' or 'ota slots'.")
