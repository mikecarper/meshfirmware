#!/usr/bin/env python3
"""Copy a verified OTAFIX bootloader update to one identified USB UF2 drive."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
from typing import NamedTuple
from urllib.request import Request, urlopen
import zlib

REPO = "mikecarper/Adafruit_nRF52_Bootloader_OTAFIX"
RELEASES = f"https://github.com/{REPO}/releases"
LATEST = f"https://api.github.com/repos/{REPO}/releases/latest"
INFO = "INFO_UF2.TXT"
STACKS = {0x00B6: ("6.1.1", 0x26000), 0x0123: ("7.3.0", 0x27000)}

# Same exact installed-loader identities as web/src/bootloader-selection.js.
# USB product IDs and board names alone are shared across unrelated radios.
PROFILES = {
    (0x239A0029, "MTools Tec GAT562", "GAT562-Family"): ("gat562", "GAT562_DFU"),
    (0x239A0071, "Heltec Mesh Pocket", "Heltec-Mesh-Pocket"): ("heltec_mesh_pocket", "MESH_POCKET_OTA"),
    (0x239A0071, "Heltec MeshTower V2", "HT-n5262"): ("heltec_mesh_tower_v2_sdcard", "TOWER_V2_OTA"),
    (0x239A0071, "HT-n5262G", "HT-n5262G"): ("heltec_t096", "T096_DFU"),
    (0x239A0071, "Heltec Mesh Node T1", "Heltec-Mesh-Node-T1"): ("heltec_t1", "T1_DFU"),
    (0x239A0071, "HT-n5262", "HT-n5262"): ("heltec_t114", "T114_DFU"),
    (0x239A00B3, "Keepteen LT1", "Keepteen-LT1"): ("keepteen_lt1", "KeepteenLT1_OTA"),
    (0x239A0029, "LilyGo T-Echo", "nRF52840-TEcho-v1"): ("lilygo_techo", "LGTE_DFU"),
    (0x239A00DA, "LilyGo T-Echo Lite", "T-Echo-Lite-nRF52840"): ("lilygo_techo_lite", "LTEL_DFU"),
    (0x28860057, "Seeed MeshTracker-X1", "nRF52840-MeshTracker-X1-v1"): ("meshtracker_x1", "X1INT_DFU"),
    (0x239A0029, "MinewSemi MX25LE01", "MinewSemi-MX25LE01"): ("minewsemi_mx25le01", "MX25_DFU"),
    (0x239A00DA, "Nordic nRF52840 DK", "nRF52840-pca10056-v1"): ("pca10056", "N056_DFU"),
    (0x239A00B3, "ProMicro NRF52840", "nRF52840-promicro"): ("promicro_nrf52840", "PROM_DFU"),
    (0x28860044, "Seeed Solar Node P1", "nRF52840-SeeedSenseCAPSolarP1-v1"): ("sensecap_solar_p1", "SCAP_DFU"),
    (0x28860057, "Seeed T1000-E for Meshtastic", "nRF52840-T1000-E-v1"): ("t1000_e", "T1KE_DFU"),
    (0x239A00DA, "ELECROW ThinkNodeM1", "nRF52840-ThinkNodeM1-v1"): ("thinknode_m1", "TNM1_DFU"),
    (0x239A00DA, "ELECROW ThinkNode-M3", "nRF52840-ThinkNode-M3-v1"): ("thinknode_m3", "TNM3_DFU"),
    (0x239A00DA, "ELECROW ThinkNodeM6", "nRF52840-ThinkNodeM6-v1"): ("thinknode_m6", "TNM6_DFU"),
    (0x28861667, "Seeed TRACKER L1", "TRACKER L1"): ("wio_tracker_l1", "WTL1_DFU"),
    (0x239A0029, "RAK3401", "3401A"): ("wiscore_rak3401_auto", "3401_DFU"),
    (0x239A0029, "RAK4631", "4631A"): ("wiscore_rak4631_auto", "4631_DFU"),
    (0x239A0029, "WisMesh Tag", "WisMesh-Tag"): ("wismesh_tag", "RTAG_DFU"),
    (0x28860044, "Seeed XIAO nRF52840", "nRF52840-SeeedXiao-v1"): ("xiao_nrf52840_ble", "XIAO_DFU"),
    (0x28860045, "Seeed XIAO nRF52840", "nRF52840-SeeedXiaoSense-v1"): ("xiao_nrf52840_ble_sense", "XIAO_DFU"),
}


class Drive(NamedTuple):
    root: Path
    usb: int
    instance: str
    serial: str = ""


class Loader(NamedTuple):
    board: str
    version: tuple
    fwid: int


def linux_drives():
    for line in Path("/proc/self/mountinfo").read_text(errors="surrogateescape").splitlines():
        mount, _, fs = line.partition(" - ")
        fields = mount.split()
        if not fs.startswith(("vfat ", "msdos ")) or fields[3] != "/":
            continue
        root = Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), fields[4]))
        try:
            block = Path("/sys/dev/block", fields[2]).resolve(strict=True)
            for parent in block.parents:
                if (parent / "idVendor").is_file():
                    vid = (parent / "idVendor").read_text().strip()
                    pid = (parent / "idProduct").read_text().strip()
                    number = (parent / "devnum").read_text().strip()
                    serial = parent / "serial"
                    yield Drive(root, int(vid + pid, 16), f"{fields[0]}:{block}:{number}",
                                serial.read_text().strip() if serial.is_file() else "")
                    break
        except OSError:
            continue  # Removed during enumeration.


# Walk the physical disk's parents, ignoring the composite interface (&MI_).
# Never pair a drive letter with a separately enumerated COM port.
WINDOWS_DRIVES = r"""
$ErrorActionPreference = 'Stop'
foreach ($disk in Get-CimInstance Win32_DiskDrive -Filter "InterfaceType='USB'") {
    $id = $disk.PNPDeviceID
    for ($i=0; $i -lt 8 -and $id; $i++) {
        if ($id -match '^USB\\VID_([A-F0-9]{4})&PID_([A-F0-9]{4})\\') {
            $usb = $Matches[1] + $Matches[2]
            foreach ($part in Get-CimAssociatedInstance -InputObject $disk -Association Win32_DiskDriveToDiskPartition) {
                foreach ($vol in Get-CimAssociatedInstance -InputObject $part -Association Win32_LogicalDiskToPartition) {
                    if ($vol.DeviceID -match '^[A-Z]:$' -and $vol.FileSystem -match '^FAT(12|16|32)?$') {
                        @($vol.DeviceID, $usb, $id, $disk.PNPDeviceID, $vol.VolumeSerialNumber) | ConvertTo-Json -Compress
                    }
                }
            }
            break
        }
        $id = (Get-PnpDeviceProperty -InstanceId $id -KeyName DEVPKEY_Device_Parent -ErrorAction SilentlyContinue).Data
    }
}
"""


def windows_drives():
    shell = Path(os.environ["SystemRoot"], "System32/WindowsPowerShell/v1.0/powershell.exe")
    result = subprocess.run([str(shell), "-NoProfile", "-NonInteractive", "-Command", WINDOWS_DRIVES],
                            stdout=subprocess.PIPE, timeout=30, check=True)
    for line in result.stdout.splitlines():
        letter, usb, parent, disk, serial = json.loads(line)
        if re.fullmatch(r"[A-Z]:", letter) and re.fullmatch(r"[a-fA-F0-9]{8}", usb):
            _, separator, identifier = parent.rpartition("\\")
            if not separator or "&" in identifier:
                identifier = ""
            yield Drive(Path(letter + "\\"), int(usb, 16), f"{parent}:{disk}:{serial}", identifier)


def drives():
    candidates = windows_drives() if os.name == "nt" else linux_drives()
    return [d for d in candidates if any(key[0] == d.usb for key in PROFILES)
            and (d.root / INFO).is_file() and not (d.root / INFO).is_symlink()]


def version(text):
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){2}", text):
        raise ValueError("Expected a stable OTAFIX version.")
    parts = tuple(map(int, text.split(".")))
    if max(parts) > 255:
        raise ValueError("Invalid OTAFIX version.")
    return parts


def identify(drive):
    with (drive.root / INFO).open("rb") as stream:
        raw = stream.read(4097)
    if len(raw) > 4096 or not raw.endswith(b"\n") or re.search(rb"[^\x20-\x7e\r\n]|\r(?!\n)", raw):
        raise ValueError("Invalid or truncated INFO_UF2.TXT.")
    lines = raw.decode("ascii").splitlines()
    header = re.fullmatch(r"UF2 Bootloader (?:v0\.11\.0-OTAFIX([0-9.]+)|BL_0x([a-fA-F0-9]{6})[fF]{2})", lines[0])
    if not header:
        raise ValueError("Expected a standard OTAFIX bootloader. Stock, recovery and test loaders need manual review.")
    installed = version(header[1]) if header[1] else tuple(bytes.fromhex(header[2]))
    fields = {}
    for line in lines[1:]:
        key, sep, value = line.partition(": ")
        if not sep or key not in ("Model", "Board-ID", "Date", "SoftDevice") or key in fields:
            raise ValueError("Unexpected or duplicate INFO_UF2.TXT fields.")
        fields[key] = value
    identity = PROFILES.get((drive.usb, fields.get("Model"), fields.get("Board-ID")))
    if not identity or installed < (2, 4, 12):
        raise ValueError("No reviewed match for this USB ID, Model, Board-ID and version. Check the physical board.")
    stack = re.fullmatch(r"S140 0x([0-9a-fA-F]{4})", fields.get("SoftDevice", ""))
    if not stack or int(stack[1], 16) not in STACKS:
        raise ValueError("Missing or unsupported SoftDevice. No USB update was attempted.")
    return Loader(identity[0], installed, int(stack[1], 16))


def fetch(url, limit):
    request = Request(url, headers={"User-Agent": "meshfirmware-otafix"})
    with urlopen(request, timeout=30) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("OTAFIX download exceeded its expected size.")
    return data


def asset(release, name, record=None):
    assets = [a for a in release["assets"] if a["name"] == name]
    if len(assets) != 1:
        raise ValueError(f"Missing or ambiguous release asset: {name}")
    item = assets[0]
    url = f"{RELEASES}/download/{release['tag_name']}/{name}"
    size, digest = item["size"], item["digest"]
    if (item["browser_download_url"] != url or not 0 < size <= 1 << 20 or
            not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)):
        raise ValueError("Unexpected release URL, size or SHA-256.")
    if record is not None and (record["name"], record["url"], record["size"], record["sha256"]) != (
            name, url, size, digest[7:]):
        raise ValueError("Bootloader file does not match the release manifest.")
    data = fetch(url, size)
    if len(data) != size or "sha256:" + hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Bootloader download failed SHA-256 or size verification.")
    return data


def catalog():
    release = json.loads(fetch(LATEST, 4 << 20))
    tag = release["tag_name"]
    stable = re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+-OTAFIX([0-9.]+)", tag)
    if (not stable or release["draft"] is not False or release["prerelease"] is not False
            or release["html_url"] != f"{RELEASES}/tag/{tag}"):
        raise ValueError("Expected the latest standard OTAFIX release.")
    available = version(stable[1])
    manifest = json.loads(asset(release, "bootloader-manifest.json"))
    if (manifest["schemaVersion"] != 1 or manifest["repository"] != REPO or manifest["tag"] != tag
            or manifest["version"] != stable[1] or manifest["releaseUrl"] != release["html_url"]
            or manifest["prerelease"] is not False):
        raise ValueError("OTAFIX manifest does not match the stable release.")
    return release, manifest, available


def target(manifest, loader):
    board = loader.board
    sense = board == "xiao_nrf52840_ble_sense"
    if sense:
        board = "xiao_nrf52840_ble"
    matches = [row for row in manifest["profiles"] if row["id"] == board]
    if len(matches) != 1 or any(row["id"] == board for row in manifest.get("unavailableProfiles", [])):
        raise ValueError("The release has no unique supported bootloader for this board.")
    profile = matches[0]
    if sense and not {"Xiao_nrf52", "Xiao_nrf52_Sense"}.issubset(profile["meshcoreHardware"]):
        raise ValueError("This release does not explicitly support the shared XIAO Sense update.")
    stack, _ = STACKS[loader.fwid]
    if profile["files"]["zip"]["name"] != f"{board}_bootloader-{manifest['tag']}_s140_{stack}.zip":
        raise ValueError("The installed SoftDevice does not match this bootloader.")
    release = version(manifest["version"])
    original = board in {"heltec_t096", "wiscore_rak3401_auto"}
    if release >= (2, 4, 25) or (original and release >= (2, 4, 23)):
        if ((original and stack != "6.1.1") or profile["files"].get("bootloaderZip", {}).get("name")
                != f"{board}_bootloader-{manifest['tag']}-bl.zip"):
            raise ValueError("Missing exact bootloader-only upgrade for the installed S140.")
    elif "bootloaderZip" in profile["files"]:
        raise ValueError("Unexpected bootloader-only ZIP for this release profile.")
    return profile


def verify_uf2(data, profile, available, fwid):
    # The OTAFIX update family contains the MBR, 40 KiB bootloader and UICR.
    # Never send application-family blocks or write into the SoftDevice.
    addresses = [*range(0, 0xB00, 256), *range(0xF4000, 0xFE000, 256), 0x10001000]
    if len(data) != len(addresses) * 512:
        raise ValueError("Unexpected OTAFIX bootloader UF2 length.")
    image = bytearray()
    for index, address in enumerate(addresses):
        offset = index * 512
        header = struct.unpack_from("<8I", data, offset)
        if (header != (0x0A324655, 0x9E5D5157, 0x2000, address, 256, index, len(addresses), 0xD663823C)
                or struct.unpack_from("<I", data, offset + 508)[0] != 0x0AB16F30):
            raise ValueError("Unexpected UF2 block, address or family.")
        if 0xF4000 <= address < 0xFE000:
            image.extend(data[offset + 32:offset + 288])

    # Compare the embedded board and stack, even after digest verification.
    (usb, device), = [(key[0], name) for key, (board, name) in PROFILES.items() if board == profile["id"]]
    if profile["deviceName"] != device:
        raise ValueError("The release uses an unexpected device identity for this board.")
    name = device.encode("ascii")
    _, app_base = STACKS[fwid]
    packed = int.from_bytes(bytes((*available, 255)), "big")
    expected = struct.pack("<8sHHIII16sI8sHHIHHIHHI", b"BLMFCRC1", 1, 44, 0xF4000, 0xA000,
                           usb, name, 0, b"BLM2SOFT", 2, 32, packed, 140, fwid, app_base, 1, 0, 0)
    crc, = struct.unpack_from("<I", image, 0x9FDC)
    struct.pack_into("<I", image, 0x9FDC, 0)
    if image[-76:] != expected or zlib.crc32(image) != crc:
        raise ValueError("Embedded board, version, SoftDevice or CRC does not match the release.")
    struct.pack_into("<I", image, 0x9FDC, crc)
    return bytes(image)


def download(release, manifest, available, loader):
    profile = target(manifest, loader)
    name = f"update-{profile['id']}_bootloader-{release['tag_name']}_mbr.uf2"
    data = asset(release, name, profile["files"]["uf2"])
    image = verify_uf2(data, profile, available, loader.fwid)
    print(f"Verified {name} for {profile['label']}.")
    return profile, data, image


def choose_drive(check_only):
    while True:
        found = drives()
        if not found:
            if check_only:
                raise ValueError("No mounted nRF52 UF2 drive found.")
            print("No mounted nRF52 UF2 drive found. Connect the radio by USB and enter UF2 mode")
            print("(usually a double reset). Mount its FAT drive if needed. Look for INFO_UF2.TXT.")
            if input("Press Enter to rescan or 0 to cancel: ").strip():
                return None
            continue
        if len(found) == 1:
            return found[0]
        print("Select the bootloader drive for the physical radio:")
        for index, drive in enumerate(found, 1):
            try:
                label = identify(drive).board
            except (OSError, ValueError):
                label = "unrecognized"
            print(f"  {index}) {drive.root}  {label}")
        choice = input("Drive number [Enter cancels]: ").strip()
        if not choice or choice == "0":
            return None
        if choice.isdecimal() and 1 <= int(choice) <= len(found):
            return found[int(choice) - 1]
        print("Invalid drive number.")


def write_update(drive, loader, data):
    # Never follow a drive letter or mount point reused during the download.
    if [d for d in drives() if d.root == drive.root] != [drive] or identify(drive) != loader:
        raise ValueError("The selected USB drive or its bootloader identity changed. No file was sent.")
    try:
        with (drive.root / "UPDATE.UF2").open("xb") as output:
            if output.write(data) != len(data):
                raise OSError("Incomplete UF2 transfer")
            output.flush()
            os.fsync(output.fileno())
    except OSError as exc:
        raise OSError(f"UF2 copy could not be confirmed ({exc}). Keep power connected and check the installed version.") from exc


def run(check_only=False, *, selected=None, after_write=None):
    print("Update nRF52 bootloader (OTAFIX, USB UF2)", flush=True)
    drive = selected or choose_drive(check_only)
    if not drive:
        print("Cancelled. No file was sent.")
        return
    loader = identify(drive)
    print(f"Drive {drive.root}  |  {loader.board}  |  S140 {STACKS[loader.fwid][0]}")
    print("Installed OTAFIX " + ".".join(map(str, loader.version)))
    release, manifest, available = catalog()
    print("Latest stable OTAFIX " + manifest["version"])
    if loader.version >= available:
        print("Already current or newer. No file was sent.")
        return
    _, data, _ = download(release, manifest, available, loader)
    if check_only:
        print("Check only. No file was sent.")
        return
    print("Check the physical board and back up settings first. Keep USB power connected.")
    print("This updates the bootloader only. It does not install an app or replace the SoftDevice.")
    if loader.board == "xiao_nrf52840_ble_sense":
        print("Older XIAO Sense loaders may reject the shared UF2. Check the version after restart.")
    if input(f"Type UPDATE to copy to {drive.root} [Enter cancels]: ").strip() != "UPDATE":
        print("Cancelled. No file was sent.")
        return
    write_update(drive, loader, data)
    if after_write:
        return after_write(drive, loader, available)
    print("UF2 copied. Wait for the radio to restart. Installation has not been verified.")
    print(f"Confirm OTAFIX {manifest['version']} using 'get bootloader.ver' or reopen INFO_UF2.TXT.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="identify and verify without writing")
    args = parser.parse_args()
    try:
        run(args.check)
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(f"Bootloader update stopped: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
