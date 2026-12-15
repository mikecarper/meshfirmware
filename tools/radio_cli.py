"""Mesh firmware radio maintenance. No device operations on startup."""
import argparse
import asyncio
import hashlib
from importlib import metadata
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

import meshcore_backup as backup
import meshcore_restore as restore
import otafix_boot_app as boot
import radio_usb as usb
from radio_dfu import require

SERIAL = {"pyserial": "3.5"}
MESH = {name: version for name, _, _, version in backup.DEPENDENCIES}
ACTIONS = ("update", "archives", "backup", "restore", "verify-archive", "recover", "verify-app")


def choose(title, labels, default=None):
    print("\n" + title)
    for n, label in enumerate(labels, 1):
        print(f"  {n}) {label}")
    print("  0) Cancel")
    while True:
        value = input("Choice [1]: " if default == 0 else "Choice [Enter cancels]: ").strip()
        if not value:
            return default
        if value == "0":
            return None
        if value.isdecimal() and 1 <= int(value) <= len(labels):
            return int(value) - 1
        print("Choose a listed number.")


def recovery_action(report, bluetooth):
    actions = report.slots
    if bluetooth and report.options & 1:
        actions.append("cancel")
    if not actions:
        return None
    labels = {"current": "Start current firmware", "A": "Start saved slot A", "B": "Start saved slot B",
              "cancel": "Cancel pending transfer before erase"}
    index = choose("Recovery (keep power connected)", [labels[a] for a in actions])
    if index is None:
        return None
    action = actions[index]
    word = "CANCEL" if action == "cancel" else "START"
    if input(f"{labels[action]}? Type {word} to confirm: ").strip() == word:
        return action
    return None


def archives(action, path):
    if action != "backup":
        if not path:
            path = input("MeshCore backup JSON file [Enter cancels]: ").strip().strip('"')
        if not path:
            return
        path = Path(path).expanduser().resolve()
        digest = hashlib.sha256(path.read_bytes()).digest()
        checked = backup.verify_archive_file(path)
        print(f"Verified {checked['role']} archive ({checked['completeness']}).")
        if not checked["safe_for_wipe"]:
            print("Do not wipe based on this archive alone. Some settings and messages are excluded.")
        if action == "verify-archive":
            return
        _, _, serial = restore.load_backup(path)
    candidates = [port for port in usb.ports() if not port.dfu]
    require(candidates, "Connect the running MeshCore radio over USB. A USB serial number is required.")
    index = choose("Select a MeshCore application port", [p.label for p in candidates])
    if index is None:
        return
    target = candidates[index]
    usb.recheck(target)
    if action == "backup":
        directory = Path.home() / ".meshfirmware" / "backups"
        print(f"Backup may contain private keys and channel secrets. Keep {directory} private.")
        if input("Back up this radio? [y/N] ").strip().lower() not in ("y", "yes"):
            return
        usb.recheck(target)
        request = backup.BackupRequest(port=target.device, output_dir=directory, usb_serial=target.serial,
                                       usb_location=target.location or None)
        result = asyncio.run(backup.create_backup(request))
        backup.verify_archive_file(result.path)
        print(f"Backup saved and verified: {result.path}")
        if result.completeness == "partial":
            print("Partial backup. Some configuration could not be read.")
        if not result.safe_for_wipe:
            print("Do not wipe based on this archive alone. Some settings and messages are excluded.")
        return
    require(not serial or boot.same_serial(target.serial, serial), "This backup belongs to a different USB radio.")
    options = ["--input", str(path), "--target-serial", target.serial]
    require(restore.main(["probe", *options]) == 0, "Restore preflight failed.")
    print("This overwrites writable Companion settings, contacts and channels on the matching radio.")
    if input("Type RESTORE to proceed [Enter cancels]: ").strip() != "RESTORE":
        return
    usb.recheck(target)
    data = path.read_bytes()
    require(hashlib.sha256(data).digest() == digest, "Archive changed during confirmation.")
    # Restore the exact bytes reviewed even if the original file is replaced.
    with tempfile.TemporaryDirectory() as folder:
        snapshot = Path(folder, "backup.json")
        snapshot.write_bytes(data)
        options[1] = str(snapshot)
        require(restore.main(["restore", *options, "--confirmed"]) == 0, "Restore did not finish.")
    print("Restore complete.")


def installed(packages):
    try:
        return all(metadata.version(name) == pin for name, pin in packages.items())
    except metadata.PackageNotFoundError:
        return False


def dependencies(action, transport, check):
    if action == "verify-archive":
        return {"PyNaCl": MESH["PyNaCl"]}
    if action in ("backup", "restore"):
        return {**SERIAL, **MESH}
    if transport == "bluetooth":
        return {"bleak": "0.22.3", "meshcore": MESH["meshcore"]}
    if transport == "serial" and not check:
        return {**SERIAL, "adafruit-nrfutil": "0.5.3.post16"}
    return SERIAL


def execute(args):
    action, transport, check = args.action, args.transport, args.check
    if action == "verify-app":
        return usb.verify(args.serial, seconds=12)
    if action in ("backup", "restore", "verify-archive"):
        return archives(action, args.input)
    if transport == "bluetooth":
        import radio_ble
        return asyncio.run(radio_ble.run(action, check, choose, recovery_action))
    return usb.run(action, transport, check, choose, recovery_action, installed(SERIAL))


def dispatch(args):
    if args.action == "archives":
        index = choose("MeshCore USB", ["Back up settings", "Restore a Companion backup", "Verify a backup file"])
        if index is None:
            return 0
        args.action = ("backup", "restore", "verify-archive")[index]
    if args.action == "update" and not args.transport:
        if args.check:
            args.transport = "usb"
        else:
            index = choose("Update nRF52 bootloader", ["USB UF2 (recommended)", "Serial DFU (reinstall firmware)",
                                                       "Bluetooth Secure DFU"], default=0)
            if index is None:
                return 0
            args.transport = ("usb", "serial", "bluetooth")[index]
    if args.action == "recover":
        args.transport = args.transport or "usb"
        require(args.transport != "serial", "Use USB or Bluetooth diagnostics.")
    required = dependencies(args.action, args.transport, args.check)
    if not installed(required):
        # Keep mounted UF2 usable with the standard library alone. Never install
        # packages in a system interpreter or during an automatic startup check.
        optional = args.action == "update" and args.transport == "usb"
        env = Path.home() / ".meshfirmware" / f"radio-{sys.version_info.major}.{sys.version_info.minor}"
        python = env / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        params = [args.action]
        for name in ("transport", "input", "serial"):
            if getattr(args, name):
                params += ["--" + name, getattr(args, name)]
        if args.check:
            params.append("--check")
        if not args.worker and python.is_file():
            return subprocess.call([str(python), "-I", "-u", "-c", WORKER, str(Path(__file__).parent), *params])
        if optional and (args.check or usb.uf2.drives()):
            return execute(args) or 0
        require(args.action != "verify-app", "Application startup unconfirmed. USB serial support unavailable.")
        packages = [f"{name}=={version}" for name, version in required.items()]
        print("Additional radio tools:", ", ".join(packages))
        if input("Install in a private MeshFirmware Python environment? [y/N] ").strip().lower() not in ("y", "yes"):
            if optional:
                return execute(args) or 0
            return 1
        if not args.worker or not python.is_file():
            subprocess.run([sys.executable, "-I", "-m", "venv", str(env)], check=True)
        subprocess.run([str(python), "-I", "-m", "pip", "install", *packages], check=True)
        return subprocess.call([str(python), "-I", "-u", "-c", WORKER, str(Path(__file__).parent), *params, "--ready"])
    return execute(args) or 0


WORKER = ("import sys;sys.path.insert(0,sys.argv.pop(1));import radio_cli;"
          "sys.exit(radio_cli.main(['--worker', *sys.argv[1:]]))")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=ACTIONS)
    parser.add_argument("--transport", choices=("usb", "serial", "bluetooth"))
    parser.add_argument("--input", help="MeshCore JSON archive")
    parser.add_argument("--serial", help=argparse.SUPPRESS)
    parser.add_argument("--check", action="store_true", help="Check a bootloader update without resetting or writing")
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--ready", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.check and args.action != "update":
        parser.error("--check applies only to update")
    if args.action == "verify-app" and not args.serial:
        parser.error("USB serial required")
    try:
        if args.ready:
            require(installed(dependencies(args.action, args.transport, args.check)), "Radio dependencies unavailable.")
        return dispatch(args)
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled. Check the radio if transfer had started.", file=sys.stderr)
    except (ValueError, backup.BackupError, restore.RestoreError, boot.BootAppError) as exc:
        print(f"Stopped: {exc}", file=sys.stderr)
    except (OSError, subprocess.SubprocessError, zipfile.BadZipFile, ImportError) as exc:
        print(f"Radio operation stopped: {exc}", file=sys.stderr)
    except Exception as exc:
        print(f"Radio operation unconfirmed ({type(exc).__name__}). Check the connection and permissions.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
