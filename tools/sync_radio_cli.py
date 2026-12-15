"""Refresh board hints before committing helpers, then pin that commit in both frontends."""
import argparse
import ast
import hashlib
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
SOURCES = ("radio_cli", "radio_usb", "radio_ble", "radio_dfu", "radio_hint", "otafix_uf2",
           "otafix_boot_app", "meshcore_backup", "meshcore_restore", "meshcore_usb_reset", "meshcore_serial_touch")

TEMPLATE = """import concurrent.futures, hashlib, pathlib, runpy, sys, tempfile, urllib.request
base = 'https://raw.githubusercontent.com/mikecarper/meshfirmware/REVISION/tools/'
pins = {
PINS
}
local = pathlib.Path(sys.argv.pop(1)) / 'tools'
hint = sys.argv[1:2] == ['hint']
if hint:
    sys.argv.pop(1)
def fetch(name):
    path = local / name
    if path.is_file():
        data = path.read_bytes()
    else:
        with urllib.request.urlopen(base + name, timeout=30) as response:
            data = response.read(524289)
    data = data.replace(b'\\r\\n', b'\\n')
    if hashlib.sha256(data).hexdigest() != pins[name]:
        sys.exit('Radio helper checksum mismatch: ' + name)
    return name, data
try:
    with tempfile.TemporaryDirectory(prefix='mesh-radio-') as folder:
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            modules = ['radio_hint.py'] if hint else [n for n in pins if n != 'radio_hint.py']
            for name, data in pool.map(fetch, modules):
                (pathlib.Path(folder) / name).write_bytes(data)
        sys.path.insert(0, folder)
        script = 'radio_hint.py' if hint else 'radio_cli.py'
        runpy.run_path(str(pathlib.Path(folder) / script), run_name='__main__')
except OSError as error:
    sys.exit('Could not load the radio tools: ' + str(error))
"""


def tables():
    web = ROOT / "web/src"
    records = (web / "bootloader-info.js").read_text(encoding="utf-8").split("const records = [", 1)[1].split("];", 1)[0]
    aliases = (web / "hardware-aliases.js").read_text(encoding="utf-8").split("const aliases=new Map(", 1)[1].split(");", 1)[0]
    rows = []
    for line in records.splitlines():
        if not line.strip().startswith("["):
            continue
        model, board, names, ids, *restriction = ast.literal_eval(line.strip().rstrip(","))
        if restriction == ["shared"]:
            continue
        if len(names) != 1 or restriction not in ([], ["legacy-heltec"]):
            raise ValueError("Review new web bootloader restrictions")
        rows.append(f"    {(model, board)!r}: {(names[0], tuple(ids), next(iter(restriction), None))!r},")
    return "RECORDS = {\n" + "\n".join(rows) + "\n}\nALIASES = " + repr(dict(ast.literal_eval(aliases))) + "\n"


def launcher(revision):
    pins = []
    for module in SOURCES:
        name = module + ".py"
        data = subprocess.check_output(["git", "show", f"{revision}:tools/{name}"], cwd=ROOT)
        if data != (TOOLS / name).read_bytes().replace(b"\r\n", b"\n"):
            raise ValueError(f"Commit {name} before refreshing the launcher.")
        pins.append(f"    '{name}': '{hashlib.sha256(data).hexdigest()}',")
    return TEMPLATE.replace("REVISION", revision).replace("PINS", "\n".join(pins))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tables", action="store_true")
    parser.add_argument("--revision", default="HEAD")
    args = parser.parse_args()
    if args.tables:
        path = TOOLS / "radio_hint.py"
        data = re.sub(r"(?ms)^RECORDS = .*?(?=^# End catalog)", lambda _: tables(), path.read_text(encoding="utf-8"))
        path.write_bytes(data.encode())
        return
    revision = subprocess.check_output(["git", "rev-parse", "--verify", args.revision + "^{commit}"], cwd=ROOT, text=True).strip()
    script = launcher(revision)
    for file, start, end in (("mcfirmware.sh", "<<'PY_OTAFIX_UF2'\n", "PY_OTAFIX_UF2\n"),
                             ("firmware.cmd", "$launcher = @'\n", "'@\n")):
        path = ROOT / file
        original = path.read_bytes()
        text = original.decode().replace("\r\n", "\n")
        if text.count(start) != 1:
            raise ValueError("Expected one launcher in " + file)
        prefix, rest = text.split(start)
        _, suffix = rest.split(end, 1)
        text = prefix + start + script + end + suffix
        if b"\r\n" in original:
            text = text.replace("\n", "\r\n")
        path.write_bytes(text.encode())


if __name__ == "__main__":
    main()
