"""Conservative INFO_UF2.TXT hint for standalone scripts without Node.js."""
import datetime
import json
from pathlib import Path
import re
import sys

# Generated from the web catalog by sync_radio_cli.py --tables.
RECORDS = {
    ('HT-n5262', 'HT-n5262'): ('Heltec T114', ('239a:0071',), 'legacy-heltec'),
    ('Heltec MeshTower V2', 'HT-n5262'): ('Heltec MeshTower V2', ('239a:0071',), None),
    ('HT-n5262G', 'HT-n5262G'): ('Heltec Mesh Node T096', ('239a:0071',), None),
    ('Heltec Mesh Node T1', 'Heltec-Mesh-Node-T1'): ('Heltec Mesh Node T1', ('239a:0071',), None),
    ('Heltec Mesh Pocket', 'Heltec-Mesh-Pocket'): ('Heltec MeshPocket', ('239a:0071',), None),
    ('Seeed T1000-E for Meshtastic', 'nRF52840-T1000-E-v1'): ('Seeed Studio SenseCAP T1000-E', ('2886:0057',), None),
    ('Seeed MeshTracker-X1', 'nRF52840-MeshTracker-X1-v1'): ('Seeed SenseCAP MeshTracker X1', ('2886:0057',), None),
    ('Seeed MeshTracker-X1 for Meshtastic', 'nRF52840-MeshTracker-X1'): ('Seeed SenseCAP MeshTracker X1', ('2886:0057',), None),
    ('Keepteen LT1', 'Keepteen-LT1'): ('Keepteen LT1', ('239a:00b3',), None),
    ('LilyGo T-Echo', 'nRF52840-TEcho-v1'): ('LilyGo T-Echo', ('239a:0029',), None),
    ('LilyGo T-Echo Lite', 'T-Echo-Lite-nRF52840'): ('LilyGo T-Echo Lite', ('239a:00da',), None),
    ('B and Q Nano G2 Ultra', 'nRF52840-BQ-rev1'): ('UnitEng Nano G2 Ultra', ('4251:8695',), None),
    ('T-Echo Card', 'LilyGo-T-Echo-Card'): ('LilyGo T-Echo Card', ('239a:00da',), None),
    ('T-Impulse Plus', 'LilyGo-T-Impulse-Plus'): ('LilyGo T-Impulse Plus nRF52840', ('239a:00da',), None),
    ('Meshtiny Board', 'Meshtiny-MT001-Board'): ('Meshtiny', ('239a:0029', '239a:002a'), None),
    ('GAT562 Mesh Watch13', 'GAT562-Watch13'): ('GAT-IoT GAT562 Mesh Watch13', ('239a:0029', '239a:002a'), None),
    ('ELECROW ThinkNodeM1', 'nRF52840-ThinkNodeM1-v1'): ('Elecrow ThinkNode M1', ('239a:00da',), None),
    ('ELECROW ThinkNode-M3', 'nRF52840-ThinkNode-M3-v1'): ('Elecrow ThinkNode M3', ('239a:00da',), None),
    ('ELECROW ThinkNodeM6', 'nRF52840-ThinkNodeM6-v1'): ('Elecrow ThinkNode M6', ('239a:00da',), None),
    ('MinewSemi MX25LE01', 'MinewSemi-MX25LE01'): ('Minewsemi ME25LS01', ('239a:0029', '239a:002a'), None),
    ('WisMesh Tag', 'WisMesh-Tag'): ('RAK WisMesh Tag', ('239a:0029', '239a:002a'), None),
    ('WisBlock RAK3401', 'WisBlock-RAK3401'): ('RAK WisMesh 1W Booster (3401 + 13302)', ('239a:0029', '239a:002a'), None),
    ('RAK3401', '3401A'): ('RAK WisMesh 1W Booster (3401 + 13302)', ('239a:0029', '239a:002a'), None),
    ('WisBlock RAK3401 + RAK13302 + W25Q16', 'WisBlock-RAK3401-RAK13302-W25Q16'): ('RAK WisMesh 1W Booster (3401 + 13302)', ('239a:0029', '239a:002a'), None),
    ('WisBlock RAK4631 Board', 'WisBlock-RAK4631-Board'): ('RAK WisBlock / WisMesh (RAK 4631)', ('239a:0029', '239a:002a'), None),
    ('RAK4631', '4631A'): ('RAK WisBlock / WisMesh (RAK 4631)', ('239a:0029', '239a:002a'), None),
    ('WisBlock RAK4631 + W25Q16', 'WisBlock-RAK4631-W25Q16'): ('RAK WisBlock / WisMesh (RAK 4631)', ('239a:0029', '239a:002a'), None),
    ('WisBlock RAK4631 + RAK15001 C', 'WisBlock-RAK4631-RAK15001-Slot-C'): ('RAK WisBlock / WisMesh (RAK 4631)', ('239a:0029', '239a:002a'), None),
    ('Seeed Solar Node P1', 'nRF52840-SeeedSenseCAPSolarP1-v1'): ('Seeed Studio SenseCAP Solar', ('2886:0044',), None),
}
ALIASES = {'Seeed Studio Wio Tracker L1 EINK': 'Seeed Studio Wio Tracker L1 E-Ink', 'Seeed Studio SenseCAP MeshTracker X1': 'Seeed SenseCAP MeshTracker X1', 'Seeed Studio SenseCAP Solar Node P1': 'Seeed Studio SenseCAP Solar', 'Heltec Heltec Wireless Paper': 'Heltec Wireless Paper'}
# End catalog.


def hint(info_path, catalog, vid="", pid=""):
    with Path(info_path).open("rb") as stream:
        raw = stream.read(4097)
    if len(raw) > 4096 or not raw.endswith(b"\n") or re.search(rb"[^\x20-\x7e\r\n]|\r(?!\n)", raw):
        return
    header, *lines = raw.decode("ascii").splitlines()
    version = re.fullmatch(r"UF2 Bootloader (v?(?:0|[1-9]\d{0,3})(?:\.(?:0|[1-9]\d{0,3})){2}"
                           r"(?:-[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*)?(?:\+[A-Za-z0-9._-]+)?|BL_0x[\da-fA-F]{8})"
                           r"(?: lib/(?:nrfx|tinyusb|uf2) \([a-zA-Z0-9._+/-]{1,96}\)){0,3}", header)
    if not version or len(version[1]) > 128 or header.count(" lib/") != len(set(re.findall(r" lib/(\w+)", header))):
        return
    fields = {}
    for line in lines:
        key, sep, value = line.partition(": ")
        if not sep or key in fields or key not in ("Model", "Board-ID", "SoftDevice", "Date"):
            return
        if key == "Date":
            date = re.fullmatch(r"([A-Z][a-z]{2}) {1,2}([1-9]|[12][0-9]|3[01]) ([12][0-9]{3})", value)
            if not date:
                return
            month = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split().index(date[1]) + 1
            datetime.date(int(date[3]), month, int(date[2]))
        if key == "SoftDevice" and not re.fullmatch(r"not found|S1\d\d (?:0x[\da-fA-F]{1,4}|\d{1,5}|\d{1,3}(?:\.\d{1,3}){2})", value):
            return
        fields[key] = value
    record = RECORDS.get((fields.get("Model"), fields.get("Board-ID")))
    if not record:
        return
    name, ids, restriction = record
    if (vid or pid) and f"{vid}:{pid}".lower() not in ids:
        return
    if restriction and not (restriction == "legacy-heltec" and re.fullmatch(r"v?0\.11\.0-OTAFIX2\.4\.1[23]", version[1])):
        return
    entries = json.loads(Path(catalog).read_text(encoding="utf-8-sig"))["device"]
    matches = [item for item in entries if ALIASES.get(item["name"], item["name"]) == name]
    if len(matches) == 1 and matches[0]["type"] == "nrf52":
        return matches[0]["name"]


if __name__ == "__main__":
    try:
        result = hint(*sys.argv[1:])
    except (OSError, TypeError, KeyError, ValueError):
        result = None
    if result:
        print(result)
    else:
        sys.exit(1)
