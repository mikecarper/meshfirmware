# Browser USB flasher

https://mikecarper.github.io/meshfirmware/

A static GitHub Pages app: it talks directly to the port you select. It does
not launch `firmware.cmd`, contact a localhost service, install Python, or
upload your local firmware, identity, settings or backups. Current public release
firmware is downloaded automatically from a hash-verified mirror on this site;
unmirrored public downloads contact their named hosts. GitHub receives ordinary site requests.

This is a **hardware preview**. Automated protocol, safety, simulated serial,
WebAssembly and simulated IndexedDB persistence tests pass. On 2026-10-29,
one Heltec V4.3 OLED bench radio completed an end-to-end application update
through the published site in desktop Chrome: Meshtastic 2.7.15 detection,
TinyUSB handoff despite a final control-transfer disconnect, explicit same-radio
ROM reselection, MAC/security/partition checks, two-slot writes with matching
target MD5 readback, browser reset, and fresh application-port selection.
Startup verification confirmed Companion v1.18.0.1, protocol 14, the
`Heltec V4.3 OLED` model and `storage.layout` after installing the selected
Keymind Cascade Full Companion OLED application. No partition expansion was
needed. An existing private 16 MiB raw backup was retained, and the browser's
skip-backup option was explicitly selected; this run did not qualify browser
configuration backup or restore.

That result qualifies this one Chrome/V4 application-update path, not all
hardware or operations. Browser end-to-end flashing on other boards, nRF52
flashing, erase/new installs, partition migration and browser crash/reload
recovery persistence remain unverified. Start with a recoverable bench radio,
not a remote USB-only node.

## ESP32 boot-loop recovery

Open **Advanced options & troubleshooting → ESP32 boot-loop recovery** for
button instructions and desktop script downloads. If the USB port keeps
disappearing and no write or migration is active, hold **BOOT** (or **PRG**),
tap **RESET**, then release **BOOT**. The port number may change.

Close the web flasher before starting the [desktop recovery wizard](../ESP32-RECOVERY.md#run-the-recovery-wizard).
Choose **Keep settings** and your exact board, then **Already entered BOOT
mode with buttons** if you used the steps above. **Interrupted ESP32 write**
is for resuming a specific failed browser write.

## Verify a Pages build

Each Pages deploy publishes a SHA-256 list of the HTML, scripts, catalog and
mirrored files. GitHub signs the list and records the source commit. Use a
GitHub CLI version with `gh attestation verify` to check the signature, then
compare the downloaded files with the attested hashes. For example, to check
the served HTML from a new directory:

```sh
curl -fsSLO https://mikecarper.github.io/meshfirmware/build-sha256.txt
gh attestation verify build-sha256.txt --repo mikecarper/meshfirmware \
  --signer-workflow mikecarper/meshfirmware/.github/workflows/web-flasher.yml \
  --source-ref refs/heads/main
curl -fsSo index.html https://mikecarper.github.io/meshfirmware/
sha256sum --check --ignore-missing build-sha256.txt
```

Save any additional files to check under their listed paths before running
`sha256sum`. A Pages update between downloads can produce a hash mismatch.

## Use

### Radio support report

Select a USB port or connect a Bluetooth radio. Open **Advanced options &
troubleshooting > Check radio & copy support report**, then choose **Check
radio**. The report gives the connection, board and versions when available,
and the last failed USB step recorded in the tab. Copy it for troubleshooting.
The report excludes device names, keys, radio settings and console output.
If a USB port is selected, the report describes that port.

### Recover an nRF52 radio in DFU mode

Before retrying, [check installed firmware](https://mikecarper.github.io/meshfirmware/#check-uf2).
Choose **Check CURRENT.UF2** and select the file from the radio's USB drive.
The check also works on a local copy without a serial connection. It compares
the actual image with known erase utilities, tested RAK3401 builds and any
loaded application. It also checks firmware with an embedded EndF checksum.
File size alone cannot identify an image. Share **Copy support report**
and keep the file private. The check does not upload it or write to the radio.
If USB disconnects after a DFU check, **Copy support report** keeps the last
reading in this tab as a disconnected snapshot. Copy it before selecting
another radio.

[OTAFIX 2.4.22](https://github.com/mikecarper/Adafruit_nRF52_Bootloader_OTAFIX/releases/tag/v0.11.0-OTAFIX2.4.22)
reports image size and CRC32 over USB DFU and Secure Bluetooth when the
bootloader is idle and knows the image length. The report also includes
reset flags, consecutive startup faults and DFU entry
conditions. If the application matches but returns to DFU, save the report
before resetting or erasing. A match cannot verify application startup.

Open **Advanced options & troubleshooting**. Use **Bluetooth DFU recovery &
diagnostics > Check Bluetooth radio** and select the radio's DFU name.
For USB, choose its DFU port. Opening Advanced options checks the port
automatically. Expand **Start firmware from USB DFU** to see the result.

- **Cancel update & restart** appears only when a Secure Bluetooth update
  stopped before erase and the current app can still start. To resume
  instead, reconnect with the same package.
- **Start current firmware** exits idle DFU. After a factory erase the
  current image may be the eraser itself. Use **Update** with a matching
  application-only ZIP instead.
- **Saved firmware & details** offers verified slot choices when available.
  Selecting a saved slot asks the loader to check and install that copy.

With OTAFIX 2.4.16 or later, the flasher matches the installed profile,
storage type and SoftDevice to the catalog. Check the physical board if
several radios share a profile. **Details** shows the last update result
and any rollback reason retained across restart. Power loss can clear
that history. Older loaders may offer fewer controls.

For USB application updates, the flasher advances on each packet acknowledgement
when the radio reports a standard OTAFIX 2.4.16 or later profile. Older loaders and
temporary recovery loaders retain the preparation and page waits. Leave
power connected through activation.

If the radio restarts before Bluetooth delivers the final reply, select
**Reconnect & verify**, **Reconnect & check settings** or **Reconnect & verify
bootloader**. This check survives a reload in the same tab. Resume with the
same firmware only if the radio is still in DFU. Keep the downloaded settings
backup for comparison after a reload.

If the browser clears a prepared ZIP before transfer, the flasher can fetch
the original catalog build again. It checks the board profile and file digest
before upload. For a missing local ZIP, discard the prepared update and
select the original file again.

If the radio reports **insufficient space**, choose a smaller application
for the same board and role. A build labeled `with-bootloader` includes
the updater in the application size. The limit applies to the unpacked
image. Erasing again can leave the same limit in place. See the
[RAK3401 test results](../docs/test-results/rak3401-dfu-2026-12-15.md).

When a transfer stops after erase, retry with firmware that fits. If the
radio reports repeated startup failures, choose a known working build or an
available saved slot. The flasher checks the reported profile and available
startup options again before asking the radio to start a saved copy.

### MeshCore and another application

Use OTAFIX 2.4.26 with a **paired-capable Full Companion**. The loader
alone does not set up a pair. An ordinary snapshot shares settings. The
explicit import below gives the two apps separate internal settings.

1. Back up identity, contacts, channels, settings and any images you need.
   Keep the original installers offline and use stable power.
2. Connect to MeshCore. In **Dual boot**, check storage and use
   **Reserve two slots** if offered. **Update slot list** can move an
   older compatible list to the current layout. Stop if either check fails.
3. Choose **Save running firmware to B**. Check that B is active. Select
   an application-only UF2 for this exact board and **Save app to A**.
   Wait for verification, then **Restart into A**. The first start of A
   has fresh settings. Further switches restore each app's settings.
4. To return to MeshCore, enter USB DFU and choose B in the flasher.
   On boards with a connected DFU button, release it after entering DFU
   and tap four times within two seconds while idle. Keep power connected
   and the same external storage installed throughout the switch.

For X1 and T1000-E, the optional Meshtastic check verifies the original
application UF2 from [2.8.4.f14ced3 Alpha](https://github.com/meshtastic/firmware/releases/tag/v2.8.4.f14ced3).
Clearing it allows another trusted, compatible UF2. Only use the application
for the installed SoftDevice, with the same start address as MeshCore and an
end at or below 0xD3000 (exclusive). It must leave the external slots and
MeshCore's files intact. The loader exchanges seven settings pages, with
0xEA000-0xECFFF reserved for the other app's cache. Applications have full
access to both storage devices. Never import a factory reset or combined
image. **Remove A and its settings** removes the pair and deletes A's
private settings and cache.

See the [board list, storage map, DFU button sequences and recovery steps](https://github.com/mikecarper/Adafruit_nRF52_Bootloader_OTAFIX/blob/v0.11.0-OTAFIX2.4.26/docs/tracker-firmware-switching.md).

#### Stock MeshCore-Solo

The 16 nRF52 UF2s in [Solo v2.5.2](https://github.com/MarekZegare4/MeshCore-Solo/releases/tag/v2.5.2)
and the 17 in [v2.6.0-rc1](https://github.com/MarekZegare4/MeshCore-Solo/releases/tag/v2.6.0-rc1)
fit below the journal. They cannot safely share this layout. Solo
[allocates internal storage](https://github.com/MarekZegare4/MeshCore-Solo/blob/v2.6.0-rc1/platformio.ini#L116-L123)
or [uses ExtraFS](https://github.com/MarekZegare4/MeshCore-Solo/blob/v2.6.0-rc1/examples/companion_radio/main.cpp#L66-L78)
from 0xD4000 through 0xECFFF. That includes the saved settings and scratch
page. Its [external flash driver](https://github.com/MarekZegare4/MeshCore-Solo/blob/v2.6.0-rc1/lib_nrf52/CustomLFS2/src/CustomLFS2_QSPIFlash.cpp#L376-L406)
may migrate or format the shared volume.

The separate-settings importer rejects these exact application hashes,
even after a file rename. This check applies only to the paired import.
Back up both projects and use a single-app installation for these builds.
A different hash alone does not establish compatibility.

### Bluetooth connection

In desktop Chrome or Edge, choose **Connect via Bluetooth**, select the radio,
and enter its PIN if prompted. Disconnect the phone app first if the radio is
already connected there. The flasher displays the running firmware and reported
hardware for MeshCore Companions and Meshtastic radios. **Use detected hardware**
copies an exact catalog match into the firmware picker.

For a MeshCore Companion, **Back up Bluetooth radio** downloads a verified
settings JSON from the running firmware. Use **Backup & restore > Import JSON**
to open the file again.

For a direct Bluetooth update, open this page in **Chrome or Edge on Windows or
macOS**, or **Bluefy on iPhone or iPad**. On iPhone or iPad, tap **Open in
Bluefy** to open the current page in the installed app, or **Get Bluefy** to
open its [App Store listing](https://apps.apple.com/app/bluefy-web-ble-browser/id1492822055).
On Android, use **Chrome**. Firefox lacks Web Bluetooth. Tap **Open in Chrome**
or copy the link into Chrome. Only public firmware selections carry over.
**Update Firmware** can connect to the running
Companion, suggest its matching build, download its settings backup, and
prepare the verified firmware file. The flasher tries `start ota secure` first.
On older nRF52 Companions that reject this command, it tries `start ota`
or Nordic Secure Buttonless DFU. For manual entry on updated radios,
use `start ota secure` to enable Secure DFU. Tap **Select
Bluetooth bootloader** to open the chooser.

With OTAFIX 2.4.21 or later, if the radio is already in Bluetooth DFU,
close any other connected app and
open **Switch Bluetooth DFU mode**. Choose **Request Secure DFU** for the
web flasher or a Nordic Secure ZIP. Choose **Request Legacy DFU** for a
Legacy ZIP in Nordic's app. Select the bootloader, wait for it to reappear,
then select it in the updater. These controls work before choosing a file.
They change one session, leave signing requirements intact and send no
firmware. Older OTAFIX builds without this command need the running radio
or a manual restart to select the mode.

Choose the exact **Hardware**, **Update**, and an nRF52 application build.
For a local build, choose **Custom firmware** as the provider, select the
exact hardware, then load its application ZIP. The file stays in the browser.
If the running Companion is connected by Bluetooth, use **Prepare Bluetooth
update** to back up its settings first. Put the radio in Bluetooth DFU mode,
choose **Update over Bluetooth**, select the bootloader name shown on the page,
and confirm the application. Keep the page in the foreground through the
bootloader's final acknowledgement.
**Reconnect & verify** checks the installed version and compares the identity,
contacts, channels, and core settings with the backup in this tab. If the page
reloaded, use **Backup & restore → Import JSON** and then **Check settings again**.
Open **Restore settings backup** to restore channels, contacts, and node/radio
settings together or by section. Restoring the original identity is a separate
choice when the backup includes the private key. On a T096 with the new
OTAFIX bootloader, run on battery, hold the user button during reset, and wait
for `T096_DFU` to appear.

The board must already have standard OTAFIX 2.4.13 or later with Nordic Secure
DFU (`FE59`). The page checks the application ZIP and sends its original
application bytes with an unsigned, board-specific Secure DFU header. This
works with standard builds that accept unsigned applications. A Legacy-only
bootloader can use the Nordic phone app with the original Legacy ZIP.

### Update the bootloader

Connect the running Companion over USB or Bluetooth. The flasher checks
`get bootloader.ver` on supported radios and shows **Update bootloader** below
**Update firmware** when it finds a newer stable release for the exact board.

If the radio runs OTAFIX 2.4.15 or earlier, use USB on a computer to update
the bootloader. Follow the prompts to reinstall the application and restore
its settings if needed.

Back up your settings before copying a standalone bootloader UF2. On a
single-bank nRF52840 already running [OTAFIX 2.4.22](https://github.com/mikecarper/Adafruit_nRF52_Bootloader_OTAFIX/releases/tag/v0.11.0-OTAFIX2.4.22),
the bootloader can use application flash when no separate 40 KiB slot fits.
Keep the matching firmware handy in case you need to reinstall it.

To update a standard OTAFIX 2.4.16 through 2.4.21 bootloader to 2.4.22
over Bluetooth, open the flasher in Bluefy, connect the radio and choose
**Update bootloader**. The flasher tries to save a settings backup, then
asks you to select the named DFU device. If the backup fails, you can cancel
or choose **Continue without backup**.

For Meshtastic or a radio already in Bluetooth DFU, use **Connect via
Bluetooth** in DFU mode and choose **Update bootloader over Bluetooth**.
DFU cannot read application settings. The flasher asks for confirmation
before sending the verified 40 KiB bootloader to the same radio.

The installed bootloader decides where to store the update. OTAFIX 2.4.18
and later can overwrite the application when separate staging space is
unavailable. Keep power connected through restart. If the radio stays in DFU,
reinstall the matching application and check its settings. OTAFIX 2.4.16
and 2.4.17 can reject the transfer without staging space. Use USB in that case.

To install a local build, connect the running Companion and leave its matching
application selected. Open **Advanced options & troubleshooting → Custom
OTAFIX bootloader** and choose the standard board ZIP. Keep it zipped. Check
the filename, version and SHA-256 against the file you trust. The flasher
checks the board and image but cannot verify who built a local file.

- **USB** downloads a Companion backup before DFU. The ZIP includes S140.
  Reinstall the selected application, then check your settings.
- **Bluetooth** requires an installed standard OTAFIX 2.4.16 or later and a
  strictly newer bootloader. The flasher tries to back up the Companion and sends
  only the 40 KiB bootloader. Use USB to reinstall the same version.
- A radio already in DFU cannot provide an application backup. Keep your
  existing backup. Recovery bridges and signed-only templates have separate
  controls in Advanced options.

### Choose an nRF52 display font

1. [Open the font loader](https://mikecarper.github.io/meshfirmware/#display-font) and choose a local Legacy DFU application ZIP.
2. For a catalog build, select the application under **Choose firmware manually**, then open **Advanced options & troubleshooting → Display font** and check the selected build.
3. Choose M+ Regular or a local TTF or OTF. Select a character set and paste extra letters if needed. Font files stay in your browser. Use a typeface you can legally embed.
4. Choose **Preview font**. Edit the sample text to check names and accents. The preview shows the actual one-bit pixels and byte usage. If the selection is too large, reduce the character set.
5. Select **Use font for flashing**. Save the ZIP or continue the normal flash workflow. Choose radio settings after the font. **Restore original build** returns to the original bytes before flashing.

The loader requires a display-enabled MeshCore nRF52 application with the font descriptor. It excludes older builds, screenless builds, signed images, bootloaders, erasers and recovery packages. It checks the application and staging boundaries in the layout footer. Plain Legacy DFU builds use the smaller portable application region. A new font changes the application hash. Keep the customized ZIP as the exact base for delta updates. A later firmware install replaces that font.

Most displays use eight-row bitmaps at the driver's current scale. The full selection contains 1,026 characters and takes 11,288 bytes. ASCII alone takes 1,048 bytes. MeshPocket Full Companion includes 718 characters per size with frequency hopping enabled. Its loader replaces both M+ sizes in place. The loader can narrow a replacement face by up to 25% to fit, and shows the amount in the preview. Extra characters must be printable BMP characters available in the font. Text shaping, emoji sequences and bidirectional layout are unsupported.

To regenerate the bundled `src/mplus8.bin`, run MeshCore's `tools/meshpocket_map/generate_message_fonts.py` with the additional option `--web-bitmap /path/to/web/src/mplus8.bin`. The license is in `THIRD_PARTY_NOTICES.txt`.

### Download an nRF52 application ZIP

Under **Choose firmware manually**, select the exact board, role and build.
Open **Advanced options & troubleshooting** and then **Manual downloads**.
Supported MeshCore and Keymind Cascade builds offer two
downloads without connecting the radio. Both use the same verified firmware.

Standard OTAFIX accepts unsigned application ZIPs in both modes. Match the
ZIP to the active DFU mode. The optional [signed-only edition](#signed-only-otafix)
requires the owner's signature in both modes.

| Flashing method | Choose |
| --- | --- |
| Nordic's Android app in dual-service mode (standard OTAFIX 2.4.13–2.4.20 or `start ota secure` on updated radios) | **Nordic app ZIP (Secure DFU)** ending in `-secure-dfu.zip` |
| USB serial, Legacy Bluetooth, or `start ota` on updated MeshCore with standard OTAFIX 2.4.21 or later | **USB serial / Legacy Bluetooth ZIP** starting with `legacy_` |

Drop an unsigned DFU ZIP or bootloader UF2 into the [DFU ZIP converter](./convert.html).
The page loads the board list and checks files locally without connecting
to a radio or uploading your file.

- **Applications** convert between Legacy and OTAFIX Secure DFU with the
  same image, version and font notice. Confirm the profile if prompted.
- **Standard OTAFIX bootloaders** support both formats. Secure DFU sends
  only the bootloader. It requires a matching board, installed S140 and an
  older standard OTAFIX receiver running 2.4.16 or later.
- **Meshtastic, Adafruit 0.9.2 and oltaco 2.3 bootloaders** support Legacy
  DFU only. The converter recognizes published nRF52840 images by SHA-256.
  It can rebuild a combined ZIP from a supported UF2 or bootloader-only ZIP.

The converter verifies S140 6.1.1 or 7.3.0 and retrieves it from the site's
release mirror when missing. Always use the exact board. Legacy metadata
cannot encode a Secure hardware ID. Back up settings before flashing.
Signed, recovery, standalone SoftDevice and erase packages are unsupported.

Keep the ZIP intact. If Nordic reports `INVALID OBJECT` at the start of a
Legacy application update on standard OTAFIX 2.4.22, wait for the radio
to reappear, reconnect and retry the same ZIP once. If it fails again,
check the DFU mode against the table above. For USB drag-and-drop, use
the board's UF2.

T114 builds with the MeshFontProduction9 font include `FONT-LICENSE.txt`
in both packages. You can also [read the display font license](https://github.com/mikecarper/MeshCore/blob/d63a64a0e78b73d9cebd18dea7265203cf554960/licenses/MeshNotoCondensed-OFL.txt).

With a running Companion connected over Bluetooth, **Download Bluetooth
update ZIP** uses its reported bootloader version to select the format.
Disconnect the flasher before opening the ZIP in the Nordic app. Back up
your settings before flashing.

For supported ESP32 radios running Keymind Full Companion, connect over USB
or Bluetooth and select the matching build under **Update**. On iPhone and
iPad, use Bluefy and disconnect the radio in the MeshCore app first.
**Update Firmware** prepares the file and starts the hotspot after backup
review. The same tab can reopen the prepared page and file after switching to
the hotspot or reloading when browser storage is available.
**Prepare Wi-Fi update** downloads and checks the application while your
phone has internet access. **Start update hotspot** opens `MeshCore-OTA`.
Join that network in Wi-Fi settings, return to the flasher, and use **Send
firmware** or **Open radio updater**. Enter the node admin password and
confirm the upload. The new updater uses the image already in the browser.
Older firmware offers **Save firmware & start hotspot** for a manual BIN
upload. Use **Reconnect & verify** after the radio reboots if you want to check
the installed version, or finish the update without that check.

If the update slot is missing or too small, open the same selection on a
computer with Web Serial. **Review & flash** can run an exact published USB
partition migration when one is available. For a release with a matching
merged image, **Back up, erase & install over USB** can replace the partition
table and the application in one flash. You can also select **Erase & new
install** and **Save a full backup and restore settings after the merged
install** under Advanced options. Before asking you to confirm the erase, the
flasher downloads one ZIP with the verified full-flash image, its SHA-256 and
chip MAC, and the Companion settings export with its private key. A USB-UART
read can take several minutes. After startup, the flasher checks the chip MAC
and restores the identity and supported settings. For manual settings restore,
extract `meshcore-settings.json` and use **Backup & restore**. Keep the raw
image for recovery of the original layout on that same chip. Stored messages,
logs and unexposed files are outside the automatic settings restore.

For a USB update of an nRF52 Companion that only answers over Bluetooth,
connect the running Companion by Bluetooth, select its USB port, then choose
**Review & flash**. The flasher can use Bluetooth to back up the settings and
asks whether to save the backup. Confirm that both connections belong to the
same physical radio. After it restarts, select its new USB DFU port. The
flasher keeps the backup decision for the final review.

The USB name and product ID can change when a radio enters DFU. For example,
a GAT562 can appear as **WisCore RAK4631 Board** (`239a:8029`) while running
and **GAT562** (`239a:002a`) in DFU. Choose the physical GAT562 variant for
both steps. Select its new port when prompted. This change alone is normal
and needs no recovery bridge.

If a recognized native nRF52 USB port opens but the app does not answer,
select the physical board and its update build. **Review & flash** offers
to restart the radio into USB DFU without a backup. Cancel and connect over
Bluetooth first if you want to save its settings. Use the physical Reset
control if its DFU port does not appear.

Meshtastic Bluetooth reads the node's local hardware, firmware version and
role. Use a Meshtastic client to export its settings, then use USB for firmware
installation.

### Nearby MeshCore scopes

When the panel comes into view, the flasher estimates your location from your
IP and fills the coordinate fields. Edit the coordinates and submit them to
search a different area.
Near a listed Pacific Northwest area, the link opens the
[PNW repeater configurator](https://gessaman.com/meshcore/regions/config/).
The recommendation uses the published region centers and radii from the
[PNW region data](https://gessaman.com/meshcore/regions/regions.json) as a
geographic guide. Enter a city or postal code in the configurator to choose
repeater settings. The link does not include the coordinates.

For other locations, the link opens MeshMapper centered on the search area and
shares rounded coordinates when clicked. Regional links work without a scopes
service. The IP lookup uses the scopes service when available or
[GeoJS](https://www.geojs.io/privacy/), which sees your public IP. The approximate
result is kept in the tab and reused for radio preset suggestions.

Without a confirmed matching region, the flasher suggests a map using a checked
shortlist of MeshMapper airport codes and coordinates from
[OurAirports](https://ourairports.com/data/). It prefers a large commercial
airport within 100 km, then the nearest airport of the same size. This is a
map suggestion, not a coverage or boundary match. The global map remains
available. Add more candidates in `src/meshmapper-airports.js` only after
confirming that the IATA code has a published map.

Forwarding results require the separately deployed
[nearby scopes service](../services/nearby-scopes/README.md) and an authorized
MeshMapper integration key. Regional map links open the Repeater
Scopes overlay. Neither lookup accesses USB or changes the radio.

### Pet tracking

The panel lists the card-style tracker builds and their compatibility. Full
collar controls require the combined RAK WisMesh Tag Sensor or USB tracker
Companion firmware. **Preview notes** plays the current draft in the browser;
**Play saved tune on collar** is a separate USB action.

### Reader books

Reader ships empty on compatible Full Companion builds. In the web flasher,
**Reader books** loads three field guides automatically: Survivor Guide, Land
Navigation, and First Aid. Select a guide or import a book, then open **Read
selected book** for the chapter and section references. To install one, select
the running radio's USB port and choose **Add to radio**.
**Read radio library** shows installed books and available space. Removing one
book does not change firmware, settings, or other books. Open Reader from the
radio page on a display-equipped Companion: press Select or hold the user
button. On single-button devices, click to move, double-click to select, and
hold to go back. While reading, double-click goes to the previous page.
Triple- and quadruple-click jump through menus or go directly to the next
and previous section, respectively.

The bundled guides focus on what to do during an emergency in the field.
Their sources include the [NPS Outdoor Emergency Plan](https://www.nps.gov/articles/gtgemergencyplan.htm),
[USGS map and compass guidance](https://www.usgs.gov/educational-resources/finding-your-way-map-and-compass),
[NWS outdoor flood safety](https://www.weather.gov/rnk/outdoorsflooding) and
[lightning safety](https://www.weather.gov/safety/lightning-outdoors),
[CDC backcountry water treatment](https://www.cdc.gov/drinking-water/prevention/water-treatment-hiking-camping-traveling.html),
[AHA and Red Cross first aid guidelines](https://cpr.heart.org/en/resuscitation-science/2024-first-aid-guidelines/),
and Red Cross guidance on [tourniquets](https://www.redcross.org/take-a-class/resources/articles/how-to-apply-a-tourniquet)
and [adult CPR](https://www.redcross.org/take-a-class/cpr/performing-cpr/cpr-steps).

Use UTF-8 text (`.txt`), Markdown (`.md`), or JSON. Blank lines split plain-text
sections. In Markdown, use `# Book title`, `## Chapter title`, and optional
`### Section title` headings. Untitled sections appear as `Section 1`,
`Section 2`, and so on. The numbered text format uses `### Book title` and
one `[chapter:section] Text` per line, numbered from 1. Sections longer than
767 UTF-8 bytes are split on the radio, with the heading on the first part.
JSON sections accept plain text or a title and text.

```json
{"books":[{"title":"Field notes","chapters":[{"title":"Navigation","sections":[{"title":"Trail markers","text":"First note."},"Second note."]}]}]}
```

Guide JSON with `title`, `category`, `steps` and `doNotDo` is also accepted.
Optional ASCII transliteration can improve display coverage and may reduce the
packed size; leave it off to retain the original characters. Each independently
installable book uses indexed DEFLATE blocks. The nRF52 library requires mounted
secondary user storage. Capacity depends on the device and existing files;
split oversized books into smaller titles. Keep original files: books are not
part of configuration backups, and a filesystem erase removes them.
RAK4631 Full Companion includes Reader and optional RAK15002 archive support.
Ethernet is available on the RAK4631 Repeater and Room Server profiles only.

Field guide references: [NPS Outdoor Emergency Plan](https://www.nps.gov/articles/gtgemergencyplan.htm),
[NPS Ten Essentials](https://www.nps.gov/articles/10essentials.htm), and
[USGS Finding Your Way With Map and Compass](https://www.usgs.gov/educational-resources/finding-your-way-map-and-compass).
First Aid is a quick reference, not a substitute for training. See the
[Red Cross first aid guides](https://www.redcross.org/take-a-class/resources/learn-first-aid)
and [American Heart Association CPR resources](https://cpr.heart.org/en/resources/what-is-cpr).

### Wadamesh TAK

Choose **Wadamesh TAK** in **Firmware** for its standalone touchscreen builds.
The catalog follows the repository's latest release JSON and the `boards.json`
from that exact release tag, with GitHub asset SHA-256 and size checks. Public
release assets are mirrored through the normal verified-download pipeline;
unavailable or invalid discovery retains the last validated provider snapshot.
Keymind Cascade remains the default provider.

Nine reviewed ESP32-S3 variants are available: T-Deck/Plus, ThinkNode M9,
T-LoRa Pager SX1262 and LR1121, Heltec V4 TFT and V4-R8 TFT, Wio Tracker L2,
and CrowPanel Advance 3.5-inch and 5-inch. Heltec images do **not** support OLED.
A reported OLED configuration prevents automatic TFT selection; an explicit
manual mismatch still needs the normal board-warning acknowledgement.
ESP32-P4 variants remain unavailable in this flasher; use the
[MediaMesh Flasher](https://cascadiamesh.org/mediamesh-flasher/) for those.

Selecting this provider defaults to **Erase & new install** and its merged
image at `0x0`, unless the connected application reports it is already running
Wadamesh TAK, in which case the default remains **Update**. An explicit user
mode choice takes precedence. This flasher erases the whole chip, including identity,
contacts, channels and settings. The upstream installer's preservation promise
does not apply to this erase flow. **Update** is an explicit option only for
an existing matching Wadamesh layout; offsets and slot capacity are read from
the actual radio. A Keymind partition-expansion bridge is never substituted.

The running T-LoRa Pager reports a shared model name for SX1262 and LR1121.
Choose its radio variant once; this browser remembers that choice against the
full public node identity and suggests it on later connections. The suggestion
is not physical-board proof: confirm the radio before writing. If the node
identity changes, choose its variant again; clearing the hardware choice
removes the remembered variant for that identity.

Firmware transfer readback is verified. After reset, choose the running
application port and use **Verify and configure** to check for a reviewed
Wadamesh-compatible USB response and open radio settings. This response does
not prove the exact release, physical board, running slot or screen; check the
device screen separately. Changes require a separate review and confirmation.
Primary radio changes may need a manual restart; unavailable or unsafe
MediaMesh changes are reported rather than assumed to have been applied.

### ESP32 slot choice

The final flash popup offers **Slot A**, **Slot B**, or **Both slots** for
inspected application updates with exactly two fitting OTA partitions. It
defaults to the slot selected by the board's OTA metadata, or Slot A if the
boot selection cannot be determined. A means `ota_0` and B means `ota_1`; the
popup shows their actual addresses. Both preserves the normal inactive-first,
boot-selected-last write order when that order is known.

Selecting one slot does not change OTA boot selection. Writing only the slot
not selected for boot leaves the existing application selected; the popup
warns that startup verification and post-flash settings will not run. If USB
settings are queued, that inactive-only choice is unavailable. A/B is not a
boot-switching control.

After a boot-selected single-slot update, startup verification additionally
requires the firmware's read-only `get boot.slot` response to identify that
exact running partition. An unsupported getter or fallback to the untouched
slot leaves startup unverified and prevents queued settings from being sent.
Both-slot updates retain the existing startup checks.

Merged/full installs hide the slot controls and retain their required targets.
Component writes, partition expansion and its approved final write also retain
their required targets. Interrupted-write recovery retains
the exact original subset; it cannot silently change a single-slot retry to
Both. Changing a selection rechecks compatibility and chip identity before any
write. Cancelling or changing the image/device invalidates the approval.

### Unidentified standalone firmware

The application reader recognizes MeshCore and Meshtastic USB protocols.
An opened serial port that answers neither is reported as **USB connected ·
Application unknown**, not positively identified as Ripple, MeshCore or a
particular board. Standalone firmware such as Ripple Ultra may not expose a
supported local USB identity API. Choose the exact hardware manually in that
case. Permission, disconnection and port-open errors remain connection errors;
USB VID/PID alone does not establish the board or running firmware.

For Ripple identity backup, open **Backup & restore** and use its dedicated
**Ripple standalone backup** option below. It has its own read-only USB
identification and does not guess the board from an unresponsive serial API.

### Narrowing ESP32 board choices

A reviewed native ESP USB identity narrows the list to ESP32-family targets,
without guessing S3, memory, connection method or board model. Generic UART
adapters do not establish a processor family. A successful running-application
architecture report can also narrow that family.

For an unidentified ESP32 application, **Read ESP32 chip · narrow boards** is
available before loading firmware. Its separate confirmation explicitly allows
a brief bootloader restart, chip/security/flash-capacity inspection and one
normal-boot restart request. It does not download a firmware file, read settings
or messages, erase, flash, or create a write approval. A changed USB interface
still needs the user to select the same radio; there is no guessed replacement.
Startup after this inspection is not claimed verified.

The observed ROM chip filters out only catalog boards whose reviewed processor
profiles clearly disagree. Missing/conflicting chip metadata stays available.
The current profile inventory maps the pinned MeshCore/PlatformIO recipes and
explicit supported-provider chip metadata; unfamiliar future boards are not
classified from similar names. No remaining candidate is automatically selected
or treated as independent physical-board proof. **Show all ESP32 boards** removes
chip-specific pruning while retaining ordinary firmware compatibility checks.

The evidence belongs only to the selected port object in this page. It is not
saved across page reloads, copied to another radio, or taken from a proposed
firmware image. An unexpected disconnect clears it. Physical flash capacity is
shown, but declared build capacities, PSRAM requirements and screen dimensions
are not used as exact physical-board identifiers. Display dimensions may be
compiled into firmware without an exposed USB query; no resolution was measured
from the connected Ripple radio.

### Custom firmware and board checks

Choose **Custom firmware** in the main **Firmware** dropdown, then select a
BIN/DFU ZIP/UF2 file or enter its download URL. Local files stay in the browser.
The page inspects the contents, not the filename, before showing a write plan:

- ESP32 application BINs use the connected radio's actual partition/OTA offsets.
  Valid merged images retain their detected `0x0` or `0x1000` file origin.
- Application fit and expansion are checked automatically. An oversized custom
  application still needs an exact, verified migration package; a renamed copy
  of a published image can be matched by its complete SHA-256. Unknown builds
  are not expanded using a guessed helper or a different release's application.
- nRF52 uses a validated serial DFU ZIP; the bootloader handles its addresses.
  ZIP/DAT/component hashes and board checks still apply. UF2 remains the
  separate supported non-nRF52 drive-copy path.

The main inspection panel reports board **match**, **mismatch**, or **unverified**
using available image metadata and the selected/reported hardware. Shared USB
IDs, an nRF52 DFU init packet, or a similar filename do not prove a physical
board. Missing metadata stays unverified. Board warnings can be explicitly
overridden for the current image and device, followed by the normal final
write confirmation. Reconnecting or changing the image/board revokes that
approval. These overrides do not bypass corrupt-file, wrong-silicon,
flash-bounds, security or exact partition-migration checks.

### Optional radio and MediaMesh settings

Open **Radio & MediaMesh settings · optional**, then **Load & check selected build**. On
Keymind builds containing the versioned editable-defaults block, enable
customization, choose frequency, bandwidth, SF, coding rate, preamble and
optionally TX power, then click **Use these settings** before selecting **Review & flash**.
This changes the downloaded image in browser memory; it does not send a radio
command or require a separate compilation for each settings combination.

These are **factory defaults**, used on a fresh install or factory reset.
Normal updates keep existing saved settings when using the embedded block.
On builds marked `MCRDEFAULTS0002`, the browser adds an installer record
after the ordinary application. The device saves the primary preset locally
for firmware factory resets. This keeps the LoRa update base identical across
presets on the same build. A full flash erase or filesystem format removes
the saved preset. On earlier `MCRDEFAULTS0001` builds, embedding a preset
changes the application hash and requires a matching update base. To keep
the original firmware on these builds, select **Apply over USB after flashing**
when choosing your preset.

If the application image cannot be edited, the same controls queue the selected
primary-radio settings for USB application after flashing instead. This
explicit post-flash choice replaces only those saved radio values.
USB-only changes, including MediaMesh, are cleared by a firmware factory reset.
Values must match the radio and
region; firmware validates the tuple against its radio capabilities. A blank
TX power uses the compiled power default for embedded factory settings and
leaves saved power unchanged for the USB fallback. Preamble 0 means automatic.
Disabling browser customization and applying again restores the exact original
download, not a newly generated approximation. Drafts are not stored across
reloads or copied to a new firmware selection.
Keep the tab open until the transfer finishes. **Save customized firmware**
optionally downloads the exact derived ZIP/BIN so an interrupted session can be
resumed by selecting those same bytes, without trying to recreate an old hash.

The original download is validated before customization. The editor retains
its source SHA-256 separately from the derived image SHA-256, repairs the
relevant DFU/ESP/EndF checksums, and validates the complete output again.
Changing a value invalidates earlier preparation and backup approval; device
handoff, active write, recovery and startup verification lock the editor.
Final flash confirmation lists the customized defaults and source hash.

**Primary radio preset** offers community radio tuples from
https://api.meshcore.nz/api/v1/config and **Custom**. The feed is fetched only
when opening the editor; a validated bundled snapshot works offline. Selecting
a preset fills frequency, bandwidth, SF and CR for review. The visible preset
editor can suggest options for your approximate IP country, with the browser
time zone as a fallback. Confirm the preset matches your local mesh before
choosing it. Additional upstream network settings are noted separately.

**MediaMesh (radio2)** offers unchanged, off, normal/range presets and a custom
tuple, receive-only/receive-transmit mode, preamble and optional crossing change.
These are always applied over USB after startup checks. Presets use the
firmware's own commands so its public MediaMesh forwarding permission is
enabled where required; custom tuples follow that preset setup. Unselected
crossing and other settings are retained.

The final flash confirmation covers these queued writes. After transfer,
reconnect the same application's USB port if requested: the page checks
identity, board, role and known target version before sending settings through
that owned link. It preflights getters and reads values back after setters.
Unsupported values/features are reported rather than marked applied. Failed or
partial settings writes never retry automatically. Older companions use their
binary primary-radio API without sending unsupported CLI commands; protocols
9–13 retain their existing repeat flag. A blank fallback preamble selects
firmware-default behavior when that older API cannot report it; an explicitly
selected preamble is never silently discarded. MediaMesh needs radio2 support.
Legacy companions can verify startup without claiming unavailable storage-layout
verification. Unidentifiable target versions do not authorize queued writes.

Queued settings approval is memory-only. Keep the tab open through reconnect
and readback; reloading cannot silently resume settings writes. A successful
firmware transfer/startup and settings success are reported separately.

Older/unmarked builds remain flashable unchanged, with the post-flash USB
settings fallback when their protocol supports the chosen values. Bootloader, SoftDevice,
embedded bootloader updater, erase/recovery, signed, ambiguous and unsupported
images are not customizable. Supported containers are ordinary nRF52 serial
DFU application ZIPs, ESP32 application BINs and reviewed single-application
merged BINs. Existing partition-expansion bundles are tied to the exact
published application: if expansion is required, use the unmodified update
first, or explicitly choose a merged erase/new install. The editor never
weakens the migration bundle's published-image check.

The matching firmware support must be built into a new Keymind release;
previously published images do not gain an editable block retroactively.

Choose the USB port, review the hardware, firmware provider, role and build,
then use **Review & flash**. Version selection, erase and new install,
manual downloads, radio defaults and recovery tools live under **Advanced
options & troubleshooting**, which starts closed. **Verify and configure**
appears when startup verification or Wadamesh configuration is available.
The USB button lists the selected USB ID and, after detection, the running
radio's model and name. Web Serial does not expose Windows COM numbers. The
label clears on disconnect and does not reuse an application's name for a new
DFU interface. **Web Serial available** links to the serial console, directly
below the flashing area. The console is open by default; its navigation link is
immediately after Flash firmware. Everyday controls use 140% of the previous
font size, with repeated details kept in the Firmware details disclosure.

**Common settings**, below Advanced options, offers USB logging on/off, Wi-Fi status
and enablement, an ESP32 update hotspot, node name, admin password and Wi-Fi
credentials. Each click rechecks the running MeshCore application and sends only
reviewed serial commands; Companion shortcuts require protocol 14 or newer.
Unsupported firmware features are reported, not assumed successful. These tools
are unavailable in ROM/DFU or during a pending flash, handoff or recovery.
Password requests, replies and errors are never logged. Local **Show/Hide**
buttons reveal only what you type, not a password read from the radio. Fields
clear and return to hidden after an attempt. A blank Wi-Fi password keeps the saved secret. Wi-Fi changes
can reconnect services or require a reboot, and logging on can move a Companion
USB port from binary to text mode. These controls do not automatically reboot.

The next control has an amber outline. If the button is off screen, the
flasher scrolls it into view near the top of the page. After you load a
custom bootloader ZIP over USB, look for **Choose USB port** or
**Review & flash**, depending on the radio's current mode. The page respects
reduced motion and stays in place when the button is already visible or you
cancel the bootloader confirmation.
Serial console commands keep the page in place after success or failure and
return focus to the command box without scrolling.
This is guidance only; highlighting never focuses, clicks or runs an action.
For a standard nRF52 update started with **Review & flash**, select the same
radio's recognized DFU port when it restarts. The final review opens
automatically and asks you to confirm the radio and the write together.
For other handoffs, follow the highlighted action after selecting the port.
Supported partition expansion continues automatically after one confirmation
for the bridge and final firmware. A new USB interface may still require
browser permission.

An ESP32 TinyUSB radio can disconnect while acknowledging the final bootloader
control signal. That final-stage interruption is shown as a pending handoff,
not a failed flash: select the same radio's ROM port. The selected
image, board and backup decision are retained, and preparation reconnects without
another reset. ROM synchronization must still verify the bootloader. Earlier
control failures and permission/security errors still stop the operation.

After an ordinary completed transfer, **Flash a new device** is the main action;
verification of the previous radio is an optional alternate path. The new-device
button comes first and is highlighted; reconnecting to verify is secondary.
Refreshing restores the same choice with an unfinished startup reminder.
To switch to another radio, click **Flash a new device**, confirm with
the button, then **Choose USB port**. This dismisses only the previous radio's
startup reminder and clears its image, identity and selections; its startup is
still unverified. No radio is reset or written, and downloaded backups are kept.
An unfinished write, reset, migration or recovery must be resolved first; this
action cannot discard those records.

The **Installation** switch defaults to **Update** (unless explicitly selected
by a shared link) and filters the build list.
**Erase & new install** selects merged ESP32 installations, or validates a
separate erase ZIP before an nRF52 application install. It warns about identity
and settings loss; selecting the mode never resets, downloads or flashes a node.
Changing mode discards the previous prepared image, write plan and backup approval.
Pending recovery/migration/verification keeps its original image and locks the
switch. Erase mode is not saved as a preference for the next page visit.
Advanced options, backup/restore and help start collapsed. Required recovery, migration, connection or archive controls
open automatically when needed; warnings, progress and final confirmations stay
visible. The top navigation opens the corresponding tools without touching USB.

Keymind Cascade RAK4631 and RAK3401 repeater choices prefer a published Unified
build over the older storage-specific profiles from the same release and sensor
policy. RAK4631 also folds the separate serial-port profiles into that default
list. Unified keeps separate full and reduced sensor builds. Ethernet defaults
to Full when it is published for the same release. Reduced sensor builds across
all boards and roles are labelled **(PICK THIS)**, including bundled bootloaders.
**Show older hardware-specific builds** exposes the original files. Exact
installed storage/serial targets, selected files and shared build links stay
visible, including legacy UART1 wiring; filtering never changes a download or
migrates a device.

### Shared selection links

Choose any board and use **Copy selection link** beside the firmware-file links.
It works without USB access, including on a phone. The link follows the current
provider, hardware, role and installation mode. With no build selected, empty
version/build filters stay unpinned; selecting a public build pins its exact
provider, board, role, version and filename. Local firmware files are never
included. If clipboard access is unavailable or denied, a read-only text box
shows the link for manual copying. Sharing does not include device identity,
settings, backup data, USB permission or write approval.

URL query parameters can preselect the catalog after it loads:

```text
https://mikecarper.github.io/meshfirmware/?provider=Keymind%20Cascade&hardware=Heltec%20T114&role=companionFull&mode=update#firmware-choices
```

Supported parameters:

| Parameter | Value |
| --- | --- |
| `provider` | Exact firmware provider, such as `Keymind Cascade` or `MeshCore` |
| `hardware` | Exact hardware label, such as `Heltec T114` |
| `role` | Exact role, such as `companionFull` or `repeater` |
| `version` | Exact catalog version; omit to show all available versions |
| `mode` | `update` or `install` (Erase & new install) |
| `build` | Exact firmware filename; selected only when one matching build is visible |

Encode spaces and other special characters in parameter values. Linked
selections take precedence over saved browser choices; omitted filters start
empty, with Keymind Cascade as the default provider. Unsupported, repeated,
empty or unavailable values are ignored. An unavailable filter prevents an
exact build selection. Omit `version` for a link that remains useful as releases
change, or include both `version` and `build` to identify a particular artifact.
The `#firmware-choices` fragment opens the selection section.

Keymind Cascade prereleases appear under **Previews** in the **Version** picker
for boards with a published preview. Open **Advanced options & troubleshooting**
to choose one. Automatic selection uses the latest matching stable build.

Refreshing the page clears remembered catalog choices and returns to Keymind
Cascade with no board, role, version or build selected. Browsers report normal
and hard refreshes as the same `reload` navigation, so both reset the selection.
Explicit shared-link selections still apply. Unfinished recovery, migration or
startup-verification workflows keep their saved selections and recovery records;
a refresh never authorizes another reset, erase or write. An explicitly remembered
Pager variant is stored separately and can be reused only after that same public
identity responds on a selected port.

These links select catalog options only. They do not download firmware,
request a USB port, reset a radio or authorize a write. Existing pending
recovery, migration or startup verification takes precedence over URL
selections. The usual backup, device checks and flash confirmation still apply.

### Flashing

1. Open the page in desktop Chrome/Edge and choose a USB port. **Automatic setup**
   is on by default: read the running model/role, select matching hardware,
   default to Keymind Cascade and choose its newest write-only application update.
   MeshCore (stock) remains an explicit provider choice; an unavailable Keymind
   build never silently falls back to stock. Saved manual provider choices still work.
   Default Update mode never chooses a wipe or bootloader. Explicit erase mode
   still checks exact board/role/profile compatibility; ambiguous screen/storage
   variants are not guessed. No USB enumeration, reset or flash occurs on page load. Only the
   selected port is queried after permission. Turn off Automatic setup for manual use.
   Meshtastic radios can also be identified through a read-only local device
   report. A reviewed hardware-enum mapping selects the matching MeshCore board;
   for example, a T114 revision 2 selects **Heltec T114**, never **Heltec v2**
   (the unrelated ESP32 board). RAK3401 selects **RAK WisMesh 1W Booster
   (3401 + 13302)** automatically, including the reviewed INFO_UF2 fallback;
   its universal builds do not need a separate carrier/storage selection.
   Detection also reads the local compiled build target (`MyNodeInfo.pio_env`)
   in that same USB identity response. The exact `rak3401-1watt` target resolves
   early RAK3401 images which incorrectly report the RAK4631 enum. Reviewed Wio
   L1 Pro and E-Ink targets similarly resolve the generic L1 enum, including
   E-Ink InkHUD images. The raw enum is retained for diagnostics; a known target
   paired with a conflicting enum stays manual. Remote node records, display
   names, version hashes and similar-looking target names never override it.
   Keymind Repeater defaults to the unified **Full OTA** build when feature
   variants coexist; bridge/reduced builds remain available manually.
   Unknown or ambiguous hardware remains a manual
   choice. This identifies the installed firmware's hardware report, not an
   independent attestation of the physical board. Detection does not reset the
   device, change settings or send a LoRa message. The standard Meshtastic
   configuration response may contain additional records; these are ignored,
   not logged or saved as a backup.
   The probe uses the official serial wake/resynchronization sequence, then
   waits up to 25 seconds for local identity, returning as soon as it arrives.
   Some Meshtastic 2.7.15 native-USB builds can take a full 20-second console
   polling interval to respond. The page shows **Checking MeshCore…** first,
   then **Checking Meshtastic…** with a live seconds counter such as **8s / 25s**.
   The counter uses the actual detection deadline and disappears on success,
   timeout, a disconnected/changed radio or any other detection error. It does
   not add a wait when the node answers quickly.
   Meshtastic's own firmware may temporarily pause Bluetooth while its serial
   API is connected. If USB serial access was disabled in the node's security
   settings, detection cannot override that restriction.

   On a Heltec T096 running stock Companion, Automatic setup recommends the
   Keymind Full Companion update, which supports USB and Bluetooth. If the
   stock Bluetooth build opens a USB port but cannot identify itself there,
   use **Connect via Bluetooth** and keep USB connected for the update.
   After the restart, select the same radio's DFU port and review the flash.

   Equivalent stock/Keymind board names are unified for L1 E-Ink, MeshTracker
   X1 and Solar/P1, including saved choices and older shared links. RAK4631
   also selects its universal family; its default Keymind Repeater is the
   unified Full OTA build. New Solar/P1 and MeshTracker X1 installations prefer
   the Full OTA feature profile when only reviewed same-target Full/Reduced
   choices differ. Meshtastic's reviewed XIAO S3 wiring selects **S3
   WIO**, and its Indicator target selects **Indicator LoRa**. Known factory
   bootloader identities are read-only hints; recognizing DFU does not identify
   a physical board or qualify a replacement bootloader download.
   Exact X1 bootloader identities are recognized for our internal-staging
   profile and the Meshtastic upstream profile. Both share `2886:0057` with
   T1000-E, so USB alone never selects X1. Its automatic bootloader download
   becomes available when a normal release publishes the exact X1 ZIP and
   verified download-manifest entry; an unreleased source port is not a link.

   New Keymind firmware reports Wio L1 Pro, E-Ink and 1W, and Indicator LoRa
   and ESP-NOW, with distinct model names. Older generic model names remain
   manual when those variants cannot be distinguished. Updating that reporting
   does not change radio settings; startup verification accepts the refined name
   only for the selected board and matching pre-update public identity. Distinct
   memory revisions (such as Indicator N16R2) still require an explicit build
   choice unless the running firmware identifies its exact target.
   T-Beam, T3 S3, T-ETH and Muzi Base Meshtastic build targets can each enable
   multiple radio chips at runtime, so their build name alone cannot select a
   MeshCore radio variant. Those hardware/radio choices remain manual.

   When moving from Meshtastic, its local metadata role defaults **Router**,
   **Router Late** and **Client Base** to MeshCore **Repeater**; every other
   role defaults to **Full Companion**. The page also selects **Erase & new
   install** for the new MeshCore installation.
   ESP32 selects a matching merged image; nRF52 still requires its validated
   erase ZIP before the application ZIP. Detection itself never erases or
   writes anything. You can choose **Update** afterward; that choice survives
   redetection of the same connected radio. Pending recovery, handoff and
   verification flows retain their original installation mode.
   **Review & flash** validates the selected firmware and any required erase
   utility before confirmation. Export Meshtastic settings with a Meshtastic
   client before switching. After a reconnect, each write still requires its
   board checks and confirmation.
   Both defaults use the existing identity response,
   with no extra wait or configuration request. If the default build is
   unavailable, choose a role explicitly; no other role is substituted.
   Keymind is preferred; if that exact board has no Keymind builds, stock can
   be selected instead. Explicit provider/role choices are kept. MeshCore and
   Meshtastic version numbers are not compared as upgrades/downgrades. The page
   does not back up or convert Meshtastic settings, channels or identity: export
   those separately with a Meshtastic client if needed. A clear **Continue to
   MeshCore without backup** choice precedes bootloader entry; no backup is
   claimed and no erase is selected or authorized automatically. Startup
   verification only succeeds when the expected MeshCore application answers.

   A known nRF52 DFU port (or a detected nRF52 application) hides all non-nRF52
   hardware and firmware. The Hardware list is narrowed to the previously
   identified board, or reviewed USB bootloader candidates when only a DFU ID
   is available. **Show all nRF52 boards** is a manual fallback for an unusual
   or incorrectly installed bootloader. A shared ID such as `239a:002a` does
   not distinguish RAK3401 from RAK4631; even a single catalog candidate is not
   automatically selected as physical-board proof. Unknown IDs keep all nRF52
   boards available after an explicit nRF52 connection choice. The shared
   **Already in ROM/DFU** checkbox alone never implies nRF52.

   With **Automatic setup** enabled, selecting a supported USB DFU port
   checks for an OTAFIX profile. Standard OTAFIX 2.4.16 and later can report
   the installed bootloader over USB or **Connect via Bluetooth** in Secure
   DFU mode. For Bluetooth detection, start with no USB port or image selected.
   The page shows the installed version and preselects a matching stable ZIP
   when the profile, storage and SoftDevice agree with the verified catalog.
   After Bluetooth detection, choose **Update bootloader over Bluetooth**
   to review the warning and install, or **Download USB bootloader ZIP** to
   save the file for USB. Detection alone never starts a transfer.

   This identifies the installed loader. Check the physical board separately
   when selecting application firmware. If detection fails, select hardware
   manually. For OTAFIX 2.4.15 through 2.4.24, **Read INFO_UF2.TXT** also checks
   the exact model, Board-ID, USB interface and SoftDevice. Signed-only,
   recovery, busy or conflicting live reports suppress automatic selection.

   Legacy Adafruit serial DFU and `adafruit-nrfutil` have no read-only board-name
   query. Identification never sends START/erase or uploads an application to
   discover the board. **Hardware**, not a drive picker, is the next step when
   identity is unknown; no mounted drive is needed to flash.

   If neither application protocol can identify the selected radio, or an
   initially unidentified DFU port is selected, **Read INFO_UF2.TXT** remains
   available in a closed optional section under Advanced options, only for
   radios that do expose a bootloader drive. Clicking it requires fresh
   file-picker permission. A reviewed exact model/Board-ID pair selects matching nRF52
   hardware and a suitable Companion firmware automatically. An ambiguous pair
   shows candidates and leaves the Hardware choice to you. No drive enumeration
   runs in the background, and permission/access failures do not trigger this
   alternate detection path.

   Reading this file never copies firmware to a drive. The file is a board hint,
   not proof that it belongs to the selected USB port or that the port is in DFU.
   Flashing still uses serial DFU, normal compatibility checks and explicit write
   confirmation. Select the same physical radio's DFU serial port; an unlisted
   bootloader may require the explicit **Already in ROM/DFU** choice. File hints
   do not authorize an identity override, recovery or bootloader replacement,
   and they expire when the selected port or operation generation changes. They
   never stand in for an application backup or a startup-verification response.
   When an nRF52 application flash is prepared, **Read INFO_UF2.TXT** can also
   compare the SoftDevice reported by that radio with the IDs declared in the
   DFU ZIP. A mismatch is a warning in **Review & flash**, not a block. The
   radio's own DFU checks still apply. Without the file you can continue, and
   selecting or disconnecting a USB port clears the SoftDevice information.
   Exact `Heltec V4.2 none detected` and `Heltec V4.3 none detected` models are
   recognized as the base V4 running without an attached display. R8, unknown
   revisions and truncated model strings are not guessed. Hardware/provider/role
   are still selected when the node runs a preview newer than the catalog.
   Older compatible firmware is allowed: a downgrade warning shows the running
   and selected versions, including when the newest catalog build is older
   than the node. Backup, compatibility checks and the normal write confirmation
   still apply; downgrading does not bypass any safety check.
2. Check the automatic summary and the visible **Firmware selection** inputs.
   Normal ESP32/nRF52 flashing needs no firmware folders, ZIP extraction or
   dragging files onto the radio. Follow the numbered buttons; the page fetches
   the selected firmware and writes it only after confirmation.
   **Manual downloads — optional** is collapsed beside the build selector.
   Inside it, **Firmware files** opens the public picker for the selected board
   and role, and **Download selected build** downloads the exact file/version
   for offline use or another tool. Both still work without a USB connection;
   **Copy selection link** remains directly visible for sharing the setup.
   For a custom file or failed automatic download, select the original ZIP on
   this page without unzipping it. A downloaded backup JSON saves settings;
   keep it on your computer, not on the radio. Only the advanced non-nRF52 UF2
   path uses a folder picker to choose the radio's bootloader drive; the page
   copies the single UF2 file rather than a downloaded folder.
   **Advanced options & troubleshooting → Connection & automatic setup** retains
   connection overrides. Explicit choices are not
   silently substituted. Updated firmware exposes read-only **get usb.mode**;
   the page uses a valid report from the selected responding ESP32 application
   to distinguish hardware USB-Serial/JTAG from TinyUSB, including shared
   `303a:1001` interfaces. When that getter is unavailable, the bundled reviewed
   JSON map matches the **running** hardware, complete version, role and USB ID,
   not the firmware selected for installation. All applicable profiles must
   agree. An explicit live report takes precedence; unknown or conflicting
   historical entries are not guessed.

   Without a valid live **get usb.mode** report, every qualified native ESP32
   connection inferred from the JSON map or older detection is provisional.
   **Review & flash** verifies it after backup is considered: first try ROM
   synchronization without reset, then test the recommended USB-JTAG or TinyUSB
   entry method. The other qualified method is tried only after a genuine
   no-response failure on the same still-available endpoint. TinyUSB uses one
   handoff at 115200 followed by no-reset synchronization, never a 1200-baud
   touch. Only a real ROM response verifies the connection; the JSON match alone
   does not. The first working session is retained. These tests never
   erase or write flash, never try UART/nRF52 reset sequences on native ESP32 USB,
   and never run during recovery, migration or startup verification. Permission,
   security, chip or post-sync failures stop the sequence. A new USB interface
   still needs browser permission; no different port is silently substituted.
   Manual connection selection is the final fallback and is scrolled into view.
   Explicit manual overrides remain unchanged. No connection inference bypasses
   backup, chip, board or write confirmation checks.
   Choose **Keymind Cascade** or **MeshCore (stock)**;
   the old separate Logging provider is folded into Keymind Cascade because
   current releases use the same binaries, with runtime logging where supported.
   Duplicate files are removed, distinct historical application builds remain available,
   and saved Logging-provider selections still work. Changing hardware or firmware filters refreshes the
   summary and available files; changing the USB port clears the previous
   automatic board choice before reading the new node. A failed or unknown
   probe cannot leave the old automatic image ready. Changing **Hardware**
   selects a firmware target, not a different USB device—use **Choose USB port**
   to switch connected radios. Deliberately loaded custom files remain clearly
   labelled for manual review, without retaining their old write approval.
   **Custom file or download URL** accepts local
   BIN/DFU ZIP/UF2/release ZIP. If a host blocks browser fetches, use Download,
   then choose that local file. A replacement clears the previous image and
   plan before reading/downloading; a failed replacement cannot leave the old
   image ready to flash.
   Published release-ZIP hashes are checked before indexing; the selected inner
   image is validated separately, never compared to the enclosing ZIP's hash.

   Current GitHub-hosted builds download directly into the flasher from this
   site's verified public firmware mirror. No save-and-reselect step is needed.
   The build verifies each asset against GitHub's uploaded SHA-256 and size;
   the browser verifies the original image again, plus the compressed hash when
   the server exposes compressed bytes rather than HTTP-decoded content.
   Normal container, chip, board, backup and write-confirmation checks still run.
   A corrupt mirror fails closed instead of silently switching sources.

   The two official nRF52 SoftDevice erase ZIPs and five board-specific QSPI
   formatters from `flasher.meshcore.io` are mirrored too. Their exact URLs,
   ZIP sizes/hashes and known application payload hashes are pinned; this is
   not permission to mirror arbitrary files from that host. Guided installs
   fetch the exact board's utility automatically, retaining its validation and
   separate erase acknowledgement. Required pinned utilities cannot be silently
   omitted because of a network failure or mirror-space limit.

   Current release-matched ESP32 migration archives and their exact public
   discovery metadata are mirrored automatically too, ahead of optional
   application profiles. A published migration ZIP cannot be silently omitted
   for a failed download, missing digest or space limit. Build failures retain
   the existing deployment rather than publishing an incomplete migration set.
   Identical public application/bridge bytes are stored once and reassembled
   byte-for-byte; the complete original ZIP's size and SHA-256 still must match.
   Merged ESP32 installs share their unchanged application bytes the same way.

   The mirror is bounded to 850 MiB to stay below GitHub Pages' published-site
   limit. Recommended bootloader/erase/recovery assets and required migration
   assets take priority, followed by latest application profiles in both
   installation modes. Older, oversized, non-GitHub or custom URLs may not be mirrored. Those
   use their original HTTPS host; if that host blocks browser access (CORS),
   **Download firmware → choose the exact local file** remains the fallback.
   The page never disables CORS, uses an opaque response or uploads private files.
3. Choose **Update Firmware** or **Review & flash**. For routine updates,
   the flasher checks the image and downloads a settings backup before
   asking you to confirm the write. Fresh installs offer a choice of whether
   to save a backup. **Update bootloader** appears
   above **Firmware details** when a connected Companion has a recommended
   bootloader update. It downloads a verified backup before entering DFU
   and keeps it in the current browser tab across a reload. Reinstall the
   selected application, verify its startup, then choose **Restore saved
   settings**. If the radio already entered ROM/DFU or a backup fails, the
   flasher explains the available choices before proceeding.
   Choose **Return to application & back up** to request a fresh backup.
   With a compatible OTAFIX bootloader, **Quit DFU & back up** requests startup
   of the existing application. It leaves all firmware and settings untouched
   and refuses to exit during an update or when the application is invalid.
   Older bootloaders may need RESET pressed once without holding a button,
   or USB unplugged and reconnected once.
   When the exact previously identified application port returns, the page
   reconnects, checks its public identity and downloads a fresh backup.
   A new interface needs **Rebooted · choose application USB port** and browser
   permission. Reconnection does not resume a firmware write. If the radio
   stays in DFU because no working application is installed, settings cannot
   be read from the bootloader.
   If the radio restarts into a new USB mode, select the same physical radio's
   new port. The flasher retains the backup decision across the handoff.
   For ordinary updates, **Skip automatic backup** is available under
   **Advanced options & troubleshooting > Backup & startup preferences**.
   **Backup & restore** also offers manual export and import.
4. Review the exact file, operation and device, then confirm the write.
   During an active firmware write, a large progress window shows the percentage,
   current stage and file, with a reminder to keep the tab open and power connected.
   The same window includes a live, scrollable console with recent connection
   context and transfer output. It follows new lines while at the bottom;
   scrolling back keeps your reading position. The normal operation log remains
   available after the window closes. Console text is local, bounded and read-only.
   A successful final transfer leaves the window open with a large **DONE** and
   **Close** button. DONE confirms the transfer, not application startup; the
   console continues to show any remaining reset/startup checks. Automatic
   partition expansion closes only its intermediate bridge window, so it can
   finish the final application without an extra click. A failed transfer does
   not display DONE. The browser's leave-page warning is best-effort, not a
   guarantee against closing the tab or interrupting power.
   During automatic migration, **Stop after this write** stops later steps;
   it does not interrupt the current transfer.
5. ESP32 writes require target MD5 readback before the one-time reset action.
   **Start firmware automatically** is on by default for complete application,
   merged or verified bridge writes, never expert components or failed writes.
   It retains the actual session transport instead of re-guessing USB vs UART.
   After transfer, **Firmware transferred** means the write is finished, but
   application startup has not yet been checked. **Flash a new device** is the
   main next action. To optionally check the previous radio instead, use
   **Verify previous device (optional)** and select the same radio's **APPLICATION**
   USB port, not its DFU/ROM port. Verification then starts automatically; it
   does not flash or reset the radio. **Firmware verified** marks a successful
   startup check, not merely a completed transfer.
   Opening the browser's USB chooser requires a fresh click: the first USB
   selection cannot authorize an automatic chooser popup after a long write.
   When this page previously read the application successfully and knows its
   expected public identity, it remembers that exact application-port object
   and tracks its availability through connection events. After the write or
   **Finish**, it tries startup verification once if that same port is available;
   the identity must match. This read-only attempt never opens a chooser, resets
   or writes. It does not scan or guess from shared USB IDs. An unknown identity,
   different interface or failed attempt leaves **Verify previous device (optional)**
   as an optional secondary path. The successful green **Firmware verified** status
   leaves **Flash a new device** available for the next radio.
   The page checks retained node identity/model when applicable, protected
   nRF52 board family, payload version when verified metadata is available,
   and an ESP32 `get storage.layout` response. After an nRF52 application
   transfer, verification checks the selected application port for up to 25
   seconds. A fresh XIAO may still be preparing its storage and node identity
   when the port appears. Repeater, Room Server and Sensor builds are checked
   against the role the firmware reports when available. **Verify and Configure**
   retries the startup check. Transfer completion alone is not startup verification;
   bootloader/SoftDevice-only transfers do not claim application success.

CH340/CP210x/FTDI work through the installed OS serial driver. The page cannot
install drivers or expose device interfaces the browser/OS does not permit.
TinyUSB application handoff and hardware USB-Serial/JTAG remain distinct;
the shared `303a:1001` ID is not used to guess their board or reset mechanism.
Ambiguous IDs, missing models or unknown roles open the manual choices. A missing
application response never proves ROM mode. A newly selected USB interface still
requires browser permission.
Reported firmware models can be wrong if the wrong firmware was installed;
auto-selection is a convenience, not independent physical-board proof. Review
the selected hardware. Existing payload, chip and board checks remain in force.

### If USB disappears during bootloader entry

Pause virtual machines configured for automatic USB capture, or disable the
radio's VM auto-attach rule **before flashing**. The ROM/DFU interface can appear
as a different USB device and be claimed by a guest. Do not assume the VM will
return it after 30 seconds; return it to the host and explicitly select the same
radio. The page cannot reclaim a VM-owned USB device or restart a Windows driver.
Never pause/reset a radio in an active partition-migration bridge just because
USB temporarily disappears; follow its verified completion/recovery workflow.

Older Arduino TinyUSB firmware also has a reported Windows direct-root-port
handoff issue. A USB hub or another socket routed through an internal hub may
help ([Espressif issue](https://github.com/espressif/arduino-esp32/issues/10204)).
On the tested V4, changing from a direct root port to a USB 2.0 socket with an
internal hub, then using the Windows-safe control-line sequence, produced a
verified ROM MAC without an administrator command. VM capture may also have
affected earlier attempts; port routing alone is not proven to be the sole cause.
The browser requires a fresh selected ROM session and chip identity before
writing; no blind retry or 1200-baud fallback follows an uncertain handoff.

### Bluetooth updates with automatic fallback

An automatic trial needs both slots. When using separate settings, export
both apps' data, return to MeshCore in B and remove the pair before starting
an update. Removing the pair deletes A's settings and cache.

Connect to the running Full Companion and choose **Update Firmware**. When the installed app, bootloader, storage and selected build support a trial, the browser uses that same connection to back up settings and send the candidate to external storage. The radio keeps the running image in slot A and verifies the complete candidate in slot B before restarting. After a successful startup check it promotes the new build to A and keeps the previous build in B. A reset before the candidate confirms startup triggers recovery from A.

Keep the radio powered and any slot storage attached through the restart. **Reconnect & check settings** shows which build started. A radio that is already advertising its Nordic DFU service uses its ordinary bootloader update flow.

Some nRF52 radios already have data on the flash page used for slot recovery. A compatible Full Companion can report how much space is safe for an in-place update. **Update Firmware** checks the entire application against that limit and continues over USB or Bluetooth DFU. If an older Companion cannot confirm whether recovery is active, finish any current update before entering DFU manually.

### Start a saved nRF52 build from USB DFU

Select the radio’s idle DFU port and open **Advanced options & troubleshooting**. The flasher asks the installed bootloader which commands it supports. **Start firmware from USB DFU** appears when it reports current-firmware startup support. Saved slot A/B and the four-tap shortcut appear only when the bootloader reports those features. Older bootloaders that stay silent leave the section hidden. Restoring a different build rewrites the application. Keep the radio powered until the application returns. Reconnect to see which build is running under **Dual boot**.

The same request is available on the command line. Replace the sample port and USB serial with the ones reported for your radio.

```sh
python tools/otafix_boot_app.py --port COM8 --expected-serial YOUR_USB_SERIAL --slot B
```

The default is `--slot current`. The tool reports application USB reappearance. Run `ota slots` on the connected application to confirm the selected build.

## Features and boundaries

| Feature | Browser behavior |
| --- | --- |
| MeshCore / Keymind catalog | Rebuilt every four hours/on deployment; repository-aware URLs, newest Keymind manifests, primary/proxy/validated-cache fallback, exact-board official utility fallback and newest-first versions; every raw publication route checked in CI |
| ESP32/S2/C3/S3/C6 | Validated application updates and merged installs; chip/security/MAC/capacity and silicon-revision checks; factory-only/non-OTA updates and larger OTA metadata partitions supported |
| Merged ESP32 installs | Write and verify the supplied merged image at its inspected origin; no additional application-slot copy |
| ESP components | Checksum-valid bootloader/component image, explicit address and action-specific button confirmation; never guess an offset |
| nRF52 | Serial DFU like `adafruit-nrfutil`: application, bootloader, SoftDevice or combined SD/bootloader ZIP; guided erase/reconnect/final-write; no mounted-drive workflow or generic Nordic secure-DFU substitution |
| Other UF2 boards | Validated blocks; explicitly chosen bootloader directory and identity recheck; nRF52 UF2 is refused in favor of serial DFU ZIP |
| MeshCore companion backup | Private identity when exposed, channels, contacts, settings, battery/storage and optional CLI snapshots; bounded asynchronous pushes tolerated during contact enumeration; completeness shown separately from integrity |
| MeshCore companion restore | New native-format exports, existing script JSON and legacy browser JSON; exact Python serialization/validation in WASM; model/capacity/key checks, TX/logging readback, deliberate cross-hardware identity replacement |
| Full Companion text mode | Explicit binary handoff; turning USB logging off requires acknowledgement |
| CommonCLI repeater/room | Expanded exposed-settings snapshot, including complete public region trees and policies; Import JSON previews supported settings, then explicitly restores them over the serial console with target checks and readback |
| OS/tool management | Not a browser operation: no pip/driver installs, Raspberry Pi USB-speed changes or shell execution |

Saved settings are verified before the backup is offered. The **Not backed up**
list names firmware/bootloader files, stored messages, runtime logs and any
specific values the firmware did not expose or whose reads failed. It does not
expose secret values or treat companion-only inventories as missing on a repeater.
Archive compatibility/safety flags and flash authorizations are unchanged;
the friendly status describes the verified file, not a promise about uncaptured data.
Imported MeshCore archives
are validated from their original JSON text to preserve Python's canonical
floating-point integrity. Diagnostic firmware versions are never restored.
Known optional CLI settings unsupported by the target produce visible restore
warnings while core settings can still be restored. For Companion restores,
unreadable logging state, transport failures and command errors still stop the restore.
Unstructured optional CLI settings remain available for manual comparison.

Revision-constrained ESP images are checked before erasing or writing. A
mismatch or unavailable required revision needs a separate **Flash despite
revision mismatch** acknowledgement; this never bypasses chip-family, security or flash
bounds checks. Forced transfers still do not prove that the image will boot.

### Signed-only OTAFIX

Standard OTAFIX 2.4.22 has no matching signed-only templates. The latest
[signed-only release is 2.4.18](https://github.com/mikecarper/Adafruit_nRF52_Bootloader_OTAFIX/releases/tag/S_v0.11.0-OTAFIX2.4.18).
When matching templates are available, select the exact nRF52840 board
and open **Signed-only OTAFIX bootloader**.
For command-line use, see [otafix_bootloader.py](https://github.com/mikecarper/Adafruit_nRF52_Bootloader_OTAFIX/blob/v0.11.0-OTAFIX2.4.22/tools/otafix_bootloader.py).

Generate a P-256 key and keep the downloaded PEM somewhere safe, or import a
P-256 PKCS#8 private key or SPKI public key PEM. The browser retains an imported
or generated private key as a non-exportable signing key in IndexedDB.
An imported public key lets you prepare a bootloader and sign applications
outside the flasher.

**Create key from password** creates the same P-256 key from the same
password or sentence on every device. The browser saves the key and downloads
a PEM backup. Use a unique sentence. A shared or easily guessed password
gives someone else the same signing key.

**Prepare signed-only bootloader** loads a personalized DFU ZIP into the normal
review and flash flow. It pairs the bootloader with the release SoftDevice.
After installation, load a compatible application ZIP and select
**Sign loaded application** before flashing over USB serial. Secure and Legacy
BLE DFU both require the owner's P-256 signature. USB drag-and-drop firmware
installation is disabled on this image.

If the BLE signing key is lost, generate or import its replacement and select
**Download LoRa key recovery** for the same board. Seed the resulting `.mota`
file. Use an authenticated MeshCore admin session on the target to enroll the
one-time Ed25519 public signer shown in the flasher, stage the package and confirm
the bootloader install using the target's MID and hash. Verify the updated
bootloader and remove the temporary signer. The LoRa recovery path requires a
running MeshCore application with compatible bootloader mOTA support.

### nRF52 erase and recovery

Standard and signed-only Companion bootloader updates are under **Advanced
options & troubleshooting**. Repeater and room-server application updates do
not show bootloader update controls. Dedicated recovery remains in Advanced.
The combined OTAFIX serial DFU ZIP requires reinstalling the application, and
application data may be lost. Before entering DFU, the flasher automatically
downloads a verified settings backup when it can read the running radio.
Check the download before confirming the write.

The normal nRF52 firmware list contains application-only serial DFU ZIPs in
both **Update** and **Erase & new install** modes. Embedded `with-bootloader`
variants are not offered there; bootloader replacement is a separate operation.
Deliberately supplied custom files remain available through **Custom file or
download URL**, with the existing payload, board and destructive-write checks.

Bootloader recommendations use the latest stable release of our
`mikecarper/Adafruit_nRF52_Bootloader_OTAFIX` fork, refreshed with the catalog
on deployment and every four hours. Its checksum-verified release manifest supplies exact
MeshCore hardware mappings and serial DFU ZIPs; the page checks the selected
ZIP's published size and SHA-256 before loading. Selecting exact hardware can
populate its single normal bootloader ZIP without choosing an application
artifact. Conflicting storage/board profiles still require an explicit artifact.
Normal physical-board bootloaders are never inferred from DFU USB IDs or similar
board names. Missing, ambiguous or unqualified profiles
have no automatic recommendation. If the latest-release check fails, only a
validated last-known fork snapshot may be retained, with a catalog warning;
old upstream bootloader links are not silently substituted.

The shared XIAO nRF52840 WIO application can run on standard or Sense modules.
For a connected repeater with CommonCLI, the page reads `ota bootloader status`
and selects the matching XIAO or Sense normal ZIP from the verified release
manifest only when the board ID, target ID and device name agree. When a
release lists both modules under the standard XIAO profile, the flasher offers
one shared ZIP. Older releases keep their separate downloads. A validated
`INFO_UF2.TXT` with a matching selected DFU USB ID can also identify the
installed loader. Recovery/test loaders, conflicts, missing identity or missing
release assets leave the normal recommendation empty. Older firmware may not
report this status, and some XIAO bootloaders expose no mounted INFO file;
application updates still work and a verified ZIP can be selected manually.
Installed-loader identity does not establish the physical module or carrier:
confirm those and the selected device before the separate bootloader write.

On a connected nRF52 application with an exact verified board mapping, the page
uses the read-only `get bootloader.ver` response to compare the installed
bootloader with that board's latest stable OTAFIX release. A known older or
preview bootloader offers **Prepare bootloader update** beside the connected
device; a current, newer or custom OTAFIX bootloader does not. Valid non-OTAFIX
reports, such as RAK `0.4.3` and vendor-suffixed versions, are shown by name and
offer the separate exact-board USB ZIP. Their version numbers are not compared
with OTAFIX, and a name never authorizes the firmware's embedded updater.
Unknown/unsupported
responses, older companion interfaces and DFU-only connections are reported as
unknown, never inferred from application versions, filenames or shared USB IDs.
Reading this status does not reset, enter DFU or write firmware. Preparing an
update opens the separate exact-board bootloader workflow; backup consideration
and explicit flash acknowledgement still apply.

If the current firmware cannot report `bootloader.ver`, install the selected
Keymind application normally first. After its USB application startup is
verified, the page reads `get bootloader.ver` again and asks whether to prepare
the separate update if it now reports an older OTAFIX version, a replaceable
preview or a valid non-OTAFIX version. It does not update the bootloader silently, and an unknown response
still does not count as outdated. Declining keeps the running application.
The exact application choice remains selected after a normal bootloader
transfer so it can be reinstalled through the normal same-radio USB handoff,
backup consideration and final write confirmation.

These combined SoftDevice/bootloader ZIPs require the exact compatible
application to be reinstalled afterward. Application-owned data is not
guaranteed; back up before DFU. Normal recommendations never select temporary
`R_` recovery builds. The separate **Temporary R_ recovery bridge** picker starts
blank. Optional detection can select a unique reviewed DFU USB hint for the
**currently installed bootloader profile**, never the physical target board.
USB mappings are scoped to the reviewed release and full profile inventory;
shared IDs, unknown releases or unreviewed profiles require manual selection.
Web Serial cannot read USB product names or query a model through Legacy DFU.
If known, enter the exact installed name/profile under **Match installed
bootloader** (for example `GAT562BOOT` or `gat562`). Shared names like `XIAO_DFU`
remain ambiguous unless other reviewed evidence disambiguates them. Contradictory
evidence never chooses a profile. These are selection hints, not proof of the
installed version or physical board, and never load or flash a ZIP automatically.

The latest release's recovery bundle and each inner serial DFU ZIP are checked
against their hashes and inventory before use. If browser downloads are blocked,
use **Download recovery bundle**, choose that exact local bundle, and load the
selected profile again. The normal picker remains independent if recovery
metadata is unavailable; verified cached recovery metadata is labelled as such.
No recovery binaries are hosted on Pages or saved in the public catalog.

Every recognized recovery write requires **RECOVERY &lt;profile&gt;**, followed by
the existing independent board override and destructive-write acknowledgements
when applicable. After transfer, select the same radio's new DFU port and install
the normal bootloader for the actual physical board, then its compatible
application. For a RAK4631 showing `GAT562BOOT`, the first bridge is `gat562`,
not RAK4631. Recovery relaxes on-device board/version guards; do not leave it
installed. Transfer completion is not activation or installed-identity proof.
Existing payload/connected-board checks remain in force.

Choose **Erase, reconnect, then write selected ZIP**. The final firmware and
the selected board's erase ZIP are validated before erase. Use the published
erase choice or its exact local ZIP if browser downloads are blocked. Only
application erase packages qualify; bootloader/SoftDevice components cannot be
used as the guided erase step. Official v6/v7 erase utilities and the five
published QSPI formatters (ThinkNode M1, T-Echo, Wio Tracker L1, XIAO nRF52 and
Nano G2 Ultra) are recognized by their payload hashes even after renaming or
repacking. A name-marked custom eraser requires an
additional **Use custom erase utility** acknowledgement, not an automatic trust decision.
Erase packages require destructive acknowledgement even when
their DFU manifest calls them an `application`.

Missing provider erase/bootloader hints use official metadata only for an
exact hardware-name and architecture match. Existing provider hints win;
conflicting official hints or unmatched boards require manual selection.
This also works with validated older catalog caches. Serial DFU waits up to
10 seconds per acknowledgement by default; transport callers can supply a
validated `ackTimeoutMs` instead of relying on short fixed ACK waits.

Protected RAK checks examine embedded payload identity and retained pre-DFU
board evidence, not just filenames. Unknown or conflicting evidence requires
a directional, one-write override. That override is separate from the wipe
acknowledgement; neither is a permanent bypass.

The two verified official generic nRF52 erase applications (SoftDevice v6/v7)
are board-neutral: their exact BIN SHA-256 and application-only DFU shape avoid
a false RAK board-mismatch prompt. They remain destructive and still require
wipe confirmation. They never establish board identity or bypass the final
firmware/bootloader check. Custom erasers and board-specific QSPI formatters do
not inherit this exception. Deployment checks exercise both canonical mirrored
ZIPs against RAK3401 and RAK4631 without opening a USB port.

After each reset/handoff, explicitly choose the **same physical radio** and
confirm it. The browser cannot compare physical USB serial numbers. After
erase, the final ZIP remains loaded, but no final write occurs until you
reselect its DFU port, inspect again and confirm the write. Recovery state
records only public filenames/hashes and board hints; if the page reloads,
select the original exact final ZIP. Do not disconnect power during recovery.
Successful final bootloader/SoftDevice transfers also release the pending
recovery state so a subsequent application can be selected. They do not claim
that an application or the new bootloader has started successfully.

### Backup compatibility and physical-target checks

Ordinary MeshCore browser downloads use `org.meshfirmware.meshcore-backup/v1`, the native
script archive format. The exact Python serializer seals the archive inside
WebAssembly; the exact validator verifies it before download. Existing script
archives and older browser-format archives still import into this page.

Web Serial exposes VID/PID and port permission, **not** USB serial/location.
The archive explicitly records `browser-port-permission` attestation and null
physical-identity fields; it never invents a physical serial. Updated
`restore.cmd` can use these companion archives, but prompts for the exact
connected target USB serial. The Python restore helper requires
`--target-serial` for a browser capture; moving to a different model also
requires `--new-hardware`. Hardware, public identity, private-key proof and
explicit identity-replacement checks remain in force.
Valid negative TX powers use signed comparisons against the target maximum.
Legacy browser archives receive contact type, coordinate and path validation
before any restore write, in addition to checksum and identity checks.

CommonCLI settings are captured through exposed USB queries and restored through
this page's **Import JSON** flow below. This does not add CommonCLI restore to
`restore.cmd`: the native Python archive's executor flag remains false, and the
browser performs its own reviewed, explicitly confirmed serial operations.
Missing private identity or unavailable required sections cannot become a
complete restore merely because the archive checksum is valid. Files are
downloaded through the browser: the page cannot prove the download reached
disk or set the file permissions, so keep the archive in a private location.
After a validated capture, its exact JSON can also be copied from a read-only
text box in the save-confirmation prompt or under **Backup & restore**. These
copies remain in page memory only, not browser storage, and may contain private
identity and channel secrets. Use **Clear text** to remove the displayed copies;
the prompt's copy is cleared when it closes. Copying is not proof that a private
file was saved, and clearing the text does not recall anything already copied
to the system clipboard or delete a downloaded backup.

### Wadamesh backup and restore

Open **Backup & restore -> Wadamesh settings backup**. Choose the running
device's application USB port and click **Back up Wadamesh**. Normal automatic
backup also recognizes the reviewed Wadamesh/Meshcomod protocol profile.
The private identity is checked against the public key. The backup preserves:

- Identity, node name, channels and channel secrets, contacts and route paths.
- Frequency, bandwidth, spreading factor, coding rate, signed TX power,
  advertised position, location policy, telemetry modes and multiple ACKs.
- BLE PIN, client repeat, path hash mode, manual/automatic contact-add rules
  and maximum hops, radio tuning, default flood scope and exposed custom/sensor
  settings such as GPS enable/interval, when the firmware provides them.
- Device/firmware information, battery/storage diagnostics and individually
  reported optional CLI settings. Unsupported settings are listed explicitly.

Current Wadamesh builds hold 2,000 contacts and 40 channels, but the one-byte
capacity reply wraps to 464. The browser supports the full 2,000 only when the
exact reviewed layout and firmware's own Meshcomod/Wadamesh version reply
agree. Restore independently checks the live target, existing contacts and
combined capacity before writing. Large USB bursts are read in bounded chunks.
The older generic eight-line `get` summary is not mistaken for support for
Bluetooth names, logging, credentials or other individual preferences.

Wadamesh downloads keep the browser's `org.meshfirmware.web-backup/v1` archive
with role `companion` and a versioned `wadamesh` saved-files record, preserving
the full contact inventory and original files. Use **Import JSON**, review the
preview and click **Review & restore settings** to restore over USB. Changed
identity requires explicit replacement; a different board requires migration
selection. Supported writes are checked by reading them back, including repeat
and path hash. A failed readback stops the restore; earlier writes may already
have applied. Unexposed settings are never guessed or sent as arbitrary commands.

**Add Wadamesh data folder** preserves display, keyboard, language, theme,
notification, GPS/UI and saved Wi-Fi preferences as original files. Select the
`meshcomod` folder from the SD card, or an exported `prefs` folder from internal
storage. Both roots can be added, one at a time. The original primary identity
file, when included, must match the USB identity; it can supply the private key
if USB export was disabled. Files keep their original paths, bytes and SHA-256
hashes. Maps, message history, tracks, logs and files outside these roots are
excluded, with limits of 256 files, 1 MiB per file and 4 MiB total. Smaller
settings files are prioritized when limits are reached, and exclusions are
reported. A folder capture replaces a previous snapshot of that same root.

These UI/Wi-Fi files are not exposed by the current USB API. Use **Download
saved files**, extract the ZIP and copy the original folders back while the
device is off, on the same device and storage layout. The page does not write
internal filesystems or raw flash to restore them, and does not claim USB
restored those preferences. Older NVS-only settings require a firmware-side
export/migration before they can be included as files.

**Download Wadamesh settings** makes `meshcore-backup.json` for Wadamesh's
on-device **Import settings**: identity, name, radio, position, channel slots
and contacts. Empty channel slots are retained to preserve channel numbering.
That importer does not restore routes, BLE PIN, repeat/path hash, telemetry,
sensor settings or original UI files; keep the browser archive for the fuller
USB restore. Backups may contain private keys, channel secrets and Wi-Fi
credentials. They stay in page memory and downloaded files; keep them private.
This is a settings backup, not a firmware or whole-flash image. The Wadamesh
workflow is covered by protocol and browser tests; a live Wadamesh device
restore has not yet been verified.

### Ripple standalone backup and Wadamesh identity restore

Open **Backup & restore**, then **Ripple standalone backup**. Keep Ripple
running normally and click **Back up Ripple**. Choose its built-in USB device
in desktop Chrome or Edge. This path uses WebUSB on ESP32-S3, not the
Companion export commands. It reads the chip MAC, identifies the running
Ripple build and recovers the loaded identity. The 64-byte expanded private
key must reproduce the public key stored beside it. Different matching
identities stop the operation instead of selecting one arbitrarily.

The device restarts normally before key searching and file handling. The
USB debug library temporarily disables watchdogs on attach; a normal restart
lets firmware initialization restore the runtime settings. If restart fails,
backup reports the failure and asks for a manual restart before retrying.
No firmware image is installed, no flash is erased and no radio parameters
are changed. The general memory capture is discarded; it is not placed in
the backup or operation log. USB backup needs accessible built-in USB/JTAG;
an external USB/UART adapter and locked debug access cannot provide it.
If USB backup is unavailable, use **Add Ripple SD folder** with the card
connected to the computer. A file-only backup also requires a verified
private/public identity pair in the selected original files.

**Add Ripple SD folder** can enrich the USB backup with original settings,
contacts and channel files. The USB identity must match an identity found on
the card when one is present. These files stay in their original format;
the page does not guess undocumented Ripple layouts or convert preferences
to Companion settings. Maps, tracks and files outside the Ripple folder are
excluded. Limits are 256 files, 1 MiB each and 4 MiB in total. Every included
file has a size and SHA-256 check. **Download SD files** produces a ZIP with
the original `ripple/` paths for copying to the card while the device is off.

Ripple downloads use `org.meshfirmware.web-backup/v1` with role `ripple`,
not the native script archive. **Import JSON** verifies the archive and key
before offering an identity-only restore to MeshCore Companion or Wadamesh.
Replacing another identity requires the existing replacement checkbox and
restore confirmation. The target's public key is read again after import;
an acknowledgement alone does not count as success. This uses the same
private-key import command that Wadamesh enables in its Companion API.

**Download Wadamesh identity** is an alternative for Wadamesh's on-device
**Import settings**. Copy the downloaded `meshcore-backup.json` to its SD
card. The file contains only `public_key` and `private_key`; absent radio,
position, contact and channel sections leave those settings untouched.
**Download private key** exports the verified 128-character expanded key.
Both downloads contain secrets; keep them privately on your computer.

To use a USB Ripple backup before flashing, select its backup interface in
the override and prepare the update. The factory MAC in the backup must
match the connected ESP32 before preparation and again before writing.
An SD-only backup cannot establish that physical USB identity. Backups are
kept only in page memory and downloads, never uploaded or stored in browser
preferences. A key-only backup is explicitly distinguished from saved SD
files and is never labelled a complete flash or whole-device backup.

### Import JSON and restore repeater settings

Open **Backup & restore → Import JSON**, choose a downloaded script or browser
backup, then select the target radio's application USB port. Importing only
validates the archive and displays a **Restore preview**; it does not open a
serial port or write settings. Review the supported operations and skipped
settings, then press **Review & restore settings** and confirm with the button.
The archive stays on this computer. Firmware versions, partition layout, unread
messages, logs and arbitrary commands embedded in JSON are never restored.

**Selective import** in **Backup & restore** compares an imported JSON
backup with the connected radio before writing. Use USB for repeaters,
room servers and sensors. Companion backups and MeshCore app configs
also work over Bluetooth. The picker selects differences by default.
Use **Clear** to start with nothing selected, choose the settings,
channels or contacts you want, then choose **Review selected**.
Passwords, PINs and keys stay hidden. Replacing an identity requires
its separate checkbox. Ripple exports contain only an identity for restore.

Selective import merges individual channels by key or hashtag and adds
or updates selected contacts. Other slots are retained. Settings that
share a radio command preserve the unchecked values from the radio.
The public region map and access permissions are separate merge groups.

Repeater/CommonCLI backups now read the available core settings plus USB logging,
logging-always/debug, Bluetooth state/name, CAD settings, RX/FEM gain, RX power
saving, display rotation, power saving, and locally exposed administrator,
guest and Wi-Fi credentials. Unsupported or failed queries are identified rather
than silently marked complete. Contact/channel inventories are not applicable
to this role. Complete public region snapshots include hierarchy, flood
permissions (including the wildcard), home and default scope. Regions and a
recognized ACL are merged without deleting unrelated target entries. Old raw
region text and other unstructured snapshots remain available for manual
comparison; no setting absent from the original backup is invented.

New Keymind firmware provides a small, read-only `get config.cap` report for
board/role-specific settings. Backup skips settings confirmed not applicable or
fixed without a readable preference, rather than calling them missing. Readable
diagnostics are still queried and real read failures remain visible. Older or
unrecognized firmware keeps the existing getter probes; missing capability
metadata never implies support or permission to write. The report is preserved
in the JSON without containing setting values or secrets.

Region capture preserves the firmware export's indentation and terminal newline,
checks the complete tree is below its 159-byte truncation boundary, and queries
home/default and individual region records for agreement. Saturated, ambiguous
or unsupported exports remain explicitly incomplete. Private `$` region transport
keys are not exposed by this CLI and are not invented. A new backup is needed
for full region restore when an older JSON contains only the raw tree and no
verified home/default metadata.

Region restore validates names, parents, cycles and the merged map before writes,
creates parents before children, reapplies flood policies after default-scope
selection, saves, and reads the map and selections back. It runs before radio2
settings because a default-scope change can reconcile radio2 automatically.
No interactive `region load`, arbitrary definition text, automatic region
deletion or reboot is used. Large maps that the current firmware cannot export
completely are reported rather than silently restored from truncated text.

Restore uses allowlisted getter/setter pairs, never the archive's command text or
`restore_method` metadata as a script. It checks the selected target's public
identity, role and available board model, probes supported settings before
writing, and reads each applied value back. If a setting fails, the flasher
checks the radio’s identity again and continues with independent settings.
The report lists failures first, followed by restored, unchanged and skipped
settings. It omits private values. Choose **Retry failed settings** to try
those settings again on the same radio. The flasher checks the target and
reads the current values again. It never repeats a private identity write.
A malformed backup, a lost USB connection
or a change of target stops the restore.

The region map is restored as one group. The flasher waits up to 12 seconds
for `region save` and verifies the map after the radio acknowledges the save.
If the save fails or goes unanswered, changes may be active only until restart.
Keep the JSON and check the regions after restarting. There is no need to
erase or reflash the radio to retry a settings restore.

**Moving to different hardware** must be selected deliberately; hardware-specific
TX power, gain/CAD, RX power-saving, display and power-saving preferences are
retained on the new board rather than copied blindly. **Explicitly replace the
target identity** is a separate unchecked choice. If CommonCLI accepts a saved
private identity replacement, it is staged until a **manual reboot**; the page
does not reboot the radio or claim the replacement is already active. Reconnect
after reboot and verify the expected identity before using that radio.

New Keymind firmware also exports the saved primary-radio preference through
`get radio.preamble`: `auto` or 8–65528 symbols. Backup preserves it separately
from the radio tuple, and restore uses the existing fifth `set radio` field with
readback verification. CommonCLI keeps the target's primary radio unchanged if
a saved preamble cannot be verified there; unrelated settings can still restore.
Companion reports an unsupported preamble as skipped while retaining its existing
binary core-settings restore. For older CommonCLI backups without this getter,
the preview still warns that the four-field tuple selects **automatic preamble**;
no custom length is invented. Secondary-radio preamble and other settings are
restored only when their saved replies can be parsed and the target supports
them. Firmware/bootloader files, stored messages, runtime logs and values without
an export command are not recreated by a settings restore.

### Settings-preserving partition expansion

The unchanged `tools/meshcore_partition_expansion.py` validator runs inside
Pyodide WebAssembly on demand. Only reviewed exact ESP32/C3/S3 board/role/release
packages qualify. Unsupported layouts/chips do not silently become full wipes.

For current published releases, the exact migration ZIP and release inventory
download from the verified site mirror during inspection. No local ZIP selection
is needed in the normal path. A bounded in-memory least-recently-used cache lets
additional boards/releases be prepared in the same tab without a forced reload.

The page reads the physical table, NVS and OTA state; the exact validator
selects a release-pinned USB-safe middle firmware and binds the plan to the
physical chip MAC and final firmware SHA-256. The public plan and bridge are
persisted in this browser's IndexedDB **before** bridge writes. Raw NVS/OTA
snapshots and private backups are memory-only, not stored in that cache.

For a fresh supported update, **Review & flash** asks once with **Expand & flash
firmware**. This memory-only approval covers the exact chip MAC, bridge, expanded
table, final firmware hashes, required restarts and read-only startup checks.
It automatically writes/verifies the bridge, waits for expansion, verifies the
new table/restoration flags/OTA state, then writes/verifies/restarts the original
final firmware. It applies even if the optional automatic-finish box is off.
Backup save/skip decisions still happen before entering ROM.

Keep power, this tab, browser profile and its storage available. Native USB
bridges return to ROM automatically, always inspected without another reset.
The exact already-selected port resumes on its reconnect event; the page never
scans for or substitutes another radio. If a new USB interface needs browser
permission, choose the same radio with **Choose USB port**; no repeated
Prepare/Flash/Reset presses or redundant handoff confirmations are needed.
Classic USB-UART bridges first report the exact MAC-bound settled status,
then automatically re-enter ROM once for final verification and writing.
ESP32-C3/S3 bridges can return to ROM themselves behind a persistent USB serial
adapter; the page waits on that same granted port for up to 180 seconds using
no-reset ROM checks. A newly selected port never inherits automatic reset
permission from the original UART port.

**Stop automatic continuation** stops future stages at a safe boundary; it does
not interrupt an active write. Any failed proof or transport error revokes the
approval without automatically retrying a write/reset. Pending recovery markers
remain. Reloading never restores write authorization; interrupted/resumed
migrations and compatibility overrides use the existing manual checks. After
the final restart, read-only application readiness is retried for up to 120 seconds. Public identity
must match when captured; without it, startup is reported with explicitly
limited identity verification, not proof of the physical application device.

If the page closed before starting a verified bridge, choose its original
firmware and ROM port without resetting, then use **Recover verified bridge
start**. The page revalidates the cached package and every on-device bridge
slot before allowing one reset. A partial/mismatched bridge is not reset.
Do not clear browser storage during recovery. Lost power during table rewriting
can still require physical access; there is no atomic/brick-proof claim.

An interrupted bridge write against the unchanged original partition table can
resume its original plan; a completed target layout still needs final migration
verification. An interrupted transfer never clears the pending migration.

### Interrupted ESP writes

After a transport failure, reselect **the same physical device** already in ROM
using **no reset**, then inspect the original image again. The recovery
descriptor binds the chip MAC, image, layout and write ranges. A separate
**Retry write in chunks** acknowledgement permits 16 KiB writes with independent MD5
readback, for at most three explicitly reselected recovery attempts. It does
not silently choose a port, reset the device or repeat a whole-chip erase.
An uncertain erase completion requires a separately authorized fresh install.
Use **Discard ESP retry record** with **DISCARD RETRY STATE** to clear only the
public browser retry descriptor after an uncertain erase or exhausted retries.
This sends no device commands, changes no on-device bytes and never clears a
pending partition migration. A fresh attempt requires reselection, inspection
and the normal write/wipe acknowledgements again.

## Build and test

Node 24 and pnpm 11.25.0:

```sh
cd web
pnpm install --frozen-lockfile --ignore-scripts
pnpm test
node scripts/catalog.mjs
node scripts/check-catalog.mjs
node scripts/mirror.mjs
pnpm build
node scripts/check-dist.mjs
pnpm preview
```

Only `web/dist` is published. The build copies an explicit runtime/validator
allowlist; an artifact check refuses backup names, credentials, source maps,
symlinks or unexpected root files. The workflow never publishes the repository
root. Runtime dependencies are pinned; third-party licenses ship with the app.
`public/firmware/` is generated and ignored by Git. The mirror builder accepts
verified assets from explicitly public GitHub repositories, plus the seven
exact hash-pinned official erase/format utilities. It checks release metadata
or registry pins and payload bytes, and refuses deployment below 90% current
GitHub-application coverage. The builder retries temporary network failures
up to three times per request, with a limit of 32 retries across the build.
It waits 1, 2 and 4 seconds between attempts and honors longer server delays
up to 60 seconds. If a required migration file remains unavailable or a
checksum fails, the current deployment stays in place.
Publication checks every mirrored file and keeps
the complete site below 950 MB; no local device files are mirror inputs.
The catalog and its compressed last-known cache contain public release metadata
only. Browser storage is not a substitute for a downloaded private backup.

### Reviewed USB history

`src/data/usb-connection-map.json` is bundled at build time, without an extra
startup download. The checked-in public inventory records exact release
manifests, source revisions, environments and sampled embedded-version evidence.
The generator resolves pinned source build flags and in-repository board
definitions. Missing external board definitions, uncertain primary-console
aliases and unresolved profiles stay explicitly unknown; a missing entry never
authorizes a guessed reset. The initial snapshot retains 2,081 profiles across
14 exact version/source builds, including unknown rows that prevent false
consensus. Existing exact nRF52/UART detection remains independent of this map.

To review and regenerate it, use a MeshCore checkout containing the pinned
source objects (these commands do not build or touch devices):

```sh
node scripts/collect-usb-connection-inventory.mjs --checkout=/path/to/MeshCore --output=scripts/usb-connection-inventory.json
node scripts/build-usb-connection-map.mjs --source-checkout /path/to/MeshCore
node --test test/usb-connection-*.test.js
```

Review changed provenance and unresolved coverage before committing. The normal
site build does not fetch source or regenerate trusted mappings automatically.

References: [official MeshCore flasher](https://github.com/meshcore-dev/flasher.meshcore.io),
[Espressif esptool-js](https://github.com/espressif/esptool-js),
[Web Serial](https://developer.chrome.com/docs/capabilities/serial).
