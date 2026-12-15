# Recover a boot-looping ESP32 over USB

If the radio keeps restarting or its USB port disappears, use a **USB data
cable** and the desktop recovery wizard. It talks directly to the ESP32's
built-in downloader even when the application won't start.

**Wait for any active flash or partition migration to finish before resetting.**
Close the web flasher and any serial console using the radio before running a script.

**Already in download mode?** To try the installed firmware again, release
**BOOT** and tap **RESET** once. This doesn't erase anything. If the radio
keeps restarting, follow the steps below.

## If the USB port keeps disappearing

1. With USB connected, hold **BOOT** (also labeled **PRG** or **FLASH**).
2. Keep holding **BOOT** while you press and release **RESET** (**RST** or **EN**).
3. Release **BOOT**. Wait for the USB port to appear. Its name or COM number
   may change. Entering download mode alone doesn't erase settings.

If there's no reset button and USB is the only power source, hold **BOOT**
while plugging in USB, then release it. For other button layouts, check your
board's instructions. See [Espressif's manual bootloader guide](https://docs.espressif.com/projects/esptool/en/latest/esp32/advanced-topics/boot-mode-selection.html#manual-bootloader).

If USB still disappears in download mode, stop before writing. Check the
power supply and try a known-good USB data cable directly on the computer.
If USB stays connected there but cycles during normal startup, save the first
reset reason and any panic or brownout lines from the serial console.
Keep passwords, private keys and the backup file private.

## Station G3 with ESP32-S3

Keep the [G3 motherboard powered separately](https://meshcore.ca/hardware/station-g3/)
and connect the laptop to the MCU board’s USB data port. Leave the antenna connected.

* If the application answers `ver`, keep your original backup. Check which
  setting failed and retry the restore on the same radio once USB is stable.
  A restore error alone does not call for another erase.
* If the console reports **Station G3 radio unavailable** and **USB recovery
  is active**, press Enter, then send `!g3 help` and `!g3 get radio.slot`.
  If the wrong socket was forced, use `!g3 set radio.slot auto`, check the
  reply, then send `!g3 reboot`. This [G3 recovery console](https://github.com/mikecarper/MeshCore/blob/d63a64a0/variants/station_g3_esp32/StationG3BootRecovery.cpp)
  selects the physical radio socket. It leaves the firmware partitions alone.
* If normal startup keeps failing and USB is stable in download mode, use
  **Keep settings** below with a known-working **Station G3 ESP32** build
  for your role and layout. Verify startup before attempting a restore.

## Run the recovery wizard

Use [Python 3.10 or newer](https://www.python.org/downloads/) and choose one
option below. If a script opens as text, save it with the filename shown.

| Computer | Download and run |
| --- | --- |
| Windows | Save [firmware.cmd](https://github.com/mikecarper/meshfirmware/blob/main/firmware.cmd?raw=true), double-click it and choose **4. Recovery and diagnostics** > **3. Recover boot-looping ESP32**. |
| Linux | Save [mcfirmware.sh](https://github.com/mikecarper/meshfirmware/blob/main/mcfirmware.sh?raw=true) and run `bash mcfirmware.sh --recover-esp32` in its folder. |
| macOS or standalone | Extract the [complete recovery ZIP](https://github.com/mikecarper/meshfirmware/releases/download/esp32-recovery-v1.1/ESP32-USB-Recovery-v1.1.zip). In the extracted folder, run `sh recover-esp32.sh` on macOS/Linux or double-click `recover-esp32.cmd` on Windows. Keep the `tools` folder alongside the scripts. |

1. Start with **Keep settings (matching layout)**. It makes no backup.
   **Reset only** restarts the board without writing firmware. **Factory reset**
   erases the radio's identity, settings and files.
2. For a reinstall, choose the exact board variant, provider, role and firmware
   from the catalog, or supply a merged USB `.bin`. The ESP32 chip alone
   can't identify your radio chip, display or pin layout.
3. If you used the buttons above, choose **Already entered BOOT mode with buttons**.
   Otherwise choose **Try automatic USB reset**. Select the radio's current USB port.
4. Check the board and operation, then type `RECOVER` to confirm.
   Only type `ERASE` if you intend to factory reset.
5. Keep USB and power connected through verification and the startup check.
   If the radio stays in download mode after the tool finishes, release **BOOT**
   and tap **RESET** once.

Recovery supports ESP32, S2, S3, C2, C3, C6 and the other ESP32 families supported
by the included esptool 5.1.0. The tool checks the image chip against the detected
chip and checks physical flash capacity. It retains the firmware's flash mode
and clock settings.

## What is preserved

**Keep settings** requires the existing partition table to match the selected
firmware. It writes and verifies the first-boot application and bootloader,
then clears OTA selection to boot that application. It keeps the partition
table, NVS, filesystems and other application slots. NVS and partition-table
bytes are checked again before startup. No backup is made.

If the layout differs, it stops before writing. The wizard offers an explicit
factory reset in the same session; it never silently erases or migrates data.
Use the existing migration workflow if an older layout's settings must be kept.
A replacement firmware version may interpret saved settings differently.

**Factory reset** erases all flash, including identity, passwords, WiFi/radio
settings and files, then installs the complete merged image and its layout.
It clears any old boot-slot selection after verification so the checked
first-boot application starts.
Reconfigure the node for your network before deployment.

**Reset only** exits ROM download mode without installing or erasing firmware.
The S3 native-USB workaround is used only on S3. Other families use esptool's
chip-specific reset implementation. No eFuses are changed.

## Standalone scripts and command-line use

The [Windows launcher](recover-esp32.cmd) and [macOS/Linux launcher](recover-esp32.sh)
need the rest of the [recovery ZIP](https://github.com/mikecarper/meshfirmware/releases/download/esp32-recovery-v1.1/ESP32-USB-Recovery-v1.1.zip).
Linux may also need its `python3-venv` package. USB tools are installed in a separate user cache.
The catalog and first tool installation require internet access.

```sh
bash mcfirmware.sh --recover-esp32
sh recover-esp32.sh --firmware /path/to/board-merged.bin --port /dev/ttyUSB0 --manual-boot
sh recover-esp32.sh --firmware /path/to/board-merged.bin --prepare-only
sh recover-esp32.sh --reset-only --port /dev/ttyACM0 --manual-boot
```

```bat
recover-esp32.cmd --firmware "C:\Downloads\board-merged.bin" --port COM5 --manual-boot
```

Add `--factory-reset` only to deliberately erase everything. `--sha256 HASH`
checks a known publisher checksum. Custom builds with a nonstandard partition
table location can use `--partition-offset 0x...`.

Merged files starting at zero or at the chip's bootloader offset are recognized
from their contents. An application-only WiFi-update BIN cannot repair a broken
boot layout and is rejected. Secure-boot/encrypted devices need their own signed
recovery process. Raw firmware images must contain a valid bootloader, partition
table and first-boot application; multi-file ZIPs and UF2 files are not accepted.

The tool verifies image checksums/digests and each flash write. It then checks
startup for 25 seconds. Known MeshCore firmware is queried through its ASCII CLI;
other firmware is observed without sending application commands. Use
`--protocol meshcore` for older local MeshCore images without embedded identity.
Binary-only companions and other firmware may need a manual application check.
**A successful write or visible USB port alone is not reported as recovered.**
Exit 2 means startup was not confirmed; inspect the device and saved startup log.
Logs can contain node names, WiFi SSIDs and packet traffic; review before sharing.

The older [Station G2/G3 rollback scripts](STATION-RECOVERY.md) remain available
for the pinned 1.18.0.1 recovery images.
