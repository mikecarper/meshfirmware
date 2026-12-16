# RAK3401 recovery tests on December 16, 2026

These tests exercise the failure paths in the [December 15 reproduction](rak3401-dfu-2026-12-15.md).
The original reporter's application ZIP and transfer log are unknown. This
report covers local preview builds. It does not qualify a release artifact.

## Findings

Two independent failures were repeatable on released 2.4.16.

- A successful OEM Bluetooth bootloader copy left a pending record with a
  zero CRC. The new loader rejected that record on every restart, even
  when both installed components matched the staged bytes exactly.
- A separate application transfer using 20-byte Legacy Bluetooth packets
  could trip the S140 Bluetooth stack on the first large flash write. A
  retry could fail even when the radio started with a working application
  and no pending bootloader copy.

The preview only finalizes the old zero-CRC record after comparing both
installed components to the staged image. It splits flash writes into
256-byte pieces, lets pending writes drain before reusing buffers and
processes queued low-voltage events before Bluetooth packets.

## Hardware and images

One Mercerwood Mesh RAK3401 Auto, profile `0x54177DC5`, S140 6.1.1
(`0xB6`), 712,704 bytes of application space. The Pi checked the board by
SWD hardware ID and USB serial number and location. Bluetooth selection was
restricted to the bench radio's addresses and checked against the expected
advertisement and service.

| Image | Size in bytes | SHA-256 of ZIP |
| --- | ---: | --- |
| [OTAFIX source](https://github.com/mikecarper/Adafruit_nRF52_Bootloader_OTAFIX/commit/2828f61e12db02424a915ae0d393def8f752ffed), Make build `0x02041101`, combined S140 and bootloader | 191,976 | `71a23a7369ae43ebae7f6899f6a41ae14f2c79e98a83e0f37de011bf2fb0a0f7` |
| Same base with Bluetooth recovery fix, `0x02041102` | 191,976 | `9f19068f7731f762ef9a3b08eb81ef5a3ce23c06a158617d9572fb71f15e62a0` |
| Same base with both recovery and transport reporting fixes, `0x02041103` | 191,976 | `d6352190706e1cf878761fa7ab4b7f4d197edf2a301b321d5f9f7b221b71045a` |
| Same base with the write size limit, `0x02041104` | 191,976 | `a44a2c77624594e1467948b1e8638d7879eb924e891d57dfc4dc6d91043c4d53` |
| With buffer wait and power event priority, `0x02041105` | 191,976 | `197b997742f976b1529a1fa8444c0d73cad4df11febb7166e4586ec5574bb008` |
| With the Secure DFU power check, `0x02041106` | 191,976 | `241dd49af330828f475608296e5b7bca4dbd20226501b149a177ad5dd4c195ef` |
| Official RAK3401 repeater `a292187`, Legacy package | 440,068 | `d1ad20ad95dec89e588e90bca6db644e5d975a3d42859aab00301ce479ff33d9` |
| Keymind Cascade RAK3401 repeater `b1c50171`, serial/Legacy package | 710,296 | `2f4bccd89f91ae79521a1a5ae0e79626f3b5a784e79387faf81ccc9c76577243` |
| Same application, Secure DFU test package | 710,296 | `ee90d1dbfa450e58418937fada666678911454615397e8b3892aeff600dae859` |

The build names include the nearest Git tag. Identify previews by the
packed test version and ZIP digest. The tested production source for
preview.5 is in OTAFIX commit `65a6de3` and preview.6 in `18bf0cf`.
The RAK3401 Auto preview.6 bootloader occupies 40,483 executable bytes,
with 301 bytes free. Its 40,960-byte padded bootloader image has SHA-256
`d9b45489da8eb3f159cddb1d50f9d21b912c1bb573307d9f1023b2c9458f7272`.

## Bluetooth bootloader install followed by USB application recovery

This matrix used preview.1. Start each run from the working repeater. Set up the earlier loaders via SWD
on the same board and stack. For the application handoff, send `start ota`
over USB, connect to the application's Bluetooth service and request DFU.
Use Legacy Bluetooth DFU for the combined ZIP. After activation, independently
read the loader profile and application state using the flasher's USB protocol
from `b29ae88` over a serial bridge. Install the application separately.

An upgrade passes only after the application answers `board`, `ver` and
`get bootloader.ver` and answers them again after a hardware debugger reset.
Compare the stack, bootloader, application, UICR and all eight stored files
against the expected bytes. A disconnect or DFU success alone cannot pass.

| Starting loader | Bluetooth transfer through disconnect | Boot, reset and readback |
| --- | ---: | --- |
| RAK OEM 0.4.2 | 135.3 s | Boot and reset passed. See file comparison below. |
| 0.9.2-OTAFIX2.3-BP1.4 | 98.3 s | Passed |
| OTAFIX 2.4.12 | 36.2 s | Passed |
| OTAFIX 2.4.15 | 37.5 s | Passed |
| OTAFIX 2.4.16 | 38.2 s | Passed |

The original repeater returned ATT error 14 during the buttonless request
and then advertised its DFU service. The loader accepted the transfer.
Check for the returning DFU device before assuming that the request failed.
After the combined update the board reported no validated application.
It required a separate, compatible application ZIP.

The shared OEM loader identifies itself as WisBlock RAK4631. The physical
radio was the same RAK3401. For this loader, the debugger requested Bluetooth
DFU entry with a software reset. Transfer used 20-byte packets.
After the direct OEM-to-preview run, seven files including identity and
preferences were byte-identical to the initial baseline. The eighth,
`regulator_v1`, differed only in the fallback mask (0 to 3) and its checksum.
MeshCore uses that mask for MCU and radio regulator recovery. The configured
modes were unchanged. Repeated debugger resets are a possible contributor.
The timing of the change was not isolated.

## Upgrade from a failed OEM-to-2.4.16 installation

1. Started with the working repeater and OEM 0.4.2. Transferred the released
   2.4.16 combined ZIP over Legacy Bluetooth in 135.5 seconds. Its SHA-256 was
   `b5894a3f7bc7afd6074f192ee996efce13ce27b2028ef914c9011f44cad7e804`.
2. Reproduced the [legacy handoff failure](https://github.com/mikecarper/Adafruit_nRF52_Bootloader_OTAFIX/blob/2828f61e12db02424a915ae0d393def8f752ffed/docs/rak3401-legacy-handoff.md).
   The loader's pending record at `0xFF000` stored a zero checksum. The ZIP
   contained CRC16 `0x2A11`. The record survived reset. All 191,976 staged
   bytes, the installed S140 and the installed bootloader matched the ZIP.
   The first debugger-side CRC attempt on a running CPU halted it. That
   USB timeout was excluded. Repeated the checks after reset using a flash
   dump and host-side comparisons.
3. Two USB reads on 2.4.16 returned **Last update failed · USB · image rejected**,
   no bootable application and no boot-loop flag. The transfer itself was
   Bluetooth. The last-update field differed from the separate failure counter,
   which was zero. A requested Bluetooth entry and two scans yielded no
   matching advertisement with the USB host attached. The pending record
   remained identical.
4. Installed the combined preview over USB DFU directly in that state.
   No intervening erase, application flash or debugger repair. The pending
   record cleared. Both before and after a reset, USB showed **Last update
   transfer saved** and no validated application.
5. Flashed the 710,296-byte application over USB. Verified the running
   repeater, version `b1c50171` and loader version twice across reset.
   The flash dump matched the expected application CRC32 `D2F998F5`,
   loader, stack and UICR. All eight files matched the failed-state snapshot.

## Why retrying and erasing could both fail

Replayed the exact 2.4.16 failure from a flash snapshot on the same radio.
The original flasher (`1533d12`) tried the 743,280-byte bundled application
twice. Both attempts timed out after about 47 seconds with zero application
bytes acknowledged. The device reported insufficient space. A factory
erase cannot increase the 712,704-byte limit.

After installing the 59,744-byte S140 v6 erase utility, 2.4.16 reported a
current image. Starting it returned to DFU after 2.71 seconds. Readback
matched the eraser. That explains how a board can report a bootable image
while MeshCore never starts. The patched flasher stopped the oversized
retry before START. See the [package digests](rak3401-dfu-2026-12-15.md).

The 2.4.16 board accepted preview.1 over Legacy Bluetooth in 38.2 seconds
after the erase. Sending the official repeater ZIP's 14-byte Legacy
command to the Secure service returned `60 04 05` (invalid object).
On reconnect the preview retained zero command bytes. The patched
Secure DFU sender also blocked the oversized application before SELECT.

During a subsequent Secure BLE application transfer the Pi's Bluetooth
controller stalled at 546,748 bytes. The operator restarted the Pi's
Bluetooth driver and the sender. The radio stayed powered. After offset
and CRC checks the sender resumed at 546,748. A second, deliberate drop
at 699,200 bytes recovered automatically. The repeater booted, passed
the reset check and matched all 710,296 application bytes over SWD.

## Rejected-copy recovery and diagnostics

A second byte-for-byte replay of the failed installation upgraded over
USB to preview.2. After the separate USB application install, the board
passed both CLI checks, the firmware readback and all eight file comparisons.

For three cycles, load a captured OEM record with the matching preview.2
staging bytes, then repeat with the staged 2.4.16 bytes and installed
preview.2. Each matching copy finalized. Each mismatched copy was rejected
and preserved the record. The USB and Secure BLE reports identified a
pending 191,976-byte update with CRC32 `EFCD8C44`. All three explicit
Bluetooth requests reached the DFU service. Explicit serial requests
returned to USB. With the cable left connected, a debugger software reset
could retain the Bluetooth request. A software reset alone is not a test
of USB cable insertion.

Previously the watchdog cleanup consumed the Bluetooth request before
handling a rejected copy. The preview honors the request without authorizing
a copy or application launch. Earlier tests started after cleanup, missing
the loss of the request. The new routing tests exercise the pending-copy
branch itself.

The same OEM flash state reported different transports depending on retained
RAM. OEM records carry no transport. Preview.3 omits the transport on those
records. Host tests cover both outcomes with four previous transport values
and both legacy and sealed records. The web flasher uses the profile's
failed result when the separate failure byte is clear.

Repeated the complete OEM 0.4.2 to 2.4.16 Legacy Bluetooth transfer
from a working repeater. The second run took 50.0 seconds and reproduced
the same failure. The two 1 MiB flash dumps and 4 KiB UICR dumps matched
exactly. Upgrading this second failed board state directly over USB to
preview.3 cleared the pending update. After reinstalling the application,
all eight stored files matched. Firmware readback and startup passed across
reset. Matching and mismatched staging tests also passed on preview.3.
Both USB and BLE omitted the transport for the old record. An explicit
USB installation with a sealed record still reported USB.

## Legacy Bluetooth fault at the first flash page

Use the official 440,068-byte application (`a292187`) on a test radio.
On preview.3 the erase utility was recognized even after a reset. A stale
start request did not run it. Disconnecting after the first 976 bytes
at 244 bytes per packet left all 59,744 prior bytes intact.

Retrying at **20 bytes per packet** with a packet receipt requested every
32 packets exposed another failure. The link timed out waiting for 4,480
bytes. At the fault, the receiver had accepted 4,480 bytes but only the
first 4,080 matched flash. The first write was still in flight. S140
6.1.1 reported assertion ID 1 at `0x14AA6`. Two debugger captures agreed.
The debugger breakpoint in the fault handler explained why this rig
stayed halted. With the debugger detached, the transfer still failed at
4,480 bytes and the board advertised Bluetooth DFU again.

Preview.4 caps each nRF52 SoftDevice write at 256 bytes. The original
buffer stays reserved through the last completion. Erase operations still
use physical page sizes. All four 20-byte trials on preview.4 reached the
planned disconnect at 8,320 bytes. The last flash readback matched all
8,320 bytes. The host test submits 4,080, 240 and 160 bytes in order,
checks each destination and callback and verifies the second page is
erased exactly once. It fails on the previous implementation.

## Control on released 2.4.16 and recovery on preview.5

Started again with a working `b1c50171` repeater on 2.4.16 and no
pending OEM copy. Requested `start ota` and buttonless DFU. Despite an
ATT error 14 during reboot, the expected DFU service appeared. Sent the
440,068-byte official application with 20-byte packets and adaptive
receipts every 8, 16 and 32 packets.

1. With the debugger detached, the sender timed out waiting for 4,640
   bytes. The first 4,000 bytes matched. The application was invalid and
   Bluetooth DFU returned.
2. Retried on the same loader. The sender timed out at 4,480 bytes.
   S140 reported assertion ID 1 at `0x14AA6`, matching preview.3.
   Diagnostics reported an interrupted Legacy transfer with no bootable
   application. The separate failure byte was zero.
3. Installed preview.5 over USB from that failure without erasing first.
   Sent the 710,296-byte application over Legacy Bluetooth with 20-byte
   packets. The radio acknowledged every byte in 154.936 seconds, validated
   the image and disconnected in 161.191 seconds overall. The repeater
   answered before and after reset. Flash matched CRC32 `D2F998F5` and
   all eight files matched the original working radio. Against the separate
   OEM failure snapshot, only the regulator fallback mask and checksum
   differed.
4. Interrupted a new transfer at 960 bytes. The prior application's
   first 59,744 bytes and full bootloader settings page were unchanged.
   The original application answered again after reset.
5. Sent three bursts of sixteen 243-byte packets. The first two connection
   attempts reported a 20-byte maximum and were stopped before DATA.
   On the next attempt the bench client acquired MTU 247 directly on the
   Legacy packet characteristic. The receiver confirmed 3,888, 7,776 and
   11,664 bytes. Disconnected before validation and verified the entire
   11,664-byte prefix in flash.

The original tests exercised the update record and compatible USB
reinstallation separately. They missed a real 20-byte Legacy transfer
crossing the first page under asynchronous flash load. Keep both paths
in the regression runs. A small application alone cannot rule out a
first-page failure.

## USB recovery on preview.5

Replayed the second failed OEM-to-2.4.16 installation on the same board.
Compared all 1,048,576 flash bytes and all 4,096 UICR bytes before starting.
The USB profile again reported image rejection while the failure byte
read zero. Installed preview.5 by USB DFU without an intervening erase.
The pending record cleared. The bootloader reported a saved USB transfer
and no validated application. Installed `b1c50171` over USB. Startup and
reset passed. The stack, UICR, preview bootloader, 710,296 application
bytes and all eight stored files matched their expected values. The
expected files for this replay came from the exact failed-state snapshot.

After restoring the original 2.4.16 installation, the application retained
the regulator fallback in RAM and rewrote its saved mask. Reapplying both
original `auto` settings through MeshCore cleared the fallback. After
restoring the original filesystem and resetting, both domains reported
DC-DC active, fallback off and zero crashes. All 1 MiB of flash and 4 KiB
of UICR then matched the pre-test radio.

## Secure DFU and reconnect checks

The Secure receiver used to mark flash as started before checking voltage.
A simulated warning before the first DATA EXECUTE reproduced a failure
with zero erases and zero writes. The radio advertised an idle session and
a current application, but both boot and cancel were rejected. Preview.6
checks for a pending low-power warning before starting a complete DATA
object. The first page remains cancellable. If earlier pages have already
been written, they remain protected against an unsafe launch. This cannot
stop a flash operation already in progress.

The browser tests cover a lost USB profile after erase, port reselection,
reloading the page, a delayed GATT disconnect, a phone omitting the DFU
service from discovery and a buttonless reboot with an ATT error. A missing
or changed profile stops the original application write. A malformed final
Bluetooth reply leaves the installed-version check available. It does not
automatically resend the final command.

### Hardware replay on preview.6

1. Reinstated the failed OEM-to-2.4.16 snapshot on the original RAK3401.
   Full flash and UICR matched before the update. On this replay, the old
   loader attributed the same rejection to USB. On the previous replay
   it reported Legacy BLE.
2. Installed preview.6 by USB DFU without another erase. The pending copy
   cleared. Verified version `0x02041106`, board profile `0x54177DC5`,
   S140 ID `0xB6` and capacity. Requested Bluetooth DFU. The web sender
   rejected a 743,280-byte bundle before selecting a transfer object.
3. Sent the compatible 710,296-byte application over Secure Bluetooth DFU
   using the web flasher transfer code at `ec8be52` with a Pi Bluetooth
   bridge. Dropped the connection deliberately after 699,200 bytes.
   The bootloader reported the disconnect. The sender reconnected,
   verified the profile, command, data offset and CRC, and resumed at
   699,200. It confirmed all 710,296 bytes without manual intervention.
4. Verified the running repeater and preview.6, reset the board and
   verified both again. Readback of the application, S140, loader, UICR
   and eight files matched. Application CRC32 was `D2F998F5`.
5. Restored the working 2.4.16 baseline after the run. Both regulators
   reported automatic mode with DC-DC active and fallback off. All
   1,048,576 flash bytes and 4,096 UICR bytes matched the original.
   Board, version, bootloader, role, name, public identity, radio settings
   and transmit power matched over USB.

## Coverage and limits

Host regression coverage included 31 bootloader suites, 22 compiled tests
under AddressSanitizer and UndefinedBehaviorSanitizer, 2,051 web unit tests
(one filesystem test run separately under WSL) and 36 Chromium tests.
The low-voltage event and exhausted buffer pool were injected in host tests.
Built and checked packages and startup for RAK3401 Auto, RAK4631 Auto,
Heltec T096 and Heltec T114. Only the RAK3401 was tested on hardware.
The Pi was the Bluetooth client. Neither the original phone nor a physical
power cut was tested.

For subsequent releases, repeat the two failure controls on a spare board
and verify the exact release ZIP. Include a dropped transfer before the
first page, a full 20-byte Legacy transfer, a large-packet burst, a Secure
resume and a USB reinstall. Confirm startup across reset and compare
application and file contents. Keep the snapshots private as they contain
radio identity and configuration data.
