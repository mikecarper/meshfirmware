const releaseRoot = 'https://github.com/mikecarper/MeshCore/releases/download/';
const utilityRoot = 'https://flasher.meshcore.io/firmware/';
const reviewedVersions = new Set([
  'v1.18.0.1-halo-keymind-cascade-dev-03214a16',
  'v1.18.0.2-halo-keymind-cascade-dev-a723af94',
  'v1.19.0.1-halo-keymind-cascade-dev-d63a64a0',
  'v1.19.0.2-halo-keymind-cascade-dev-86ece2b4',
]);

// Exact catalog targets reviewed against the release DFU headers and board
// configurations. The XIAO and L1 variants share their formatter's QSPI part
// and pin map. The generic utilities cover internal storage.
const formats = new Map([
  ['GAT-IoT GAT562 EVB Pro', 'FLASH_ERASE_nrf52_softdevice_v6.zip'],
  ['Meshtiny', 'FLASH_ERASE_nrf52_softdevice_v6.zip'],
  ['ProMicro nRF52 + E22 33 dBm (400 MHz band)', 'FLASH_ERASE_nrf52_softdevice_v6.zip'],
  ['ProMicro nRF52 + E22 33 dBm (850-930 MHz)', 'FLASH_ERASE_nrf52_softdevice_v6.zip'],
  ['Minewsemi ME25LS01', 'FLASH_ERASE_nrf52_softdevice_v7.zip'],
  ['Ikoka Handheld nRF E22 30 dBm', 'Xiao_nrf52_QSPIFlash_Format-v1.2.zip'],
  ['Ikoka Handheld nRF E22 33 dBm (400 MHz band)', 'Xiao_nrf52_QSPIFlash_Format-v1.2.zip'],
  ['Ikoka Handheld nRF E22 33 dBm (850-930 MHz)', 'Xiao_nrf52_QSPIFlash_Format-v1.2.zip'],
  ['SolarXiao', 'Xiao_nrf52_QSPIFlash_Format-v1.2.zip'],
  ['XIAO nRF52 + E22 33 dBm (400 MHz band)', 'Xiao_nrf52_QSPIFlash_Format-v1.2.zip'],
  ['XIAO nRF52 + E22 33 dBm (850-930 MHz)', 'Xiao_nrf52_QSPIFlash_Format-v1.2.zip'],
  ['Seeed WioTracker L1 1W', 'WioTrackerL1_QSPIFlash_Format-v1.2.zip'],
]);

export function reviewedEraseUrl(item) {
  if (item?.provider !== 'Keymind Cascade' || item.architecture !== 'nrf52' ||
      item.action !== 'flash' || !reviewedVersions.has(item.version)) return null;
  const filename = formats.get(item.hardware);
  if (!filename || !item.url?.startsWith(releaseRoot)) return null;
  const [release, asset, extra] = item.url.slice(releaseRoot.length).split('/');
  if (extra !== undefined || asset !== item.name ||
      ![item.version, `lora-ota-${item.version}`, `lora-ota-2-${item.version}`, `lora-ota-3-${item.version}`].includes(release)) return null;
  // The archived 1.18.0.1 OTAFIX builds have a distinct source revision and
  // the same advertised release version. Their application headers were
  // checked separately.
  const archivedWrapper = item.version === 'v1.18.0.1-halo-keymind-cascade-dev-03214a16' &&
    /^lora-ota(?:-2)?-/.test(release) &&
    /-with-bootloader-2\.4\.12-(?:full|reduced)-ota-v1\.18\.0\.1-halo-keymind-cascade-dev-40dd42de\.zip$/.test(asset);
  if (!asset.endsWith(`-${item.version}.zip`) && !archivedWrapper) return null;
  return utilityRoot + filename;
}
