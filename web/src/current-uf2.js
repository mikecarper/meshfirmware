import { endfIdentity } from './board-safety.js';
import { fail, hash, nrfEraseIntent } from './firmware.js';

// OTAFIX ghostfat.c exports flash after the MBR, including the SoftDevice.
// This is a diagnostic snapshot. Never use it as a package or a board hint.
const flashStart = 0x1000;
const maxFile = 2 * (0x100000 - flashStart);
const validSize = n => Number.isSafeInteger(n) && n >= 0x4200 && n <= maxFile && n % 512 === 0;

function applicationRange(bytes) {
  if (!validSize(bytes.length)) fail('Incomplete CURRENT.UF2. Choose a fresh copy from the bootloader drive.');
  const blocks = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const flash = new Uint8Array(bytes.length / 2);
  const family = blocks.getUint32(28, true);
  for (let i = 0; i < bytes.length; i += 512) {
    const word = n => blocks.getUint32(i + n, true);
    if (word(0) !== 0x0a324655 || word(4) !== 0x9e5d5157 || word(508) !== 0x0ab16f30 ||
        word(8) !== 0x2000 || word(12) !== flashStart + i / 2 || word(16) !== 256 ||
        word(20) !== i / 512 || word(24) !== bytes.length / 512 || word(28) !== family) {
      fail('Unexpected UF2 layout. Choose CURRENT.UF2 from the nRF52 bootloader drive.');
    }
    flash.set(bytes.subarray(i + 32, i + 288), i / 2);
  }
  const sd = new DataView(flash.buffer);
  const start = sd.getUint32(0x2008, true);
  if (sd.getUint32(0x2004, true) !== 0x51b1e5db || start < 0x10000 || start % 4096 ||
      start - flashStart + 8 > flash.length) fail('Cannot locate the application after the Nordic SoftDevice.');
  return {start, app:flash.subarray(start - flashStart)};
}

// Uncompressed BINs from the RAK3401 recovery tests. A file length alone
// cannot distinguish a completed update from a partial or unrelated image.
const known = [
  [191976, 'beffda4678cc45016f5a467814e6e34382cfd95b1e5a0533a1f1a233d5ac838b', 'staged', 'RAK3401 OTAFIX 2.4.16 bootloader update in application space. Install the application only.'],
  [696884, '45a45240a6f505ef0650ec4b971041fa4bc29f65fb64da705fa6ab487d4bc3d1', 'application', 'RAK3401 Keymind Cascade Full repeater v1.19.0.1 (d63a64a0)'],
  [440068, 'a148010b63874eba769a800b1b1b53688e4fbe6f326ddd2e5fa9be8bdeb3a5c8', 'application', 'RAK3401 MeshCore repeater v1.19.0 (a292187)'],
];
// The two flasher.meshcore.io/firmware/FLASH_ERASE_nrf52_softdevice_v{6,7}.uf2
// payloads differ from the BINs in the corresponding serial ZIPs.
const uf2Erasers = new Set([
  'eaffb2591cc54ea629278e3f0d29f49d946e7670207726d3fb32672cb4ad635b',
  '6e7322b09ce5beaf441d9a273cf39ba6a4b1ad23929792966b35a970808206d5',
]);

export function inspectCurrentUf2(bytes, comparisonPkg = null) {
  const {start, app} = applicationRange(bytes);
  const compare = comparisonPkg?.architecture === 'nrf52' && comparisonPkg.kind === 'application' && !comparisonPkg.erase;
  const matches = compare ? comparisonPkg.appSize <= app.length &&
    hash(app.subarray(0, comparisonPkg.appSize)) === comparisonPkg.payloadHash : null;
  function result(kind, text, size = null) {
    if (matches !== null) text += matches ? ' Matches the loaded application.' : ' Differs from the loaded application.';
    if (kind === 'application') text += ' Startup is unverified.';
    return {kind, text, size, hash:size ? hash(app.subarray(0, size)) : null, matches};
  }

  // The last sector may be padded. Invalid size metadata can also expose
  // extra sectors after the image. Only hash the exact known payload length.
  for (const size of [59744, 59904, 66032, 66064, 65920, 72448, 70520]) {
    if (size > app.length) continue;
    const digest=hash(app.subarray(0, size));
    if (nrfEraseIntent('', digest) || uf2Erasers.has(digest)) {
      return result('erase', 'Factory erase utility found. Do not start it or erase again. Choose Update with an application-only build.', size);
    }
  }
  for (const [size, digest, kind, label] of known) {
    if (start === 0x26000 && size <= app.length && hash(app.subarray(0, size)) === digest) {
      return result(kind, label + (kind === 'application' ? ' found.' : ''), size);
    }
  }
  const vectors = new DataView(app.buffer, app.byteOffset, app.byteLength);
  const sp = vectors.getUint32(0, true), reset = vectors.getUint32(4, true);
  if (sp < 0x20000000 || sp > 0x20040000 || sp % 8 || !(reset & 1) || reset < start || reset >= start + app.length) {
    return result('invalid', 'Missing or invalid application startup address. Check the board and application build before updating.');
  }
  // Only a validated trailer counts. A version string can survive a partial write.
  for (let size = app.length; size > app.length - 256 && size >= 56; size -= 4) {
    if (app[size - 56] !== 0x45) continue;
    const identity = endfIdentity(app.subarray(0, size));
    if (identity) return result('application', 'Firmware checksum matches the ' + identity.hardware + ' ' + identity.versionText + ' trailer.', size);
  }
  if (matches) return result('application', 'Application found.', comparisonPkg.appSize);
  return result('unknown', 'Image unidentified. The file size alone cannot confirm which firmware was written.');
}

export async function readCurrentUf2(file, comparisonPkg) {
  if (file?.name?.toUpperCase() !== 'CURRENT.UF2' || !validSize(file.size)) {
    fail('Choose the original CURRENT.UF2 from the nRF52 bootloader drive (up to 2 MiB).');
  }
  let data;
  try { data = await file.arrayBuffer(); } catch { fail('Cannot read CURRENT.UF2. Copy it to your computer and select that copy.'); }
  if (data.byteLength !== file.size) fail('Incomplete CURRENT.UF2. Choose a fresh copy.');
  return {...inspectCurrentUf2(new Uint8Array(data), comparisonPkg), fileSize:file.size};
}
