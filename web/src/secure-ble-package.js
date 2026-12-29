import { sha256 } from '@noble/hashes/sha2.js';
import { zipSync } from 'fflate';
import { assessBootloaderVersion } from './bootloader-version.js';
import { preservesS140, residentStack } from './bootloader-catalog.js';
import { crc32, fail, hash } from './firmware.js';
import { matchesOtafixBoardId } from './board-detection.js';

// OTAFIX builds derive their Secure DFU hardware ID from the exact build
// target. RAK3401 predates that convention and retains its assigned ID.
const stacks = new Map([
  ['6.1.1', {fwid: 0xb6, base: 0x26000}],
  ['7.3.0', {fwid: 0x123, base: 0x27000}],
]);

export function profileId(name) {
  return name === 'wiscore_rak3401' ? 0x3401 : crc32(new TextEncoder().encode(name));
}

// Retired fixed-storage profiles have an R_ ZIP but no normal download.
// Never substitute the newer adaptive loader for an installed fixed profile.
const recoveryStorage = new Map([
  ['wiscore_rak3401', 'internal'], ['wiscore_rak3401_rak13302_w25q16', 'qspi'],
  ['wiscore_rak4631_board', 'internal'], ['wiscore_rak4631_board_rak15001_slot_c', 'qspi'],
  ['wiscore_rak4631_w25q16', 'qspi'],
]);

// These loaders cover multiple carriers or radio variants. Filtering the
// catalog down to a single application does not identify the physical radio.
const sharedHardware = new Set(['gat562','wio_tracker_l1','wiscore_rak4631_auto',
  'xiao_nrf52840_ble','xiao_nrf52840_ble_sense','promicro_nrf52840']);

function stackVersion(id, url) {
  const name = String(url || '').split('/').pop();
  const standalone = /^([a-z0-9_]+)_bootloader-(?:v?\d+\.\d+\.\d+-)?OTAFIX(\d+\.\d+\.\d+)-bl\.zip$/.exec(name);
  if (standalone && standalone[1] === id && preservesS140(id, standalone[2])) return residentStack(id);
  return /_s140_([\d.]+)\.zip$/.exec(name)?.[1];
}

// Only use verified catalog entries. A USB ID, advertising name or similar
// model never decides between installed profiles (including both RAK builds).
export function resolveDfuProfile(report, manifest, recovery, items = []) {
  if (!report) return null;
  const profiles = manifest?.profiles || [];
  const bridges = recovery?.profiles || [];
  const ids = [...new Set([...profiles, ...bridges, ...(manifest?.unavailableProfiles || [])].map(p => p.id))]
    .filter(id => profileId(id) === report.hardwareVersion);
  if (ids.length !== 1) return null;
  const id = ids[0], profile = profiles.find(p => p.id === id);
  const compatible = url => {
    const version = stackVersion(id, url);
    return stacks.has(version) && stacks.get(version).fwid === report.fwid;
  };
  // Bits 4–7 describe optional slot, bank and RAM features. The low
  // nibble distinguishes internal, QSPI, SD/combined and adaptive stores.
  const storage = {1:'internal', 2:'qspi', 4:'sd', 5:'sd', 11:'adaptive', 15:'adaptive'}[report.flags & 15];
  const bridge = bridges.find(p => p.id === id && compatible(p.name));
  if (!profile) {
    return bridge && storage && recoveryStorage.get(id) === storage
      ? {id, compatible:true, recovery:id, hardware:null}
      : {id, compatible:false};
  }
  if (profile.storage !== storage || !compatible(profile.files.zip.name)) return {id, compatible:false};
  const hardware = new Set(items.filter(item => item.project === 'MeshCore' &&
    item.architecture === 'nrf52' && item.action === 'flash' &&
    item.bootloaderInfo?.profile === id && compatible(item.bootloaderInfo.url)).map(item => item.hardware));
  return {id, compatible:true, recovery:bridge?.id, hardware:hardware.size === 1 && !sharedHardware.has(id) ? [...hardware][0] : null};
}

export function secureBleTarget(info) {
  if (!/^[a-z0-9_]+$/.test(info?.profile || '') || !info.deviceName) return null;
  const version = stackVersion(info.profile, info.url);
  const stack = stacks.get(version);
  if (!stack) return null;
  const hardwareVersion = profileId(info.profile);
  return {...stack, stackVersion:version, hardwareVersion, deviceName: info.deviceName};
}

function varint(value) {
  const bytes = [];
  while (value > 127) {
    bytes.push((value & 127) | 128);
    value >>>= 7;
  }
  return [...bytes, value];
}
const integer = (field, value) => [field * 8, ...varint(value)];
const message = (field, value) => [field * 8 + 2, ...varint(value.length), ...value];

// The source package was already inspected by nrfPackage. Translate only its
// CRC-only application header. Keep the original application bytes intact.
export function prepareUnsignedSecureDfu(pkg, target) {
  return applicationPacket(pkg, target, 0xea000);
}

// A file export can use the full 2.4.20 single-bank layout. Keep the
// conservative settings boundary for direct transfers to older loaders.
function applicationPacket(pkg, target, end) {
  if (!target || pkg?.architecture !== 'nrf52' || pkg.mode !== 4 || pkg.kind !== 'application' || pkg.erase || pkg.destructive) {
    fail('Bluetooth updates require an application ZIP for the selected OTAFIX board.');
  }
  const image = pkg.payload;
  const init = new DataView(pkg.init.buffer, pkg.init.byteOffset, pkg.init.byteLength);
  const count = init.getUint16(8, true);
  if (!count || init.byteLength !== 12 + count * 2) fail('Expected an unsigned Legacy application ZIP.');
  const ids = Array.from({length: count}, (_, i) => init.getUint16(10 + i * 2, true));
  if (!ids.includes(target.fwid) && !ids.includes(0xfffe)) fail('This application requires a different SoftDevice.');
  if (image.length < 8 || (image.length % 4) || image.length > end - target.base) fail('Application size exceeds the Bluetooth update layout.');
  const vectors = new DataView(image.buffer, image.byteOffset, image.byteLength);
  const sp = vectors.getUint32(0, true), reset = vectors.getUint32(4, true);
  if (sp <= 0x20000000 || sp > 0x20040000 || (sp % 8) || !(reset & 1) || reset < target.base || reset >= target.base + image.length) {
    fail('The application start address does not match this board’s firmware layout.');
  }
  return securePacket(image, target, init.getUint32(4, true), 0);
}

function securePacket(image, target, version, type) {
  const digest = message(8, [...integer(1, 3), ...message(2, sha256(image).reverse())]);
  const metadata = [...integer(1, version), ...integer(2, target.hardwareVersion),
    ...message(3, varint(target.fwid)), ...integer(4, type), ...integer(type === 2 ? 6 : 7, image.length), ...digest];
  const command = Uint8Array.from(message(1, [...integer(1, 1), ...message(2, metadata)]));
  return {command, image, target};
}

// Nordic Android selects FE59 ahead of Legacy when both are present. Translate
// only verified unsigned applications on known standard dual-service releases.
export function nordicApplicationZip(pkg, info, installed) {
  const version = assessBootloaderVersion(installed, '2.4.12');
  if (version.status !== 'newer' || !/OTAFIX\d+\.\d+\.\d+$/i.test(version.reported) ||
      !secureBleTarget(info) || pkg.dfuVersion !== 0.5) return null;
  return nordicReleaseZip(pkg, info);
}

// Explicit file export also works without a connected radio. Never infer
// the installed bootloader version from the version offered in the catalog.
export function nordicReleaseZip(pkg, info, {fullLayout = false} = {}) {
  if (pkg.dfuVersion !== 0.5) fail('Expected an unsigned Legacy application ZIP.');
  return nordicPacketZip(applicationPacket(pkg, secureBleTarget(info), fullLayout ? 0xf4000 : 0xea000), pkg.fontLicense);
}

export function nordicPacketZip({command, image, component = 'application'}, fontLicense) {
  const entry = {bin_file:'firmware.bin', dat_file:'firmware.dat'};
  return zipSync({
    'manifest.json': new TextEncoder().encode(JSON.stringify({manifest:{[component]:entry}})),
    'firmware.bin': image,
    'firmware.dat': command,
    ...(fontLicense ? {'FONT-LICENSE.txt':fontLicense} : {}),
  }, {level:0, mtime:new Date(1980, 0, 1)});
}

// Secure self-update sends only the exact padded bootloader.
export function prepareSecureBootloader(pkg, info) {
  if (!info?.version || !/^[a-f0-9]{64}$/.test(info.sha256) || pkg?.sha256 !== info.sha256)
    fail('Expected the verified OTAFIX bootloader ZIP for this board.');
  if (pkg.kind === 'bootloader') {
    const result = standaloneBootloader(pkg, info);
    if (result.version !== info.version) fail('Bootloader does not match the stable release.');
    return result.packet;
  }
  return imagePacket(combinedBootloader(pkg), info, info.version).packet;
}

function standaloneBootloader(pkg, info) {
  if (pkg.architecture !== 'nrf52' || pkg.mode !== 2 || pkg.dfuVersion !== 0.5 || pkg.erase ||
      pkg.sdSize !== 0 || pkg.appSize !== 0 || pkg.blSize !== 0xa000 || pkg.payload?.length !== pkg.blSize)
    fail('Expected a bootloader-only DFU ZIP.');
  const result = standardBootloaderImage(pkg.payload, info);
  if (!preservesS140(info.profile, result.version) || result.packet.target.fwid !== stacks.get(residentStack(info.profile)).fwid ||
      !new TextDecoder('latin1').decode(pkg.payload).includes('MOTASD06'))
    fail('Unexpected bootloader-only ZIP for this board.');
  return result;
}

// The combined ZIP replaces S140 over USB. Only the bootloader portion
// travels over Secure BLE. These are the two stock S140 images in OTAFIX.
const stackDigests = new Map([
  [0xb6, '1cba9a699dbc1629f9a8073a7bad0328afbdd53c192a8c4c707f6cfef613d23e'],
  [0x123, 'fbd42f29af8f95309e7aaef9f60994e4749526c3e0c08cb30a8bf44bbda78663'],
]);

export function checkS140(stack, target) {
  if (!stack || hash(stack) !== stackDigests.get(target.fwid))
    fail('The ZIP does not contain the expected S140 SoftDevice for this board.');
}

export function prepareCustomBootloader(pkg, info, transport) {
  if (!['usb','bluetooth'].includes(transport) || pkg?.dfuVersion !== 0.5 || pkg.erase || /^(R_|S_)/i.test(pkg.name))
    fail('Choose a standard OTAFIX bootloader ZIP. Recovery and signed-only builds use separate tools.');
  if (pkg.kind === 'bootloader') return standaloneBootloader(pkg, info);
  const result = standardBootloaderImage(combinedBootloader(pkg), info);
  if (transport === 'usb' && preservesS140(info.profile, result.version))
    fail('Use the bootloader-only ZIP to keep S140 in place.');
  if (transport === 'usb') checkS140(pkg.payload.subarray(0,pkg.sdSize), result.packet.target);
  return result;
}

// A standalone DFU image must pass the same checks as the bootloader part
// of a local combined ZIP.
export function standardBootloaderImage(source, info) {
  const result = imagePacket(source, info, null);
  const {image} = result.packet;
  const view = new DataView(image.buffer, image.byteOffset, image.length);
  if (!matchesOtafixBoardId(info.profile, view.getUint32(image.length-56,true)))
    fail('The bootloader USB identity does not match this board profile.');
  const flags = new TextDecoder('latin1').decode(image);
  if (/R_0x[0-9a-f]{8}|DFUPK256|S_v[0-9]+\./i.test(flags))
    fail('Recovery and signed-only builds use separate tools. Choose the standard OTAFIX ZIP.');
  return result;
}

function combinedBootloader(pkg) {
  if (pkg?.architecture !== 'nrf52' || pkg.kind !== 'softdevice_bootloader' || pkg.mode !== 3 ||
      !pkg.sdSize || pkg.blSize !== 0xa000 || pkg.sdSize + pkg.blSize !== pkg.payload.length) {
    fail('Expected the verified OTAFIX bootloader ZIP for this board.');
  }
  return pkg.payload.subarray(pkg.sdSize);
}

function imagePacket(source, info, expectedVersion) {
  const target = secureBleTarget(info);
  if (!target || source.length !== 0xa000) fail('Expected the 40 KiB OTAFIX bootloader for this board.');
  const image = Uint8Array.from(source);
  const bytes = new DataView(image.buffer, image.byteOffset, image.length);
  const read = offset => bytes.getUint32(offset, true);
  const m = image.length - 76, ext = m + 44, version = read(ext + 12);
  const name = new TextEncoder().encode(target.deviceName);
  const release = [version >>> 24, version >>> 16 & 255, version >>> 8 & 255].join('.');
  const sp = read(0), reset = read(4);
  if (sp <= 0x20000000 || sp > 0x20040000 || sp % 8 || !(reset & 1) || reset < 0xf4000 || reset >= 0xfe000 ||
      read(m) !== 0x464d4c42 || read(m + 4) !== 0x31435243 || read(m + 8) !== 0x002c0001 ||
      read(m + 12) !== 0xf4000 || read(m + 16) !== image.length || !read(m + 20) ||
      name.length > 15 || !image.subarray(m + 24, m + 40).every((v, i) => v === (name[i] ?? 0)) ||
      read(ext) !== 0x324d4c42 || read(ext + 4) !== 0x54464f53 || read(ext + 8) !== 0x00200002 ||
      (expectedVersion !== null && release !== expectedVersion) || !version || version === 0xffffffff || (version & 255) !== 255 ||
      read(ext + 16) !== (target.fwid << 16 | 140) || read(ext + 20) !== target.base ||
      read(ext + 24) !== 1 || read(ext + 28) !== 0) {
    fail('The bootloader does not match this board, stable release or Bluetooth stack.');
  }
  const checksum = read(m + 40);
  bytes.setUint32(m + 40, 0, true);
  if (crc32(image) !== checksum) fail('The bootloader image checksum failed.');
  bytes.setUint32(m + 40, checksum, true);
  return {version:release, packet:{...securePacket(image, target, version, 2), component:'bootloader'}};
}
