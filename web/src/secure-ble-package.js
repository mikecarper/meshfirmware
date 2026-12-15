import { sha256 } from '@noble/hashes/sha2.js';
import { crc32, fail } from './firmware.js';

// OTAFIX builds derive their Secure DFU hardware ID from the exact build
// target. RAK3401 predates that convention and retains its assigned ID.
const stacks = new Map([
  ['6.1.1', {fwid: 0xb6, base: 0x26000}],
  ['7.3.0', {fwid: 0x123, base: 0x27000}],
]);

export function secureHardwareVersion(profile) {
  return profile === 'wiscore_rak3401' ? 0x3401 : crc32(new TextEncoder().encode(profile));
}

export function secureBleTarget(info) {
  if (!/^[a-z0-9_]+$/.test(info?.profile || '') || !info.deviceName) return null;
  const version = /_s140_([\d.]+)\.zip$/.exec(info.url || '')?.[1];
  const stack = stacks.get(version);
  if (!stack) return null;
  const hardwareVersion = secureHardwareVersion(info.profile);
  return {...stack, hardwareVersion, deviceName: info.deviceName};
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
  if (!target || pkg?.architecture !== 'nrf52' || pkg.mode !== 4 || pkg.kind !== 'application' || pkg.erase || pkg.destructive) {
    fail('Bluetooth updates require an application ZIP for the selected OTAFIX board.');
  }
  const image = pkg.payload;
  const init = new DataView(pkg.init.buffer, pkg.init.byteOffset, pkg.init.byteLength);
  const count = init.getUint16(8, true);
  if (!count || init.byteLength !== 12 + count * 2) fail('Expected an unsigned Legacy application ZIP.');
  const ids = Array.from({length: count}, (_, i) => init.getUint16(10 + i * 2, true));
  if (!ids.includes(target.fwid) && !ids.includes(0xfffe)) fail('This application requires a different SoftDevice.');
  if (image.length < 8 || (image.length % 4) || image.length > 0xea000 - target.base) fail('Application size exceeds the Bluetooth update layout.');
  const vectors = new DataView(image.buffer, image.byteOffset, image.byteLength);
  const sp = vectors.getUint32(0, true), reset = vectors.getUint32(4, true);
  if (sp <= 0x20000000 || sp > 0x20040000 || (sp % 8) || !(reset & 1) || reset < target.base || reset >= target.base + image.length) {
    fail('The application start address does not match this board’s firmware layout.');
  }
  const digest = message(8, [...integer(1, 3), ...message(2, sha256(image).reverse())]);
  const metadata = [...integer(1, init.getUint32(4, true)), ...integer(2, target.hardwareVersion),
    ...message(3, varint(target.fwid)), ...integer(4, 0), ...integer(7, image.length), ...digest];
  const command = Uint8Array.from(message(1, [...integer(1, 1), ...message(2, metadata)]));
  return {command, image};
}
