import {zipSync} from 'fflate';
import {ed25519} from '@noble/curves/ed25519';
import {p256} from '@noble/curves/p256';
import {sha256} from '@noble/hashes/sha2.js';
import {bytesToHex, concatBytes} from '@noble/hashes/utils.js';
import {crc16, crc32, fail, nrfPackage, words} from './firmware.js';

const imageSize = 0xa000;
const manifestOffset = 0x9fb4;
const checksumOffset = 0x9fdc;
const codeLimit = 0x9f50;
const bytes = value => new TextEncoder().encode(value);
const view = array => new DataView(array.buffer, array.byteOffset, array.byteLength);

function bootloaderIdentity(image) {
  const data = view(image);
  if (image.length !== imageSize || data.getUint32(manifestOffset, true) !== 0x464d4c42
      || data.getUint32(manifestOffset + 4, true) !== 0x31435243
      || data.getUint32(manifestOffset + 8, true) !== 0x002c0001
      || data.getUint32(manifestOffset + 12, true) !== 0xf4000
      || data.getUint32(manifestOffset + 16, true) !== imageSize
      || data.getUint32(manifestOffset + 44, true) !== 0x324d4c42
      || data.getUint32(manifestOffset + 48, true) !== 0x54464f53
      || data.getUint32(manifestOffset + 52, true) !== 0x00200002) fail('Invalid OTAFIX board manifest.');
  const stored = data.getUint32(checksumOffset, true);
  const masked = image.slice();
  view(masked).setUint32(checksumOffset, 0, true);
  if (!stored || crc32(masked) !== stored) fail('OTAFIX bootloader CRC does not match.');
  const deviceName = new TextDecoder().decode(image.subarray(manifestOffset + 24, checksumOffset)).replace(/\0+$/, '');
  if (!/^[A-Za-z0-9_-]{1,15}$/.test(deviceName)) fail('Invalid OTAFIX device name.');
  return {deviceName, boardId: data.getUint32(manifestOffset + 20, true),
    version: data.getUint32(manifestOffset + 56, true)};
}

function keyOffset(template) {
  const marker = bytes('DFUPK256');
  let offset = -1;
  for (let pos = 0; pos + 72 <= codeLimit; pos++) {
    if (!marker.every((value, i) => template[pos + i] === value)) continue;
    if (offset >= 0) fail('The DFU public key slot is ambiguous.');
    offset = pos + marker.length;
  }
  if (offset < 0 || template.subarray(offset, offset + 64).some(Boolean))
    fail('A signed-only template with an empty public key slot is required.');
  return offset;
}

function legacyZip(kind, payload, init, version, sizes = {}) {
  const entry = {bin_file: 'firmware.bin', dat_file: 'firmware.dat', ...sizes};
  return zipSync({
    'manifest.json': bytes(JSON.stringify({manifest: {dfu_version: version, [kind]: entry}})),
    'firmware.bin': payload,
    'firmware.dat': init
  }, {level: 6});
}

export function personalizeBootloader(template, zip, publicKey, expectedDevice) {
  const pkg = nrfPackage('original.zip', zip);
  const standalone = pkg.kind === 'bootloader' && new TextDecoder('latin1').decode(pkg.payload).includes('MOTASD06');
  if ((!standalone && pkg.kind !== 'softdevice_bootloader') || pkg.blSize !== imageSize || pkg.dfuVersion !== 0.5)
    fail('The verified release DFU ZIP must carry the matching bootloader.');
  const identity = bootloaderIdentity(template);
  const original = pkg.payload.subarray(pkg.sdSize);
  bootloaderIdentity(original);
  if (identity.deviceName !== expectedDevice
      || !template.subarray(codeLimit).every((value, i) =>
        (codeLimit + i >= checksumOffset && codeLimit + i < checksumOffset + 4)
        || value === original[codeLimit + i]))
    fail('The template and standard release image have different board, layout, or version metadata.');
  if (publicKey.length !== 64) fail('Invalid P-256 public key length.');
  p256.ProjectivePoint.fromHex(concatBytes(Uint8Array.of(4), publicKey)).assertValidity();
  const image = template.slice();
  image.set(publicKey, keyOffset(template));
  const data = view(image);
  data.setUint32(checksumOffset, 0, true);
  data.setUint32(checksumOffset, crc32(image), true);
  return {image, identity, pkg};
}

export function installationZip({image, pkg}) {
  const payload = concatBytes(pkg.payload.subarray(0, pkg.sdSize), image);
  const init = pkg.init.slice();
  view(init).setUint16(init.length - 2, crc16(payload), true);
  const sizes = pkg.sdSize ? {sd_size: pkg.sdSize, bl_size: pkg.blSize} : {};
  return legacyZip(pkg.kind, payload, init, 0.5, sizes);
}

export async function signApplicationZip(pkg, privateKey) {
  if (pkg.architecture !== 'nrf52' || pkg.kind !== 'application' || pkg.erase || pkg.dfuVersion !== 0.5)
    fail('Load an unsigned Legacy DFU application ZIP.');
  const prefix = concatBytes(pkg.init.subarray(0, -2), words(2, pkg.payload.length), sha256(pkg.payload));
  if (prefix.length + 64 > 128) fail('The signed DFU init packet exceeds the bootloader limit.');
  const signature = new Uint8Array(await crypto.subtle.sign({name: 'ECDSA', hash: 'SHA-256'}, privateKey, prefix));
  if (signature.length !== 64) fail('The browser did not return a P-256 signature.');
  return legacyZip('application', pkg.payload, concatBytes(prefix, signature), 0.8);
}

function merkleRoot(leaves) {
  if (leaves.length === 1) return leaves[0];
  let split = 1;
  while (split * 2 < leaves.length) split *= 2;
  return sha256(concatBytes(merkleRoot(leaves.slice(0, split)), merkleRoot(leaves.slice(split)))).subarray(0, 4);
}

export function recoveryMota({image, identity}, seed) {
  const leaves = [];
  for (let offset = 0; offset < image.length; offset += 1024)
    leaves.push(sha256(image.subarray(offset, offset + 1024)).subarray(0, 4));
  const root = merkleRoot(leaves), signer = ed25519.getPublicKey(seed);
  const manifest = new Uint8Array(197), data = view(manifest);
  manifest.set([3, 7, 0x12]);
  const boardHex = identity.boardId.toString(16).padStart(8, '0').toUpperCase();
  const xiao = identity.deviceName === 'XIAO_DFU' && ['28860044', '28860045'].includes(boardHex);
  manifest.set(bytes(xiao ? 'XIAO_BL_' + boardHex : `NRF_BL_${boardHex}_${identity.deviceName}`), 57);
  data.setUint32(3, xiao ? identity.boardId : view(sha256(manifest.subarray(57, 89))).getUint32(0, true), true);
  data.setUint32(7, identity.version, true);
  data.setUint32(11, imageSize, true);
  data.setUint32(15, imageSize, true);
  manifest[19] = 10;
  manifest.set(root, 20);
  manifest.set(sha256(image), 24);
  manifest.set(signer, 97);
  manifest.set(ed25519.sign(manifest.subarray(0, 129), seed), 129);
  manifest.fill(0xff, 193);
  const packageBytes = concatBytes(bytes('mOTA'), words(41330), manifest, ...leaves, image, bytes('vk496'));
  return {bytes: packageBytes, signer: bytesToHex(signer), mid: bytesToHex(root).toUpperCase()};
}
