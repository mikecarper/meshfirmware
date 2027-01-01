import {soloStorageConflicts} from './solo-storage-conflicts.js';
import {sha256} from '@noble/hashes/sha2.js';
import {bytesToHex} from '@noble/hashes/utils.js';
import {endfIdentity} from './board-safety.js';

const command = 0x4b;
const probe = 0x20, begin = 0x21, append = 0x22, finish = 0x23, abort = 0x24;
const marker = new TextEncoder().encode('MC2TRAP1');
const chunkSize = 160;

export function slotTrialImage(pkg) {
  if (pkg?.architecture !== 'nrf52' || pkg.kind !== 'application' || pkg.destructive || pkg.erase) return null;
  const bytes = pkg.payload;
  // Nordic application ZIPs may have up to three padding bytes after EndF.
  for (let pad = 0; pad <= 3 && pad + 56 < bytes.length; pad++) {
    if (pad && ![0, 255].includes(bytes[bytes.length - pad])) break;
    const image = bytes.subarray(0, bytes.length - pad);
    if (!endfIdentity(image, {allowZeroTarget:true})) continue;
    for (let at = 0; at + marker.length <= image.length - 56; at += 4) {
      if (image[at] === marker[0] && marker.every((byte, i) => byte === image[at + i])) {
        const digest = sha256(image);
        return {image, digest, hash:bytesToHex(digest)};
      }
    }
    break;
  }
  return null;
}

export async function supportsBluetoothSlotTrial(request, payloadBytes) {
  let reply;
  try {
    reply = await request([command, probe], 0);
  } catch (error) {
    if (error.meshcoreCommand === command && (error.meshcoreResponseCode === 15 ||
        (error.meshcoreResponseCode === 1 && [1, 6].includes(error.meshcoreErrorCode)))) return false;
    throw error;
  }
  if (reply[0] === 0 && reply[1] === probe) {
    if (reply.length === 3 && reply[2] === 1) return true;
    if (reply.length === 7 && reply[2] === 2) {
      const limit = new DataView(reply.buffer, reply.byteOffset, reply.byteLength).getUint32(3, true);
      // The nRF52 replies with the space between the app base and its protected page.
      if (limit && limit < 1024 * 1024 && limit % 4096 === 0 && Number.isSafeInteger(payloadBytes) && payloadBytes > 0) {
        if (payloadBytes > limit) throw new Error('This build would extend past the radio’s protected application space. Choose a smaller build.');
        return false;
      }
    }
  }
  throw new Error('The radio returned an unrecognized firmware-slot capability. Reconnect before updating.');
}

function word(value) {
  return [value & 255, (value >>> 8) & 255, (value >>> 16) & 255, value >>> 24];
}

function checkOffset(reply, action, expected) {
  if (reply.length !== 6 || reply[0] !== 0 || reply[1] !== action ||
      new DataView(reply.buffer, reply.byteOffset, reply.byteLength).getUint32(2, true) !== expected) {
    throw new Error('The radio acknowledged a different firmware offset. Reconnect and restart the update.');
  }
}

export async function sendBluetoothSlotTrial(candidate, {request, current, progress, beforeFinish}) {
  const {image, digest} = candidate;
  current();
  let started = false, finishing = false;
  try {
    checkOffset(await request([command, begin, ...word(image.length), ...digest, ...(candidate.pair ?? [])], 0), begin, 0);
    started = true;
    progress(0, image.length);
    for (let offset = 0; offset < image.length;) {
      current();
      const end = Math.min(offset + chunkSize, image.length);
      const reply = await request([command, append, ...word(offset), ...image.subarray(offset, end)], 0);
      checkOffset(reply, append, end);
      offset = end;
      progress(offset, image.length);
    }
    current();
    await beforeFinish();
    current();
    finishing = true;
    checkOffset(await request([command, finish, ...digest], 0), finish, image.length);
  } catch (error) {
    if (started && !finishing) {
      try { current(); await request([command, abort], 0); } catch { /* Disconnect also expires the temporary upload. */ }
    }
    throw error;
  }
}

// Meshtastic 2.8.4.f14ced3 Alpha. The shared USB ID cannot identify the radio.
// Whole-file pins cover every UF2 header, payload byte and padding byte.
const trackerAlpha = new Map([
  ['Seeed SenseCAP MeshTracker X1', ['seeed_mesh_tracker_X1', 525056, 'de4a9109064729e15e354618474729ecf9d677e53c6f5b6e29c56fb9ba3ef9db']],
  ['Seeed Tracker T1000-E', ['tracker-t1000-e', 524032, '9e0381b2021656b1dfefe3460913371ad046f3da6f416bc24277bec87a942f60']],
]);

export function trackerAlphaFile(model) {
  const profile = trackerAlpha.get(model);
  return profile ? 'firmware-' + profile[0] + '-2.8.4.f14ced3.uf2' : null;
}

// Accept a complete, contiguous nRF52840 application only. A family ID
// cannot establish exact hardware compatibility. Check the link address
// against the connected firmware, then have the owner confirm the target.
export function pairedAppImage(model, uf2, slots, base, pinned = false) {
  if (![0x26000, 0x27000].includes(base)) throw new Error('Unsupported application address.');
  if (slots?.active !== 'B' || !/^[0-9a-f]{8}$/i.test(slots.B) || !/^([0-9a-f]{8}|-)$/i.test(slots.A)) {
    throw new Error('Save the running MeshCore build in B first.');
  }
  if (!(uf2 instanceof Uint8Array) || !uf2.length || uf2.length % 512 || uf2.length > 2 * (0xd3000 - base)) {
    throw new Error('Select a complete application UF2 that fits below 0xD3000.');
  }
  const fileHash = bytesToHex(sha256(uf2));
  const row = trackerAlpha.get(model);
  const known = [...trackerAlpha.values()].find(entry => entry[2] === fileHash);
  if ((pinned && (!known || !row)) || (known && row !== known)) {
    throw new Error('Select the original Meshtastic 2.8.4.f14ced3 UF2 for this exact tracker.');
  }
  const view = new DataView(uf2.buffer, uf2.byteOffset, uf2.length);
  const image = new Uint8Array(uf2.length / 2);
  for (let pos = 0; pos < uf2.length; pos += 512) {
    const field = offset => view.getUint32(pos + offset, true);
    if (field(0) !== 0x0a324655 || field(4) !== 0x9e5d5157 || field(508) !== 0x0ab16f30 ||
        field(8) !== 0x2000 || field(28) !== 0xada52840 || field(16) !== 256 ||
        field(12) !== base + pos / 2 || field(20) !== pos / 512 || field(24) !== uf2.length / 512) {
      throw new Error('Expected ordered nRF52840 application blocks at 0x' + base.toString(16) + '. Check the board and SoftDevice.');
    }
    image.set(uf2.subarray(pos + 32, pos + 288), pos / 2);
  }
  const vectors = new DataView(image.buffer);
  const sp = vectors.getUint32(0, true), pc = vectors.getUint32(4, true);
  if ((sp & 7) || sp <= 0x20000000 || sp > 0x20040000 || !(pc & 1) || pc < base || pc >= base + image.length) {
    throw new Error('The UF2 does not have valid application vectors.');
  }
  const digest = sha256(image);
  const hash = bytesToHex(digest);
  if (soloStorageConflicts.has(hash)) {
    throw new Error('This MeshCore-Solo build uses the pages reserved for the other app. Saving it as a paired app risks losing both settings. Use a separate single-app installation.');
  }
  const hashes = (slots.A === '-' ? '00000000' : slots.A) + slots.B;
  const pair = hashes.match(/../g).map(s => parseInt(s, 16));
  return {image, digest, hash, pair:[...pair, ...word(base)], known:!!known};
}
