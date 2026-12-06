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
    checkOffset(await request([command, begin, ...word(image.length), ...digest], 0), begin, 0);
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
