import { bytesToHex } from '@noble/hashes/utils.js';
import { publicFromPrivate } from './meshcore.js';

export function meshCoreKeyPrefix(value) {
  const prefix = value.trim().toLowerCase();
  if (!/^[a-f0-9]{0,8}$/.test(prefix)) throw Error('Use up to 8 hexadecimal digits (0–9 or A–F).');
  return prefix;
}

export function findMeshCoreKey(prefix, attempts, fillRandom = bytes => crypto.getRandomValues(bytes)) {
  const privateKey = new Uint8Array(64);
  try {
    for (let attempt = 1; attempt <= attempts; attempt++) {
      fillRandom(privateKey);
      // MeshCore stores an expanded Ed25519 secret: a clamped scalar and a
      // signing nonce. It derives the public key directly from the scalar.
      privateKey[0] &= 248;
      privateKey[31] = (privateKey[31] & 63) | 64;
      const publicKey = publicFromPrivate(privateKey);
      if (publicKey.startsWith(prefix)) {
        return { public_key:publicKey, private_key:bytesToHex(privateKey), attempts:attempt };
      }
    }
    return null;
  } finally {
    privateKey.fill(0);
  }
}
