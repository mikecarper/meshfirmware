import {hash, fail} from './firmware.js';

const algorithm = {name: 'ECDSA', namedCurve: 'P-256'};
const keyName = 'owner';
const decodeBase64Url = value => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')),
  char => char.charCodeAt(0));

export function publicKeyFingerprint(publicKey) {
  return hash(publicKey).slice(0, 16).toUpperCase();
}

async function exportPublic(key) {
  const {x, y} = await crypto.subtle.exportKey('jwk', key);
  const publicKey = new Uint8Array(64);
  const xBytes = decodeBase64Url(x), yBytes = decodeBase64Url(y);
  if (xBytes.length !== 32 || yBytes.length !== 32) fail('A P-256 private key is required.');
  publicKey.set(xBytes);
  publicKey.set(yBytes, 32);
  return publicKey;
}

async function importKey(pkcs8) {
  const extractable = await crypto.subtle.importKey('pkcs8', pkcs8, algorithm, true, ['sign']);
  const publicKey = await exportPublic(extractable);
  const privateKey = await crypto.subtle.importKey('pkcs8', pkcs8, algorithm, false, ['sign']);
  return {privateKey, publicKey};
}

export async function generateDfuKey() {
  const pair = await crypto.subtle.generateKey(algorithm, true, ['sign', 'verify']);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  try {
    const record = await importKey(pkcs8);
    const base64 = btoa(String.fromCharCode(...pkcs8));
    const backup = '-----BEGIN PRIVATE KEY-----\n' + base64.match(/.{1,64}/g).join('\n')
      + '\n-----END PRIVATE KEY-----\n';
    return {record, backup};
  } finally {
    pkcs8.fill(0);
  }
}

export async function importDfuKey(pem) {
  if (typeof pem !== 'string' || pem.length > 4096) fail('Choose a P-256 key PEM.');
  const match = /^-----BEGIN (PRIVATE KEY|PUBLIC KEY)-----\s+([A-Za-z0-9+/=\s]+?)\s+-----END \1-----$/.exec(pem.trim());
  if (!match) fail('Choose a P-256 PKCS#8 private key or SPKI public key PEM.');
  const der = Uint8Array.from(atob(match[2].replace(/\s/g, '')), char => char.charCodeAt(0));
  try {
    if (match[1] === 'PRIVATE KEY') return await importKey(der);
    const publicKey = await crypto.subtle.importKey('spki', der, algorithm, true, ['verify']);
    return {publicKey: await exportPublic(publicKey)};
  } finally {
    der.fill(0);
  }
}

async function keyStore(mode, operation) {
  const db = await new Promise((resolve, reject) => {
    const request = indexedDB.open('meshfirmware-dfu-keys', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('keys');
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  try {
    return await new Promise((resolve, reject) => {
      const transaction = db.transaction('keys', mode);
      const request = operation(transaction.objectStore('keys'));
      transaction.oncomplete = () => resolve(request.result);
      transaction.onabort = () => reject(transaction.error);
    });
  } finally {
    db.close();
  }
}

export const savedDfuKey = () => keyStore('readonly', store => store.get(keyName));
export const saveDfuKey = record => keyStore('readwrite', store => store.put(record, keyName));
