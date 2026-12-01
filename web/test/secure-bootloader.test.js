import test from 'node:test';
import assert from 'node:assert/strict';
import 'fake-indexeddb/auto';
import {zipSync} from 'fflate';
import {ed25519} from '@noble/curves/ed25519';
import {concatBytes} from '@noble/hashes/utils.js';
import {crc16, crc32, nrfPackage, words} from '../src/firmware.js';
import {generateDfuKey, deriveDfuKey, importDfuKey, savedDfuKey, saveDfuKey, publicKeyFingerprint} from '../src/dfu-key.js';
import {personalizeBootloader, installationZip, recoveryMota, signApplicationZip} from '../src/secure-bootloader.js';

const encode = value => new TextEncoder().encode(value);
const view = value => new DataView(value.buffer, value.byteOffset, value.byteLength);

function legacyZip(payload, kind, sizes = {}) {
  const dat = Uint8Array.of(0x52, 0, 0xff, 0xff, 0, 0, 0, 0, 1, 0, 0xb6, 0, 0, 0);
  view(dat).setUint16(12, crc16(payload), true);
  return zipSync({
    'app.bin': payload,
    'app.dat': dat,
    'manifest.json': encode(JSON.stringify({
      manifest: {dfu_version: 0.5, [kind]: {bin_file: 'app.bin', dat_file: 'app.dat', ...sizes}}
    }))
  });
}

function image(device, emptyKeySlot) {
  const raw = new Uint8Array(40960);
  raw.set(words(0x464d4c42, 0x31435243, 0x002c0001, 0xf4000, raw.length, 0x239a0071), 0x9fb4);
  raw.set(encode(device), 0x9fcc);
  raw.set(words(0x324d4c42, 0x54464f53, 0x00200002, 0x02040eff), 0x9fe0);
  raw[0x9f50] = 0x42;
  if (emptyKeySlot) raw.set(encode('DFUPK256'), 100);
  view(raw).setUint32(0x9fdc, crc32(raw), true);
  return raw;
}

test('auto-download PEM restores the saved browser key and signs application ZIPs', async () => {
  const {record, backup} = await generateDfuKey();
  await saveDfuKey(record);
  const saved = await savedDfuKey(), imported = await importDfuKey(backup);
  assert.deepEqual(imported.publicKey, saved.publicKey);
  assert.equal(saved.privateKey.extractable, false);
  const pkg = nrfPackage('app.zip', legacyZip(new Uint8Array(16).fill(42), 'application'));
  const signed = nrfPackage('signed.zip', await signApplicationZip(pkg, saved.privateKey));
  assert.equal(signed.dfuVersion, 0.8);
  assert.deepEqual(signed.payload, pkg.payload);
  const key = await crypto.subtle.importKey('raw', concatBytes(Uint8Array.of(4), imported.publicKey),
    {name:'ECDSA', namedCurve:'P-256'}, true, ['verify']);
  const der = new Uint8Array(await crypto.subtle.exportKey('spki', key));
  const pem = '-----BEGIN PUBLIC KEY-----\n' + btoa(String.fromCharCode(...der)) + '\n-----END PUBLIC KEY-----\n';
  assert.deepEqual(await importDfuKey(pem), {publicKey: saved.publicKey});
  assert.ok(await crypto.subtle.verify({name:'ECDSA', hash:'SHA-256'}, key,
    signed.init.subarray(-64), signed.init.subarray(0, -64)));
});

test('installation and LoRa recovery replace only the key and whole-image CRC', async () => {
  const {record} = await generateDfuKey(), template = image('T096_DFU', true);
  const sd = new Uint8Array(32).fill(0x55);
  const combined = legacyZip(concatBytes(sd, image('T096_DFU', false)), 'softdevice_bootloader',
    {sd_size: sd.length, bl_size: template.length});
  const personalized = personalizeBootloader(template, combined, record.publicKey, 'T096_DFU');
  const install = nrfPackage('bootloader.zip', installationZip(personalized));
  assert.deepEqual(install.payload.subarray(0, install.sdSize), sd);
  assert.deepEqual(install.payload.subarray(install.sdSize), personalized.image);
  assert.deepEqual(personalized.image.subarray(108, 172), record.publicKey);
  const restoredTemplate = personalized.image.slice();
  restoredTemplate.fill(0, 108, 172);
  restoredTemplate.set(template.subarray(0x9fdc, 0x9fe0), 0x9fdc);
  assert.deepEqual(restoredTemplate, template);
  assert.throws(() => personalizeBootloader(image('T114_DFU', true), combined, record.publicKey, 'T096_DFU'), /different board/);
  assert.throws(() => personalizeBootloader(personalized.image, combined, record.publicKey, 'T096_DFU'), /empty public key slot/);
  const seed = new Uint8Array(32).fill(5), recovery = recoveryMota(personalized, seed);
  const manifest = recovery.bytes.subarray(8, 205);
  assert.equal(recovery.bytes.length, 41330);
  assert.equal(view(manifest).getUint32(3, true), 0x42354c85);
  assert.ok(ed25519.verify(manifest.subarray(129, 193), manifest.subarray(0, 129), ed25519.getPublicKey(seed)));
  assert.deepEqual(recovery.bytes.subarray(365, -5), personalized.image);
});

test('passphrase and recovery ID match the published CLI derivation', async () => {
  const recoveryId = 'v1:00112233445566778899aabbccddeeff';
  const {record, backup} = await deriveDfuKey('Controlled interoperability fixture', recoveryId);
  assert.equal(record.recoveryId, recoveryId);
  assert.equal(publicKeyFingerprint(record.publicKey), '9061B63258F2830B');
  assert.deepEqual((await importDfuKey(backup)).publicKey, record.publicKey);
  await assert.rejects(deriveDfuKey('', recoveryId), /passphrase/);
  await assert.rejects(deriveDfuKey('fixture', 'invalid'), /recovery ID/);
});
