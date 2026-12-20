// Run manually with a directory of official *_s140_*.zip and matching
// update-*_nosd.uf2 release pairs. No firmware is included in the index.
// Sources for the initial index (GitHub repository / release tags):
// adafruit/Adafruit_nRF52_Bootloader / 0.9.2
// oltaco/Adafruit_nRF52_Bootloader_OTAFIX / 0.9.2-OTAFIX2.3-BP1.4
// meshtastic/nRF52_Bootloader / 0.9.2-OTAFIX2.2-BP1.4, 0.9.2-OTAFIX2.3-BP1.5,
// 0.9.2-OTAFIX2.3-BP1.6, 0.9.2-OTAFIX2.4, 0.9.2-OTAFIX2.5, 2.6.0 to 2.6.3
import assert from 'node:assert/strict';
import {readdirSync, readFileSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {bootloaderRegion} from '../src/bootloader-uf2.js';
import {hash, nrfPackage} from '../src/firmware.js';
import {checkS140} from '../src/secure-ble-package.js';

const directory = process.argv[2];
const images = {}, padding = {};
for (const name of readdirSync(directory).sort()) {
  const match = /^([a-zA-Z0-9_.]+)_bootloader-([\w.-]+)_s140_(6\.1\.1|7\.3\.0)\.zip$/.exec(name);
  if (!match) continue;
  const [, board, version, stack] = match;
  const pkg = nrfPackage(name, readFileSync(join(directory, name)));
  if (new DataView(pkg.init.buffer, pkg.init.byteOffset).getUint16(2, true) !== 52840) continue;
  assert.equal(pkg.kind, 'softdevice_bootloader');
  assert.equal(pkg.dfuVersion, 0.5);
  checkS140(pkg.payload.subarray(0, pkg.sdSize), {fwid:stack === '6.1.1' ? 0xb6 : 0x123});
  const image = pkg.payload.subarray(pkg.sdSize);
  const uf2 = readFileSync(join(directory, 'update-' + board + '_bootloader-' + version + '_nosd.uf2'));
  const region = bootloaderRegion(uf2);
  // Early UF2 writers zero-filled the last partial code block. Record
  // only the exact padding proven by comparison to the matching ZIP.
  const start = image.findIndex((byte, i) => region[i] !== byte);
  if (start >= 0) {
    const end = Math.ceil(start / 256) * 256;
    assert.ok(region.subarray(start, end).every(v => v === 0));
    region.fill(0xff, start, end);
    padding[hash(uf2)] = [start, end, image.length];
  } else assert.equal(image.length, 39000);
  assert.equal(hash(region.subarray(0, image.length)), hash(image), name);
  assert.ok(!images[hash(image)], 'Ambiguous release identity for ' + name);
  images[hash(image)] = [board, version, stack];
}
assert.ok(Object.keys(images).length);
const rows = data => Object.entries(data).map(([key, value]) => '    "' + key + '": ' + JSON.stringify(value)).join(',\n');
writeFileSync(new URL('../src/legacy-bootloaders.json', import.meta.url),
  '{\n  "images": {\n' + rows(images) + '\n  },\n  "padding": {\n' + rows(padding) + '\n  }\n}\n');
console.log('Indexed', Object.keys(images).length, 'nRF52840 bootloader pairs.');
