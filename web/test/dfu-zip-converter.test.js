import test from 'node:test';
import assert from 'node:assert/strict';
import {zipSync, unzipSync} from 'fflate';
import {hash, nrfPackage} from '../src/firmware.js';
import {inspectDfuZip, loadS140, maxZipBytes} from '../src/dfu-zip-converter.js';
import {bootloaderUf2, legacyZip, trackerBootloader} from './fixtures/legacy-dfu.js';

const profiles = ['gat562','heltec_t114','t1000_e'].map((id,i) => ({
  id, label:id, deviceName:id === 't1000_e' ? 'T1KE_DFU' : id + '_DFU',
  files:{zip:{url:id + '_s140_' + (i === 2 ? '7.3.0' : '6.1.1') + '.zip'}},
}));
const items = profiles.map(({id}) => ({project:'MeshCore', architecture:'nrf52', action:'flash',
  name:id + '.zip', hardware:id, bootloaderInfo:{profile:id}}));
const catalog = {bootloaderCatalog:{manifest:{profiles}},items};
const inspect = (bytes, name='firmware.zip') => inspectDfuZip(name, bytes, catalog);
function original(fwid = 0xb6, length = 512, version = 0xffffffff) {
  const image = Buffer.alloc(length, 0x45);
  image.writeUInt32LE(0x20030000);
  image.writeUInt32LE((fwid === 0xb6 ? 0x26000 : 0x27000) + 9, 4);
  const files = unzipSync(legacyZip(image, 'application', {}, {softDeviceId:fwid}));
  new DataView(files['app.dat'].buffer).setUint32(4, version, true);
  files['FONT-LICENSE.txt'] = new TextEncoder().encode('Keep this notice.\n');
  return zipSync(files);
}

test('both stacks preserve image, version, CRC, and font notice in both directions', () => {
  for (const [id,fwid] of [['gat562',0xb6],['t1000_e',0x123]]) {
    for (const version of [0,1,127,128,0xffffffff]) {
      const src = original(fwid, 512, version), pkg = nrfPackage('app.zip', src);
      const forward = inspect(src, 'legacy_app.zip');
      assert.equal(forward.secure, false);
      assert.equal(forward.outputName, 'app-secure-dfu.zip');
      const secure = forward.convert(id);
      const reverse = inspect(secure, forward.outputName);
      assert.equal(reverse.secure, true);
      assert.equal(reverse.detected.id, id);
      assert.equal(reverse.outputName, 'legacy_app.zip');
      assert.throws(() => reverse.convert('heltec_t114'), /exact/);
      const round = nrfPackage(reverse.outputName, reverse.convert(id));
      assert.deepEqual(round.payload, pkg.payload);
      assert.deepEqual(round.init, pkg.init);
      assert.deepEqual(round.fontLicense, pkg.fontLicense);
    }
  }
});

test('a filename is only a suggestion, a ZIP digest identifies the board, and the stack filters choices', () => {
  const bytes = original(), result = inspect(bytes, 'legacy_gat562.zip');
  assert.equal(result.detected, null);
  assert.equal(result.suggested.id, 'gat562');
  assert.throws(() => result.convert('t1000_e'), /exact/);
  assert.throws(() => result.convert(''), /exact/);
  const pinned = {...catalog, items:[{...items[0],sha256:hash(bytes)}, ...items.slice(1)]};
  const identified = inspectDfuZip('heltec_t114.zip', bytes, pinned);
  assert.equal(identified.detected.id, 'gat562');
  assert.throws(() => identified.convert('heltec_t114'), /exact/);
});

test('bootloader-only ZIP and UF2 identify the same board and emit a bootloader command', () => {
  const {image} = trackerBootloader();
  const zip = legacyZip(image, 'bootloader', {}, {softDeviceId:0x123, revision:52840});
  const source = inspect(zip, 'heltec_t114.zip');
  assert.equal(source.detected.id, 't1000_e');
  assert.equal(source.version, '2.4.17');
  assert.equal(source.stack, null);
  assert.throws(() => source.convert('heltec_t114'), /exact/);
  const secure = source.convert('t1000_e');
  assert.deepEqual(inspect(bootloaderUf2(image), 'file.uf2').convert('t1000_e'), secure);
  const files = unzipSync(secure);
  const {manifest} = JSON.parse(new TextDecoder().decode(files['manifest.json']));
  assert.deepEqual(Object.keys(manifest), ['bootloader']);
  assert.deepEqual(Buffer.from(files[manifest.bootloader.bin_file]), image);
  const reverse = inspect(secure);
  assert.equal(reverse.secure, true);
  assert.match(reverse.outputName, /t1000_e.*2\.4\.17_s140_7\.3\.0\.zip$/);
  assert.throws(() => reverse.convert('t1000_e'), /S140/);
  assert.throws(() => reverse.convert('t1000_e', new Uint8Array(152728)), /S140/);
  files['firmware.dat'][15] ^= 1;
  assert.throws(() => inspect(zipSync(files)), /metadata/);
});

test('unrecognized or damaged bootloaders and wrong release stacks are rejected', async () => {
  const {image,zip} = trackerBootloader();
  const uf2 = bootloaderUf2(image);
  for (const [offset,value] of [[12,0x26000],[28,0xada52840],[32,0],[512+12,0xf4000]]) {
    const bad = Buffer.from(uf2);
    bad.writeUInt32LE(value,offset);
    assert.throws(() => inspect(bad,'file.uf2'));
  }
  assert.throws(() => inspect(bootloaderUf2(Buffer.alloc(39000)), 'update-wiscore_rak3401_bootloader-2.6.3_nosd.uf2'), /Unrecognized/);
  assert.throws(() => inspect(legacyZip(image, 'bootloader', {}, {revision:52840})), /SoftDevice/);
  for (const name of ['R_loader.uf2','S_loader.uf2']) assert.throws(() => inspect(uf2,name), /unsupported/);
  const source = inspect(uf2,'loader.uf2');
  const {detected} = source;
  const sha256 = hash(zip);
  const donor = {...detected, zip:{...detected.zip, name:'donor.zip', size:zip.length, sha256}};
  await assert.rejects(loadS140(donor, async (url,options) => {
    assert.equal(url, detected.zip.url);
    assert.deepEqual(options, {expectedSha256:sha256,mirrorOnly:true});
    return zip;
  }), /S140/);
  await assert.rejects(loadS140(detected, async () => zip), /verify/);
  image[512] ^= 1;
  assert.throws(() => inspect(bootloaderUf2(image),'loader.uf2'), /checksum/);
});

test('damaged, signed, erase and unknown packets never yield a converted ZIP', () => {
  const raw = original(), secure = inspect(raw).convert('gat562');
  for (const name of ['erase.zip','app-with-bootloader-2.4.zip','app.uf2']) assert.throws(() => inspect(raw,name));
  assert.throws(() => inspect(trackerBootloader().zip), /unsigned/);
  assert.throws(() => inspect(new Uint8Array(maxZipBytes + 1)), /4 MiB/);
  const signed = unzipSync(raw);
  signed['manifest.json'] = new TextEncoder().encode('{"manifest":{"dfu_version":0.8,"application":{"bin_file":"app.bin","dat_file":"app.dat"}}}');
  assert.throws(() => inspect(zipSync(signed)), /unsigned/);
  signed['firmware.hex'] = Uint8Array.of(42);
  assert.throws(() => inspect(zipSync(signed)));
  const broken = unzipSync(raw);
  broken['app.bin'][64] ^= 1;
  assert.throws(() => inspect(zipSync(broken)), /CRC/);
  for (const mutate of [
    files => { files['firmware.bin'][10] ^= 1; },
    files => { files['firmware.dat'][0] = 0x12; },
    files => { files['firmware.dat'][13] ^= 1; },
    files => { files['firmware.dat'][11] = 0xff; },
    files => { files['firmware.dat'].fill(0, -32); },
    files => { files['firmware.dat'] = Uint8Array.of(10, 0); },
    files => { files['FONT-LICENSE.txt'] = Uint8Array.of(0); },
  ]) {
    const files = unzipSync(secure);
    mutate(files);
    assert.throws(() => inspect(zipSync(files)));
  }
});

test('export uses the full single-bank capacity without exceeding the bootloader boundary', () => {
  for (const [id,fwid,limit] of [['gat562',0xb6,824*1024],['t1000_e',0x123,820*1024]]) {
    const full = inspect(original(fwid,limit)).convert(id);
    assert.equal(inspect(full).size, limit);
    assert.throws(() => inspect(original(fwid,limit+4)).convert(id), /size/);
  }
});
