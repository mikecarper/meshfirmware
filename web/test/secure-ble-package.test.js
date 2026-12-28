import test from 'node:test';
import assert from 'node:assert/strict';
import { unzipSync, zipSync } from 'fflate';
import { nordicApplicationZip, nordicReleaseZip, prepareCustomBootloader, prepareSecureBootloader, prepareUnsignedSecureDfu, secureBleTarget } from '../src/secure-ble-package.js';
import {crc32,hash,inspectFirmware} from '../src/firmware.js';
import {legacyZip,trackerBootloader} from './fixtures/legacy-dfu.js';
import {inspectDfuZip} from '../src/dfu-zip-converter.js';

const info = {profile:'heltec_t096',deviceName:'T096_DFU',url:'https://example.test/heltec_t096_bootloader_s140_6.1.1.zip'};
const target = secureBleTarget(info);
test('resident S140 upgrade accepts only the exact board and checks the standalone bootloader',()=>{
  const {image}=trackerBootloader(0x020417ff);
  const m=image.length-76;
  image.write('MOTASD06',100);
  image.writeUInt32LE(0x239a0071,m+20);
  image.write('T096_DFU',m+24);
  image.writeUInt32LE(0x00b6008c,m+60);
  image.writeUInt32LE(0x26000,m+64);
  image.writeUInt32LE(0,m+40);
  image.writeUInt32LE(crc32(image),m+40);
  const name='heltec_t096_bootloader-v0.11.0-OTAFIX2.4.23-bl.zip';
  const bytes=legacyZip(image,'bootloader',{}, {revision:52840,softDeviceId:0xfffe});
  const pkg=inspectFirmware(name,bytes);
  const board={...info,url:'https://example.test/'+name,version:'2.4.23',sha256:pkg.sha256};
  assert.equal(secureBleTarget(board).fwid,0xb6);
  assert.deepEqual(Buffer.from(prepareSecureBootloader(pkg,board).image),image);
  assert.equal(prepareCustomBootloader(pkg,board,'usb').version,board.version);
  const catalog={bootloaderCatalog:{manifest:{profiles:[{id:info.profile,deviceName:info.deviceName,files:{zip:info}}]}}};
  const input=inspectDfuZip(name,bytes,catalog);
  const converted=inspectDfuZip(input.outputName,input.convert(board.profile),catalog);
  assert.equal(converted.bootloaderOnly,true);
  const roundTrip=inspectFirmware(converted.outputName,converted.convert(board.profile));
  assert.equal(roundTrip.kind,'bootloader');
  assert.deepEqual(roundTrip.payload,pkg.payload);
  assert.throws(()=>prepareSecureBootloader(pkg,{...board,version:'2.4.24'}));
  assert.throws(()=>prepareSecureBootloader(pkg,{...board,profile:'wiscore_rak3401_auto'}));
  assert.throws(()=>prepareSecureBootloader({...pkg,sdSize:4},board));
  pkg.payload[200]^=1;
  assert.throws(()=>prepareSecureBootloader(pkg,board),/checksum/);
});
test('T114 application ZIP keeps its font notice outside the Bluetooth payload',()=>{
  const board={profile:'heltec_t114',deviceName:'T114_DFU',url:'https://example.test/heltec_t114_bootloader_s140_6.1.1.zip'};
  const {payload}=application(),original=legacyZip(payload,'application');
  const notice=new TextEncoder().encode('MeshFontProduction9\nSIL Open Font License\n');
  const files=unzipSync(original);
  const parse=extra=>inspectFirmware('Heltec_t114_repeater.zip',zipSync({...files,...extra}));
  const pkg=parse({'FONT-LICENSE.txt':notice}),converted=nordicReleaseZip(pkg,board);
  const unpacked=unzipSync(converted);
  assert.deepEqual(converted,nordicReleaseZip(pkg,board));
  assert.deepEqual(unpacked['FONT-LICENSE.txt'],notice);
  assert.deepEqual(unpacked['firmware.bin'],payload);
  assert.deepEqual(unpacked['firmware.dat'],unzipSync(nordicReleaseZip(parse({}),board))['firmware.dat']);
  for(const extra of [{'extra.bin':payload},{'FONT-LICENSE.txt':Uint8Array.of(0)},
      {'FONT-LICENSE.txt':new Uint8Array(16385).fill(65)},{'FONT-LICENSE.txt':notice,'extra.txt':notice}])
    assert.throws(()=>parse(extra),/inventory|font notice|entry count/);
  assert.throws(()=>nordicReleaseZip({...pkg,dfuVersion:0.8},board),/unsigned Legacy/);
  assert.throws(()=>nordicReleaseZip(pkg,null),/selected OTAFIX board/);
});
test('Nordic downloads preserve application bytes and select a ZIP for the installed services', () => {
  const pkg = {...application(), dfuVersion:0.5};
  for (const version of ['v0.11.0-OTAFIX2.4.13', 'OTAFIX2.4.16']) {
    const zip = unzipSync(nordicApplicationZip(pkg, info, version));
    const {application:entry} = JSON.parse(new TextDecoder().decode(zip['manifest.json'])).manifest;
    assert.deepEqual(zip[entry.bin_file], pkg.payload);
    assert.deepEqual(zip[entry.dat_file], prepareUnsignedSecureDfu(pkg, target).command);
  }
  for (const old of [undefined,'1.0.0','OTAFIX2.4.12','OTAFIX2.4.16-preview.1','S_OTAFIX2.4.16']) {
    assert.equal(nordicApplicationZip(pkg, info, old), null);
  }
  assert.equal(nordicApplicationZip({...pkg,dfuVersion:0.8},info,'OTAFIX2.4.16'),null);
  assert.equal(nordicApplicationZip(pkg,null,'OTAFIX2.4.16'),null);
});
test('Secure bootloader objects include the original BL only, bound to the stable target and stack',()=>{
  const {image,zip}=trackerBootloader();
  const info={profile:'t1000_e',deviceName:'T1KE_DFU',url:'https://example.test/t1000_e_bootloader_s140_7.3.0.zip',
    version:'2.4.17',sha256:hash(zip)};
  const pkg=inspectFirmware('t1000_e_bootloader.zip',zip);
  const packet=prepareSecureBootloader(pkg,info);
  assert.deepEqual(Buffer.from(packet.image),image);
  assert.equal(packet.component,'bootloader');
  assert.match(Buffer.from(packet.command).toString('hex'),/1a02a30220023080c002422408031220/);
  assert.deepEqual(Buffer.from(packet.command.slice(-32)).reverse(),Buffer.from(hash(image),'hex'));
  assert.throws(()=>prepareUnsignedSecureDfu(pkg,secureBleTarget(info)),/application ZIP/);
  for(const override of [{deviceName:'T096_DFU'},{version:'2.4.18'},{url:info.url.replace('7.3.0','6.1.1')},{sha256:'b'.repeat(64)}]){
    assert.throws(()=>prepareSecureBootloader(pkg,{...info,...override}));
  }
  pkg.payload[pkg.sdSize+200]^=1;
  assert.throws(()=>prepareSecureBootloader(pkg,info),/checksum failed/);
});
test('custom bootloaders use the embedded version, board and stack even when renamed',()=>{
  const {zip}=trackerBootloader();
  const board={profile:'t1000_e',deviceName:'T1KE_DFU',url:'https://example.test/t1000_e_bootloader_s140_7.3.0.zip',version:'2.4.15'};
  const pkg=inspectFirmware('renamed.zip',zip);
  const custom=prepareCustomBootloader(pkg,board,'bluetooth');
  assert.equal(custom.version,'2.4.17');
  assert.equal(custom.packet.image.length,40960);
  // The tiny simulated SoftDevice must never be written over USB.
  assert.throws(()=>prepareCustomBootloader(pkg,board,'usb'),/S140/);
  for(const override of [{deviceName:'T096_DFU'},{profile:'xiao_nrf52840_ble'},{url:board.url.replace('7.3.0','6.1.1')}])
    assert.throws(()=>prepareCustomBootloader(pkg,{...board,...override},'bluetooth'),/board/);
  for(const marker of ['R_0x020411FF','DFUPK256']){
    const altered=inspectFirmware('renamed.zip',zip);
    const image=altered.payload.subarray(altered.sdSize);
    image.set(new TextEncoder().encode(marker),100);
    const words=new DataView(image.buffer,image.byteOffset,image.byteLength);
    words.setUint32(image.length-36,0,true);
    words.setUint32(image.length-36,crc32(image),true);
    assert.throws(()=>prepareCustomBootloader(altered,board,'bluetooth'),/Recovery and signed-only/);
  }
  pkg.payload[pkg.sdSize+100]^=1;
  assert.throws(()=>prepareCustomBootloader(pkg,board,'bluetooth'),/checksum failed/);
});

function application() {
  const payload = Uint8Array.from({length:64}, (_, i) => i);
  const vectors = new DataView(payload.buffer);
  vectors.setUint32(0,0x20020000,true);
  vectors.setUint32(4,0x26009,true);
  const init = new Uint8Array(14), view = new DataView(init.buffer);
  view.setUint32(4,1,true);
  view.setUint16(8,1,true);
  view.setUint16(10,0xb6,true);
  return {architecture:'nrf52',kind:'application',mode:4,payload,init};
}

test('unsigned Secure command matches the OTAFIX Python generator without changing application bytes', () => {
  const pkg = application();
  const result = prepareUnsignedSecureDfu(pkg,target);
  assert.equal(target.hardwareVersion,3367397547);
  assert.equal(result.image,pkg.payload);
  assert.equal(Buffer.from(result.command).toString('hex'),'0a3a08011236080110abd1d9c50c1a02b60120003840422408031220b3041f27e1982899e8ee5dacde010a0a2a04c39bb7cd30b79d687302838c8e01');
});

test('translator rejects an erase, an extended signed Legacy header, and incorrect SoftDevice or vectors', () => {
  const app = application();
  assert.throws(() => prepareUnsignedSecureDfu({...app,erase:true},target),/application ZIP/);
  assert.throws(() => prepareUnsignedSecureDfu({...app,init:new Uint8Array(118)},target),/unsigned Legacy/);
  assert.throws(() => prepareUnsignedSecureDfu(app,{...target,fwid:0x123}),/SoftDevice/);
  new DataView(app.payload.buffer).setUint32(4,0x26008,true);
  assert.throws(() => prepareUnsignedSecureDfu(app,target),/start address/);
});

test('uses the original RAK3401 ID and requires a recognized SoftDevice', () => {
  assert.equal(secureBleTarget({...info,profile:'wiscore_rak3401'}).hardwareVersion,0x3401);
  assert.equal(secureBleTarget({...info,url:'https://example.test/latest.zip'}),null);
  assert.equal(secureBleTarget({...info,url:info.url.replace('6.1.1','7.3.0')}).base,0x27000);
});
