import {zipSync} from 'fflate';
import {crc16,crc32} from '../../src/firmware.js';

export function trackerBootloader(version=0x020411ff) {
  const image=Buffer.alloc(40960);
  image.writeUInt32LE(0x20030000);
  image.writeUInt32LE(0xf4101,4);
  const m=image.length-76;
  image.write('BLMFCRC1',m);
  image.writeUInt32LE(0x002c0001,m+8);
  image.writeUInt32LE(0xf4000,m+12);
  image.writeUInt32LE(image.length,m+16);
  image.writeUInt32LE(0x28860057,m+20);
  image.write('T1KE_DFU',m+24);
  image.write('BLM2SOFT',m+44);
  image.writeUInt32LE(0x00200002,m+52);
  image.writeUInt32LE(version,m+56);
  image.writeUInt32LE(0x0123008c,m+60);
  image.writeUInt32LE(0x27000,m+64);
  image.writeUInt32LE(1,m+68);
  image.writeUInt32LE(crc32(image),m+40);
  const sd=Buffer.alloc(4096,0xab);
  const zip=legacyZip(Buffer.concat([sd,image]),'softdevice_bootloader',{sd_size:sd.length,bl_size:image.length},{softDeviceId:0x123});
  return {image,zip:Buffer.from(zip)};
}

export function legacyZip(payload, kind, sizes = {}, {softDeviceId=0xb6, revision=0xffff} = {}) {
  const dat = Uint8Array.of(0x52, 0, 0xff, 0xff, 0, 0, 0, 0, 1, 0, 0xb6, 0, 0, 0);
  const header = new DataView(dat.buffer);
  header.setUint16(2, revision, true);
  header.setUint16(10, softDeviceId, true);
  header.setUint16(12, crc16(payload), true);
  return zipSync({
    'app.bin': payload,
    'app.dat': dat,
    'manifest.json': new TextEncoder().encode(JSON.stringify({
      manifest: {dfu_version: 0.5, [kind]: {bin_file: 'app.bin', dat_file: 'app.dat', ...sizes}}
    }))
  });
}

export function bootloaderUf2(image) {
  const count = Math.ceil(image.length / 256);
  const bytes = Buffer.alloc(count * 512, 0xff);
  for (let i = 0; i < count; i++) {
    const offset = i * 512;
    [0x0a324655,0x9e5d5157,0x2000,0xf4000 + i * 256,256,i,count,0xd663823c]
      .forEach((value, field) => bytes.writeUInt32LE(value, offset + field * 4));
    bytes.set(image.subarray(i * 256, i * 256 + 256), offset + 32);
    bytes.writeUInt32LE(0x0ab16f30, offset + 508);
  }
  return bytes;
}
