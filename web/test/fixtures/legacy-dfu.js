import {zipSync} from 'fflate';
import {crc16} from '../../src/firmware.js';

export function legacyZip(payload, kind, sizes = {}) {
  const dat = Uint8Array.of(0x52, 0, 0xff, 0xff, 0, 0, 0, 0, 1, 0, 0xb6, 0, 0, 0);
  new DataView(dat.buffer).setUint16(12, crc16(payload), true);
  return zipSync({
    'app.bin': payload,
    'app.dat': dat,
    'manifest.json': new TextEncoder().encode(JSON.stringify({
      manifest: {dfu_version: 0.5, [kind]: {bin_file: 'app.bin', dat_file: 'app.dat', ...sizes}}
    }))
  });
}
