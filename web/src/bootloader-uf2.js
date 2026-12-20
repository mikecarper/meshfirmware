import {fail, validateUf2} from './firmware.js';

// nRF52840 bootloader updates may also carry the MBR and UICR. Neither
// belongs in the DFU bootloader component. Never treat an app as a loader.
export function bootloaderRegion(bytes) {
  if (validateUf2(bytes) !== 0xd663823c) fail('Choose an nRF52840 bootloader UF2.');
  const region = new Uint8Array(0xa000).fill(0xff);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  for (let offset = 0; offset < bytes.length; offset += 512) {
    const address = view.getUint32(offset + 12, true);
    const length = view.getUint32(offset + 16, true);
    if (address + length <= 0x1000 || (address === 0x10001000 && length === 256)) continue;
    if (address < 0xf4000 || address + length > 0xfe000)
      fail('Expected a bootloader UF2 without an application or SoftDevice.');
    region.set(bytes.subarray(offset + 32, offset + 32 + length), address - 0xf4000);
  }
  return region;
}
