import { crc32 } from './firmware.js';

export const serviceUuid = '0000fe59-0000-1000-8000-00805f9b34fb';
const controlUuid = '8ec90001-f315-4f60-9fb8-838830daea50';
const packetUuid = '8ec90002-f315-4f60-9fb8-838830daea50';
const create = 1, setPrn = 2, checksum = 3, execute = 4, select = 6;
const commandObject = 1, dataObject = 2;
const packetSize = 20, receiptInterval = 8, timeoutMs = 30000;

export function chooseSecureDfuDevice(bluetooth = globalThis.navigator?.bluetooth) {
  if (!bluetooth?.requestDevice) throw new Error('Open the flasher in Chrome or Edge on Windows or macOS, or in Bluefy on iPhone.');
  return bluetooth.requestDevice({ filters: [{ services: [serviceUuid] }] });
}

function checkReceipt(offset, crc, expectedOffset, expectedCrc) {
  if (offset !== expectedOffset || crc !== expectedCrc) {
    throw new Error('The offset or checksum on the radio does not match the selected firmware.');
  }
}

class SecureDfuLink {
  constructor(device) {
    this.device = device;
    this.onDisconnect = () => {
      const disconnected = () => this.fail(new Error('Bluetooth disconnected before the transfer was confirmed. Reconnect to resume.'));
      // On iOS a queued final notification can reach JavaScript just after the
      // disconnect event. Only that notification can confirm the transfer.
      if (this.pending?.final) this.disconnectTimer ??= setTimeout(disconnected, 300);
      else disconnected();
    };
    this.onNotify = event => {
      const value = event.target.value;
      if (value?.byteLength < 3 || value?.getUint8(0) !== 0x60) return this.fail(new Error('Malformed Bluetooth DFU response.'));
      const op = value.getUint8(1), status = value.getUint8(2);
      const alreadyExecuted = status === 8 && this.pending?.allowCommittedBoundary;
      if (status !== 1 && !alreadyExecuted) {
        return this.fail(new Error(`The bootloader rejected DFU operation ${op} (status ${status}).`));
      }
      if (this.pending?.op !== op || value.byteLength !== this.pending.length) {
        return this.fail(new Error('Unexpected Bluetooth DFU receipt. Reconnect to check transfer progress.'));
      }
      // Some implementations reuse the notification buffer after this event.
      this.pending.resolve(new DataView(value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength)));
    };
  }

  fail(error) {
    this.error ??= error;
    this.interrupt?.(this.error);
  }

  async bounded(action) {
    if (this.error) throw this.error;
    let timer;
    try {
      const interrupted = new Promise((_, reject) => {
        this.interrupt = reject;
        timer = setTimeout(() => this.fail(new Error('Timed out waiting for Bluetooth DFU. Reconnect to resume.')), timeoutMs);
      });
      return await Promise.race([interrupted, action()]);
    } finally {
      clearTimeout(timer);
      this.interrupt = null;
    }
  }

  async open(existingService = null) {
    this.device.addEventListener('gattserverdisconnected', this.onDisconnect);
    const service = existingService || await this.bounded(async () => {
      const connected = await this.device.gatt.connect();
      if (this.closed) { connected.disconnect(); throw new Error('Bluetooth connection timed out.'); }
      return connected.getPrimaryService(serviceUuid);
    });
    this.control = await this.bounded(() => service.getCharacteristic(controlUuid));
    this.writeControl = (this.control.writeValueWithResponse || this.control.writeValue)?.bind(this.control);
    if (!existingService) {
      this.packet = await this.bounded(() => service.getCharacteristic(packetUuid));
      this.writePacket = (this.packet.writeValueWithoutResponse || this.packet.writeValue)?.bind(this.packet);
    }
    if (!this.writeControl || (!existingService && !this.writePacket)) throw new Error('The browser cannot write to this Secure DFU service.');
    this.control.addEventListener('characteristicvaluechanged', this.onNotify);
    await this.bounded(() => this.control.startNotifications());
  }

  // Register the listener before the write. Bluefy can deliver the notification
  // before the GATT write promise resolves. A disconnect alone never confirms DFU.
  async exchange(op, length, write, { final = false, allowCommittedBoundary = false } = {}) {
    try {
      return await this.bounded(() => {
        const receipt = new Promise(resolve => {
          this.pending = { op, length, final, allowCommittedBoundary, resolve: value => {
            if (final) this.interrupt = null; // The final protocol receipt is authoritative.
            resolve(value);
          } };
        });
        const sent = Promise.resolve(write());
        if (final) {
          // Activation can close the link before its ATT write result arrives.
          // Only a valid EXECUTE notification can finish this operation.
          sent.catch(() => {});
          return receipt;
        }
        return Promise.all([sent, receipt]).then(([, response]) => response);
      });
    } finally { this.pending = null; }
  }

  request(values, length = 3, options) {
    return this.exchange(values[0], length, () => this.writeControl(Uint8Array.from(values)), options);
  }

  async select(kind, bytes) {
    const response = await this.request([select, kind], 15);
    const maximum = response.getUint32(3, true), offset = response.getUint32(7, true), crc = response.getUint32(11, true);
    if (!maximum || offset > bytes.length) throw new Error('The radio reported an incompatible DFU object size or offset.');
    checkReceipt(offset, crc, offset, crc32(bytes.subarray(0, offset)));
    return { maximum, offset, crc };
  }

  create(kind, length) {
    return this.request([create, kind, length, length >>> 8, length >>> 16, length >>> 24]);
  }

  async transferObject(bytes, start, end, crc, prn) {
    let count = 0;
    for (let offset = start; offset < end;) {
      const chunk = bytes.subarray(offset, Math.min(end, offset + packetSize));
      offset += chunk.length;
      crc = crc32(chunk, crc);
      if (prn && ++count === prn) {
        const response = await this.exchange(checksum, 11, () => this.writePacket(chunk));
        checkReceipt(response.getUint32(3, true), response.getUint32(7, true), offset, crc);
        count = 0;
      } else {
        await this.bounded(() => this.writePacket(chunk));
      }
    }
    const response = await this.request([checksum], 11);
    checkReceipt(response.getUint32(3, true), response.getUint32(7, true), end, crc);
    return crc;
  }

  close() {
    this.closed = true;
    clearTimeout(this.disconnectTimer);
    this.device.removeEventListener('gattserverdisconnected', this.onDisconnect);
    this.control?.removeEventListener('characteristicvaluechanged', this.onNotify);
    if (this.device.gatt?.connected) this.device.gatt.disconnect();
  }
}

// Called only for a DFU-only connection. Release it after the two status
// reads so a later application upload always needs its own device chooser.
export async function readBluetoothLoader(device, service) {
  const link = new SecureDfuLink(device);
  try {
    await link.open(service);
    const profile = await link.request([0xd4],15);
    const info = await link.request([0xd2],15);
    return {profile:new Uint8Array(profile.buffer,3),info:new Uint8Array(info.buffer,3)};
  } finally { link.close(); }
}

export async function uploadSecureDfu(device, { command, image, onProgress = () => {} }) {
  if (!(command instanceof Uint8Array) || !command.length || command.length > 256 ||
      !(image instanceof Uint8Array) || image.length < 8 || image.length > 1024 * 1024 || image.length % 4) {
    throw new Error('Choose a valid nRF52840 application package.');
  }
  if (!device?.gatt) throw new Error('Choose a radio advertising Nordic Secure DFU.');
  command = Uint8Array.from(command);
  image = Uint8Array.from(image);
  const link = new SecureDfuLink(device);
  try {
    await link.open();
    // Read both objects before CREATE or EXECUTE. Never erase another transfer
    // on reconnect. The command includes the expected image SHA-256.
    const staged = await link.select(commandObject, command);
    const previous = await link.select(dataObject, image);
    if (command.length > staged.maximum || (previous.offset && staged.offset !== command.length)) {
      throw new Error('The pending DFU transfer does not match this application package.');
    }
    await link.request([setPrn, 0, 0]);
    const selectedCommand = await link.select(commandObject, command);
    checkReceipt(selectedCommand.offset, selectedCommand.crc, staged.offset, staged.crc);
    if (!staged.offset) await link.create(commandObject, command.length);
    await link.transferObject(command, staged.offset, command.length, staged.crc, 0);
    await link.request([execute]);
    const { maximum, offset: resumedFrom, crc: startingCrc } = await link.select(dataObject, image);
    checkReceipt(resumedFrom, startingCrc, previous.offset, previous.crc);
    let offset = resumedFrom, crc = startingCrc;
    if (offset && (offset % maximum === 0 || offset === image.length)) {
      // At an object boundary the last EXECUTE receipt may have been lost.
      // OTAFIX accepts a repeated EXECUTE. Nordic SDK 15–17 can return status
      // 8 for an already committed boundary. Never use that as final success.
      await link.request([execute], 3, { final: offset === image.length, allowCommittedBoundary: offset < image.length });
    }
    while (offset < image.length) {
      onProgress(offset / image.length, 'Sending application over Bluetooth');
      const start = offset - offset % maximum;
      const end = Math.min(start + maximum, image.length);
      if (offset === start) await link.create(dataObject, end - start);
      // Reset the receipt counter, including when resuming a partial object.
      await link.request([setPrn, receiptInterval, 0]);
      crc = await link.transferObject(image, offset, end, crc, receiptInterval);
      await link.request([execute], 3, { final: end === image.length });
      offset = end;
    }
    onProgress(1, 'Bluetooth transfer confirmed by the bootloader');
    return { bytes: image.length, resumedFrom };
  } finally { link.close(); }
}
