import {serviceUuid as dfuService,readBluetoothLoader} from './secure-ble-dfu.js';

const meshCore = {
  service: '6e400001-b5a3-f393-e0a9-e50e24dcca9e',
  write: '6e400002-b5a3-f393-e0a9-e50e24dcca9e',
  notify: '6e400003-b5a3-f393-e0a9-e50e24dcca9e',
};
const meshtastic = {
  service: '6ba1b218-15a8-461f-9fa8-5dcae273eafd',
  write: 'f75c76d2-129e-4dad-a1dd-7866124401e7',
  read: '2c55e69e-4993-11ed-b878-0242ac120002',
};
const services = [meshCore.service, meshtastic.service, dfuService];

export function chooseBluetoothRadio(bluetooth,{includeDfu=true}={}) {
  const allowed=includeDfu?services:services.filter(uuid=>uuid!==dfuService);
  return bluetooth.requestDevice({
    filters: [...allowed.map(service => ({ services: [service] })), { namePrefix: 'MeshCore' }],
    optionalServices: allowed,
  });
}

async function bounded(promise, milliseconds, message) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(message)), milliseconds);
    })]);
  } finally { clearTimeout(timer); }
}

export class RadioBluetoothLink {
  constructor(device, onDisconnect, {includeDfu=true}={}) {
    this.device = device;
    this.includeDfu = includeDfu;
    this.onDisconnect = onDisconnect;
    this.frames = [];
    this.closed = false;
    this.disconnected = () => this.close(new Error('The radio disconnected from Bluetooth.'));
    this.notification = ({target}) => {
      const value = target.value;
      // Backup and detection use request/reply commands. Leave asynchronous
      // mesh events (including messages waiting) on the radio.
      if (this.closed || !value?.byteLength || value.getUint8(0) >= 0x80) return;
      if (value.byteLength > 512 || this.frames.length >= 1024) {
        this.close(new Error('The Companion Bluetooth receive limit was exceeded.'));
        return;
      }
      this.frames.push(new Uint8Array(value.buffer, value.byteOffset, value.byteLength).slice());
      this.wake?.();
    };
  }

  get connected() { return !this.closed && !!this.writer && this.device.gatt?.connected === true; }

  async open() {
    this.device.addEventListener('gattserverdisconnected', this.disconnected);
    try {
      await bounded(this.discover(), 45000, 'Timed out connecting over Bluetooth. Check the PIN prompt and disconnect any other client.');
    } catch (error) {
      this.close();
      throw error;
    }
  }

  async discover() {
    const server = await this.device.gatt.connect();
    // A pending browser connection may finish after the page times out.
    if (this.closed) server.disconnect();
    this.assertConnected();
    const found = await server.getPrimaryServices();
    this.assertConnected();
    // Running applications can advertise a buttonless DFU service too.
    // Always prefer their ordinary protocol. Only query an isolated DFU service.
    const available = found.filter(service => service.uuid===meshCore.service || service.uuid===meshtastic.service);
    const dfu = found.filter(service => service.uuid===dfuService);
    if (this.includeDfu && !available.length && dfu.length===1) {
      this.protocol='dfu';
      this.device.removeEventListener('gattserverdisconnected', this.disconnected);
      this.loaderReport=await readBluetoothLoader(this.device,dfu[0]);
      return;
    }
    if (available.length !== 1) throw new Error('Choose a radio with one supported Bluetooth service (MeshCore Companion or Meshtastic).');
    const service = available[0];
    this.protocol = service.uuid === meshCore.service ? 'meshcore' : 'meshtastic';
    const profile = this.protocol === 'meshcore' ? meshCore : meshtastic;
    this.assertConnected();
    const rx = await service.getCharacteristic(profile.write);
    this.assertConnected();
    let writer;
    if (rx.properties.write) writer = rx.writeValueWithResponse;
    if (!writer && rx.properties.writeWithoutResponse) writer = rx.writeValueWithoutResponse;
    if (!writer && (rx.properties.write || rx.properties.writeWithoutResponse)) writer = rx.writeValue;
    if (!writer) throw new Error('The radio is missing the Bluetooth command characteristic.');
    if (this.protocol === 'meshcore') {
      const tx = await service.getCharacteristic(profile.notify);
      this.assertConnected();
      if (!tx.properties.notify) throw new Error('The radio is missing Companion Bluetooth notifications.');
      this.tx = tx;
      tx.addEventListener('characteristicvaluechanged', this.notification);
      await tx.startNotifications();
    } else {
      this.fromRadio = await service.getCharacteristic(profile.read);
      if (!this.fromRadio.properties.read) throw new Error('The radio is missing the Meshtastic Bluetooth read characteristic.');
    }
    this.assertConnected();
    this.writer = writer.bind(rx);
  }

  assertConnected() {
    if (this.closed || !this.device.gatt?.connected) throw this.error || new Error('Reconnect the radio over Bluetooth.');
  }

  async writeFrame(frame) {
    this.assertConnected();
    // Both protocols use one command per GATT write, without USB headers.
    if (!frame.length || frame.length > 512) throw new Error('Invalid Bluetooth command length.');
    try {
      await bounded(this.writer(frame), 45000, 'Timed out writing to the radio over Bluetooth. Check the pairing PIN.');
    } catch (error) {
      if (error.name !== 'InvalidModificationError') this.close(error);
      throw error;
    }
  }

  async readFrame(milliseconds) {
    this.assertConnected();
    if (this.fromRadio) {
      // Meshtastic exposes one protobuf at a time, or an empty value while its
      // mailbox is idle. The identity probe stops as soon as it has both replies.
      try {
        const value = await bounded(this.fromRadio.readValue(), milliseconds, 'Timed out reading Meshtastic over Bluetooth.');
        this.assertConnected();
        return new Uint8Array(value.buffer, value.byteOffset, value.byteLength).slice();
      } catch (error) {
        this.close(error);
        throw error;
      }
    }
    if (!this.frames.length) {
      let timer;
      try {
        await new Promise(resolve => { this.wake = resolve; timer = setTimeout(resolve, milliseconds); });
      } finally { clearTimeout(timer); this.wake = null; }
      this.assertConnected();
    }
    return this.frames.shift() || null;
  }

  close(error) {
    if (this.closed) return;
    this.closed = true;
    this.error = error;
    this.frames.length = 0;
    this.device.removeEventListener('gattserverdisconnected', this.disconnected);
    this.tx?.removeEventListener('characteristicvaluechanged', this.notification);
    if (this.device.gatt?.connected) this.device.gatt.disconnect();
    this.wake?.();
    if (error) this.onDisconnect?.(error);
  }
}
