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
const services = [meshCore.service, meshtastic.service];
const secureDfuService = '0000fe59-0000-1000-8000-00805f9b34fb';
const buttonlessDfu = ['8ec90004-f315-4f60-9fb8-838830daea50', '8ec90003-f315-4f60-9fb8-838830daea50'];
// Web Bluetooth shares one GATT server per device, even across application and
// DFU attempts. A timed-out connect can resolve after another link takes over.
const latestLink = new WeakMap();

export function claimGatt(link) {
  latestLink.set(link.device, link);
}

export function releaseGatt(link, server = link.device.gatt) {
  const owner = latestLink.get(link.device);
  if (owner && owner !== link) return;
  latestLink.delete(link.device);
  try { if (server?.connected) server.disconnect(); }
  catch { /* The browser may already have dropped the link. */ }
}

export function chooseBluetoothRadio(bluetooth,{includeDfu=false}={}) {
  const allowed=includeDfu?[...services,secureDfuService]:services;
  return bluetooth.requestDevice({
    filters: [...allowed.map(service => ({ services: [service] })), { namePrefix: 'MeshCore' }],
    optionalServices: [...services, secureDfuService],
  });
}

const disconnectError=()=>Object.assign(new Error('The radio disconnected from Bluetooth.'),{code:'BLUETOOTH_DISCONNECTED'});

async function bounded(promise, milliseconds, message, {signal,hasDisconnected}={}) {
  let timer,watch,abort;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(Object.assign(new Error(message),{code:'BLUETOOTH_TIMEOUT'})), milliseconds);
      if(signal){
        abort=()=>reject(signal.reason);
        if(signal.aborted)abort();
        else signal.addEventListener('abort',abort,{once:true});
      }
      // Some bridges update connected without dispatching the DOM event.
      if(hasDisconnected)watch=setInterval(()=>{if(hasDisconnected())reject(disconnectError());},250);
    })]);
  } finally {
    clearTimeout(timer);clearInterval(watch);
    if(abort)signal.removeEventListener('abort',abort);
  }
}

async function applicationServices(server,preferCompanion,assertConnected,includeDfu) {
  if(preferCompanion&&server.getPrimaryService){
    const service=await server.getPrimaryService(meshCore.service).catch(()=>null);
    assertConnected();
    if(service&&(!service.uuid||service.uuid.toLowerCase()===meshCore.service))return [{uuid:meshCore.service,service}];
  }
  // Some Bluetooth bridges return upper-case UUIDs or omit services from an
  // unfiltered discovery. Ask for the two permitted profiles explicitly if needed.
  const available = await server.getPrimaryServices?.().catch(() => []);
  assertConnected();
  const matches = (available || []).flatMap(service => {
    const uuid = service.uuid?.toLowerCase();
    return services.includes(uuid) ? [{ uuid, service }] : [];
  });
  if (matches.length) return matches;
  for (const uuid of server.getPrimaryService ? services : []) {
    const service = await server.getPrimaryService(uuid).catch(() => null);
    assertConnected();
    if (service && (!service.uuid || service.uuid.toLowerCase() === uuid)) matches.push({ uuid, service });
  }
  // A running Companion may advertise buttonless DFU. Only inspect a DFU
  // service when neither application protocol is present.
  if (!matches.length && includeDfu) {
    for (const service of available || []) {
      if (service.uuid?.toLowerCase()===secureDfuService) matches.push({uuid:secureDfuService,service});
    }
    if (!matches.length && server.getPrimaryService) {
      const service = await server.getPrimaryService(secureDfuService).catch(() => null);
      assertConnected();
      if (service && (!service.uuid || service.uuid.toLowerCase() === secureDfuService)) {
        matches.push({uuid:secureDfuService,service});
      }
    }
  }
  return matches;
}

export class RadioBluetoothLink {
  constructor(device, onDisconnect, {preferCompanion=false,onDiscover=()=>{},includeDfu=false}={}) {
    this.device = device;
    this.includeDfu=includeDfu;
    this.onDisconnect = onDisconnect;
    this.preferCompanion=preferCompanion;
    this.onDiscover=onDiscover;
    this.frames = [];
    this.closed = false;
    this.lifecycle=new AbortController();
    this.disconnected = () => this.close(disconnectError());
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

  wait(promise,milliseconds,message){
    return bounded(promise,milliseconds,message,{signal:this.lifecycle.signal,
      hasDisconnected:()=>this.gattOpened&&this.device.gatt?.connected===false});
  }

  async open() {
    claimGatt(this);
    this.device.addEventListener('gattserverdisconnected', this.disconnected);
    try {
      await this.wait(this.discover(), 45000, 'Timed out connecting over Bluetooth. Check the PIN prompt and disconnect any other client.');
    } catch (error) {
      this.close();
      throw error;
    }
  }

  async discover() {
    const server = await this.device.gatt.connect();
    if (this.closed) releaseGatt(this, server);
    this.assertConnected();
    this.gattOpened=true;
    this.onDiscover();
    const available = await bounded(applicationServices(server,this.preferCompanion,()=>this.assertConnected(),this.includeDfu),
      9000,'Timed out looking for the radio’s Bluetooth service.',{signal:this.lifecycle.signal});
    this.assertConnected();
    if (available.length !== 1) {
      const message = available.length
        ? 'Choose a radio with one supported Bluetooth service (MeshCore Companion or Meshtastic).'
        : 'Bluetooth connected, but the browser could not find a MeshCore Companion or Meshtastic service.';
      throw Object.assign(new Error(message), { code: 'BLUETOOTH_APPLICATION_SERVICE' });
    }
    const [{ uuid, service }] = available;
    if(uuid===secureDfuService){
      this.protocol='dfu';
      this.dfuService=service;
      return;
    }
    this.protocol = uuid === meshCore.service ? 'meshcore' : 'meshtastic';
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
    if (this.closed || !this.device.gatt?.connected) throw this.error || disconnectError();
  }

  async enterSecureDfu() {
    this.assertConnected();
    const deadline = action => bounded(action, 4000, 'Bluetooth update mode did not answer.');
    let service;
    try { service = await deadline(this.device.gatt.getPrimaryService(secureDfuService)); }
    catch { return false; }
    for (const uuid of buttonlessDfu) {
      let characteristic;
      try { characteristic = await deadline(service.getCharacteristic(uuid)); }
      catch { continue; }
      const write = characteristic.writeValueWithResponse || characteristic.writeValue;
      if (!write || !characteristic.properties?.write || !characteristic.properties?.indicate) continue;
      let notified, requested = false;
      try {
        await deadline(characteristic.startNotifications());
        this.assertConnected();
        const reply = new Promise(resolve => {
          notified = ({target}) => {
            const value = target.value;
            if (value?.byteLength === 3 && value.getUint8(0) === 0x20 && value.getUint8(1) === 1) resolve(value.getUint8(2) === 1);
          };
          characteristic.addEventListener('characteristicvaluechanged', notified);
        });
        // Some radios reboot before the ATT write completes (error 14).
        // Only the indication or a subsequent disconnect signals handoff.
        // The chooser independently verifies the bootloader before any DFU.
        const pending = write.call(characteristic, Uint8Array.of(1));
        requested = true;
        Promise.resolve(pending).catch(() => {});
        return await this.wait(reply, 4000, 'Bluetooth update mode did not answer.');
      } catch (error) {
        return requested && error?.code === 'BLUETOOTH_DISCONNECTED' &&
          (!this.closed || this.error?.code === 'BLUETOOTH_DISCONNECTED');
      }
      finally {
        if (notified) characteristic.removeEventListener('characteristicvaluechanged', notified);
      }
    }
    return false;
  }

  async writeFrame(frame) {
    this.assertConnected();
    // Both protocols use one command per GATT write, without USB headers.
    if (!frame.length || frame.length > 512) throw new Error('Invalid Bluetooth command length.');
    try {
      await this.wait(this.writer(frame), 45000, 'Timed out writing to the radio over Bluetooth. Check the pairing PIN.');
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
        const value = await this.wait(this.fromRadio.readValue(), milliseconds, 'Timed out reading Meshtastic over Bluetooth.');
        this.assertConnected();
        return new Uint8Array(value.buffer, value.byteOffset, value.byteLength).slice();
      } catch (error) {
        this.close(error);
        throw error;
      }
    }
    if (!this.frames.length) {
      try {
        await this.wait(new Promise(resolve=>{this.wake=resolve;}),milliseconds,'Timed out reading the radio over Bluetooth.');
      }catch(error){
        if(error.code==='BLUETOOTH_TIMEOUT')return null;
        this.close(error);throw error;
      }finally{this.wake=null;}
      this.assertConnected();
    }
    return this.frames.shift() || null;
  }

  close(error) {
    if (this.closed) return;
    this.closed = true;
    this.error = error;
    this.lifecycle.abort(error||disconnectError());
    this.frames.length = 0;
    this.device.removeEventListener('gattserverdisconnected', this.disconnected);
    this.tx?.removeEventListener('characteristicvaluechanged', this.notification);
    releaseGatt(this);
    this.wake?.();
    if (error) this.onDisconnect?.(error);
  }
}
