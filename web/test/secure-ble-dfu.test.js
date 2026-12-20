import test from 'node:test';
import assert from 'node:assert/strict';
import { crc32 } from '../src/firmware.js';
import { chooseSecureDfuDevice, chooseDfuModeDevice, requestDfuMode, readDfuRecovery, bootBluetoothApplication, uploadSecureDfu } from '../src/secure-ble-dfu.js';

const command = Uint8Array.from({ length: 75 }, (_, n) => n + 1);
const image = Uint8Array.from({ length: 1300 }, (_, n) => (n * 31) & 255);
const service = '0000fe59-0000-1000-8000-00805f9b34fb';
const control = '8ec90001-f315-4f60-9fb8-838830daea50';
const packet = '8ec90002-f315-4f60-9fb8-838830daea50';

// A radio retaining its two objects across connections. Final activation is
// independent of whether JavaScript receives its EXECUTE notification.
class Radio extends EventTarget {
  constructor(options = {}) {
    super();
    Object.assign(this, { maximum: 400, committed: 0, kind: 0, prn: 0, count: 0, packetLimit: 180, ...options });
    this.data = [null, Array.from(command.subarray(0, this.commandOffset || 0)), Array.from(image.subarray(0, this.dataOffset || 0))];
    this.operations = [];
    this.packetWrites = [];
    this.control = new EventTarget();
    this.control.startNotifications = async () => { this.listening = true; };
    const writeControl = async bytes => this.request(bytes);
    const writePacket = async bytes => {
      assert.equal(bytes.buffer.byteLength, bytes.length, 'the native bridge receives exactly one packet');
      this.packetWrites.push({ kind: this.kind, connection: this.connections, length: bytes.length });
      if (bytes.length > this.packetLimit) {
        if (this.oversize === 'drop') return;
        if (this.oversize === 'truncate') bytes = bytes.subarray(0, this.packetLimit);
        else throw new DOMException('Bluetooth packet exceeds the negotiated limit', 'NetworkError');
      }
      if (this.kind === 2 && this.interruption && this.connections === 1 && this.data[2].length === 180) {
        if (this.interruption === 'disconnect') this.gatt.disconnect();
        else this.notification(8, [], 8);
        return;
      }
      if (this.kind === 2 && this.interruption && this.connections === 2) assert.equal(this.prn, 1);
      this.data[this.kind].push(...bytes);
      if (this.prn && ++this.count === this.prn) {
        this.count = 0;
        this.notification(3, this.check());
      }
    };
    this.control[this.olderBrowser ? 'writeValue' : 'writeValueWithResponse'] = writeControl;
    this.packet = { [this.olderBrowser ? 'writeValue' : 'writeValueWithoutResponse']: writePacket };
    this.gatt = {
      connected: false,
      connect: async () => { this.connections = (this.connections || 0) + 1; this.gatt.connected = true; return this.gatt; },
      disconnect: () => { this.gatt.connected = false; this.dispatchEvent(new Event('gattserverdisconnected')); },
      getPrimaryService: async uuid => {
        assert.equal(uuid, service);
        return { getCharacteristic: async id => {
          assert.ok(id === control || id === packet);
          if (this.diagnosticsOnly) assert.equal(id, control);
          return id === control ? this.control : this.packet;
        } };
      },
    };
  }

  check() {
    const bytes = this.data[this.kind];
    return [bytes.length, (crc32(bytes) ^ (this.badReceipt && this.kind === 2 && bytes.length > 0 ? 1 : 0)) >>> 0];
  }

  notification(op, words = [], status = 1) {
    assert.ok(this.listening);
    const reply = new Uint8Array(3 + 4 * words.length);
    reply.set([0x60, op, status]);
    this.control.value = new DataView(reply.buffer);
    words.forEach((v, i) => this.control.value.setUint32(3 + i * 4, v, true));
    this.control.dispatchEvent(new Event('characteristicvaluechanged'));
  }

  request(bytes) {
    const [op, kind] = bytes;
    this.operations.push([op, kind ?? this.kind]);
    if (op === 0xd0) {
      if (this.unsupported) return this.notification(op, [], 2);
      this.notification(op, [(this.schema ?? 1) | (this.reason << 8) | (this.space << 16)]);
    } else if (op === 0xd1) {
      if (!this.detail) return this.notification(op, [], 2);
      this.notification(op, this.detail);
    } else if (op === 0xd2) {
      this.notification(op, this.info || [], this.info ? 1 : 2);
    } else if (op === 0xd4) {
      this.notification(op, this.profile || [], this.profile ? 1 : 2);
    } else if (op === 0xd6) {
      if (this.dropImageReport) return this.gatt.disconnect();
      if (this.imageBusy) return this.notification(op,[],8);
      this.notification(op, this.imageReport || [], this.imageReport ? 1 : 2);
    } else if (op === 0xd3 || op === 0xd5) {
      this.bootRequest = [...bytes];
      if (!this.dropFinal) this.notification(op, [], this.rejectBoot ? 8 : 1);
      this.gatt.disconnect();
    } else if (op === 6) {
      this.kind = kind;
      this.notification(op, [kind === 1 ? 256 : this.maximum, ...this.check()]);
    } else if (op === 1) {
      this.kind = kind;
      this.count = 0;
      const size = new DataView(bytes.buffer, bytes.byteOffset).getUint32(2, true);
      if (kind === 1) { assert.equal(size, command.length); this.data[1] = []; }
      else {
        assert.equal(this.data[2].length, this.committed, 'CREATE would discard pending data');
        assert.equal(size, Math.min(this.maximum, image.length - this.committed));
      }
      this.notification(op);
    } else if (op === 2) {
      this.prn = bytes[1] | bytes[2] << 8;
      this.count = 0;
      this.notification(op);
    } else if (op === 3) {
      this.notification(op, this.check());
    } else if (op === 4) {
      if (this.kind === 1) {
        assert.deepEqual(Uint8Array.from(this.data[1]), command);
        return this.notification(op);
      }
      if (this.rejectRepeatedExecute && this.data[2].length === this.committed) return this.notification(op, [], 8);
      this.committed = this.data[2].length;
      if (this.committed === image.length) {
        if (this.silentFinal) return;
        if (this.dropFinal || this.lateFinal) {
          this.gatt.disconnect();
          if (this.lateFinal) setTimeout(() => this.notification(op), 10);
          return;
        }
        this.notification(op);
        this.gatt.disconnect();
        // A successful final EXECUTE can outlive the ATT write completion.
        if (this.pendingAtt) return new Promise(() => {});
      } else this.notification(op);
    } else throw new Error('Unknown opcode ' + op);
  }
}

test('diagnostic reads preserve a resumable transfer and disconnect without opening the packet characteristic', async () => {
  const radio = new Radio({ diagnosticsOnly: true, olderBrowser: true, reason: 4, dataOffset: 80,
    detail: [0x0a020401, 228123, 710296] });
  assert.equal((await readDfuRecovery(radio)).diagnostics, 'Bluetooth connection lost · Secure BLE · receiving firmware · 228123 of 710296 bytes received.');
  assert.deepEqual(radio.operations, [[0xd0, 0], [0xd1, 0], [0xd2, 0]]);
  assert.equal(radio.packetWrites.length, 0);
  assert.equal(radio.data[2].length, 80);
  assert.equal(radio.gatt.connected, false);
});

test('diagnostic reads handle empty records, old firmware and malformed replies', async () => {
  for (const [options, expected] of [
    [{ unsupported: true }, /does not support/],
    [{ reason: 0 }, /No DFU failure/],
    [{ reason: 8 }, /60 seconds/],
    [{ reason: 8, detail: [0x01010801, 0, 0] }, /60 seconds · Bluetooth · connected/],
    [{ reason: 7, detail: [0x0b030701, 65536, 65536] }, /checksum failed · Legacy BLE · verifying/],
  ]) {
    const radio = new Radio(options);
    assert.match((await readDfuRecovery(radio)).diagnostics, expected);
    assert.equal(radio.gatt.connected, false);
    assert.ok(radio.operations.every(([op]) => [0xd0, 0xd1, 0xd2].includes(op)));
  }
  for (const detail of [[4], [0x0a020402, 0, 0], [0x0a020801, 0, 0], [0x0a020401, 2, 1], [0x0a020401, 0, 0xffffffff]]) {
    const radio = new Radio({ reason: 4, detail });
    await assert.rejects(readDfuRecovery(radio), /Invalid DFU|Unexpected Bluetooth/);
    assert.equal(radio.gatt.connected, false);
  }
});

test('Bluetooth reads the current image only after a newer idle loader returns its profile', async () => {
  const profile = [0x00b6ab01,0x54177dc5,0], imageReport = [0x0901,696884,0x9bfb8d76];
  const radio = new Radio({diagnosticsOnly:true, info:[0x00017901,712704,0x02041101], profile, imageReport});
  const {info} = await readDfuRecovery(radio);
  assert.equal(info.image.kind,'application');
  assert.equal(info.image.size,696884);
  assert.equal(info.image.crc,0x9bfb8d76);
  assert.equal(info.image.valid,true);
  assert.deepEqual(radio.operations,[[0xd0,0],[0xd2,0],[0xd4,0],[0xd6,0]]);
  assert.deepEqual(radio.packetWrites,[]);
  assert.equal(radio.gatt.connected,false);

  for (const options of [
    {info:[0x00017901,712704,0x02040fff],profile},
    {info:[0x00017901,712704,0x020410ff],profile},
    {info:[0x00007901,0,0x02041101],profile},
    {info:[0x00017901,712704,0x02041101]},
  ]) {
    const other = new Radio({diagnosticsOnly:true,imageReport,...options});
    assert.equal((await readDfuRecovery(other)).info.image,undefined);
    assert.ok(other.operations.every(([op])=>[0xd0,0xd2,0xd4].includes(op)));
  }
});

test('RAK3401 OEM handoff to 2.4.16 preserves the rejected update when the failure byte is zero', async () => {
  // The measured USB profile following the Legacy BLE install also travels
  // over D4. The transport in that record is USB, regardless of the install.
  const target = {hardwareVersion:0x54177dc5,fwid:0xb6};
  const options = {reason:0,info:[0x00017801,712704,0x020410ff],profile:[0x00b6ab01,target.hardwareVersion,0x00040303]};
  const radio = new Radio({...options,diagnosticsOnly:true});
  const report = await readDfuRecovery(radio);
  assert.equal(report.failure,0);
  assert.equal(report.info.idle,true);
  assert.equal(report.info.bootLoop,false);
  assert.deepEqual(report.info.available,[]);
  assert.equal(report.info.profile.imageRejected,true);
  assert.equal(report.info.profile.lastUpdate,'Last update failed · USB · image rejected');
  assert.equal(report.diagnostics,report.info.profile.lastUpdate);
  assert.deepEqual(radio.operations.map(([op])=>op),[0xd0,0xd2,0xd4]);
  await assert.rejects(bootBluetoothApplication(radio,'current',report.info),/unavailable/);
  assert.equal(radio.bootRequest,undefined);
  const retry = new Radio(options), log = [];
  await uploadSecureDfu(retry,{command,image,target,onDiagnostic:line=>log.push(line)});
  assert.deepEqual(log,[report.info.profile.lastUpdate]);
  assert.deepEqual(Uint8Array.from(retry.data[2]),image);
});

test('RAK3401 2.4.17-preview.1 distinguishes an installed loader from a recovered application', async () => {
  const radio = new Radio({diagnosticsOnly:true,info:[0x00017801,712704,0x02041101],
    profile:[0x00b6ab01,0x54177dc5,0x00040001],imageReport:[1,0,0]});
  const {info} = await readDfuRecovery(radio);
  assert.match(info.profile.lastUpdate,/transfer saved/);
  assert.equal(info.profile.imageRejected,false);
  assert.equal(info.image.kind,'unknown');
  assert.equal(info.image.valid,false);
  assert.deepEqual(info.available,[]);
  await assert.rejects(bootBluetoothApplication(radio,'current',info),/unavailable/);
  assert.equal(radio.bootRequest,undefined);
  // Independent image read after installing the application on the bench.
  radio.info = [0x00017901,712704,0x02041101];
  radio.imageReport = [0x0901,710296,0xd2f998f5];
  const recovered = await readDfuRecovery(radio);
  assert.deepEqual(recovered.info.available,['current']);
  assert.equal(recovered.info.image.kind,'application');
  assert.match(recovered.info.image.text,/Startup unverified.*710296 bytes.*D2F998F5/);
  assert.equal(radio.packetWrites.length,0);
});

test('missing, invalid or disconnected Bluetooth image reports preserve the previous failure details', async () => {
  const info = [0x00017901,712704,0x02041101], profile = [0x00b6ab01,0x54177dc5,0];
  for (const options of [{}, {imageBusy:true}, {imageReport:[1]}, {imageReport:[0x10001,0,0]}, {dropImageReport:true}]) {
    const radio = new Radio({diagnosticsOnly:true,info,profile,reason:4,detail:[0x0a020401,123,456],...options});
    const report = await readDfuRecovery(radio);
    assert.equal(report.info.image,undefined);
    assert.equal(report.info.profile.hardwareVersion,profile[1]);
    assert.match(report.diagnostics,/Bluetooth connection lost.*123 of 456/);
    assert.deepEqual(radio.operations.map(([op])=>op),[0xd0,0xd1,0xd2,0xd4,0xd6]);
    assert.equal(radio.gatt.connected,false);
  }
});

test('the optional Bluetooth image report is never requested to upload or restart firmware', async () => {
  const target = {hardwareVersion:0x54177dc5,fwid:0xb6};
  const options = {info:[0x00017901,712704,0x02041101], profile:[0x00b6ab01,target.hardwareVersion,0], dropImageReport:true};
  const radio = new Radio(options);
  await uploadSecureDfu(radio,{command,image,target,diagnostics:true});
  assert.deepEqual(Uint8Array.from(radio.data[2]),image);
  assert.ok(!radio.operations.some(([op])=>op===0xd6));
  const restart = new Radio(options);
  await bootBluetoothApplication(restart,'current');
  assert.deepEqual(restart.operations.map(([op])=>op),[0xd2,0xd4,0xd3]);
});

test('chooser filters on Secure DFU and leaves the radio untouched', async () => {
  const radio = new Radio();
  assert.equal(await chooseSecureDfuDevice({ requestDevice: async options => {
    assert.deepEqual(options, { filters: [{ services: [service] }] });
    return radio;
  } }), radio);
  assert.equal(radio.gatt.connected, false);
  assert.equal(radio.operations.length, 0);
  const denied=new DOMException('Bluetooth permission denied','NotAllowedError');
  await assert.rejects(chooseSecureDfuDevice({requestDevice:async()=>{throw denied;}}),error=>error===denied);
  await assert.rejects(chooseSecureDfuDevice({requestDevice:async()=>{throw new DOMException('Cancelled','AbortError');}}),{name:'NotFoundError'});
});

const legacyService = '00001530-1212-efde-1523-785feabcd123';
const legacyControl = '00001531-1212-efde-1523-785feabcd123';

function modeRadio(dual, reply = [0x10,0xd7,1]) {
  const radio = new Radio();
  radio.gatt.getPrimaryService = async uuid => {
    if (uuid === service) {
      if (dual instanceof Error) throw dual;
      if (!dual) throw new DOMException('Absent', 'NotFoundError');
      return {};
    }
    assert.equal(uuid, legacyService);
    return {getCharacteristic: async id => {
      assert.equal(id, legacyControl);
      return radio.control;
    }};
  };
  radio.request = bytes => {
    assert.ok(radio.listening);
    radio.operations.push([...bytes]);
    if (!reply) return radio.gatt.disconnect();
    radio.control.value = new DataView(Uint8Array.from(reply).buffer);
    radio.control.dispatchEvent(new Event('characteristicvaluechanged'));
  };
  return radio;
}

test('mode picker finds Legacy-only radios and requests FE59 access for live discovery', async () => {
  const radio = modeRadio(false);
  assert.equal(await chooseDfuModeDevice({requestDevice: async options => {
    assert.deepEqual(options, {filters:[{services:[legacyService]}], optionalServices:[service]});
    return radio;
  }}), radio);
  await assert.rejects(chooseDfuModeDevice({requestDevice:async()=>null}), {name:'NotFoundError'});
});

test('each mode uses one Legacy control request, skips the current mode and never sends firmware', async () => {
  for (const dual of [false,true]) {
    const radio = modeRadio(dual);
    assert.equal(await requestDfuMode(radio, dual?'secure':'legacy'), false);
    assert.deepEqual(radio.operations, []);
    assert.equal(radio.gatt.connected, false);
    assert.equal(await requestDfuMode(radio, dual?'legacy':'secure'), true);
    assert.deepEqual(radio.operations, [[0xd7,dual?0x72:0xab]]);
    assert.deepEqual(radio.packetWrites, []);
    assert.equal(radio.gatt.connected, false);
  }
  const denied = modeRadio(new DOMException('Denied','SecurityError'));
  await assert.rejects(requestDfuMode(denied,'secure'), {name:'SecurityError'});
  await assert.rejects(requestDfuMode(denied,'invalid'), /Unknown/);
  assert.deepEqual(denied.operations, []);
});

test('a mode change needs an exact positive reply, including on old or busy radios', async () => {
  for (const [reply,error] of [
    [[0x10,0xd7,3],/cannot switch.*start ota secure/], [[0x10,0xd7,6],/active transfer/],
    [[0x60,0xd7,1],/Unexpected/], [[0x10,0x07,1],/Unexpected/],
    [[0x10,0xd7],/Unexpected/], [[0x10,0xd7,1,0],/Unexpected/], [null,/disconnected/],
  ]) {
    const radio = modeRadio(false,reply);
    await assert.rejects(requestDfuMode(radio,'secure'),error);
    assert.equal(radio.gatt.connected, false);
    assert.equal(radio.operations.length, 1);
    assert.deepEqual(radio.packetWrites, []);
  }
  await assert.rejects(requestDfuMode(modeRadio(true,[0x10,0xd7,3]),'legacy'),/cannot switch.*start ota legacy/);
});

test('a scan missing the service can match the exact DFU name, then must pass live service discovery', async () => {
  const radio = new Radio({ name: '3401_DFU' });
  const selected = await chooseSecureDfuDevice({ requestDevice: async ({filters}) => {
    assert.deepEqual(filters, [{services:[service]}, {name:'3401_DFU'}]);
    return filters.some(filter => filter.name === radio.name) ? radio : null;
  } }, radio.name);
  assert.equal(selected, radio);
  await uploadSecureDfu(selected, {command, image});
  assert.deepEqual(radio.data[2], Array.from(image));

  const legacy = new Radio({ name: radio.name });
  legacy.gatt.getPrimaryService = async uuid => {
    assert.equal(uuid, service);
    throw new DOMException('Missing service', 'NotFoundError');
  };
  await assert.rejects(uploadSecureDfu(legacy, {command, image}), /Secure DFU service not found.*Legacy DFU/);
  assert.deepEqual(legacy.operations, []);
  assert.deepEqual(legacy.packetWrites, []);
  assert.equal(legacy.gatt.connected, false);
});

test('OTAFIX checks the installed receiver before using application flash for a bootloader', async () => {
  const target = {hardwareVersion:0x3ff78eb5,fwid:0x123};
  const profile = [0x01233101,target.hardwareVersion,0];
  const radio = new Radio({ reason:8, space:0,info:[0x00017501,655360,0x020411ff],profile }), log = [];
  await uploadSecureDfu(radio, { command, image, target, component:'bootloader', onDiagnostic:message => log.push(message) });
  assert.deepEqual(radio.operations.slice(0,3).map(([op])=>op),[0xd0,0xd2,0xd4]);
  assert.match(log.at(-1),/older receiver may reject/);
  assert.match(log[0], /60 seconds/);
  assert.match(log[1], /0 bytes available/);
  for(const version of [0x020412ff,0x020413ff,0x020414ff]){
    const full=new Radio({space:0,info:[0x00017501,655360,version],profile});
    await uploadSecureDfu(full,{command,image,target,component:'bootloader',onDiagnostic:message=>log.push(message)});
    assert.match(log.at(-1),/overwrite the application/);
    assert.deepEqual(Uint8Array.from(full.data[2]),image);
  }
  const ready = new Radio({space:40960,info:[0x00017501,655360,0x020410ff],profile:[0x01233101,target.hardwareVersion,0]});
  await uploadSecureDfu(ready, { command, image, target, component:'bootloader', onDiagnostic:message => log.push(message) });
  assert.match(log.at(-1), /40960 bytes/);
  assert.deepEqual(Uint8Array.from(ready.data[2]), image);
});

test('a different or unconfirmed DFU target stops before object selection or data writes', async () => {
  const target = {hardwareVersion:0x3ff78eb5,fwid:0x123};
  const info = [0x00017501,655360,0x020410ff], profile = [0x01233101,target.hardwareVersion,0];
  for (const override of [{unsupported:true}, {info:undefined}, {profile:undefined},
      {profile:[profile[0],1,0]}, {profile:[0x00b63101,profile[1],0]},
      {info:[0x0001f501,655360,0x020410ff]}, {profile:[profile[0],profile[1],0x02000000]}]) {
    const radio = new Radio({space:0,info,profile,...override});
    await assert.rejects(uploadSecureDfu(radio, {command,image,target,component:'bootloader'}), /USB|signed updates/);
    assert.ok(radio.operations.every(([op]) => [0xd0,0xd2,0xd4].includes(op)));
    assert.equal(radio.packetWrites.length,0);
  }
  const legacy = new Radio({unsupported:true});
  await assert.rejects(uploadSecureDfu(legacy,{command,image,target,diagnostics:true}), /expected OTAFIX profile/);
  assert.deepEqual(legacy.operations,[[0xd0,0]]);
  assert.equal(legacy.packetWrites.length,0);
  const wrong = new Radio({info,profile:[profile[0],1,0]});
  await assert.rejects(uploadSecureDfu(wrong,{command,image,target,diagnostics:true}), /match the bootloader/);
  assert.deepEqual(wrong.operations.map(([op])=>op),[0xd0,0xd2,0xd4]);
});

test('Bluetooth checks power and idle application space without blocking an interrupted transfer', async () => {
  const target={hardwareVersion:0x3ff78eb5,fwid:0x123};
  const profile=[0x01233101,target.hardwareVersion,0];
  for(const [component,state,capacity,reason] of [
    ['application',5,655360,/low voltage/],['bootloader',5,655360,/low voltage/],
    ['application',1,image.length-4,/smaller build/],
  ]){
    const radio=new Radio({info:[(state<<16)|0x7501,capacity,0x020410ff],profile,space:40960});
    await assert.rejects(uploadSecureDfu(radio,{command,image,target,component,diagnostics:true}),reason);
    assert.deepEqual(radio.operations.map(([op])=>op),[0xd0,0xd2,0xd4]);
    assert.equal(radio.packetWrites.length,0);
  }
  const active=new Radio({info:[0x00007501,0,0x020410ff],profile,commandOffset:command.length,dataOffset:180});
  const result=await uploadSecureDfu(active,{command,image,target,diagnostics:true});
  assert.equal(result.resumedFrom,180);
  assert.deepEqual(Uint8Array.from(active.data[2]),image);
});

test('direct Bluetooth DFU checks the RAK3401 before sending any part of an oversized application', async () => {
  const target = {hardwareVersion:0x54177dc5, fwid:0xb6};
  const radio = new Radio({info:[0x00017901,712704,0x020410ff], profile:[0x00b6ab01,target.hardwareVersion,0]});
  await assert.rejects(uploadSecureDfu(radio, {command, image:new Uint8Array(743280), target, diagnostics:false}),
    /743280 bytes.*712704 bytes/);
  assert.deepEqual(radio.operations.map(([op]) => op), [0xd0,0xd2,0xd4]);
  assert.equal(radio.packetWrites.length, 0);
});

test('direct Bluetooth DFU rejects incomplete or incompatible OTAFIX reports before object selection', async () => {
  const target = {hardwareVersion:0x54177dc5, fwid:0xb6};
  const info = [0x00017901,712704,0x020410ff], profile = [0x00b6ab01,target.hardwareVersion,0];
  for (const [override, reason] of [
    [{schema:9}, /status version/], [{info:undefined}, /match the bootloader/],
    [{profile:undefined}, /match the bootloader/], [{profile:[profile[0],1,0]}, /match the bootloader/],
    [{info:[0x00016901,712704,info[2]]}, /match the bootloader/],
    [{info:[0x00057901,712704,info[2]]}, /low voltage/],
    [{info:[0x0001f901,712704,info[2]]}, /signed updates/],
  ]) {
    const radio = new Radio({info,profile,...override});
    await assert.rejects(uploadSecureDfu(radio, {command,image,target}), reason);
    assert.ok(radio.operations.every(([op]) => [0xd0,0xd2,0xd4].includes(op)));
    assert.equal(radio.packetWrites.length, 0);
  }
});

test('direct Bluetooth DFU accepts legacy receivers and resumes matching transfers with no free space', async () => {
  const target = {hardwareVersion:0x54177dc5, fwid:0xb6};
  for (const options of [{unsupported:true}, {info:[0x00017501,655360,0x02040fff]}]) {
    const radio = new Radio(options);
    await uploadSecureDfu(radio, {command,image,target});
    assert.equal(radio.operations[0][0], 0xd0);
    assert.ok(!radio.operations.some(([op]) => op === 0xd4));
    assert.deepEqual(Uint8Array.from(radio.data[2]), image);
  }
  const limited = new Radio({info:[0x00017501,image.length - 4,0x02040fff]});
  await assert.rejects(uploadSecureDfu(limited, {command,image,target}), /smaller build/);
  assert.deepEqual(limited.operations.map(([op]) => op), [0xd0,0xd2]);
  const radio = new Radio({info:[0x00007901,0,0x020410ff], profile:[0x00b6ab01,target.hardwareVersion,0],
    commandOffset:command.length, dataOffset:180});
  const result = await uploadSecureDfu(radio, {command,image,target});
  assert.equal(result.resumedFrom, 180);
  assert.deepEqual(Uint8Array.from(radio.data[2]), image);
});

test('direct Bluetooth reconnect cannot downgrade a confirmed OTAFIX receiver to a legacy one', async () => {
  const target = {hardwareVersion:0x54177dc5, fwid:0xb6};
  for (const change of [{unsupported:true}, {info:[0x00017501,655360,0x02040fff]}]) {
    const radio = new Radio({info:[0x00017901,712704,0x020410ff], profile:[0x00b6ab01,target.hardwareVersion,0],
      interruption:'disconnect'});
    radio.addEventListener('gattserverdisconnected', () => Object.assign(radio,change));
    await assert.rejects(uploadSecureDfu(radio, {command,image,target}), /expected OTAFIX profile|match the bootloader/);
    assert.equal(radio.connections, 2);
    assert.equal(radio.data[2].length, 180);
    assert.ok(radio.packetWrites.every(write => write.connection === 1));
  }
});

test('a rejected 14-byte Legacy command on Secure DFU cannot be overwritten until the receiver clears it', async () => {
  const target = {hardwareVersion:0x54177dc5,fwid:0xb6};
  const radio = new Radio({info:[0x00007801,0,0x020410ff],profile:[0x00b6ab01,target.hardwareVersion,0],commandOffset:14});
  radio.data[1][0] ^= 1;
  const retained = radio.data[1].slice();
  await assert.rejects(uploadSecureDfu(radio,{command,image,target}),/checksum/);
  assert.deepEqual(radio.operations.map(([op])=>op),[0xd0,0xd2,0xd4,6]);
  assert.deepEqual(radio.data[1],retained);
  assert.equal(radio.packetWrites.length,0);
  // The patched loader clears the fully rejected command before reconnect.
  const cleared = new Radio({info:[0x00017801,712704,0x02041101],profile:radio.profile});
  await uploadSecureDfu(cleared,{command,image,target});
  assert.deepEqual(Uint8Array.from(cleared.data[2]),image);
});

test('RAK3401 preview rechecks power, profile and command after a disconnect one packet before activation', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  const target = {hardwareVersion:0x54177dc5,fwid:0xb6};
  for (const [change,reason] of [
    [radio => {radio.info[0] |= 0x40000;},/low voltage/],
    [radio => {radio.profile = undefined;},/match the bootloader/],
    [radio => {radio.profile[1]++;},/match the bootloader/],
    [radio => {radio.data[1][0] ^= 1;},/checksum/],
    [() => {},null],
  ]) {
    const radio = new Radio({info:[0x00007801,0,0x02041101],profile:[0x00b6ab01,target.hardwareVersion,0x00020303],
      commandOffset:command.length,dataOffset:1240,committed:1200});
    const write = radio.packet.writeValueWithoutResponse;
    radio.packet.writeValueWithoutResponse = async bytes => {
      await write(bytes);
      if (radio.connections === 1 && radio.data[2].length === 1280) radio.gatt.disconnect();
    };
    let activations = 0;
    const result = uploadSecureDfu(radio,{command,image,target,beforeActivate:()=>activations++});
    const done = reason ? assert.rejects(result,reason) : result;
    await settle();
    assert.equal(radio.data[2].length,1280);
    const start = radio.operations.length;
    change(radio);
    t.mock.timers.tick(400);
    const resumed = await done;
    assert.equal(radio.connections,2);
    assert.deepEqual(radio.operations.slice(start,start+3).map(([op])=>op),[0xd0,0xd2,0xd4]);
    assert.equal(activations,reason ? 0 : 1);
    assert.equal(radio.packetWrites.filter(p=>p.connection===2).length,reason ? 0 : 1);
    if (reason) {
      assert.ok(radio.operations.slice(start).every(([op])=>[0xd0,0xd2,0xd4,6].includes(op)));
      assert.equal(radio.data[2].length,1280);
    } else {
      assert.equal(resumed.resumedFrom,1280);
      assert.deepEqual(Uint8Array.from(radio.data[2]),image);
    }
  }
});

test('status is optional for applications and older bootloaders, invalid status stops a bootloader write', async () => {
  for (const options of [{unsupported:true}, {space:0}]) {
    const radio = new Radio(options);
    await uploadSecureDfu(radio, {command, image, diagnostics:true});
    assert.equal(radio.operations[0][0], 0xd0);
    assert.deepEqual(Uint8Array.from(radio.data[2]), image);
  }
  const older = new Radio();
  await uploadSecureDfu(older, {command, image});
  assert.equal(older.operations[0][0], 6);
  const invalid = new Radio({schema:9});
  await assert.rejects(uploadSecureDfu(invalid, {command,image,component:'bootloader'}), /status version/);
  assert.deepEqual(invalid.operations, [[0xd0,0]]);
});

for (const [browser, olderBrowser] of [['desktop Chromium split write methods', false], ['Bluefy-compatible writeValue fallback', true]]) {
  test(`uses larger verified packets with ${browser}`, async () => {
    const radio = new Radio({ olderBrowser, pendingAtt: true });
    const progress = [];
    const result = await uploadSecureDfu(radio, { command, image, onProgress: n => progress.push(n) });
    assert.deepEqual(result, { bytes: image.length, resumedFrom: 0 });
    assert.deepEqual(Uint8Array.from(radio.data[2]), image);
    const packets = radio.packetWrites.filter(write => write.kind === 2);
    assert.equal(packets[0].length, 180);
    assert.equal(packets.length, 10);
    assert.equal(radio.connections, 1);
    assert.equal(progress.at(-1), 1);
    assert.equal(radio.gatt.connected, false);
  });
}

test('resumes a matching partial command, partial data, boundary or final object', async () => {
  for (const [commandOffset, dataOffset, committed] of [[17, 0, 0], [75, 0, 0], [75, 853, 800], [75, 800, 400],
    [75, 800, 800], [75, 1300, 1200], [75, 1300, 1300]]) {
    const radio = new Radio({ commandOffset, dataOffset, committed });
    const confirmed = [],activations=[];
    const result = await uploadSecureDfu(radio, { command, image, beforeActivate:()=>{
      activations.push([radio.data[2].length,radio.operations.length]);
    },onBytesConfirmed: (offset, total) => {
      assert.equal(total, image.length);
      confirmed.push(offset);
    } });
    assert.deepEqual(activations,[[image.length,radio.operations.length-1]]);
    assert.equal(result.resumedFrom, dataOffset);
    assert.equal(confirmed[0], dataOffset);
    assert.equal(confirmed.at(-1), image.length);
    assert.deepEqual(Uint8Array.from(radio.data[2]), image);
    assert.equal(radio.operations.some(([op, kind]) => op === 1 && kind === 1), false);
  }
});

test('one reconnect resumes verified data with a receipt per packet after a rejection or disconnect', async () => {
  for (const interruption of ['reject', 'disconnect']) {
    const radio = new Radio({ olderBrowser: true, interruption });
    const stages = [];
    const result = await uploadSecureDfu(radio, { command, image, onProgress: (_, stage) => stages.push(stage) });
    assert.equal(radio.connections, 2);
    assert.equal(result.resumedFrom, 180);
    assert.deepEqual(Uint8Array.from(radio.data[2]), image);
    assert.equal(radio.operations.filter(([op, kind]) => op === 1 && kind === 1).length, 1);
    assert.equal(stages.filter(stage => stage.includes('Reconnecting to the same bootloader')).length, 1);
  }
});

test('a 20-byte connection reconnects without re-sending any verified prefix', async () => {
  for (const oversize of ['reject', 'drop', 'truncate']) {
    const radio = new Radio({ olderBrowser: true, packetLimit: 20, oversize });
    const result = await uploadSecureDfu(radio, { command, image });
    assert.equal(result.resumedFrom, oversize === 'truncate' ? 20 : 0);
    assert.equal(radio.connections, 2);
    assert.deepEqual(Uint8Array.from(radio.data[2]), image);
    assert.ok(radio.packetWrites.filter(write => write.connection === 2).every(write => write.length <= 20));
    assert.equal(radio.operations.filter(([op, kind]) => op === 1 && kind === 1).length, 1);
  }
});

test('different staged bytes and inconsistent command/data stop before flash commands', async () => {
  for (const kind of [1, 2, 3]) {
    const radio = new Radio({ commandOffset: kind === 3 ? 12 : 75, dataOffset: 40 });
    if (kind !== 3) radio.data[kind][0] ^= 1;
    await assert.rejects(uploadSecureDfu(radio, { command, image }), /does not match/);
    assert.ok(radio.operations.every(([op]) => op === 6));
    assert.equal(radio.gatt.connected, false);
  }
});

test('SDK status 8 can acknowledge an already executed interior boundary only', async () => {
  const interior = new Radio({ commandOffset: 75, dataOffset: 800, committed: 800, rejectRepeatedExecute: true });
  assert.equal((await uploadSecureDfu(interior, { command, image })).resumedFrom, 800);
  const end = new Radio({ commandOffset: 75, dataOffset: 1300, committed: 1300, rejectRepeatedExecute: true });
  await assert.rejects(uploadSecureDfu(end, { command, image }), /status 8/);
  assert.equal(end.connections, 1);
});

test('refuses a bad packet receipt before executing that data object', async () => {
  const radio = new Radio({ badReceipt: true });
  await assert.rejects(uploadSecureDfu(radio, { command, image }), /checksum/);
  assert.equal(radio.committed, 0);
  assert.equal(radio.gatt.connected, false);
});

test('disconnect without final EXECUTE receipt is unconfirmed, queued final receipt succeeds', async () => {
  const lost = new Radio({ dropFinal: true });
  const progress = [];
  await assert.rejects(uploadSecureDfu(lost, { command, image, onProgress: n => progress.push(n) }),
    {dfuUnconfirmed:true,message:/before the transfer was confirmed/});
  assert.equal(progress.includes(1), false);
  assert.equal(lost.connections, 1);
  const late = new Radio({ lateFinal: true });
  assert.equal((await uploadSecureDfu(late, { command, image })).bytes, image.length);
});

test('only a rejection for the actual final EXECUTE rules out verification', async () => {
  for (const [reply, rejected = false] of [
    [[3, 8]], [[4, 1, 0]], [[4, 8, 0, 0, 0, 0]], [[4, 0]], [[4, 0xff]], [[4, 11]], [[4, 11, 0]],
    [[4, 8], true], [[4, 11, 5], true],
  ]) {
    const radio = new Radio({silentFinal:true});
    const request = radio.request.bind(radio);
    radio.request = bytes => {
      const result = request(bytes);
      if (bytes[0] === 4 && radio.committed === image.length) {
        radio.control.value = new DataView(Uint8Array.of(0x60, ...reply).buffer);
        radio.control.dispatchEvent(new Event('characteristicvaluechanged'));
      }
      return result;
    };
    await assert.rejects(uploadSecureDfu(radio,{command,image}), error => {
      assert.equal(!!error.dfuUnconfirmed,!rejected);
      assert.match(error.message,rejected ? /rejected DFU operation 4/ : /check the installed version/);
      return true;
    });
    assert.equal(radio.connections,1);
  }
});

test('a failed final Bluetooth write waits briefly for a queued receipt and never resends', async () => {
  for (const queued of [false,true]) {
    const radio = new Radio({silentFinal:true});
    const request=radio.request.bind(radio);
    radio.request=bytes=>{
      const result=request(bytes);
      if(bytes[0]===4 && radio.committed===image.length){
        if(queued)setTimeout(()=>radio.notification(4),10);
        throw new Error('GATT write failed');
      }
      return result;
    };
    const pending=uploadSecureDfu(radio,{command,image});
    if(queued)assert.equal((await pending).bytes,image.length);
    else await assert.rejects(pending,{dfuUnconfirmed:true});
    assert.equal(radio.connections,1);
    assert.equal(radio.operations.filter(([op,kind])=>op===4&&kind===2).length,Math.ceil(image.length/radio.maximum));
  }
});

const settle = () => new Promise(resolve => setImmediate(resolve));

test('a write error just before disconnect resumes only after rechecking the radio and committed prefix', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  const target = {hardwareVersion:0x54177dc5, fwid:0xb6};
  for (const [change, reason] of [
    [() => {}, null],
    [radio => { radio.data[2][0] ^= 1; }, /checksum/],
    [radio => { radio.profile[1]++; }, /match the bootloader/],
  ]) {
    const radio = new Radio({info:[0x00007801,0,0x02041101],profile:[0x00b6ab01,target.hardwareVersion,0x00020303]});
    const request = radio.request.bind(radio);
    radio.request = bytes => {
      if (radio.connections === 1 && bytes[0] === 4 && radio.kind === 2) {
        radio.committed = radio.data[2].length;
        setTimeout(() => radio.gatt.disconnect(), 20);
        throw new DOMException('GATT link closing', 'NetworkError');
      }
      return request(bytes);
    };
    const upload = uploadSecureDfu(radio, {command,image,target});
    const done = reason ? assert.rejects(upload, reason) : upload;
    await settle();
    assert.equal(radio.committed, 400);
    assert.equal(radio.gatt.connected, true);
    const start = radio.operations.length;
    t.mock.timers.tick(300);
    await settle();
    change(radio);
    t.mock.timers.tick(400);
    const result = await done;
    assert.equal(radio.connections, 2);
    assert.deepEqual(radio.operations.slice(start,start+3).map(([op])=>op), [0xd0,0xd2,0xd4]);
    if (reason) {
      assert.ok(radio.operations.slice(start).every(([op]) => [0xd0,0xd2,0xd4,6].includes(op)));
      assert.ok(radio.packetWrites.every(p => p.connection === 1));
    } else {
      assert.equal(result.resumedFrom, 400);
      assert.deepEqual(Uint8Array.from(radio.data[2]), image);
    }
  }
});

test('an open failure, permission error, live network error or protocol rejection never counts as link loss', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  for (const mode of ['connect', 'notifications', 'permission', 'network', 'rejection']) {
    const radio = new Radio();
    const failed = () => { throw new DOMException('GATT failure','NetworkError'); };
    if (mode === 'connect') radio.gatt.connect = () => { radio.connections = (radio.connections || 0) + 1; failed(); };
    if (mode === 'notifications') radio.control.startNotifications = () => radio.gatt.disconnect();
    if (mode === 'permission') {
      const write = radio.packet.writeValueWithoutResponse;
      radio.packet.writeValueWithoutResponse = bytes => {
        if (bytes.length > 20) throw new DOMException('Permission denied', 'NotAllowedError');
        return write(bytes);
      };
    }
    if (mode === 'network') radio.request = failed;
    if (mode === 'rejection') radio.request = bytes => {
      radio.notification(bytes[0], [], 8);
      radio.gatt.disconnect();
    };
    const done = assert.rejects(uploadSecureDfu(radio,{command,image}),
      /GATT failure|Bluetooth disconnected|Permission denied|rejected DFU operation/);
    await settle();
    t.mock.timers.tick(300);
    await settle();
    t.mock.timers.tick(400);
    await done;
    assert.equal(radio.connections, 1, mode);
  }
});

test('a silent bootloader resumes once from its checked offset without replaying a write', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const radio = new Radio();
  const write = radio.packet.writeValueWithoutResponse;
  radio.packet.writeValueWithoutResponse = async bytes => {
    await write(bytes);
    if (radio.connections === 1 && radio.data[2].length === 360) return new Promise(() => {});
  };
  const stages = [];
  const pending = uploadSecureDfu(radio, { command, image, onProgress: (_, stage) => stages.push(stage) });
  await settle();
  assert.equal(radio.data[2].length, 360);
  t.mock.timers.tick(30000);
  await settle();
  assert.equal(radio.gatt.connected, false);
  assert.match(stages.at(-1), /30 seconds.*Reconnecting/);
  t.mock.timers.tick(400);
  const result = await pending;
  assert.equal(radio.connections, 2);
  assert.equal(result.resumedFrom, 360);
  assert.deepEqual(Uint8Array.from(radio.data[2]), image);
  assert.equal(radio.operations.filter(([op, kind]) => op === 1 && kind === 1).length, 1);
  assert.ok(radio.packetWrites.filter(p => p.connection === 2).every(p => p.length <= 20));
});

test('a missing reply retries once, rechecks both objects, and stops on another timeout or a changed image', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  for (const changed of [false, true]) {
    const radio = new Radio({ commandOffset: command.length, dataOffset: 100 });
    const request = radio.request.bind(radio);
    radio.request = bytes => bytes[0] === 2 ? undefined : request(bytes);
    const pending = assert.rejects(uploadSecureDfu(radio, { command, image }), changed ? /checksum/ : /Timed out/);
    await settle();
    t.mock.timers.tick(30000);
    await settle();
    if (changed) radio.data[2][0] ^= 1;
    t.mock.timers.tick(400);
    await settle();
    t.mock.timers.tick(30000);
    await pending;
    assert.equal(radio.connections, 2);
    assert.equal(radio.gatt.connected, false);
    assert.deepEqual(radio.operations, [[6, 1], [6, 2], [6, 1], [6, 2]]);
    assert.equal(radio.packetWrites.length, 0);
  }
});

test('a silent final EXECUTE never reconnects or claims success', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const radio = new Radio({ silentFinal: true });
  const pending = assert.rejects(uploadSecureDfu(radio, { command, image }), /check the installed version/);
  await settle();
  t.mock.timers.tick(30000);
  await pending;
  assert.equal(radio.connections, 1);
  assert.equal(radio.committed, image.length);
});

async function timedOutConnection(t, radio) {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const connect = radio.gatt.connect;
  let finish;
  radio.gatt.connect = () => new Promise(resolve => { finish = () => { radio.gatt.connected = true; resolve(radio.gatt); }; });
  const pending = assert.rejects(uploadSecureDfu(radio, { command, image }), /Timed out/);
  t.mock.timers.tick(30001);
  await pending;
  radio.gatt.connect = connect;
  return finish;
}

test('timed-out connection is closed even if it finishes late', async t => {
  const radio = new Radio();
  const finish = await timedOutConnection(t, radio);
  finish();
  await Promise.resolve();
  assert.equal(radio.gatt.connected, false);
  assert.equal(radio.operations.length, 0);
});

test('a late connection cannot disconnect a DFU retry during discovery on the same device', async t => {
  const radio = new Radio();
  const finish = await timedOutConnection(t, radio);
  const discover = radio.gatt.getPrimaryService;
  radio.gatt.getPrimaryService = async uuid => {
    finish();
    await Promise.resolve();
    assert.equal(radio.gatt.connected, true);
    return discover(uuid);
  };
  await uploadSecureDfu(radio, { command, image });
  assert.deepEqual(Uint8Array.from(radio.data[2]), image);
  assert.equal(radio.gatt.connected, false);
});

test('Bluetooth recovery rechecks an idle target on the same radio and requires acknowledgement', async () => {
  const info = [0x00037501, 655360, 0x02040fff];
  const radio = new Radio({ diagnosticsOnly:true, info });
  const report = await readDfuRecovery(radio);
  assert.deepEqual(report.info.available, ['current','B']);
  assert.match(report.info.text, /OTAFIX 2.4.15.*Repeated startup failures.*655360/);
  await assert.rejects(bootBluetoothApplication(radio, 'A'), /unavailable/);
  assert.equal(radio.bootRequest, undefined);
  await bootBluetoothApplication(radio, 'B');
  assert.deepEqual(radio.bootRequest, [0xd3,1,2,0xa5]);
  assert.equal(radio.packetWrites.length, 0);
  for (const options of [{dropFinal:true}, {rejectBoot:true}]) {
    await assert.rejects(bootBluetoothApplication(new Radio({info,...options}), 'current'), /disconnected|rejected/);
  }
  for (const data of [null, [0x7501, 0, 0], [0x57501, 655360, 0]]) {
    const busy = new Radio({info:data});
    await assert.rejects(bootBluetoothApplication(busy, 'B'), /unavailable/);
    assert.equal(busy.bootRequest, undefined);
  }
});

test('Bluetooth cancellation rechecks a retained RAM session without sending object commands', async () => {
  const info = [0x00007501, 0, 0x020410ff], profile = [0x01233101, 0x3ff78eb5, 0x01020402];
  const radio = new Radio({diagnosticsOnly:true, info, profile});
  const report = await readDfuRecovery(radio);
  assert.equal(report.info.profile.cancel, true);
  assert.match(report.info.profile.text, /tracker slots.*interrupted.*Secure BLE.*connection lost/);
  for (const other of [undefined, [profile[0],profile[1] + 1,profile[2]], [profile[0] + 65536,profile[1],profile[2]]]) {
    radio.profile = other;
    await assert.rejects(bootBluetoothApplication(radio, 'cancel', report.info), /changed or could not be confirmed/);
    assert.equal(radio.bootRequest, undefined);
  }
  radio.profile = [profile[0], profile[1], 0x00020402];
  await assert.rejects(bootBluetoothApplication(radio, 'cancel'), /no longer/);
  assert.equal(radio.bootRequest, undefined);
  radio.profile = profile;
  await bootBluetoothApplication(radio, 'cancel', report.info);
  assert.deepEqual(radio.bootRequest, [0xd5,1,0,0xa5]);
  assert.deepEqual(radio.packetWrites, []);
  assert.ok(radio.operations.every(([op]) => [0xd0, 0xd2, 0xd4, 0xd5].includes(op)));
  for (const options of [{dropFinal:true}, {rejectBoot:true}]) {
    await assert.rejects(bootBluetoothApplication(new Radio({info,profile,...options}), 'cancel'), /disconnected|rejected/);
  }
  for (const bad of [[profile[0],0,0], [profile[0],profile[1],0x04000000], [profile[0],profile[1],0xff]]) {
    await assert.rejects(readDfuRecovery(new Radio({info,profile:bad})), /Invalid DFU/);
  }
  const older = new Radio({info:[info[0],0,0x02040fff]});
  await assert.rejects(bootBluetoothApplication(older,'cancel'),/no longer/);
  assert.deepEqual(older.operations, [[0xd2,0]]);
});
