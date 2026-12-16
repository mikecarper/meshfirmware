import test from 'node:test';
import assert from 'node:assert/strict';
import {zipSync} from 'fflate';
import {bootNrfApplication,flashNrf,readNrfBootCapabilities,readNrfDfuInfo,slipDecode,slipEncode} from '../src/serial.js';
import {crc16,nrfPackage} from '../src/firmware.js';
import {dfuImage} from '../src/dfu-recovery.js';

test('USB image query reports installed bytes, reset flags and startup faults even without a DFU error', async()=>{
  const info = (version=17,idle=1)=>slipEncode([0x50,0x8d,1,0x22, 1,0x79,idle,0, 0,0xe0,10,0, 0xff,version,4,2,
    1,0,0,0, 0,0,0,0, 0,0,0,0]);
  const profile = slipEncode([0x51,0xcd,0,0xe2, 1,0xab,0xb6,0, 0xc5,0x7d,0x17,0x54, 0,0,0,0]);
  const image = slipEncode([0x52,0xcd,0,0xe1, 1,9,0xe2,4, 0x34,0xa2,10,0, 0x76,0x8d,0xfb,0x9b]);
  const link = probeLink([info(),profile,image.slice(0,8),image.slice(8)]);
  const report = await readNrfDfuInfo(link);
  assert.deepEqual(link.packets[2],[0xc0,0x2e,13,0,0xc5,0xc0]);
  assert.equal(report.failure,0);
  assert.equal(report.info.image.size,696884);
  assert.equal(report.info.image.crc,0x9bfb8d76);
  assert.match(report.info.image.text,/d63a64a0.*watchdog.*faults: 3.*Bluetooth request/);
  for(const [wire,options] of [[info(16),{}],[info(17,0),{}],[info(),{preflight:true}],[info(),{image:false}]]){
    const skip=probeLink([wire,profile]);
    assert.equal((await readNrfDfuInfo(skip,options)).info.image,undefined);
    assert.equal(skip.packets.length,2);
  }
  for(const bad of [[],image.slice(0,7),image.map((b,i)=>i===5?2:b)]){
    const missing=probeLink([info(),profile,bad]);
    const optional=await readNrfDfuInfo(missing);
    assert.equal(optional.info.image,undefined);
    assert.equal(optional.info.profile.hardwareVersion,0x54177dc5);
    assert.equal(missing.packets.length,3);
  }
});

test('USB preserves an interrupted or rejected update when the independent DFU error byte is clear',async()=>{
  for(const [result,reason,transport,description] of [[3,3,0,'failed · image rejected'],[3,6,0,'failed · insufficient space'],[2,0,3,'interrupted · Legacy BLE']]){
    const info=slipEncode([0x50,0x8d,1,0x22,1,0x78,1,0,0,0xe0,10,0,0xff,16,4,2,1,...Array(11).fill(0)]);
    const profile=slipEncode([0x51,0xcd,0,0xe2,1,0xab,0xb6,0,0xc5,0x7d,0x17,0x54,result,reason,transport,0]);
    const report=await readNrfDfuInfo(probeLink([info,profile]));
    assert.equal(report.failure,0);
    assert.equal(report.diagnostics,'Last update '+description);
  }
});

test('image diagnostics distinguish eraser, pending, invalid and unknown images without granting boot permission',()=>{
  const decode=(flags,size=0,crc=0)=>{
    const view=new DataView(new ArrayBuffer(12));
    view.setUint8(0,1);view.setUint8(1,flags);view.setUint32(4,size,true);view.setUint32(8,crc,true);
    return dfuImage(view,0);
  };
  assert.equal(decode(10,59744,0x835a3c32).kind,'erase');
  assert.equal(decode(12,191976,0xefcd8c44).kind,'staged');
  assert.match(decode(8,696884,0x9bfb8d76).text,/failed bootloader checks/);
  assert.equal(decode(0).kind,'unknown');
  assert.equal(decode(1).valid,true);
  for(const flags of [5,6,8,16])assert.throws(()=>decode(flags));
  assert.throws(()=>decode(1,1234));
  assert.throws(()=>decode(8,1048577));
});

test('boot existing application sends only the guarded sequence-zero OTAFIX request',async()=>{
  const signals=[],packets=[];
  await bootNrfApplication({port:{async setSignals(value){signals.push(value);}},async write(value){packets.push(value);}});
  assert.deepEqual(signals,[{dataTerminalReady:true,requestToSend:false}]);
  assert.equal(packets.length,1);
  const frame=slipDecode(packets[0].subarray(1,-1));
  assert.equal(frame[0]&7,0);
  assert.equal(frame[1]&15,14);
  assert.equal(frame[1]>>4|frame[2]<<4,16);
  assert.equal(frame.subarray(0,4).reduce((sum,byte)=>sum+byte,0)&255,0);
  assert.equal(crc16(frame.subarray(0,-2)),frame.at(-2)|frame.at(-1)<<8);
  assert.equal(Buffer.from(frame.subarray(4,-2)).toString('hex'),'060000004f54414649582d4558495431');
});

test('slot selection emits one framed request only for an explicit A or B',async()=>{
  for (const slot of ['A','B']) {
    const packets=[];
    await bootNrfApplication({port:{async setSignals(){}},async write(data){packets.push(data);}},slot);
    assert.equal(packets.length,1);
    const frame=slipDecode(packets[0].subarray(1,-1));
    assert.equal(frame[0]&7,0);
    assert.equal(frame.subarray(4,8).join(','),'6,0,0,0');
    assert.equal(new TextDecoder().decode(frame.subarray(8,-2)),'OTAFIX-SLOT'+slot);
    assert.equal(crc16(frame.subarray(0,-2)),frame.at(-2)|frame.at(-1)<<8);
  }
  await assert.rejects(bootNrfApplication({port:{setSignals(){assert.fail();}}},'C'),/Choose/);
});

test('boot application never retries a failed write or treats it as confirmed startup',async()=>{
  const failure=Error('Disconnected during request');let writes=0;
  await assert.rejects(bootNrfApplication({port:{async setSignals(){}},async write(){writes++;throw failure;}}),error=>error===failure);
  assert.equal(writes,1);
});

test('failed control-line setup sends no boot application request',async()=>{
  const failure=Error('Permission denied');
  await assert.rejects(bootNrfApplication({port:{async setSignals(){throw failure;}},async write(){assert.fail('No request before control setup');}}),error=>error===failure);
});

function capabilityFrame(flags) {
  return slipEncode([flags, 0x0d, 0, -(flags + 0x0d) & 255]);
}
function probeLink(chunks) {
  const signals = [], packets = [], reads = [];
  return {
    buffer: [], signals, packets, reads,
    port: {async setSignals(value) { signals.push(value); }},
    async write(packet) { packets.push([...packet]); },
    async read(timeout, limit) {
      reads.push({timeout, limit});
      return Uint8Array.from(chunks.shift() || []);
    },
  };
}

test('read-only probe distinguishes current, slots and the physical shortcut', async () => {
  for (const [flags, current, slots, button] of [
    [0x40,false,false,false], [0x41,true,false,false], [0x43,true,true,false], [0x47,true,true,true],
  ]) {
    const frame = capabilityFrame(flags);
    const ack = slipEncode([0x10, 0, 0, 0xf0]);
    const link = probeLink([ack, ...Array.from(frame, byte => [byte])]);
    assert.deepEqual(await readNrfBootCapabilities(link), {current, slots, button});
    assert.deepEqual(link.packets, [[0xc0, 0x2b, 0x0d, 0, 0xc8, 0xc0]]);
    assert.deepEqual(link.signals, [{dataTerminalReady:true, requestToSend:false}]);
  }
});

test('silence, an echo, readiness, a transport ACK and malformed frames cannot advertise slots', async () => {
  const invalid = [
    slipEncode([0x2b, 0x0d, 0, 0xc8]), capabilityFrame(0x30), slipEncode([0x10, 0, 0, 0xf0]),
    capabilityFrame(0x42), capabilityFrame(0x44), capabilityFrame(0x45), capabilityFrame(0x46), capabilityFrame(0x4f),
    slipEncode([0x47, 0x0c, 0, 0xad]), slipEncode([0x47, 0x0d, 1, 0xab]), slipEncode([0x47, 0x0d, 0, 0xad]),
    slipEncode([0x47, 0x0d, 0, 0xac, 7]), [0xc0, 0xdb, 0xcc, 0xc0],
  ];
  for (const chunks of [[], invalid, [capabilityFrame(0x47).slice(1)], [capabilityFrame(0x47).slice(0,-1)]]) {
    const expectedWrites = chunks.length ? 1 : 2;
    const link = probeLink(chunks);
    link.buffer.push(...capabilityFrame(0x47));
    assert.equal(await readNrfBootCapabilities(link), null);
    assert.deepEqual(link.buffer, []);
    assert.equal(link.packets.length, expectedWrites);
    assert.ok(link.reads.every(({timeout}) => timeout > 0 && timeout <= 500));
  }
  const link = probeLink([[0xc0, 0xdb, 0xcc, ...capabilityFrame(0x43)]]);
  assert.deepEqual(await readNrfBootCapabilities(link), {current:true, slots:true, button:false});
});

test('USB status reads tolerate a silent first request after Bluetooth handoff', async () => {
  const link = probeLink([[], capabilityFrame(0x43)]);
  assert.deepEqual(await readNrfBootCapabilities(link), {current:true, slots:true, button:false});
  assert.deepEqual(link.packets, Array(2).fill([0xc0, 0x2b, 13, 0, 0xc8, 0xc0]));

  const handoff = probeLink([[], slipEncode([0x50,0x8d,1,0x22, 1,0x79,1,0, 0,0xe0,10,0, 255,16,4,2,
    1,8,1,1, 0,0,0,0, 0,0,0,0]), slipEncode([0x51,0xcd,0,0xe2, 1,11,0xb6,0, 0xc5,0x7d,0x17,0x54, 2,8,1,0])]);
  const report = await readNrfDfuInfo(handoff);
  assert.match(report.diagnostics, /no Bluetooth update progress for 60 seconds/);
  assert.equal(report.info.profile.hardwareVersion, 0x54177dc5);
  const status = [0xc0, 0x2c, 13, 0, 0xc7, 0xc0];
  assert.deepEqual(handoff.packets, [status, status, [0xc0, 0x2d, 13, 0, 0xc6, 0xc0]]);
});

test('capability discovery caps total bytes and fails closed when USB disconnects', async () => {
  const link = probeLink([new Uint8Array(128), new Uint8Array(128), capabilityFrame(0x47)]);
  assert.equal(await readNrfBootCapabilities(link), null);
  assert.deepEqual(link.reads.map(read => read.limit), [256, 128]);
  const disconnected = probeLink([]);
  disconnected.read = async () => { throw new Error('Disconnected'); };
  assert.equal(await readNrfBootCapabilities(disconnected), null);
  assert.equal(disconnected.packets.length, 1);
});

test('USB rechecks live DFU capacity and profile before the first erase START packet',async()=>{
  const bin=new Uint8Array(256),dat=new Uint8Array(14),view=new DataView(dat.buffer);
  view.setUint16(0,0x52,true);view.setUint16(8,1,true);view.setUint16(10,0xb6,true);view.setUint16(12,crc16(bin),true);
  const manifest={manifest:{dfu_version:0.5,application:{bin_file:'app.bin',dat_file:'app.dat'}}};
  const pkg=nrfPackage('FLASH_ERASE.zip',zipSync({
    'manifest.json':new TextEncoder().encode(JSON.stringify(manifest)),'app.bin':bin,'app.dat':dat
  }));
  assert.ok(pkg.erase);
  const info=slipEncode([0x50,0x8d,1,0x22,1,0x79,1,0,0,0xe0,10,0,0xff,16,4,2,1,0,0,0,0,0,0,0,0,0,0,0]);
  for(const silent of [true,false]){
    const chunks=[],link=probeLink(chunks),commands=[];
    link.write=async packet=>{
      const frame=slipDecode(packet.subarray(1,-1));
      if(frame[1]!==0x0d)commands.push(frame[4]);
      if(frame[0]===0x2c&&!silent)chunks.push(info);
    };
    await assert.rejects(flashNrf(link,pkg,()=>{},{delay:async()=>{},beforeErase(report){
      if(silent)assert.equal(report,undefined);
      else{
        assert.equal(report.capacity,712704);
        assert.equal(report.profile,null);
      }
      throw Error('Refuse erase');
    }}),/Refuse erase/);
    assert.deepEqual(commands,[]);
  }
});

test('a late capability response ahead of a transfer ACK does not interrupt flashing', async () => {
  const application = new Uint8Array(256), init = new Uint8Array(12);
  const view = new DataView(init.buffer);
  view.setUint16(0, 0x52, true);
  view.setUint16(10, crc16(application), true);
  const manifest = {manifest:{dfu_version:0.5, application:{bin_file:'app.bin',dat_file:'app.dat'}}};
  const pkg = nrfPackage('app.zip', zipSync({
    'manifest.json':new TextEncoder().encode(JSON.stringify(manifest)), 'app.bin':application, 'app.dat':init,
  }));
  const chunks = [], link = probeLink(chunks), commands = [];
  link.write = async packet => {
    const frame = slipDecode(packet.subarray(1,-1));
    if (frame[1] === 0x0d) return;
    commands.push(frame[4]);
    const ack = (((frame[0] & 7) + 1) & 7) << 3;
    chunks.push([...capabilityFrame(0x47), ...slipEncode([ack, 0, 0, -ack & 255])]);
  };
  await flashNrf(link, pkg, () => {}, {delay:async () => {}});
  assert.deepEqual(commands, [3, 1, 4, 5]);
});

test('USB recovery shares the BLE report and handles fragmented, escaped serial data', async()=>{
  const wire=slipEncode([0x50,0x8d,1,0x22, 1,0x7d,1,0, 0,0,10,0, 0xff,15,4,2,
    1,4,2,10, 0xdb,0xc0,0,0, 0,0,10,0]);
  const link=probeLink([wire.slice(0,22),wire.slice(22)]);
  const report=await readNrfDfuInfo(link);
  assert.deepEqual(report.info.available,['current','B']);
  assert.match(report.diagnostics,/Secure BLE · receiving firmware · 49371 of 655360/);
  assert.deepEqual(link.packets,[[0xc0,0x2c,13,0,0xc7,0xc0]]);
  for(const bad of [[],wire.slice(1),capabilityFrame(0x43),wire.map((v,i)=>i===5?2:v)]) {
    assert.equal(await readNrfDfuInfo(probeLink([bad])),null);
  }
});

test('USB reads the installed profile and rollback result, never offers Bluetooth cancellation', async () => {
  const wire = slipEncode([0x50,0x8d,1,0x22, 1,0x7d,1,0, 0,0,10,0, 0xff,16,4,2,
    1,0,0,0, 0,0,0,0, 0,0,0,0]);
  const profile = slipEncode([0x51,0xcd,0,0xe2, 1,0x31,0x23,1, 0xb5,0x8e,0xf7,0x3f, 4,1,5,0]);
  const link = probeLink([wire,profile.slice(0,10),profile.slice(10)]);
  const report = await readNrfDfuInfo(link);
  assert.equal(report.info.profile.hardwareVersion,0x3ff78eb5);
  assert.equal(report.info.profile.fwid,0x123);
  assert.equal(report.info.profile.cancel,false);
  assert.match(report.info.profile.lastUpdate,/rolled back.*startup was not confirmed/);
  for (const [result,reason,detail] of [
    [4,2,/installation was interrupted/], [4,3,/trial could not start/],
    [4,0xac,/previous image restored/], [8,0,/startup confirmed/], [9,0,/bootloader installed/],
  ]) {
    const response = profile.slice();
    response[13] = result;
    response[14] = reason;
    const updated = await readNrfDfuInfo(probeLink([wire,response]));
    assert.match(updated.info.profile.lastUpdate,detail);
  }
  assert.deepEqual(link.packets[1],[0xc0,0x2d,13,0,0xc6,0xc0]);
  const tagged = await readNrfDfuInfo(probeLink([wire,profile.map((v,i)=>i===16?2:v)]));
  assert.equal(tagged.info.profile.recovery, true);
  assert.equal(tagged.info.profile.cancel, false);
  for(const bad of [[],profile.slice(1),profile.map((v,i)=>i===16?1:v),profile.map((v,i)=>i===16?8:v)]) {
    assert.equal((await readNrfDfuInfo(probeLink([wire,bad]))).info.profile,null);
  }
});
