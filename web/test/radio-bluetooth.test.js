import test from 'node:test';
import assert from 'node:assert/strict';
import { chooseBluetoothRadio, RadioBluetoothLink } from '../src/radio-bluetooth.js';
import { detectMeshCoreCompanion, MeshCore, publicFromPrivate, verifyBackup } from '../src/meshcore.js';
import { detectMeshtasticBluetooth } from '../src/meshtastic.js';
import {readDfuRecovery} from '../src/secure-ble-dfu.js';
import {heltecReport,decodedReport} from './fixtures/loader-selection.js';

const meshCore = ['6e400001-b5a3-f393-e0a9-e50e24dcca9e', '6e400002-b5a3-f393-e0a9-e50e24dcca9e', '6e400003-b5a3-f393-e0a9-e50e24dcca9e'];
const meshtastic = ['6ba1b218-15a8-461f-9fa8-5dcae273eafd', 'f75c76d2-129e-4dad-a1dd-7866124401e7', '2c55e69e-4993-11ed-b878-0242ac120002'];
const secureDfuService = '0000fe59-0000-1000-8000-00805f9b34fb';
const hex = value => Uint8Array.from(Buffer.from(value, 'hex'));
const view = bytes => new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

function peripheral(profile,{respond,read,extraServices=[],writeMethod='writeValueWithResponse'}={}) {
  const incoming=new EventTarget(),writes=[],device=new EventTarget();
  const service={uuid:profile[0],async getCharacteristic(id){
    if(id===profile[1])return {properties:{write:true},async [writeMethod](bytes){writes.push([...bytes]);respond?.(bytes);}};
    assert.equal(id,profile[2]);return incoming;
  }};
  incoming.properties={notify:profile===meshCore,read:profile===meshtastic};
  incoming.startNotifications=async()=>{};
  incoming.readValue=async()=>view(read());
  device.gatt={connected:false,async connect(){this.connected=true;return this;},async getPrimaryServices(){return [service,...extraServices];},disconnect(){this.connected=false;device.dispatchEvent(new Event('gattserverdisconnected'));}};
  const notify=bytes=>{incoming.value=view(Uint8Array.from(bytes));incoming.dispatchEvent(new Event('characteristicvaluechanged'));};
  return {device,writes,notify};
}

test('Companion commands also work in a Web Bluetooth browser exposing writeValue', async()=>{
  const radio=peripheral(meshCore,{writeMethod:'writeValue'});
  const link=new RadioBluetoothLink(radio.device);
  await link.open();
  try {
    await link.writeFrame(Uint8Array.of(22,3));
    assert.deepEqual(radio.writes,[[22,3]]);
  } finally { link.close(); }
});

test('Companion service discovery accepts uppercase UUIDs from a phone Bluetooth bridge', async()=>{
  const radio=peripheral(meshCore);
  const [service]=await radio.device.gatt.getPrimaryServices();
  service.uuid=service.uuid.toUpperCase();
  const link=new RadioBluetoothLink(radio.device);
  await link.open();
  try {
    assert.equal(link.protocol,'meshcore');
    await link.writeFrame(Uint8Array.of(22));
    assert.deepEqual(radio.writes,[[22]]);
  } finally { link.close(); }
});

test('a known iPhone Companion uses the exact service without bulk discovery',async()=>{
  const {device}=peripheral(meshCore);
  const [service]=await device.gatt.getPrimaryServices();
  device.gatt.getPrimaryServices=async()=>assert.fail('The known Companion should not enumerate unrelated services');
  device.gatt.getPrimaryService=async uuid=>{assert.equal(uuid,meshCore[0]);return service;};
  const link=new RadioBluetoothLink(device,null,{preferCompanion:true});
  try{await link.open();assert.equal(link.protocol,'meshcore');}
  finally{link.close();}
});

test('a Bluetooth disconnect interrupts an unresolved native discovery even without a DOM event',{timeout:3000},async()=>{
  for(const emitsEvent of [true,false]){
    const {device}=peripheral(meshCore);
    let started;
    const discovery=new Promise(resolve=>{started=resolve;});
    device.gatt.getPrimaryServices=()=>{started();return new Promise(()=>{});};
    const link=new RadioBluetoothLink(device);
    const opening=assert.rejects(link.open(),{code:'BLUETOOTH_DISCONNECTED'});
    await discovery;
    if(emitsEvent)device.gatt.disconnect();
    else device.gatt.connected=false;
    await opening;
    assert.equal(link.closed,true);
  }
});

test('a late DFU connection leaves a newer application connection open',async t=>{
  t.mock.timers.enable({apis:['setTimeout']});
  const {device}=peripheral(meshCore);
  const connect=device.gatt.connect;
  let finish;
  device.gatt.connect=()=>new Promise(resolve=>{finish=()=>resolve(device.gatt);});
  const pending=assert.rejects(readDfuRecovery(device),{code:'BLE_DFU_TIMEOUT'});
  t.mock.timers.tick(30001);
  await pending;
  device.gatt.connect=connect;
  const link=new RadioBluetoothLink(device);
  await link.open();
  try{
    finish();
    await Promise.resolve();
    assert.equal(link.connected,true);
  }finally{link.close();}
});

test('a late native connect does not disconnect a newer link to the same radio',async()=>{
  const {device}=peripheral(meshCore);
  const connect=device.gatt.connect;
  let finishFirst;
  device.gatt.connect=()=>new Promise(resolve=>{finishFirst=()=>resolve(device.gatt);});
  const first=new RadioBluetoothLink(device);
  const opening=assert.rejects(first.open(),{code:'BLUETOOTH_DISCONNECTED'});
  device.gatt.disconnect();
  await opening;
  device.gatt.connect=connect;
  const second=new RadioBluetoothLink(device);
  await second.open();
  try{
    finishFirst();
    await Promise.resolve();
    assert.equal(second.connected,true);
  }finally{second.close();}
});

test('an incomplete bulk service list falls back to exact Companion or Meshtastic UUID lookups', async()=>{
  for (const [profile, protocol] of [[meshCore,'meshcore'],[meshtastic,'meshtastic']]) {
    const radio=peripheral(profile);
    const [service]=await radio.device.gatt.getPrimaryServices();
    radio.device.gatt.getPrimaryServices=async()=>[{uuid:'180a'}];
    const queried=[];
    radio.device.gatt.getPrimaryService=async uuid=>{
      queried.push(uuid);
      if (uuid===profile[0]) return service;
      throw Object.assign(new Error('Unknown Bluetooth service'),{name:'NotFoundError'});
    };
    const link=new RadioBluetoothLink(radio.device);
    await link.open();
    try {
      assert.equal(link.protocol,protocol);
      assert.deepEqual(queried,[meshCore[0],meshtastic[0]]);
    } finally { link.close(); }
  }
});

test('chooser includes both radio services and grants both for a MeshCore name match', async()=>{
  const device={};
  assert.equal(await chooseBluetoothRadio({async requestDevice(options){
    assert.deepEqual(options.filters,[{services:[meshCore[0]]},{services:[meshtastic[0]]},{namePrefix:'MeshCore'}]);
    assert.deepEqual(options.optionalServices,[meshCore[0],meshtastic[0],secureDfuService]);
    return device;
  }}),device);
});

test('automatic discovery includes Secure DFU but prefers Companion on a running radio',async()=>{
  await chooseBluetoothRadio({async requestDevice(options){
    assert.ok(options.filters.some(entry=>entry.services?.includes(secureDfuService)));
  }},{includeDfu:true});
  const radio=peripheral(meshCore,{extraServices:[{uuid:secureDfuService}]});
  const link=new RadioBluetoothLink(radio.device,null,{includeDfu:true});
  await link.open();assert.equal(link.protocol,'meshcore');assert.deepEqual(radio.writes,[]);link.close();
});

test('a phone bridge that omits DFU from discovery can still look up its exact service',async()=>{
  for (const includeDfu of [true,false]) {
    const {device}=peripheral(meshCore), queries=[];
    const dfu={uuid:secureDfuService.toUpperCase()};
    device.gatt.getPrimaryServices=async()=>[];
    device.gatt.getPrimaryService=async uuid=>{
      queries.push(uuid);
      if(uuid===secureDfuService)return dfu;
      throw new Error('Missing service');
    };
    const link=new RadioBluetoothLink(device,null,{includeDfu});
    try {
      if(includeDfu){
        await link.open();
        assert.equal(link.protocol,'dfu');
        assert.equal(link.dfuService,dfu);
      }else await assert.rejects(link.open(),{code:'BLUETOOTH_APPLICATION_SERVICE'});
      assert.deepEqual(queries,includeDfu?[meshCore[0],meshtastic[0],secureDfuService]:[meshCore[0],meshtastic[0]]);
    }finally{link.close();}
  }
});

test('automatic Bluetooth DFU detection reads status before a profile and releases GATT on rejection',async()=>{
  for(const accept of [true,false]){
    const report=heltecReport(),writes=[],device=new EventTarget(),control=new EventTarget();
    control.startNotifications=async()=>{};
    control.writeValueWithResponse=async bytes=>{
      writes.push([...bytes]);
      const body=bytes[0]===0xd0?[1,0,0,0]:bytes[0]===0xd4?report.profile:report.info;
      control.value=view(Uint8Array.of(0x60,bytes[0],accept?1:3,...body));
      control.dispatchEvent(new Event('characteristicvaluechanged'));
    };
    const service={uuid:secureDfuService,async getCharacteristic(uuid){assert.match(uuid,/^8ec90001-/);return control;}};
    device.gatt={async connect(){this.connected=true;return this;},async getPrimaryServices(){return [service];},
      disconnect(){this.connected=false;device.dispatchEvent(new Event('gattserverdisconnected'));}};
    const link=new RadioBluetoothLink(device,null,{includeDfu:true});
    await link.open();assert.equal(link.protocol,'dfu');
    if(accept){
      const result=await readDfuRecovery(device,link.dfuService);
      assert.deepEqual(result.info,decodedReport(report).info);
    }else await assert.rejects(readDfuRecovery(device,link.dfuService),/rejected/);
    assert.deepEqual(writes,accept?[[0xd0],[0xd2],[0xd4]]:[[0xd0]]);
    assert.equal(device.gatt.connected,false);
  }
});

test('only a supported Secure DFU application characteristic requests the bootloader',async()=>{
  const radio=peripheral(meshCore),link=new RadioBluetoothLink(radio.device);
  await link.open();
  const writes=[];
  assert.equal(await link.enterSecureDfu(),false);
  const control=Object.assign(new EventTarget(),{
    properties:{write:true,indicate:true},
    async startNotifications(){},
    async writeValueWithResponse(bytes){
      writes.push([...bytes]);
      control.value=view(Uint8Array.of(0x20,1,1));
      control.dispatchEvent(new Event('characteristicvaluechanged'));
    },
  });
  radio.device.gatt.getPrimaryService=async uuid=>{
    assert.equal(uuid,secureDfuService);
    return {async getCharacteristic(id){assert.equal(id,'8ec90004-f315-4f60-9fb8-838830daea50');return control;}};
  };
  assert.equal(await link.enterSecureDfu(),true);
  assert.deepEqual(writes,[[1]]);
  link.close();
});

test('buttonless DFU waits for the reboot when the ATT write fails before disconnect', {timeout:3000}, async()=>{
  for(const outcome of ['event','silent','accepted','rejected','cancel','beforeWrite']){
    const {device}=peripheral(meshCore),link=new RadioBluetoothLink(device);
    const writes=[];
    await link.open();
    const control=Object.assign(new EventTarget(),{
      properties:{write:true,indicate:true},
      async startNotifications(){
        if(outcome==='beforeWrite')device.gatt.disconnect();
      },
      async writeValueWithResponse(bytes){
        writes.push([...bytes]);
        setTimeout(()=>{
          if(outcome==='event')device.gatt.disconnect();
          else if(outcome==='silent')device.gatt.connected=false;
          else if(outcome==='cancel')link.close();
          else {
            control.value=view(Uint8Array.of(0x20,1,outcome==='accepted'?1:2));
            control.dispatchEvent(new Event('characteristicvaluechanged'));
          }
        },10);
        throw new Error('ATT error 14');
      },
    });
    device.gatt.getPrimaryService=async()=>({async getCharacteristic(){return control;}});
    try {
      assert.equal(await link.enterSecureDfu(),['event','silent','accepted'].includes(outcome),outcome);
      assert.deepEqual(writes,outcome==='beforeWrite'?[]:[[1]]);
    }finally{link.close();}
  }
});

test('an ATT write error with no reboot or indication offers manual DFU after one deadline',async t=>{
  t.mock.timers.enable({apis:['setTimeout']});
  const {device}=peripheral(meshCore),link=new RadioBluetoothLink(device);
  let signal;
  const sent=new Promise(resolve=>{signal=resolve;});
  const control=Object.assign(new EventTarget(),{
    properties:{write:true,indicate:true},
    async startNotifications(){},
    async writeValueWithResponse(){signal();throw new Error('ATT error 14');},
  });
  await link.open();
  device.gatt.getPrimaryService=async()=>({async getCharacteristic(){return control;}});
  try {
    const handoff=link.enterSecureDfu();
    await sent;
    t.mock.timers.tick(4000);
    assert.equal(await handoff,false);
    assert.equal(link.connected,true);
  }finally{link.close();}
});

test('BLE-only Companion identifies and creates a verified web backup without USB framing or draining messages',async()=>{
  const privateKey=new Uint8Array(64);privateKey[0]=7;
  const publicKey=publicFromPrivate(privateKey);
  const self=new Uint8Array(59);self.set([5,1,10,20]);self.set(hex(publicKey),4);
  view(self).setUint32(48,910525,true);view(self).setUint32(52,62500,true);self.set([7,5,65],56);
  const info=new Uint8Array(80),encoder=new TextEncoder();info.set([13,3,1,1]);
  info.set(encoder.encode('LilyGo T-Echo'),20);info.set(encoder.encode('1.17.1'),60);
  const channel=new Uint8Array(50);channel[0]=18;
  const radio=peripheral(meshCore,{respond(bytes){
    if(bytes[0]===1){assert.ok(bytes.length<=20);radio.notify([0x83]);radio.notify(self);}
    else if(bytes[0]===22)radio.notify(info);
    else if(bytes[0]===23)radio.notify([14,...privateKey]);
    else if(bytes[0]===4){radio.notify([2,0,0,0,0]);radio.notify([4,0,0,0,0]);}
    else if(bytes[0]===31)radio.notify(channel);
    else radio.notify([1,1]);
  }});
  const link=new RadioBluetoothLink(radio.device);
  await link.open();assert.equal(link.protocol,'meshcore');
  const device=await detectMeshCoreCompanion(link);
  assert.equal(device.model,'LilyGo T-Echo');assert.equal(device.publicKey,publicKey);
  const payload=verifyBackup(await new MeshCore(link).backup());
  assert.equal(payload.publicKey,publicKey);assert.ok(payload.privateKey);assert.equal(payload.channels.length,1);
  assert.equal(radio.writes.some(bytes=>[0x3c,0x0a].includes(bytes[0])),false);
  link.close();assert.equal(radio.device.gatt.connected,false);
});

test('Meshtastic requests only local identity over its raw protobuf characteristic',async()=>{
  const rows=[new Uint8Array(),hex('1a0608f8acd19101'),hex('6a100a0c322e372e342e6162633132334845')];
  const radio=peripheral(meshtastic,{read(){assert.ok(rows.length,'no additional packets should be read');return rows.shift();}});
  const link=new RadioBluetoothLink(radio.device);
  await link.open();assert.equal(link.protocol,'meshtastic');
  const result=await detectMeshtasticBluetooth(link,{delay:async()=>{}});
  assert.equal(result.meshtasticHardware,69);assert.equal(result.nodeNum,0x12345678);assert.equal(result.version,'2.7.4.abc123');
  assert.deepEqual(radio.writes,[[0x18,0xac,0x9e,4]]);
  link.close();
});

test('disconnect wakes pending reads and failed service selection releases the GATT connection',async()=>{
  const radio=peripheral(meshCore),link=new RadioBluetoothLink(radio.device);
  await link.open();
  const reading=link.readFrame(1000);
  radio.device.gatt.disconnect();
  await assert.rejects(reading,/disconnected from Bluetooth/);
  const ambiguous=peripheral(meshCore,{extraServices:[{uuid:meshtastic[0]}]});
  await assert.rejects(new RadioBluetoothLink(ambiguous.device).open(),/one supported Bluetooth service/);
  assert.equal(ambiguous.device.gatt.connected,false);
});
