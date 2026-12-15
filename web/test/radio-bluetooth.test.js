import test from 'node:test';
import assert from 'node:assert/strict';
import { chooseBluetoothRadio, RadioBluetoothLink } from '../src/radio-bluetooth.js';
import { detectMeshCoreCompanion, MeshCore, publicFromPrivate, verifyBackup } from '../src/meshcore.js';
import { detectMeshtasticBluetooth } from '../src/meshtastic.js';
import {heltecReport} from './fixtures/loader-selection.js';
import {serviceUuid as dfu} from '../src/secure-ble-dfu.js';

const meshCore = ['6e400001-b5a3-f393-e0a9-e50e24dcca9e', '6e400002-b5a3-f393-e0a9-e50e24dcca9e', '6e400003-b5a3-f393-e0a9-e50e24dcca9e'];
const meshtastic = ['6ba1b218-15a8-461f-9fa8-5dcae273eafd', 'f75c76d2-129e-4dad-a1dd-7866124401e7', '2c55e69e-4993-11ed-b878-0242ac120002'];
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

test('chooser grants radio and Secure DFU services for Bluetooth detection', async()=>{
  const device={};
  assert.equal(await chooseBluetoothRadio({async requestDevice(options){
    assert.deepEqual(options.filters,[{services:[meshCore[0]]},{services:[meshtastic[0]]},{services:[dfu]},{namePrefix:'MeshCore'}]);
    assert.deepEqual(options.optionalServices,[meshCore[0],meshtastic[0],dfu]);
    return device;
  }}),device);
});

test('Bluetooth DFU detection reads only D4 and D2, then releases GATT even on rejection',async()=>{
  for(const accept of [true,false]){
    const report=heltecReport(),writes=[],device=new EventTarget(),control=new EventTarget();
    control.startNotifications=async()=>{};
    control.writeValueWithResponse=async bytes=>{
      writes.push([...bytes]);
      const body=bytes[0]===0xd4?report.profile:report.info;
      control.value=view(Uint8Array.of(0x60,bytes[0],accept?1:2,...body));
      control.dispatchEvent(new Event('characteristicvaluechanged'));
    };
    const service={uuid:dfu,async getCharacteristic(uuid){assert.match(uuid,/^8ec90001-/);return control;}};
    device.gatt={async connect(){this.connected=true;return this;},async getPrimaryServices(){return [service];},
      disconnect(){this.connected=false;device.dispatchEvent(new Event('gattserverdisconnected'));}};
    const link=new RadioBluetoothLink(device);
    if(accept){
      await link.open();assert.equal(link.protocol,'dfu');assert.deepEqual(link.loaderReport,report);
    }else await assert.rejects(link.open(),/rejected/);
    assert.deepEqual(writes,accept?[[212],[210]]:[[212]]);
    assert.equal(device.gatt.connected,false);
  }
});
test('manual setup omits DFU from Bluetooth discovery',async()=>{
  await chooseBluetoothRadio({async requestDevice(options){
    assert.ok(!options.optionalServices.includes(dfu));
    assert.ok(!options.filters.some(filter=>filter.services?.includes(dfu)));
  }},{includeDfu:false});
});
test('a running Companion advertising DFU keeps its application protocol',async()=>{
  const radio=peripheral(meshCore,{extraServices:[{uuid:dfu}]});
  const link=new RadioBluetoothLink(radio.device);
  await link.open();assert.equal(link.protocol,'meshcore');assert.deepEqual(radio.writes,[]);link.close();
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
