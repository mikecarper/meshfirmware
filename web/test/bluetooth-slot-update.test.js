import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {slotTrialImage,supportsBluetoothSlotTrial} from '../src/bluetooth-slot-update.js';

function fixture({marker=40,padding=0}={}) {
  const payload=Buffer.alloc(312+padding,255);
  payload.fill(0,0,312);
  payload.write('MC2TRAP1',marker);
  payload.write('EndF',256);
  payload.writeUInt32LE(256,260);
  createHash('sha256').update(payload.subarray(0,256)).digest().copy(payload,264,0,8);
  payload.writeUInt32LE(0x01190001,272);
  payload.write('t1000e',280);
  return {architecture:'nrf52',kind:'application',payload};
}

test('selects a trial-aware application using its aligned marker and verified EndF, excluding Nordic padding',()=>{
  for(const padding of [0,1,2,3]){
    const pkg=fixture({padding}),candidate=slotTrialImage(pkg);
    assert.equal(candidate.image.length,312);
    assert.equal(candidate.hash,createHash('sha256').update(pkg.payload.subarray(0,312)).digest('hex'));
  }
  const corrupt=fixture();corrupt.payload[0]^=1;
  assert.equal(slotTrialImage(corrupt),null);
  assert.equal(slotTrialImage(fixture({marker:41})),null);
  assert.equal(slotTrialImage({...fixture(),erase:true}),null);
});

test('only an explicit unsupported capability permits a different update method',async()=>{
  const respond=reply=>async frame=>{assert.deepEqual(frame,[0x4b,0x20]);return Uint8Array.from(reply);};
  const reject=(response,errorCode)=>async()=>{throw Object.assign(new Error('probe rejected'),{
    meshcoreCommand:0x4b,meshcoreResponseCode:response,meshcoreErrorCode:errorCode
  });};
  assert.ok(await supportsBluetoothSlotTrial(respond([0,32,1])));
  for(const failure of [[15],[1,1],[1,6]])assert.equal(await supportsBluetoothSlotTrial(reject(...failure)),false);
  await assert.rejects(supportsBluetoothSlotTrial(reject(1,4)),/probe rejected/);
  await assert.rejects(supportsBluetoothSlotTrial(respond([0])),/unrecognized/);
  const limited = respond([0,0x20,2,0,0xc0,0x0a,0]);
  assert.equal(await supportsBluetoothSlotTrial(limited,704512),false);
  await assert.rejects(supportsBluetoothSlotTrial(limited,704513),/protected application space/);
  await assert.rejects(supportsBluetoothSlotTrial(limited),/unrecognized/);
  for(const raw of [[0,32,2],[0,32,2,0,0,0,0],[0,32,2,1,0xc0,0x0a,0],[0,32,2,0,0,0x10,0],[0,32,3,0,0xc0,0x0a,0]])
    await assert.rejects(supportsBluetoothSlotTrial(respond(raw),1000),/unrecognized/);
  await assert.rejects(supportsBluetoothSlotTrial(async()=>{throw new Error('disconnected');}),/disconnected/);
});
