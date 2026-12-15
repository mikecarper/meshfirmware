import test from 'node:test';
import assert from 'node:assert/strict';
import {hash} from '../src/firmware.js';
import {savePreparedWirelessUpdate,loadPreparedWirelessUpdate,clearPreparedWirelessUpdate} from '../src/prepared-wireless-update.js';

const bytes=Uint8Array.of(1,2,3,4);
const draft={method:'bluetooth',phase:'prepared',sha256:hash(bytes),publicKey:'a'.repeat(64)};
function browser(t){
  const metadata=new Map(),images=new Map();
  const cache={
    put:async(key,file)=>images.set(key,file),
    match:async key=>images.get(key)?.clone(),
    delete:async key=>images.delete(key),
  };
  const globals={
    location:{href:'https://example.test/meshfirmware/'},
    sessionStorage:{getItem:key=>metadata.get(key),setItem:(key,value)=>metadata.set(key,value),removeItem:key=>metadata.delete(key)},
    caches:{open:async()=>cache},
  };
  for(const [key,value] of Object.entries(globals)){
    const old=Object.getOwnPropertyDescriptor(globalThis,key);
    Object.defineProperty(globalThis,key,{value,configurable:true});
    t.after(()=>old?Object.defineProperty(globalThis,key,old):delete globalThis[key]);
  }
  return {images,cache};
}

test('a missing final Bluetooth receipt retains the checked ZIP across reloads until verification',async t=>{
  const {images}=browser(t);
  assert.equal(await savePreparedWirelessUpdate(draft,bytes),true);
  const prepared=await loadPreparedWirelessUpdate();
  await savePreparedWirelessUpdate({...draft,phase:'unconfirmed'});
  const recovered=await loadPreparedWirelessUpdate();
  assert.equal(recovered.update.id,prepared.update.id);
  assert.deepEqual(recovered.bytes,bytes);
  assert.equal(recovered.update.phase,'unconfirmed');
  await savePreparedWirelessUpdate({...draft,phase:'verified'});
  assert.equal((await loadPreparedWirelessUpdate()).bytes,undefined);
  await clearPreparedWirelessUpdate();
  assert.equal(await loadPreparedWirelessUpdate(),null);
  assert.equal(images.size,0);
});

test('an evicted or corrupt Bluetooth handoff keeps the expected digest without supplying changed bytes',async t=>{
  const {images}=browser(t),handoff={...draft,phase:'handoff'};
  await savePreparedWirelessUpdate(handoff,bytes);
  const [key]=images.keys();
  images.set(key,new Response(Uint8Array.of(4,3,2,1)));
  for(const evicted of [false,true]){
    if(evicted)images.clear();
    const loaded=await loadPreparedWirelessUpdate();
    assert.equal(loaded.update.phase,'handoff');
    assert.equal(loaded.update.sha256,draft.sha256);
    assert.equal(loaded.bytes,undefined);
  }
  await savePreparedWirelessUpdate({...handoff,method:'wifi'});
  assert.equal(await loadPreparedWirelessUpdate(),null);
});

test('a missing or changed image and a trial boot allow verification only',async t=>{
  const {images}=browser(t),update={...draft,phase:'unconfirmed'};
  await savePreparedWirelessUpdate(update,bytes);
  const [key]=images.keys();
  for(const value of [new Response(Uint8Array.of(4,3,2,1)),null]){
    if(value)images.set(key,value);else images.clear();
    const loaded=await loadPreparedWirelessUpdate();
    assert.equal(loaded.update.sha256,draft.sha256);
    assert.equal(loaded.bytes,undefined);
  }
  await savePreparedWirelessUpdate({...update,trialImageHash:'c'.repeat(64)},bytes);
  assert.equal((await loadPreparedWirelessUpdate()).bytes,undefined);
});

test('changing radios or images cannot attach a previous upload to a new verification record',async t=>{
  const {cache}=browser(t);
  for(const change of [{publicKey:'b'.repeat(64)},{sha256:'c'.repeat(64)},{method:'wifi'}]){
    await savePreparedWirelessUpdate(draft,bytes);
    const previous=await loadPreparedWirelessUpdate();
    await savePreparedWirelessUpdate({...draft,...change,phase:'unconfirmed'});
    const saved=await loadPreparedWirelessUpdate();
    assert.notEqual(saved.update.id,previous.update.id);
    assert.equal(saved.bytes,undefined);
  }
  await savePreparedWirelessUpdate(draft,bytes);
  cache.put=async()=>{throw Error('Cache unavailable');};
  const next={...draft,publicKey:'b'.repeat(64),phase:'unconfirmed'};
  assert.equal(await savePreparedWirelessUpdate(next,bytes),false);
  const saved=await loadPreparedWirelessUpdate();
  assert.equal(saved.update.publicKey,next.publicKey);
  assert.equal(saved.bytes,undefined);
});
