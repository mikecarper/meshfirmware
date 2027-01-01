import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {pairedAppImage, trackerAlphaFile, sendBluetoothSlotTrial} from '../src/bluetooth-slot-update.js';

const slots = {active:'B', A:'-', B:'9ab07869'};
function uf2(base = 0x27000) {
  const bytes = new Uint8Array(1024);
  const view = new DataView(bytes.buffer);
  for (let i = 0; i < 2; i++) {
    const words = [0x0a324655, 0x9e5d5157, 0x2000, base + 256*i, 256, i, 2, 0xada52840];
    words.forEach((x,n) => view.setUint32(512*i + n*4, x, true));
    view.setUint32(512*i + 508, 0x0ab16f30, true);
  }
  view.setUint32(32, 0x20040000, true);
  view.setUint32(36, base + 257, true);
  return bytes;
}

test('manual BEGIN binds both observed slots, address and application digest', async () => {
  for (const base of [0x26000, 0x27000]) {
    const candidate = pairedAppImage('Example', uf2(base), slots, base);
    assert.equal(candidate.known, false);
    let pos = 0;
    const request = async frame => {
      assert.equal(frame[0], 0x4b);
      if (frame[1] === 0x21) {
        assert.equal(frame.length, 50);
        assert.deepEqual(frame.slice(6,38), [...candidate.digest]);
        assert.deepEqual(frame.slice(38), [0,0,0,0,0x9a,0xb0,0x78,0x69,0,base >> 8 & 255,2,0]);
      } else if (frame[1] === 0x22) {
        assert.deepEqual(frame.slice(6), [...candidate.image.slice(pos, pos + 160)]);
        pos += frame.length - 6;
      } else {
        assert.equal(frame[1], 0x23);
        assert.deepEqual(frame.slice(2), [...candidate.digest]);
      }
      return Uint8Array.of(0,frame[1],pos,pos>>8,0,0);
    };
    await sendBluetoothSlotTrial(candidate,{request, current(){}, progress(){}, beforeFinish(){}});
    assert.equal(pos, 512);
  }
});

test('reject wrong family, malformed geometry, non-app addresses, invalid vectors and unsaved B', () => {
  const parse = (bytes, state = slots) => pairedAppImage('Example', bytes, state, 0x27000);
  for (const offset of [0,4,8,12,16,20,24,28,32,36,508,524,532,1020]) {
    const bytes = uf2();
    bytes[offset] ^= 1;
    assert.throws(() => parse(bytes));
  }
  for (const bytes of [uf2(0), uf2(0x26000), uf2(0xf4000), uf2().slice(1), new Uint8Array(2*0xac100)]) {
    assert.throws(() => parse(bytes));
  }
  assert.throws(() => parse(uf2(), {...slots,active:'A'}));
  assert.throws(() => parse(uf2(), {...slots,B:'-'}));
  assert.throws(() => pairedAppImage('Seeed SenseCAP MeshTracker X1',uf2(),slots,0x27000,true));
});

test('official tracker alpha files match their board and exact payload', {skip:!process.env.MT_ALPHA_UF2_DIR}, () => {
  for (const [model, length, prefix] of [
    ['Seeed SenseCAP MeshTracker X1',525056,'5c043638'],
    ['Seeed Tracker T1000-E',524032,'3652d58c'],
  ]) {
    const bytes = readFileSync(join(process.env.MT_ALPHA_UF2_DIR,trackerAlphaFile(model)));
    const app = pairedAppImage(model,bytes,slots,0x27000,true);
    assert.ok(app.known);
    assert.equal(app.hash.slice(0,8),prefix);
    assert.equal(app.image.length,length);
    assert.throws(() => pairedAppImage('Another model',bytes,slots,0x27000));
    bytes[100] ^= 1;
    assert.throws(() => pairedAppImage(model,bytes,slots,0x27000,true));
  }
});

test('Solo storage conflicts are limited to reviewed application payloads',async()=>{
  const {soloStorageConflicts} = await import('../src/solo-storage-conflicts.js');
  assert.equal(soloStorageConflicts.size,33);
  for(const h of soloStorageConflicts) assert.match(h,/^[0-9a-f]{64}$/);
  const bytes=uf2(), hash=pairedAppImage('Example',bytes,slots,0x27000).hash;
  soloStorageConflicts.add(hash);
  try {
    assert.throws(()=>pairedAppImage('Example',bytes,slots,0x27000),/MeshCore-Solo.*reserved/);
    bytes[100]^=1;
    assert.notEqual(pairedAppImage('Example',bytes,slots,0x27000).hash,hash);
  } finally { soloStorageConflicts.delete(hash); }
});

test('every reviewed stock Solo UF2 is refused before upload',{skip:!process.env.SOLO_RELEASE_DIR},async()=>{
  const {readdirSync}=await import('node:fs');
  for(const [tag,count] of [['v2.5.2',16],['v2.6.0-rc1',17]]){
    const dir=join(process.env.SOLO_RELEASE_DIR,tag);
    const files=readdirSync(dir).filter(name=>name.endsWith('.uf2'));
    assert.equal(files.length,count);
    for(const file of files){
      const bytes=readFileSync(join(dir,file));
      assert.throws(()=>pairedAppImage('Example',bytes,slots,bytes.readUInt32LE(12)),/MeshCore-Solo.*reserved/,file);
    }
  }
});
