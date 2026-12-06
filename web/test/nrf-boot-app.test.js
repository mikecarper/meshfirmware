import test from 'node:test';
import assert from 'node:assert/strict';
import {bootNrfApplication,slipDecode} from '../src/serial.js';
import {crc16} from '../src/firmware.js';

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
