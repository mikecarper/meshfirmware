import test from 'node:test';
import assert from 'node:assert/strict';
import { prepareUnsignedSecureDfu, secureBleTarget } from '../src/secure-ble-package.js';

const info = {profile:'heltec_t096',deviceName:'T096_DFU',url:'https://example.test/heltec_t096_bootloader_s140_6.1.1.zip'};
const target = secureBleTarget(info);
function application() {
  const payload = Uint8Array.from({length:64}, (_, i) => i);
  const vectors = new DataView(payload.buffer);
  vectors.setUint32(0,0x20020000,true);
  vectors.setUint32(4,0x26009,true);
  const init = new Uint8Array(14), view = new DataView(init.buffer);
  view.setUint32(4,1,true);
  view.setUint16(8,1,true);
  view.setUint16(10,0xb6,true);
  return {architecture:'nrf52',kind:'application',mode:4,payload,init};
}

test('unsigned Secure command matches the OTAFIX Python generator without changing application bytes', () => {
  const pkg = application();
  const result = prepareUnsignedSecureDfu(pkg,target);
  assert.equal(target.hardwareVersion,3367397547);
  assert.equal(result.image,pkg.payload);
  assert.equal(Buffer.from(result.command).toString('hex'),'0a3a08011236080110abd1d9c50c1a02b60120003840422408031220b3041f27e1982899e8ee5dacde010a0a2a04c39bb7cd30b79d687302838c8e01');
});

test('translator rejects an erase, an extended signed Legacy header, and incorrect SoftDevice or vectors', () => {
  const app = application();
  assert.throws(() => prepareUnsignedSecureDfu({...app,erase:true},target),/application ZIP/);
  assert.throws(() => prepareUnsignedSecureDfu({...app,init:new Uint8Array(118)},target),/unsigned Legacy/);
  assert.throws(() => prepareUnsignedSecureDfu(app,{...target,fwid:0x123}),/SoftDevice/);
  new DataView(app.payload.buffer).setUint32(4,0x26008,true);
  assert.throws(() => prepareUnsignedSecureDfu(app,target),/start address/);
});

test('uses the original RAK3401 ID and requires a recognized SoftDevice', () => {
  assert.equal(secureBleTarget({...info,profile:'wiscore_rak3401'}).hardwareVersion,0x3401);
  assert.equal(secureBleTarget({...info,url:'https://example.test/latest.zip'}),null);
  assert.equal(secureBleTarget({...info,url:info.url.replace('6.1.1','7.3.0')}).base,0x27000);
});
