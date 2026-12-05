import test from 'node:test';
import assert from 'node:assert/strict';
import {hash} from '../src/firmware.js';
import {wifiOtaIdentity, checkWifiOtaImage, sendWifiOta} from '../src/wifi-ota.js';

const identity=wifiOtaIdentity('OTA1 s=0123456789abcdef0123456789abcdef d=02aabbccdd11 c=5 slot=2097152 hw=example_c3');
const encode=value=>new TextEncoder().encode(value);
const proof=hash(encode(identity.session));

test('Wi-Fi OTA accepts a verified ESP32 Companion image with no LoRa OTA target',()=>{
  const payload=new Uint8Array(96), trailer=payload.subarray(40);
  trailer.set(encode('EndF'));
  const view=new DataView(trailer.buffer,trailer.byteOffset);
  view.setUint32(4,40,true);
  trailer.set(Buffer.from(hash(payload.subarray(0,40)).slice(0,16),'hex'),8);
  view.setUint32(16,0x01130001,true);
  trailer.set(encode(identity.hardware),24);
  const pkg={chipId:5,payload};
  assert.doesNotThrow(()=>checkWifiOtaImage(identity,pkg));
  assert.throws(()=>checkWifiOtaImage({...identity,slot:95},pkg),error=>error.wifiOtaExpansionRequired===true);
  assert.throws(()=>checkWifiOtaImage({...identity,chip:9},pkg),/firmware identity differs/);
  assert.throws(()=>checkWifiOtaImage({...identity,hardware:'another_c3'},pkg),/firmware identity differs/);
  payload[0]=1;
  assert.throws(()=>checkWifiOtaImage(identity,pkg),/firmware identity differs/);
});

test('the browser verifies the active radio before sending its admin password or image',async()=>{
  const password='example-pass', bytes=Uint8Array.of(1,2,3), calls=[];
  const fetchImpl=async(url,options)=>{
    calls.push([url,options]);
    return new Response(options.method==='POST'?'OK - firmware installed; rebooting':proof);
  };
  await sendWifiOta({identity,bytes,password,fetchImpl});
  assert.equal(calls[0][0],'http://192.168.4.1:8080/ota/browser');
  assert.equal(calls[0][1].headers,undefined);
  assert.equal(calls[0][1].body,undefined);
  assert.equal(calls[1][0],'http://192.168.4.1:8080/ota/browser/update');
  assert.equal(calls[1][1].headers.Authorization,'Basic '+btoa(`admin:${password}`));
  assert.equal(calls[1][1].headers['X-MeshCore-OTA-Session'],identity.session);
  assert.equal(calls[1][1].body,bytes);
  for(const [,options] of calls){
    assert.equal(options.targetAddressSpace,'local');
    assert.equal(options.redirect,'error');
    assert.equal(options.credentials,'omit');
  }
  for(const wrong of ['unrelated', 'a'.repeat(257)]){
    let count=0;
    await assert.rejects(()=>sendWifiOta({identity,bytes,password,fetchImpl:async()=>{count++;return new Response(wrong);}}),/Could not confirm/);
    assert.equal(count,1);
  }
  const disconnect=async(_url,{method})=>{
    if(method==='POST')throw new Error('unexpected connection lost');
    return new Response(proof);
  };
  await assert.rejects(()=>sendWifiOta({identity,bytes,password,fetchImpl:disconnect}),error=>error.wifiOtaUnconfirmed===true);
});
