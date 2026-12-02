import test from 'node:test';
import assert from 'node:assert/strict';
import {zipSync} from 'fflate';
import {crc16,nrfPackage,nrfMetadataHash} from '../src/firmware.js';
import {flashNrf,slipDecode,slipEncode} from '../src/serial.js';

function firmware(length){
  const bin=new Uint8Array(length),dat=new Uint8Array(12),view=new DataView(dat.buffer);
  view.setUint16(0,0x52,true);view.setUint16(10,crc16(bin),true);
  return nrfPackage('app.zip',zipSync({'manifest.json':new TextEncoder().encode(JSON.stringify({manifest:{dfu_version:.5,application:{bin_file:'app.bin',dat_file:'app.dat'}}})),'app.bin':bin,'app.dat':dat}));
}
function transport({failDelayPhase=null,readiness=null}={}){
  let waited=0,pending=null,phase='',phaseDelays=0;
  const events=[],failure=Error('Bootloader wait interrupted');
  const link={buffer:[],port:{async setSignals(signals){events.push({type:'signals',signals,at:waited});}},async write(packet){
    const frame=slipDecode(packet.subarray(1,-1));
    if(frame[1]===0x0d){
      assert.deepEqual([...frame],[0x2a,0x0d,0,0xc9]);
      events.push({type:'probe',at:waited});
      const state=readiness?.(waited,events.findLast(event=>event.type==='write')?.command);
      pending=state===undefined?null:slipEncode([state,0x0d,0,(-state-0x0d)&255]);
      return;
    }
    const command=new DataView(frame.buffer,frame.byteOffset).getUint32(4,true),ack=((frame[0]&7)+1)&7;
    events.push({type:'write',command,at:waited});pending=slipEncode([ack<<3,0,0,(-(ack<<3))&255]);
  },async read(){const result=pending;pending=null;return result||new Uint8Array();}};
  return {link,events,failure,waited:()=>waited,onProgress(value,label,{transferAcknowledged=false,preparing=false,secondsRemaining}={}){
    const next=label.startsWith('Preparing')?'prepare':label.startsWith('Activating firmware')?'activate':'other';
    if(next!==phase){phase=next;phaseDelays=0;}events.push({type:'progress',value,label,phase,at:waited,transferAcknowledged,preparing,secondsRemaining});
  },async delay(ms){
    events.push({type:'delay',ms,phase,at:waited});phaseDelays++;
    if(phase===failDelayPhase&&phaseDelays===(phase==='activate'?1:2))throw failure;
    waited+=ms;
  }};
}

test('serial DFU probes every second and sends each phase as soon as the bootloader is ready',async()=>{
  const io=transport({readiness:(at,command)=>{
    if(command===undefined)return 0x30;
    if(command===3)return at>=2000?0x31:0x33;
    return at>=4000?0x32:0x33;
  }});
  await flashNrf(io.link,firmware(256),io.onProgress,{delay:io.delay,now:io.waited});
  assert.deepEqual(io.events.filter(event=>event.type==='probe').map(event=>event.at),[0,0,1000,2000,2000,3000,4000]);
  assert.deepEqual(io.events.filter(event=>event.type==='write').map(event=>[event.command,event.at]),[[3,0],[1,2000],[4,4000],[5,4205]]);
});

test('a status-aware bootloader that stays busy receives no firmware data when readiness times out',async()=>{
  for(const stuckAfter of [3,1]){
    const io=transport({readiness:(_at,command)=>command===undefined?0x30:command===stuckAfter?0x33:0x31});
    await assert.rejects(flashNrf(io.link,firmware(256),io.onProgress,{delay:io.delay,now:io.waited}),/did not report readiness within 60 seconds/);
    assert.deepEqual(io.events.filter(event=>event.type==='write').map(event=>event.command),stuckAfter===3?[3]:[3,1]);
    assert.equal(io.waited(),60000);
  }
});

test('an already active status-aware DFU session is left alone',async()=>{
  const io=transport({readiness:()=>0x31});
  await assert.rejects(flashNrf(io.link,firmware(256),io.onProgress,{delay:io.delay,now:io.waited}),/already has a DFU operation/);
  assert.equal(io.events.filter(event=>event.type==='probe').length,1);
  assert.equal(io.events.some(event=>event.type==='write'),false);
});

test('DFU reports 100% as soon as STOP is acknowledged and keeps the full activation wait',async()=>{
  for(const length of [256,128*1024,900*1024]){
    const pkg=firmware(length),io=transport(),pages=Math.ceil(length/4096)+1;
    const eraseWait=Math.min(30000,Math.max(500,Math.ceil(pages*89.7))),activationWait=eraseWait+Math.ceil(pages*204.8),chunks=Math.ceil(length/512);
    const preparationSeconds=10,preparationWait=preparationSeconds*1000;
    const total=preparationWait+205+Math.floor(chunks/8)*205+205+activationWait;
    await flashNrf(io.link,pkg,io.onProgress,{delay:io.delay});
    const writes=io.events.filter(event=>event.type==='write');
    assert.equal(io.events.filter(event=>event.type==='probe').length,1);
    assert.deepEqual(writes.map(event=>event.command),[3,1,...Array(chunks).fill(4),5]);
    assert.equal(writes[0].at,0);assert.equal(writes[1].at,preparationWait);assert.equal(writes[2].at,preparationWait+205);
    assert.equal(writes.at(-1).at,total-activationWait);
    assert.equal(io.waited(),total);assert.equal(io.events.filter(event=>event.type==='delay').reduce((sum,event)=>sum+event.ms,0),total);
    const preparation=io.events.filter(event=>event.type==='progress'&&event.phase==='prepare');
    assert.ok(preparation.every(event=>event.preparing&&event.value===0&&/Writing starts automatically/.test(event.label)));
    assert.deepEqual(preparation.map(event=>event.secondsRemaining),Array.from({length:preparationSeconds},(_,i)=>preparationSeconds-i));
    const finishedData=io.events.filter(event=>event.type==='progress'&&event.value===1);
    assert.equal(finishedData.length,2);assert.ok(finishedData.every(event=>event.transferAcknowledged));
    assert.equal(finishedData[0].at,writes.at(-1).at);assert.match(finishedData[0].label,/^Activating firmware.*until Done/);
    assert.equal(finishedData[1].at,total);assert.equal(finishedData[1],io.events.at(-1));
    assert.match(finishedData[1].label,/DFU transfer completed/);
  }
});

test('an interrupted preparation wait cannot send init/data/activation or report completion',async()=>{
  const io=transport({failDelayPhase:'prepare'});
  await assert.rejects(flashNrf(io.link,firmware(128*1024),io.onProgress,{delay:io.delay}),error=>error===io.failure);
  assert.deepEqual(io.events.filter(event=>event.type==='write').map(event=>event.command),[3]);
  assert.equal(io.events.some(event=>event.type==='progress'&&event.value===1),false);
  assert.equal(io.waited(),1000);
});

test('an interrupted activation wait preserves the failure without repeating writes or claiming DONE',async()=>{
  const io=transport({failDelayPhase:'activate'}),pkg=firmware(128*1024),chunks=Math.ceil(pkg.payload.length/512);
  await assert.rejects(flashNrf(io.link,pkg,io.onProgress,{delay:io.delay}),error=>error===io.failure);
  assert.deepEqual(io.events.filter(event=>event.type==='write').map(event=>event.command),[3,1,...Array(chunks).fill(4),5]);
  assert.equal(io.events.some(event=>event.type==='progress'&&event.label.startsWith('DFU transfer completed')),false);
  assert.equal(io.events.filter(event=>event.type==='progress'&&event.phase==='activate').length,1);
});

test('qualified application readiness can end only the post-transfer wait, after the settings guard',async()=>{
  const pkg=firmware(600*1024),io=transport(),pages=Math.ceil(pkg.payload.length/4096)+1;
  const eraseWait=Math.min(30000,Math.ceil(pages*89.7)),activationWait=eraseWait+Math.ceil(pages*204.8);
  let checked=0,stopAt;
  await flashNrf(io.link,pkg,io.onProgress,{delay:io.delay,now:io.waited,activationCheck:async args=>{
    checked++;stopAt=io.events.findLast(event=>event.type==='write').at;
    assert.equal(args.link,io.link);assert.equal(args.pkg,pkg);assert.equal(args.maxWaitMs,activationWait-250);
    assert.equal(io.waited()-stopAt,250);assert.equal(io.events.some(event=>event.type==='progress'&&event.transferAcknowledged),true);
    assert.equal(io.events.some(event=>event.type==='progress'&&event.label.startsWith('DFU transfer completed')),false);
    args.onProgress('Checking the same returning application…');await io.delay(1500);return true;
  }});
  assert.equal(checked,1);assert.equal(io.waited()-stopAt,1750);
  assert.deepEqual(io.events.filter(event=>event.type==='write').map(event=>event.command),[3,1,...Array(Math.ceil(pkg.payload.length/512)).fill(4),5]);
  assert.equal(io.events.filter(event=>event.type==='progress'&&event.value===1).length,3);
  assert.equal(io.events.at(-1).at,stopAt+1750);assert.match(io.events.at(-1).label,/remains unverified/);
});

test('unproven or failed optional readiness retains the remaining conservative activation budget',async()=>{
  for(const outcome of ['false','throw','truthy']){
    const pkg=firmware(128*1024),io=transport(),pages=Math.ceil(pkg.payload.length/4096)+1;
    const activationWait=Math.max(500,Math.ceil(pages*89.7))+Math.ceil(pages*204.8);let stopAt;
    await flashNrf(io.link,pkg,io.onProgress,{delay:io.delay,now:io.waited,activationCheck:async()=>{
      stopAt=io.events.findLast(event=>event.type==='write').at;await io.delay(1200);
      if(outcome==='throw')throw Error('Application readiness unavailable');return outcome==='truthy'?{connected:true}:false;
    }});
    assert.equal(io.waited()-stopAt,activationWait,outcome);assert.equal(io.events.filter(event=>event.type==='progress'&&event.value===1).length,3,outcome);
    assert.equal(io.events.filter(event=>event.type==='write'&&event.command===5).length,1,outcome);
  }
});

test('components, erase utilities and updater wrappers never invoke the optional fast readiness path',async()=>{
  for(const variant of ['bootloader','softdevice','softdevice_bootloader','erase','expert','wrapper','recovery']){
    const pkg=firmware(64*1024),io=transport();
    if(['bootloader','softdevice','softdevice_bootloader'].includes(variant)){
      pkg.kind=variant;pkg.appSize=0;pkg.sdSize=variant==='bootloader'?0:variant==='softdevice'?pkg.payload.length:pkg.payload.length/2;pkg.blSize=pkg.payload.length-pkg.sdSize;pkg.mode={bootloader:2,softdevice:1,softdevice_bootloader:3}[variant];
    }
    if(variant==='erase')pkg.erase=true;if(variant==='expert')pkg.expert=true;
    if(variant==='wrapper')pkg.name='t1000e-with-bootloader-2.4.12.zip';if(variant==='recovery')pkg.name='R_t1000e.zip';
    pkg.metadataHash=nrfMetadataHash(pkg);
    await flashNrf(io.link,pkg,io.onProgress,{delay:io.delay,now:io.waited,activationCheck:async()=>assert.fail('No fast path for '+variant)});
    assert.ok(io.events.some(event=>event.type==='progress'&&event.phase==='activate'),variant);
  }
});

test('invalid activation callbacks fail before signals, erases or writes',async()=>{
  for(const activationCheck of [true,123,{},'ready']){
    const io=transport();await assert.rejects(flashNrf(io.link,firmware(256),io.onProgress,{delay:io.delay,activationCheck}),/activation check/);assert.deepEqual(io.events,[]);
  }
});
