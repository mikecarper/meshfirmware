import test from 'node:test';
import assert from 'node:assert/strict';
import {zipSync} from 'fflate';
import {crc16,nrfPackage,nrfMetadataHash,words} from '../src/firmware.js';
import {checkNrfApplicationCapacity,flashNrf,slipDecode,slipEncode} from '../src/serial.js';

function firmware(length,fwid=0xfffe,name='app.zip'){
  const bin=new Uint8Array(length),dat=new Uint8Array(14),view=new DataView(dat.buffer);
  view.setUint16(0,0x52,true);view.setUint16(8,1,true);view.setUint16(10,fwid,true);view.setUint16(12,crc16(bin),true);
  return nrfPackage(name,zipSync({'manifest.json':new TextEncoder().encode(JSON.stringify({manifest:{dfu_version:.5,application:{bin_file:'app.bin',dat_file:'app.dat'}}})),'app.bin':bin,'app.dat':dat}));
}
function otafix({version=16,state=1,flags=0x7d,options=0,capacity=0xb0000}={}){
  return {
    info:slipEncode([0x50,0x8d,1,0x22, 1,flags,state,0, ...words(capacity), 0xff,version,4,2, 1,0,0,0, 0,0,0,0, 0,0,0,0]),
    profile:slipEncode([0x51,0xcd,0,0xe2, 1,0x81,0xb6,0, 0xab,0x68,0xb6,0xc8, 0,0,0,options])
  };
}
function transport({failDelayPhase=null,readiness=null,loader,late=false}={}){
  let waited=0,pending=null,phase='',phaseDelays=0;
  const events=[],failure=Error('Bootloader wait interrupted');
  const link={buffer:[],port:{async setSignals(signals){events.push({type:'signals',signals,at:waited});}},async write(packet){
    const frame=slipDecode(packet.subarray(1,-1));
    if(frame[1]===0x0d){
      if(frame[0]===0x2c||frame[0]===0x2d){
        assert.deepEqual([...frame],[frame[0],0x0d,0,frame[0]===0x2c?0xc7:0xc6]);
        events.push({type:'query',command:frame[0],at:waited});
        pending=frame[0]===0x2c?loader?.info:loader?.profile;
        return;
      }
      assert.deepEqual([...frame],[0x2a,0x0d,0,0xc9]);
      events.push({type:'probe',at:waited});
      const state=readiness?.(waited,events.findLast(event=>event.type==='write')?.command);
      pending=state===undefined?null:slipEncode([state,0x0d,0,(-state-0x0d)&255]);
      return;
    }
    const command=new DataView(frame.buffer,frame.byteOffset).getUint32(4,true),ack=((frame[0]&7)+1)&7;
    events.push({type:'write',command,at:waited});pending=slipEncode([ack<<3,0,0,(-(ack<<3))&255]);
    if(late&&command===3)pending=Uint8Array.from([...loader.info,...loader.profile,...pending]);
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

test('OTAFIX 2.4.16 USB follows packet ACKs without padding the transfer or shortening the activation guard',async()=>{
  const pkg=firmware(710296,0xb6);
  for(const [loader,fast] of [[otafix(),true],[otafix({version:15}),false],[otafix({options:2}),false],[{info:otafix().info},false]]){
    const io=transport({loader,late:fast});
    let checked;
    await flashNrf(io.link,pkg,io.onProgress,{delay:io.delay,now:io.waited,checkProfile:profile=>{checked=profile.hardwareVersion;}});
    const writes=io.events.filter(event=>event.type==='write');
    assert.equal(checked,fast?0xc8b668ab:undefined);
    assert.equal(writes.filter(event=>event.command===4).length,1388);
    assert.equal(writes.at(-1).command,5);
    assert.equal(writes.at(-1).at,fast?0:45875);
    const pages=Math.ceil(pkg.payload.length/4096)+1;
    assert.equal(io.waited()-writes.at(-1).at,Math.ceil(pages*89.7)+Math.ceil(pages*204.8));
    assert.equal(io.events.filter(event=>event.type==='signals').length,1);
  }
});

test('a required DFU return profile must be confirmed before sending START',async()=>{
  const pkg=firmware(512,0xb6);
  for(const loader of [null,{info:otafix().info},otafix({options:2}),otafix({version:15}),otafix()]){
    const io=transport({loader});
    await assert.rejects(flashNrf(io.link,pkg,io.onProgress,{delay:io.delay,now:io.waited,
      requireProfile:true,checkProfile(){throw Error('Wrong radio');}}),/Cannot confirm|Wrong radio/);
    assert.equal(io.events.some(event=>event.type==='write'),false);
  }
});

test('late capability replies never replace a missing ACK on a fast USB write',async()=>{
  const loader=otafix(),io=transport({loader}),read=io.link.read;
  io.link.read=async timeout=>{
    const reply=await read();
    if(io.events.findLast(event=>event.type==='write')?.command!==4)return reply;
    await io.delay(timeout);
    return loader.profile;
  };
  await assert.rejects(flashNrf(io.link,firmware(4096),io.onProgress,{delay:io.delay,now:io.waited,ackTimeoutMs:200}),error=>{
    assert.equal(error.code,'NRF_DFU_ACK_TIMEOUT');
    assert.equal(error.nrfDfu.acknowledgedBytes,0);
    return true;
  });
  assert.deepEqual(io.events.filter(event=>event.type==='write').map(event=>event.command),[3,1,4,4,4]);
  assert.equal(io.events.some(event=>event.transferAcknowledged),false);
});

test('USB checks the current OTAFIX radio before START and leaves an incompatible or busy radio alone',async()=>{
  const pkg=firmware(4096);
  for(const [loader,image,reason,checkProfile] of [
    [otafix({state:0}),pkg,/busy/], [otafix({state:5}),pkg,/low voltage/],
    [otafix({flags:0xfd}),pkg,/signed application/],
    [otafix(),firmware(730000),/smaller build/], [otafix(),firmware(4096,0x123),/SoftDevice/],
    [otafix(),pkg,/wrong radio/,()=>{throw Error('wrong radio');}],
    [{info:otafix().info.map((b,i)=>i===5?2:b)},pkg,/Invalid DFU capabilities/],
  ]){
    const io=transport({loader});
    await assert.rejects(flashNrf(io.link,image,io.onProgress,{delay:io.delay,now:io.waited,checkProfile}),reason);
    assert.equal(io.events.some(event=>event.type==='write'),false);
  }
});

test('RAK3401 USB waits for the full-app capacity check before retrying or sending START',async()=>{
  const pkg=firmware(743280,0xb6,'RAK_3401_repeater_unified_lora_ota-with-bootloader-2.4.13-full-ota.zip');
  const io=transport({loader:otafix({version:17,capacity:712704})}),read=io.link.read;
  io.link.read=async timeout=>{
    const reply=await read();
    // The 710296-byte test installation takes ~230 ms to answer INFO. A
    // second query during the check can leave the host without either reply.
    if(reply[1]===0x50 && timeout<230)return new Uint8Array();
    return reply;
  };
  await assert.rejects(flashNrf(io.link,pkg,io.onProgress,{delay:io.delay,now:io.waited}),/743280.*712704.*without.*bootloader/i);
  assert.equal(io.events.filter(e=>e.type==='query'&&e.command===0x2c).length,1);
  assert.equal(io.events.some(e=>e.type==='write'),false);
});

test('embedded bootloader applications respect the reported limit on each attempt before START',async()=>{
  // Published bridge application BIN size, independent of compressed ZIP size.
  const name='RAK_3401_repeater_bridge_rs232_serial1-with-bootloader-2.4.13-full-ota-v1.19.0.1-halo-keymind-cascade-dev-d63a64a0.zip';
  const pkg=firmware(717580,0xb6,name),capacity=712704;
  for(const attempt of [1,2]){
    const io=transport({loader:otafix({capacity})});
    await assert.rejects(flashNrf(io.link,pkg,io.onProgress,{delay:io.delay,now:io.waited}),/717580.*712704.*without.*bootloader/i);
    assert.ok(io.events.some(event=>event.type==='query'&&event.command===0x2c),'Capacity query on attempt '+attempt);
    assert.equal(io.events.some(event=>event.type==='write'||event.type==='delay'),false);
  }
  // A loader may have more room. A fitting wrapper still needs conservative timing.
  const io=transport({loader:otafix({capacity:pkg.appSize})});
  await flashNrf(io.link,pkg,io.onProgress,{delay:io.delay,now:io.waited,
    activationCheck:async()=>assert.fail('No fast activation for a wrapper')});
  const writes=io.events.filter(event=>event.type==='write');
  assert.equal(writes[0].command,3);
  assert.equal(writes[1].at,10000);
  assert.equal(writes.at(-1).command,5);
});

test('the capacity check only applies to an idle reported application bank',()=>{
  const pkg=firmware(4096);
  const info={idle:true,capacity:4092};
  assert.throws(()=>checkNrfApplicationCapacity(pkg,info),/4096.*4092.*smaller build/);
  checkNrfApplicationCapacity(pkg,{...info,idle:false,capacity:0});
  checkNrfApplicationCapacity(pkg,null);
  checkNrfApplicationCapacity({...pkg,kind:'bootloader',mode:2,appSize:0,blSize:4096},info);
});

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
