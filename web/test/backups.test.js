import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sealBackup,verifyBackup,parseBackup,MeshCore,publicFromPrivate,bluetoothName,loggingState,enterCompanionBinary,backupCommonCli,backupSummary,detectMeshCore,companionBackupProof } from '../src/meshcore.js';
import { nativePayloadFromWeb,exportNativeBackup } from '../src/backup-native.js';
import { hash,words } from '../src/firmware.js';
import {unzipSync} from 'fflate';
import {mergedCompanionBackup,mergedCompanionMac,requireExpandedCompanionSlots,mergedCompanionBackupZip} from '../src/merged-companion.js';
const enc=s=>new TextEncoder().encode(s),hex=b=>Buffer.from(b).toString('hex');
function payload() {
  const key=new Uint8Array(64);key[0]=1;
  const self=new Uint8Array(62),v=new DataView(self.buffer),info=new Uint8Array(82),iv=new DataView(info.buffer);
  self.set([5,1,20,22]);self.set(Buffer.from(publicFromPrivate(key),'hex'),4);self[56]=10;self[57]=5;self.set(enc('test'),58);v.setUint32(48,910525,true);v.setUint32(52,125000,true);
  info.set([13,14,2,1]);iv.setUint32(4,123456,true);info.set(enc('test-model'),20);
  const channel=new Uint8Array(50);channel[0]=18;
  return {role:'companion',publicKey:publicFromPrivate(key),self:hex(self),info:hex(info),privateKey:'0e'+hex(key),channels:[hex(channel)],contacts:[],options:{},cli:{},safeForWipe:false};
}
test('MeshCore app channel JSON loads and exports alongside the Bluefy recovery data',async()=>{
  const name='#caf\u00e9\u{1f4fb}',secret='31'.repeat(16);
  const channel={name,secret,region_scope_name:'#r\u00e9gion',region_scope_key:'72'.repeat(16),message_retention_duration_seconds:21600};
  const archive=await parseBackup(JSON.stringify({channels:[channel]}));
  assert.deepEqual(verifyBackup(archive).config.channels,[channel]);
  const p=payload(),row=Buffer.from(p.channels[0],'hex');
  row.set(enc(name),2);row.set(Buffer.from(secret,'hex'),34);p.channels[0]=hex(row);
  const backup=sealBackup(p,{appFormat:true,appChannels:[channel]});
  assert.deepEqual(verifyBackup(backup).channels,p.channels);
  assert.deepEqual(JSON.parse(JSON.stringify(backup)).channels,[channel]);
  assert.equal(backup.private_key,p.privateKey.slice(2));
  assert.throws(()=>verifyBackup({...backup,channels:[]}),/SHA-256/);
  assert.equal(sealBackup(p,{appFormat:true,appChannels:[{...channel,secret:'55'.repeat(16)}]})
    .channels[0].message_retention_duration_seconds,null);
});

test('app JSON rejects ambiguous identity and channels that cannot fit on the wire',async()=>{
  const p=payload(),channel={name:'#'+ '\u00e9'.repeat(15),secret:'13'.repeat(16)};
  await parseBackup(JSON.stringify({channels:[channel]}));
  for(const name of [channel.name+'x','#bad\u0000name','#\ud800'])
    await assert.rejects(parseBackup(JSON.stringify({channels:[{...channel,name}]})),/UTF-8/);
  await assert.rejects(parseBackup(JSON.stringify({channels:[{...channel,secret:'123'}]})),/32 hexadecimal/);
  await assert.rejects(parseBackup(JSON.stringify({public_key:'12'.repeat(32),private_key:p.privateKey.slice(2)})),/do not match/);
});

test('app channel restore merges records and checks capacity before any writes',async()=>{
  const p=payload(),core=new MeshCore({}),writes=[];
  const named=Buffer.alloc(50);named.set([18,0]);named.set(enc('Existing'),2);named.fill(0x12,34);
  const empty=Buffer.alloc(50);empty.set([18,1]);
  const rows=[named,empty],name='#\u65e5\u672c',secret='87'.repeat(16);
  core.self=async()=>Buffer.from(p.self,'hex');core.info=async()=>Uint8Array.of(13,14,2,2);
  core.channels=async()=>rows;
  core.request=async command=>{
    if(command[0]===31)return rows[command[1]];
    assert.equal(command[0],32);
    writes.push(command);
    rows[command[1]]=Uint8Array.from([18,...command.slice(1)]);
    return Uint8Array.of(0);
  };
  const channel={name,secret};
  const overfull=await parseBackup(JSON.stringify({channels:[channel,{name:'Extra',secret:'99'.repeat(16)}]}));
  await assert.rejects(core.restoreAppConfig(overfull),/inventory is full/);
  assert.equal(writes.length,0);
  const archive=await parseBackup(JSON.stringify({channels:[channel]}));
  const result=await core.restoreAppConfig(archive,{expectedTargetPublicKey:p.publicKey});
  assert.deepEqual(result,{channels:1,contacts:0,publicKey:p.publicKey,identityChanged:false});
  assert.equal(rows[0],named);
  assert.deepEqual(rows[1].slice(2,2+enc(name).length),enc(name));
  assert.deepEqual(Buffer.from(rows[1].slice(34)).toString('hex'),secret);
  assert.equal((await core.restoreAppConfig(archive)).channels,0);
  assert.equal(writes.length,1);
});

test('app config restores supplied contact and node settings while keeping unrelated radio prefs',async()=>{
  const p=payload(),core=new MeshCore({}),self=Buffer.alloc(90),info=Buffer.from(p.info,'hex'),writes=[];
  self.set(Buffer.from(p.self,'hex'));self.set([1,2,19,0],44);info[80]=1;
  const items=[];
  core.self=async()=>self;core.info=async()=>info;core.contacts=async()=>items;
  core.request=async command=>{
    writes.push(command[0]);
    const bytes=Buffer.from(command);
    switch(command[0]){
      case 9: {
        const row=Buffer.alloc(148);
        row.set(bytes);row[0]=3;row[50]=0xcc;
        items.push(row);break;
      }
      case 8: self.fill(0,58);self.set(bytes.subarray(1),58);break;
      case 14: self.set(bytes.subarray(1,9),36);break;
      case 38: self.set([bytes[4],bytes[3],bytes[2],bytes[1]],44);break;
      case 12: self[2]=bytes[1];break;
      case 11: self.set(bytes.subarray(1,11),48);assert.equal(bytes[11],1);break;
      default: assert.fail(`Unexpected write ${bytes[0]}`);
    }
    return Uint8Array.of(0);
  };
  const archive=await parseBackup(JSON.stringify({name:'Caf\u00e9',
    radio_settings:{frequency:910625,bandwidth:125000,spreading_factor:8,coding_rate:5,tx_power:-2},
    position_settings:{latitude:'-47.5',longitude:'122.25'},other_settings:{manual_add_contacts:1},
    contacts:[{name:'\u65e5\u672c',public_key:'12'.repeat(32),type:2,flags:0,latitude:'1.3',longitude:'-1.7',
      last_advert:1234567,last_modified:1234568,out_path:'acbb',path_hash_mode:1}],
  }));
  const result=await core.restoreAppConfig(archive);
  assert.equal(result.contacts,1);
  assert.deepEqual(writes,[9,8,14,38,12,11]);
  assert.deepEqual([...self.subarray(44,48)],[1,2,19,1]);
  assert.equal(self.readInt32LE(36),-47500000);
  assert.equal(items[0][35],65);
  assert.equal(items[0].readUInt32LE(144),1234568);
  assert.equal(items[0].subarray(100,106).toString(),'\u65e5\u672c');
});
test('a merged Companion install needs an intact backup of the detected private identity',()=>{
  const p=payload(),archive=sealBackup(p);
  assert.equal(mergedCompanionBackup(archive,p.publicKey).privateKey,p.privateKey);
  assert.throws(()=>mergedCompanionBackup(archive,'11'.repeat(32)),/private key/);
  const {privateKey,...withoutKey}=p;
  assert.throws(()=>mergedCompanionBackup(sealBackup(withoutKey),p.publicKey),/private key/);
  assert.throws(()=>mergedCompanionBackup(sealBackup({...p,privateKey:'0e'+'00'.repeat(64)}),p.publicKey));
});
test('merged Companion expansion needs two fitting slots and an unambiguous chip reply',()=>{
  assert.equal(mergedCompanionMac('get usb.chip.mac\r\n> chip mac: AA:12:34:56:78:90'),'aa:12:34:56:78:90');
  for(const invalid of ['Unknown command','chip mac: 00:00:00:00:00:00','chip mac: FF:FF:FF:FF:FF:FF','chip mac: aa:12:34:56:78:90\nchip mac: aa:12:34:56:78:91']){
    assert.equal(mergedCompanionMac(invalid),null);
  }
  const a={type:0,subtype:0x10,size:4096},b={type:0,subtype:0x11,size:8192};
  assert.doesNotThrow(()=>requireExpandedCompanionSlots([a,b],4096));
  assert.throws(()=>requireExpandedCompanionSlots([a,b],4097),/two slots/);
  assert.throws(()=>requireExpandedCompanionSlots([b],4096),/two slots/);
});
test('the full Companion backup ZIP contains an unchanged flash image and separate settings JSON',()=>{
  const bytes=Uint8Array.of(0xe9,0xff,0x21,0x9c),settingsJson=JSON.stringify(sealBackup(payload()));
  const mac='aa:12:34:56:78:90',hardware='Heltec v4';
  const files=unzipSync(mergedCompanionBackupZip({bytes,mac,hardware,settingsJson}));
  assert.deepEqual(files['flash-offset-0x0.bin'],bytes);
  assert.equal(Buffer.from(files['meshcore-settings.json']).toString(),settingsJson);
  assert.deepEqual(JSON.parse(Buffer.from(files['manifest.json'])),{
    format:'meshfirmware-esp32-flash-backup/v1',mac,hardware,flashOffset:0,flashBytes:bytes.length,flashSha256:hash(bytes),
  });
});

function scopeReply(name,key,padding=0) {
  const row=new Uint8Array(48);row[0]=28;row.fill(padding,1,32);row.set(enc(name),1);row[1+enc(name).length]=0;row.set(Buffer.from(key,'hex'),32);return row;
}
function scopeRestoreWorkbench(scope,readback=scope) {
  const p=payload(),core=new MeshCore({}),commands=[];p.options.scope=hex(scope);
  core.self=async()=>Buffer.from(p.self,'hex');core.info=async()=>Buffer.from(p.info,'hex');core.contacts=async()=>[];
  core.cli=async command=>command==='get usb.logging'?'> usb.logging off':command==='get bluetooth'?'> bluetooth off':'Unknown command';
  core.request=async command=>{commands.push(command);if(command[0]===31)return Buffer.from(p.channels[0],'hex');if(command[0]===59)return Uint8Array.of(25,1);if(command[0]===43)return Uint8Array.from([23,...words(1,2)]);if(command[0]===64)return readback;return Uint8Array.of(0);};
  return {p,core,commands};
}
test('every optional binary record is prevalidated before any device access or write',async()=>{
  for(const [name,value] of [['autoadd','19000000'],['tuning','1700'],['scope','1c00'],['custom','15'+hex(enc('same:1,same:2'))]]) {
    const p=payload();p.options[name]=value;const core=new MeshCore({});let calls=0;core.self=async()=>{calls++;};
    await assert.rejects(()=>core.restore(sealBackup(p)),/Invalid|invalid/);assert.equal(calls,0);
  }
});

test('T096 1.18.0.1 backup preserves display scope names and independent keys',async()=>{
  for(const [name,key]of [['PNW',hash(enc('#PNW')).slice(0,32)],['#public','ab'.repeat(16)],['$private','42'.repeat(16)],['é'.repeat(15),'00'.repeat(16)]]){
    const p=payload(),scope=scopeReply(name,key,0xff),core=new MeshCore({});
    core.self=async()=>Buffer.from(p.self,'hex');core.info=async()=>Buffer.from(p.info,'hex');core.contacts=async()=>[];
    core.cli=async command=>command==='version'?'Companion v1.18.0.1 (protocol 14)':'Unknown command';
    core.request=async command=>{
      if(command[0]===23)return Buffer.from(p.privateKey,'hex');if(command[0]===31)return Buffer.from(p.channels[0],'hex');
      if(command[0]===59)return Uint8Array.of(25,1);if(command[0]===43)return Uint8Array.from([23,...words(1,2)]);
      if(command[0]===40)return Uint8Array.of(21);if(command[0]===64)return scope;if(command[0]===20)return Uint8Array.of(12,0xa0,0x0f);
      throw Error('Unexpected capture query');
    };
    const archive=await core.backup();assert.equal(verifyBackup(archive).options.scope,hex(scope));
    const restored=scopeRestoreWorkbench(scope,scopeReply(name,key));await restored.core.restore(archive);
    assert.deepEqual(restored.commands.find(command=>command[0]===63),[63,...scope.subarray(1)]);
  }
});

test('malformed scope records fail before device access even when the archive is resealed',async()=>{
  const unterminated=scopeReply('name','11'.repeat(16));unterminated.fill(0x61,1,32);
  const invalidUtf8=scopeReply('name','11'.repeat(16));invalidUtf8.set([0xc3,0x28,0],1);
  const wrongCode=scopeReply('name','11'.repeat(16));wrongCode[0]=29;
  for(const scope of [unterminated,invalidUtf8,wrongCode,scopeReply('','11'.repeat(16)),scopeReply('','00'.repeat(16),0xff)]){
    const p=payload(),core=new MeshCore({});p.options.scope=hex(scope);let accessed=false;
    core.self=async()=>{accessed=true;throw Error('Device access');};
    await assert.rejects(core.restore(sealBackup(p)),/scope|UTF-8/i);assert.equal(accessed,false);
  }
});

test('empty scope sentinel and zero fields both restore through the short clear command',async()=>{
  const sentinel=Uint8Array.of(28),empty=scopeReply('','00'.repeat(16));
  for(const [scope,readback]of [[sentinel,empty],[empty,sentinel]]){
    const {p,core,commands}=scopeRestoreWorkbench(scope,readback);await core.restore(sealBackup(p));
    assert.deepEqual(commands.find(command=>command[0]===63),[63]);
  }
});

test('scope restore still verifies the complete name and key',async()=>{
  const scope=scopeReply('PNW','42'.repeat(16));
  for(const readback of [scopeReply('other','42'.repeat(16)),scopeReply('PNW','43'.repeat(16)),Uint8Array.of(28)]){
    const {p,core}=scopeRestoreWorkbench(scope,readback);await assert.rejects(core.restore(sealBackup(p)),/Default scope readback failed/);
  }
});
test('all identity, RF, contact and inventory fields are verified even with a recomputed archive checksum',()=>{
  const p=payload();assert.equal(verifyBackup(sealBackup(p)).role,'companion');
  for(const mutate of [q=>q.privateKey='0e'+'00'.repeat(64),q=>q.channels=[],q=>{const b=Buffer.from(q.self,'hex');b[56]=0;q.self=b.toString('hex');},q=>q.contacts=['03'+'00'.repeat(147),'03'+'00'.repeat(147)]]) { const q=structuredClone(p);mutate(q);assert.throws(()=>verifyBackup(sealBackup(q))); }
});
test('the reconnect comparison uses read-only frames and ignores changing contact routing data',async()=>{
  const p=payload(),self=Buffer.from(p.self,'hex'),info=Buffer.from(p.info,'hex'),channel=Buffer.from(p.channels[0],'hex');
  channel.write('Community',2);
  channel[34]=7;
  const row=Buffer.alloc(148);
  row[0]=3;row[1]=5;row[35]=255;row.write('Test contact',100);
  p.channels[0]=hex(channel);p.contacts=[hex(row)];
  const proof=companionBackupProof(sealBackup(p)),commands=[],queue=[];
  let rows=[row];
  const core=new MeshCore({async writeFrame(command){
    commands.push(command[0]);
    if(command[0]===1)queue.push(self);
    else if(command[0]===22)queue.push(info);
    else if(command[0]===31)queue.push(channel);
    else if(command[0]===4)queue.push(Uint8Array.of(2,rows.length,0,0,0),...rows,Uint8Array.of(4,0,0,0,0));
    else assert.fail('Unexpected command during verification');
  },async readFrame(){return queue.shift()||null;}});
  row.writeUInt32LE(42,132);
  row[36]=7;
  assert.deepEqual(await core.verifySavedData(proof),{contacts:{matches:true,expected:1,found:1},channels:{matches:true,expected:1,found:1},settings:true});
  assert.deepEqual(commands,[1,22,4,31,1]);
  channel[34]=8;rows=[];self[2]++;
  assert.deepEqual(await core.verifySavedData(proof),{contacts:{matches:false,expected:1,found:0},channels:{matches:false,expected:1,found:1},settings:false});
  self[4]^=1;
  await assert.rejects(()=>core.verifySavedData(proof),/identity differs/);
});
test('selective Companion import compares privately and writes only chosen values over USB or Bluetooth',async()=>{
  for(const bluetooth of [false,true]){
    const p=payload(),core=new MeshCore(bluetooth?{writeFrame(){}}:{}),commands=[];
    const self=Buffer.from(p.self,'hex'),info=Buffer.from(p.info,'hex');
    self.set(enc('live'),58);self[2]=7;self.set([1,2,23,1],44);info[80]=1;
    self.writeUInt32LE(869000,48);info.writeUInt32LE(654321,4);
    core.self=async()=>Uint8Array.from(self);core.info=async()=>Uint8Array.from(info);
    core.cli=()=>assert.fail('Unselected logging and Bluetooth must stay untouched');
    core.request=async bytes=>{
      commands.push(bytes);
      if(bytes[0]===8)self.set(bytes.slice(1),58);
      if(bytes[0]===38)self.set(bytes.slice(1).reverse(),44);
      if(bytes[0]===11){self.set(bytes.slice(1,11),48);info[80]=bytes[11]||0;}
    };
    const archive=sealBackup(p),comparison=await core.compareRestore(archive);
    assert.deepEqual(commands,[]);
    assert.doesNotMatch(JSON.stringify(comparison.rows),/123456|654321|40e20100|f1fb0900/i);
    assert.equal(comparison.rows.find(row=>row.id==='name').detail,'live → test');
    assert.ok(comparison.rows.find(row=>row.id==='position').same);
    assert.equal(comparison.rows.find(row=>row.id==='pin').same,false);
    await core.restore(archive,{fields:['name','telemetry_mode_base'],expectedTargetPublicKey:comparison.targetKey});
    assert.deepEqual(commands.map(row=>row[0]),[8,38]);
    assert.deepEqual(commands[1],[38,1,20,2,1]);
    assert.equal(self[2],7);assert.equal(info.readUInt32LE(4),654321);
    commands.length=0;
    await core.restore(archive,{fields:['radio'],expectedTargetPublicKey:comparison.targetKey});
    assert.equal(commands.length,1);assert.equal(info[80],1);assert.equal(self.readUInt32LE(48),910525);
    commands.length=0;
    self.writeUInt32LE(869000,48);
    await core.restore(archive,{fields:['repeat'],expectedTargetPublicKey:comparison.targetKey});
    assert.equal(commands.length,1);assert.equal(commands[0][11],0);assert.equal(self.readUInt32LE(48),869000);
    commands.length=0;
    await assert.rejects(core.restore(archive,{fields:['name'],expectedTargetPublicKey:'11'.repeat(32)}),/identity changed/);
    assert.deepEqual(commands,[]);
  }
});

test('app restore distinguishes an omitted timestamp from an explicit zero',async()=>{
  const p=payload(),core=new MeshCore({}),contact={name:'Test',public_key:'42'.repeat(32),
    type:1,flags:0,latitude:'0',longitude:'0'};
  core.self=async()=>Buffer.from(p.self,'hex');core.info=async()=>Buffer.from(p.info,'hex');
  for(const extra of [{},{last_modified:0}]){
    const records=[];
    core.contacts=async()=>records;
    core.request=async command=>{
      assert.equal(command[0],9);
      assert.equal(command.length,extra.last_modified==null?144:148);
      const row=Buffer.alloc(148);
      row.writeUInt32LE(42,144);row.set(command);row[0]=3;
      records.push(row);
      return Uint8Array.of(0);
    };
    const archive=await parseBackup(JSON.stringify({contacts:[{...contact,...extra}]}));
    await core.restoreAppConfig(archive);
    assert.equal(records[0].readUInt32LE(144),extra.last_modified??42);
  }
});
test('native import detects a timestamp-only change and verifies it after writing',async()=>{
  const p=payload(),core=new MeshCore({}),live=Buffer.alloc(148);
  live.set([3,1]);live[33]=1;live.writeUInt32LE(42,144);
  const saved=Buffer.from(live);saved.writeUInt32LE(0,144);
  p.contacts=[hex(saved)];
  core.self=async()=>Buffer.from(p.self,'hex');core.info=async()=>Buffer.from(p.info,'hex');
  core.contacts=async()=>[live];core.channels=async()=>[Buffer.from(p.channels[0],'hex')];
  const archive=sealBackup(p),diff=await core.compareRestore(archive);
  assert.equal(diff.rows.find(row=>row.id==='contact-0').same,false);
  core.request=async command=>{
    assert.equal(command[0],9);
    assert.deepEqual(command.slice(1),[...saved.subarray(1)]);
    return Uint8Array.of(0);
  };
  await assert.rejects(core.restore(archive,{fields:['contact-0']}),/Contact readback failed/);
});
test('selective native import merges chosen channels and contacts and leaves the other slots alone',async()=>{
  const p=payload(),core=new MeshCore({}),info=Buffer.from(p.info,'hex'),calls=[];
  const channels=['Local',''].map((name,i)=>{
    const b=Buffer.alloc(50);b.set([18,i]);b.set(enc(name),2);if(name)b.fill(9,34);return b;
  });
  p.channels=['First','Second'].map((name,i)=>{
    const b=Buffer.alloc(50);b.set([18,i]);b.set(enc(name),2);b.fill(i+1,34);return hex(b);
  });
  p.contacts=['Alice','Bob'].map((name,i)=>{
    const b=Buffer.alloc(148);b.set([3,i+1]);b[33]=1;b.set(enc(name),100);b.writeUInt32LE(0xf1234567,144);return hex(b);
  });
  info[3]=2;p.info=hex(info);const archive=sealBackup(p),contacts=[];
  core.self=async()=>Buffer.from(p.self,'hex');core.info=async()=>info;
  core.channels=async()=>channels;core.contacts=async()=>contacts;
  core.request=async command=>{
    calls.push(command[0]);
    if(command[0]===32)channels[command[1]]=Buffer.from([18,...command.slice(1)]);
    if(command[0]===31)return channels[command[1]];
    if(command[0]===9)contacts.push(Buffer.from([3,...command.slice(1)]));
  };
  const diff=await core.compareRestore(archive);
  assert.deepEqual(calls,[]);
  assert.ok(diff.rows.some(row=>row.label.includes('Bob')&&!row.same));
  assert.doesNotMatch(JSON.stringify(diff.rows),/0202020202020202/);
  await core.restore(archive,{fields:['channel-1','contact-1'],expectedTargetPublicKey:diff.targetKey});
  assert.deepEqual(calls,[32,31,9]);
  assert.equal(channels[0][34],9);assert.equal(channels[1][34],2);
  assert.deepEqual(contacts.map(hex),[p.contacts[1]]);
});

test('Bluetooth restores only the chosen groups without cycling its own connection',async()=>{
  for(const sections of [['channels'],['contacts'],['settings'],['channels','contacts','settings']]){
    const p=payload(),core=new MeshCore({writeFrame(){}}),queries=[],existing=[],savedChannel=Buffer.from(p.channels[0],'hex');
    const contact=Buffer.alloc(148);contact[0]=3;contact[1]=5;p.contacts=[hex(contact)];
    core.self=async()=>Buffer.from(p.self,'hex');
    core.info=async()=>Buffer.from(p.info,'hex');
    core.contacts=async()=>existing;
    core.cli=async()=>assert.fail('The Bluetooth restore should not cycle Bluetooth or change USB logging.');
    core.request=async command=>{
      queries.push(command[0]);
      if(command[0]===9)existing.push(contact);
      if(command[0]===31)return savedChannel;
      return Uint8Array.of(0);
    };
    await core.restore(sealBackup(p),{sections});
    assert.deepEqual(queries,[
      ...(sections.includes('channels')?[32,31]:[]),
      ...(sections.includes('contacts')?[9]:[]),
      ...(sections.includes('settings')?[8,14,12,11,38]:[]),
    ]);
  }
});
test('Bluetooth identity-only restore rechecks the selected target before replacing its key',async()=>{
  const p=payload(),targetKey=publicFromPrivate(Uint8Array.from({length:64},(_,i)=>i+1));
  const live=Buffer.from(p.self,'hex'),commands=[],core=new MeshCore({writeFrame(){}});
  live.set(Buffer.from(targetKey,'hex'),4);
  core.self=async()=>live;
  core.info=async()=>Buffer.from(p.info,'hex');
  core.request=async command=>{
    commands.push(command[0]);
    assert.equal(command[0],24);
    live.set(Buffer.from(publicFromPrivate(Uint8Array.from(command.slice(1))),'hex'),4);
    return Uint8Array.of(0);
  };
  await assert.rejects(core.restore(sealBackup(p),{sections:[],replaceIdentity:true,expectedTargetPublicKey:'a'.repeat(64)}),/identity changed/);
  assert.deepEqual(commands,[]);
  await core.restore(sealBackup(p),{sections:[],replaceIdentity:true,expectedTargetPublicKey:targetKey});
  assert.deepEqual(commands,[24]);
});
test('Bluetooth names contain no command prompt or default metadata and reject command injection',()=>{
  assert.deepEqual(bluetoothName('> MeshCore-test (default from node name)'),{name:'MeshCore-test',default:true});
  assert.deepEqual(bluetoothName({name:'mcarper',default:false}),{name:'mcarper',default:false});
  assert.throws(()=>bluetoothName({name:'name\nreboot',default:false}),/Invalid/);
  assert.equal(loggingState('> usb.logging off'),'off');assert.equal(loggingState('unknown command'),null);
});
test('Bluetooth names containing firmware error words remain valid captured user data',async()=>{
  for(const [name,isDefault]of [['Unsupported',false],['Unknown command',false],['Not supported',true],['Error: unsupported',false]]){
    const p=payload(),core=new MeshCore({});core.self=async()=>Buffer.from(p.self,'hex');core.info=async()=>Buffer.from(p.info,'hex');core.contacts=async()=>[];
    core.cli=async command=>command==='get bluetooth.name'?`> ${name} (${isDefault?'default from node name':'custom'})`:'Unknown command';
    core.request=async command=>{
      if(command[0]===23)return Buffer.from(p.privateKey,'hex');if(command[0]===31)return Buffer.from(p.channels[0],'hex');
      if(command[0]===59)return Uint8Array.of(25,1);if(command[0]===43)return Uint8Array.from([23,...words(1,2)]);
      if(command[0]===40)return Uint8Array.of(21);if(command[0]===64)return Uint8Array.of(28);if(command[0]===20)return Uint8Array.of(12,0xa0,0x0f);
      throw Error('Unexpected capture query');
    };
    const archive=await core.backup();assert.deepEqual(verifyBackup(archive).cli['get bluetooth.name'],{name,default:isDefault});
  }
});
test('valid source and target Bluetooth names take precedence over unsupported-keyword classification',async()=>{
  for(const desired of ['Unsupported','Unknown command','Not supported','Error: unsupported']){
    const p=payload(),core=new MeshCore({}),commands=[];let name='Unknown command';p.cli['get bluetooth.name']=`> ${desired} (custom)`;
    core.self=async()=>Buffer.from(p.self,'hex');core.info=async()=>Buffer.from(p.info,'hex');core.contacts=async()=>[];
    core.request=async command=>command[0]===31?Buffer.from(p.channels[0],'hex'):Uint8Array.of(0);
    core.cli=async command=>{
      commands.push(command);if(command==='get usb.logging')return '> usb.logging off';if(command==='get bluetooth')return '> bluetooth off';
      if(command==='get bluetooth.name')return `> ${name} (custom)`;
      if(command.startsWith('set bluetooth.name ')){name=command.slice('set bluetooth.name '.length);return 'OK - Bluetooth name saved';}
      throw Error('Unexpected restore query');
    };
    const result=await core.restore(sealBackup(p));assert.equal(result.optional.bluetoothName.state,'restored');assert.equal(name,desired);assert.ok(commands.includes('set bluetooth.name '+desired));assert.equal(commands.filter(command=>command==='get bluetooth.name').length,2);
  }
});
test('explicit unsupported Bluetooth-name replies stay optional but malformed names stop before writes',async()=>{
  for(const raw of ['Unknown command','Error: unsupported','> Missing status metadata','> name\nreboot (custom)']){
    const p=payload(),core=new MeshCore({});p.cli['get bluetooth.name']=raw;let accessed=false;
    core.self=async()=>{accessed=true;throw Error('Device access');};
    if(raw==='Unknown command'||raw==='Error: unsupported'){assert.doesNotThrow(()=>verifyBackup(sealBackup(p)));}
    else {await assert.rejects(core.restore(sealBackup(p)),/Bluetooth-name status|Invalid Bluetooth name/);assert.equal(accessed,false);}
  }
});
test('text-to-binary handoff requires explicit acknowledgement when logging is on',async()=>{
  const sent=[],link={command:async c=>{sent.push(c);return c==='get usb.logging'?'> usb.logging on':'OK';}};
  await assert.rejects(()=>enterCompanionBinary(link),/permission/);assert.deepEqual(sent,['+++MESHCORE-TERM-START','get usb.logging']);
  sent.length=0;link.command=async c=>{sent.push(c);return c==='get usb.logging'?'> usb.logging on':c==='set usb.logging off'?'OK - USB logging off (saved)':'OK - Binary mode';};
  assert.deepEqual(await enterCompanionBinary(link,{allowLoggingChange:true}),{originalLogging:'on'});
  assert.deepEqual(sent,['+++MESHCORE-TERM-START','get usb.logging','set usb.logging off','+++MESHCORE-TERM-STOP']);
});
test('Python archive import never silently falls back to JavaScript numeric canonicalization',async()=>{
  const raw='{"schema":"org.meshfirmware.meshcore-backup/v1","payload":{"value":0.0}}';
  await assert.rejects(()=>parseBackup(raw),/exact/);
  let received;await assert.rejects(()=>parseBackup(raw,{validatePython:async args=>{received=args.text;throw new Error('Exact validator refused');}}),/Exact validator refused/);
  assert.equal(received,raw);
});
test('different model and over-capacity restore are refused before mutating commands',async()=>{
  const p=payload(),core=new MeshCore({});let writes=0;
  core.self=async()=>Buffer.from(p.self,'hex');core.info=async()=>{const b=Buffer.from(p.info,'hex');b.fill(0,20,60);b.set(enc('other'),20);return b;};core.request=async()=>{writes++;};
  await assert.rejects(()=>core.restore(sealBackup(p)),/Different hardware/);assert.equal(writes,0);
});
test('contact union capacity is checked before any identity/channel/settings writes',async()=>{
  const p=payload(),core=new MeshCore({});let writes=0;const existing=[];
  for(let i=0;i<4;i++){const row=new Uint8Array(148);row[0]=3;row[1]=i+1;existing.push(row);}
  const row=new Uint8Array(148);row[0]=3;row[1]=7;p.contacts=[hex(row)];
  core.self=async()=>Buffer.from(p.self,'hex');core.info=async()=>Buffer.from(p.info,'hex');core.contacts=async()=>existing;core.request=async()=>{writes++;};
  await assert.rejects(()=>core.restore(sealBackup(p)),/Existing plus restored/);assert.equal(writes,0);
});
test('restore reads back structured options, clears scope with the short command, and defaults logging off',async()=>{
  const p=payload();p.options={autoadd:'190103',tuning:'17'+hex(words(10,2000)),scope:'1c',custom:'15'+hex(enc('gps:1'))};p.cli['get bluetooth.name']={name:'mcarper',default:false};
  const core=new MeshCore({}),commands=[],cliCommands=[];let logging='on',name='mcarper';
  core.self=async()=>Buffer.from(p.self,'hex');core.info=async()=>Buffer.from(p.info,'hex');core.contacts=async()=>[];
  core.request=async command=>{commands.push(command);if(command[0]===31)return Buffer.from(p.channels[0],'hex');if(command[0]===59)return Buffer.from(p.options.autoadd,'hex');if(command[0]===43)return Buffer.from(p.options.tuning,'hex');if(command[0]===40)return Buffer.from(p.options.custom,'hex');if(command[0]===64)return Uint8Array.of(28);return Uint8Array.of(0);};
  core.cli=async command=>{cliCommands.push(command);if(command==='get usb.logging')return `> usb.logging ${logging}`;if(command.startsWith('set usb.logging ')){logging=command.split(' ').at(-1);return `OK - USB logging ${logging} (saved)`;}if(command.startsWith('set bluetooth.name ')){name=command.slice(19);return 'OK - Bluetooth name saved';}if(command==='get bluetooth.name')return `> ${name} (custom)`;if(command==='get bluetooth')return '> bluetooth off';throw new Error('Unexpected command');};
  await core.restore(sealBackup(p));assert.equal(logging,'off');assert.deepEqual(commands.find(c=>c[0]===63),[63]);assert(commands.some(c=>c[0]===41));assert(!cliCommands.includes('set bluetooth on'));assert(!commands.some(c=>c[0]===10));
});
test('CommonCLI backup uses repeater verbs and proves identity stability without settings writes',async()=>{
  const p=payload(),commands=[],link={async command(command){commands.push(command);if(command==='get public.key')return `> ${p.publicKey}`;if(command==='get prv.key')return `> ${p.privateKey.slice(2)}`;return '> value';}};
  const archive=await backupCommonCli(link);assert.equal(verifyBackup(archive).publicKey,p.publicKey);assert(commands.includes('ver'));assert(commands.includes('region'));assert(!commands.includes('version'));assert.equal(commands.filter(c=>c==='get public.key').length,2);assert(!commands.some(c=>c.startsWith('set ')||c==='reboot'));assert.equal(archive.payload.safeForWipe,false);
  link.command=async command=>command==='get public.key'?'> '+'11'.repeat(32):command==='get prv.key'?'> '+p.privateKey.slice(2):'> value';await assert.rejects(()=>backupCommonCli(link),/identity mismatch/);
});

test('unreadable logging state fails before any restore mutation',async()=>{
  for(const mode of ['throw','unknown']) { const p=payload(),core=new MeshCore({});let writes=0;core.self=async()=>Buffer.from(p.self,'hex');core.info=async()=>Buffer.from(p.info,'hex');core.contacts=async()=>[];core.request=async()=>{writes++;};core.cli=async()=>{if(mode==='throw')throw new Error('logging timeout');return 'usb.logging status unavailable';};await assert.rejects(()=>core.restore(sealBackup(p)),/logging|USB logging/i);assert.equal(writes,0); }
});
test('identity replacement authorization is checked before even changing USB logging',async()=>{
  const p=payload(),core=new MeshCore({});let writes=0,cliWrites=0;const live=Buffer.from(p.self,'hex');live[4]^=1;
  core.self=async()=>live;core.info=async()=>Buffer.from(p.info,'hex');core.contacts=async()=>[];core.request=async()=>{writes++;};core.cli=async c=>{if(c.startsWith('set '))cliWrites++;return '> usb.logging on';};
  await assert.rejects(()=>core.restore(sealBackup(p)),/Explicit replacement/);assert.equal(writes,0);assert.equal(cliWrites,0);
});

test('restore refuses success when TX acknowledgement did not change actual readback',async()=>{
  const p=payload(),core=new MeshCore({}),actual=Buffer.from(p.self,'hex');actual[2]=5;let requested;
  core.self=async()=>actual;core.info=async()=>Buffer.from(p.info,'hex');core.contacts=async()=>[];
  core.cli=async c=>c==='get usb.logging'?'> usb.logging off':'> bluetooth off';
  core.request=async c=>{if(c[0]===12)requested=c[1];return c[0]===31?Buffer.from(p.channels[0],'hex'):Uint8Array.of(0);};
  await assert.rejects(()=>core.restore(sealBackup(p)),/TX power readback/);assert.equal(requested,20);assert.equal(actual[2],5);
});
test('logging must remain readable at final restore verification',async()=>{
  const p=payload(),core=new MeshCore({});let loggingReads=0;
  core.self=async()=>Buffer.from(p.self,'hex');core.info=async()=>Buffer.from(p.info,'hex');core.contacts=async()=>[];core.request=async c=>c[0]===31?Buffer.from(p.channels[0],'hex'):Uint8Array.of(0);
  core.cli=async c=>c==='get usb.logging'?(++loggingReads>=3?'unknown command':'> usb.logging off'):'> bluetooth off';
  await assert.rejects(()=>core.restore(sealBackup(p)),/USB logging status could not be verified after restore/);assert.equal(loggingReads,3);
});

test('backup captures battery/storage and RX power-save configuration and reports missing identity clearly',async()=>{
  const p=payload(),core=new MeshCore({}),commands=[];core.self=async()=>Buffer.from(p.self,'hex');core.info=async()=>Buffer.from(p.info,'hex');core.contacts=async()=>[];
  core.cli=async c=>{commands.push(c);return c==='get bluetooth.name'?'> MeshCore-test (default from node name)':'unsupported';};
  core.request=async c=>{if(c[0]===23)throw new Error('Identity export disabled');if(c[0]===31)return Buffer.from(p.channels[0],'hex');if(c[0]===59)return Uint8Array.of(25,1);if(c[0]===43)return Uint8Array.from([23,...words(1,2)]);if(c[0]===40)return Uint8Array.of(21);if(c[0]===64)return Uint8Array.of(28);if(c[0]===20)return Uint8Array.from([12,0xa0,0x0f,...words(3,256)]);throw new Error('unexpected');};
  const archive=await core.backup(),summary=backupSummary(archive);assert.deepEqual(archive.payload.batteryAndStorage,{level:4000,used_kb:3,total_kb:256});assert(commands.includes('get radio.rxps.config'));assert.equal(summary.privateIdentity,false);assert.equal(summary.complete,false);assert(summary.reasons.some(r=>/Private identity/.test(r)));
});

test('read-only automatic role detection recognizes CommonCLI and framed companion without resets/settings',async()=>{
  const p=payload(),commands=[],common={command:async c=>{commands.push(c);return c==='get public.key'?`> ${p.publicKey}`:c==='get name'?'> Test repeater':'MeshCore Repeater test';}};
  assert.equal((await detectMeshCore(common)).role,'common-cli');assert(!commands.some(c=>c.startsWith('set ')||c==='reboot'));
  const queue=[],binary={buffer:[],command:async()=>'',write:async bytes=>{const response=Buffer.from(bytes[3]===1?p.self:p.info,'hex');queue.push(Uint8Array.from([0x3e,response.length,0,...response]));},read:async()=>queue.shift()||new Uint8Array()};
  const detected=await detectMeshCore(binary);assert.equal(detected.role,'companion');assert.equal(detected.publicKey,p.publicKey);assert.equal(detected.model,'test-model');
});

test('native format conversion records honest browser evidence, structured data and completeness',async()=>{
  const p=payload(),info=Buffer.from(p.info,'hex');info.set(enc('test-build'),8);info.set(enc('v1.0'),60);p.info=hex(info);p.options={autoadd:'190103',tuning:'17'+hex(words(2,3000)),scope:'1c',custom:'15'+hex(enc('gps:1'))};p.batteryAndStorage={level:4000,used_kb:3,total_kb:256};
  const input=sealBackup(p),result=nativePayloadFromWeb(input,{usbIdentity:{usbVendorId:0x2886,usbProductId:0x8044},deviceHint:'XIAO'});
  assert.equal(result.source.physical_usb_identity.attestation,'browser-port-permission');assert.equal(result.source.physical_usb_identity.serial,null);assert.equal(result.source.physical_usb_identity.location,null);assert.equal(result.source.physical_usb_identity.vendor_id,0x2886);
  assert.equal(result.sections.self_info.data.tx_power,20);assert.equal(result.sections.identity_private_key.data.private_key,p.privateKey.slice(2));assert.equal(result.sections.autoadd.data.max_hops,3);assert.equal(result.sections.device_info.data.ver,'v1.0');assert.equal(result.completeness.safe_for_wipe,false);assert.equal(result.completeness.status,'api-snapshot-complete');
  await assert.rejects(()=>exportNativeBackup(input,{usbIdentity:{usbVendorId:0x2886,usbProductId:0x8044}}),/exact Python serializer/);assert.throws(()=>nativePayloadFromWeb(input,{usbIdentity:{}}),/VID\/PID/);
  let args;await exportNativeBackup(input,{usbIdentity:{usbVendorId:0x2886,usbProductId:0x8044},sealNative:async a=>{args=a;return {archive:{schema:'org.meshfirmware.meshcore-backup/v1'},summary:{public_key:p.publicKey}};}});assert.equal(args.privateHex,p.privateKey.slice(2));
});
