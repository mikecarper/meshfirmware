import test from 'node:test';
import assert from 'node:assert/strict';
import {ed25519} from '@noble/curves/ed25519';
import {bytesToHex} from '@noble/hashes/utils.js';
import {COMMON_CLI_COMMANDS,COMMON_CLI_OPTIONAL_COMMANDS,commonCliReplyState,commonCliRestorePreview,restoreCommonCli} from '../src/common-cli.js';
import {CAPABILITY_KEYS,parseSettingCapabilities} from '../src/setting-capabilities.js';

const publicKey=bytesToHex(ed25519.ExtendedPoint.BASE.toRawBytes()),otherKey='22'.repeat(32),privateKey='01'+'00'.repeat(63);
const reply=(command,value)=>`${command}\r\n  -> > ${value}\r\n`;
const snapshot=(replies={},extra={})=>({role:'common-cli',publicKey,replies:{'get role':reply('get role','repeater'),board:'board\nHeltec V4.2 none detected',...replies},...extra});
function mockLink(values={},hook=null){
  const state={'get public.key':publicKey,'get role':'repeater',board:'Heltec V4.2 none detected',...values},calls=[];
  const api={calls,state,async command(command){calls.push(command);const overridden=hook?.(command,api);if(overridden!==undefined)return overridden;
    if(command.startsWith('get ')||command==='board')return reply(command,Object.hasOwn(state,command)?state[command]:'Error: unsupported');
    if(command.startsWith('set prv.key '))return `${command}\n  -> OK, reboot to apply! New pubkey: ${publicKey}`;
    if(command.startsWith('password ')){state['get password']=command.slice(9);return `${command}\n  -> password now: ${state['get password']}`;}
    if(command.startsWith('powersaving ')){state['get powersaving']=command.slice(12);return `${command}\n  -> OK - powersaving ${state['get powersaving']}`;}
    if(command.startsWith('setperm ')){const [,key,permissions]=command.split(' '),row=`${Number(permissions).toString(16).padStart(2,'0')} ${key}`;state['get acl']=(state['get acl']||'ACL:')+'\n'+row;return command+'\n -> OK';}
    const match=/^set ([^ ]+) (.*)$/.exec(command);assert.ok(match,'Only reviewed setters may execute');state['get '+match[1]]=match[2];if(match[1]==='radio'&&match[2].split(',').length===5){const fields=match[2].split(',');state['get radio']=fields.slice(0,4).join(',');state['get radio.preamble']=fields[4];}
    return command+'\n -> '+(match[1].startsWith('wifi.')?'OK - WiFi setting saved; reboot to apply':'OK');
  }};return api;
}
const writes=link=>link.calls.filter(command=>!command.startsWith('get ')&&command!=='board');

test('capture inventory includes expanded exposed settings but never destructive or consuming commands',()=>{
  assert.equal(new Set(COMMON_CLI_COMMANDS).size,COMMON_CLI_COMMANDS.length);
  for(const command of ['get radio2','get radio2.cross','board','get radio.rxgain','get radio.cad','get usb.logging','get radio.rxps.config','get password','get guest.password','get wifi.pwd'])assert.ok(COMMON_CLI_COMMANDS.includes(command),command);
  assert.ok(COMMON_CLI_OPTIONAL_COMMANDS.includes('get system.watchdog'));assert.ok(!COMMON_CLI_COMMANDS.includes('get public.key'));
  assert.ok(COMMON_CLI_COMMANDS.every(command=>command.startsWith('get ')||['board','ver','region'].includes(command)));
  assert.ok(!COMMON_CLI_COMMANDS.some(command=>/message|reboot|erase|reset|set |prv\.key /.test(command)));
});

test('reply classification removes exact legacy echoes and prompts without treating errors as complete',()=>{
  assert.deepEqual(commonCliReplyState(reply('get name','Radio'),'get name'),{state:'complete',text:'Radio'});
  for(const raw of ['get system.watchdog\n -> Error: unsupported on this platform','unknown config','Unknown command: get radio.rxgain','Error: unknown setting: usb.logging','Error, unknown command'])assert.equal(commonCliReplyState(raw,'get system.watchdog').state,'unsupported');
  for(const raw of ['get name\n -> Error: query failed','','\0bad','x'.repeat(8193)])assert.equal(commonCliReplyState(raw,'get name').state,'error');
  assert.equal(commonCliReplyState('\x1b[32m> off\x1b[0m','get usb.logging').text,'off');
  assert.equal(commonCliReplyState('get wifi.pwd\n -> > \n','get wifi.pwd').state,'complete');
  assert.equal(commonCliReplyState('get guest.password\n -> > \n','get guest.password').text,'');
  assert.equal(commonCliReplyState('get name\n -> > \n','get name').state,'error');
});

test('preview creates only reviewed inverse commands and reports unsupported and manual snapshots',()=>{
  const plan=commonCliRestorePreview(snapshot({'get name':reply('get name','Restored radio'),'get lat':'> 47.6','get radio':'> 911.3,500,8,7','get system.watchdog':'> Error: unsupported','get acl':'ACL:','region':'region tree','reboot':'erase'}));
  assert.deepEqual(plan.operations.map(row=>row.id),['name','lat','radio']);assert.deepEqual(plan.operations[0].commands,['set name Restored radio']);assert.deepEqual(plan.operations[2].commands,['set radio 911.3,500,8,7']);
  assert.ok(plan.warnings.some(message=>/automatic preamble/.test(message)));assert.ok(plan.skipped.some(row=>row.label==='Regions'));assert.ok(plan.skipped.some(row=>row.id==='reboot'));assert.ok(!plan.operations.some(row=>/erase|reboot/.test(row.commands.join(' '))));
});

test('malicious known values and malformed numbers fail before opening USB',()=>{
  for(const [command,value] of [['get name','safe\nreboot'],['get name','bad\tname'],['get lat','999'],['get radio','911,125,10,5;erase'],['get radio2.cross','on\nset name hacked'],['get tx','1e8'],['get display.rotation','45']])assert.throws(()=>commonCliRestorePreview(snapshot({[command]:reply(command,value)})),/invalid|nothing was restored/i,command);
  assert.throws(()=>commonCliRestorePreview(snapshot({'get prv.key':'> '+'00'.repeat(64)})),/private identity/i);
  assert.throws(()=>commonCliRestorePreview(snapshot({'get prv.key':'> '+privateKey},{publicKey:otherKey})),/private identity/i);
});

test('expanded structured values use exact reviewed setter syntax without metadata suffixes',()=>{
  const plan=commonCliRestorePreview(snapshot({'get radio2':'> 911.300,500.000,8,7,rxtx,32 (auto); WARN preamble recommendation','get radio2.cross':'> auto','get radio.rxps.config':'> on,level=4,preamble=32,rx=8192,sleep=1000','get radio.cad':'radio.cad on, scan=auto(12) ms, retry=50 ms, max=500 ms, busy=3','get display.rotation':'display.rotation default','get flood.channel.data':'> on h>3','get bluetooth.name':'> MeshCore radio (default from node name)'}));
  assert.deepEqual(plan.operations.find(row=>row.id==='radio2').commands,['set radio2 911.3,500,8,7,rxtx,auto']);
  assert.deepEqual(plan.operations.find(row=>row.id==='radio.rxps.config').commands,['set radio.rxps level 4 preamble 32']);
  assert.deepEqual(plan.operations.find(row=>row.id==='radio.cad').commands,['set radio.cad timings auto 50 500','set radio.cad on']);
  assert.deepEqual(plan.operations.find(row=>row.id==='display.rotation').commands,['set display.rotation 0']);
  assert.deepEqual(plan.operations.find(row=>row.id==='flood.channel.data').commands,['set flood.channel.data.hops 3','set flood.channel.data on']);
  assert.deepEqual(plan.operations.find(row=>row.id==='bluetooth.name').commands,['set bluetooth.name default']);
});

test('automatic-owned radio2 and masked or whitespace-ambiguous credentials remain manual',()=>{
  for(const value of ['off (automatic allowed)','911,125,10,5,rx,32; auto-owned'])assert.ok(commonCliRestorePreview(snapshot({'get radio2':'> '+value})).skipped.some(row=>row.id==='radio2'));
  for(const [command,value] of [['get wifi.ssid','(not configured)'],['get wifi.pwd','******** (local connection only)'],['get password',' secret ']]){
    const plan=commonCliRestorePreview(snapshot({[command]:reply(command,value)}));assert.equal(plan.operations.length,0);assert.ok(plan.skipped.length);
  }
});

test('moving hardware preserves board-specific settings while retaining transferable name and radio tuple',()=>{
  const p=snapshot({'get name':'> Name','get tx':'> 22','get radio.rxgain':'> on','get display.rotation':'display.rotation 90','get powersaving':'> on','get radio':'> 911.3,125,10,5'}),plan=commonCliRestorePreview(p,{newHardware:true});
  assert.deepEqual(plan.operations.map(row=>row.id),['name','radio']);for(const id of ['tx','radio.rxgain','display.rotation','powersaving'])assert.ok(plan.skipped.some(row=>row.id===id&&/Hardware-specific/.test(row.reason)));
});

test('restore probes every target setting before any setter and verifies each readback',async()=>{
  const link=mockLink({'get name':'Before','get lat':'0','get repeat':'off'}),p=snapshot({'get repeat':'> on','get lat':'> 47.6','get name':'> After'}),result=await restoreCommonCli(link,p);
  assert.deepEqual(writes(link),['set name After','set lat 47.6','set repeat on']);const first=link.calls.indexOf('set name After');for(const get of ['get repeat','get lat','get name'])assert.ok(link.calls.indexOf(get)<first);
  assert.deepEqual(result.restored.map(row=>row.id),['name','lat','repeat']);assert.equal(result.identityPendingReboot,false);assert.equal(link.state['get public.key'],publicKey);
});

test('float conversions accept only the printed readback while bandwidth, SF, coding rate and mode still match exactly',async()=>{
  const nearZero=mockLink({'get lat':'0','get lon':'0'});
  await restoreCommonCli(nearZero,snapshot({'get lat':'> 0.0000005','get lon':'> -0.0000002'}));
  assert.deepEqual(writes(nearZero),['set lat 0.0000005','set lon -0.0000002']);
  const p=snapshot({'get radio':'> 910.525,62.5,7,5','get radio2':'> 911.15,250,7,5,rx,16','get af':'> 1.1'});
  const actual={'get radio':'910.5250244,62.5,7,5','get radio2':'911.1500244,250,7,5,rx,16','get af':'1.1'};
  const ok=mockLink(actual);await restoreCommonCli(ok,p);assert.deepEqual(writes(ok),[]);
  for(const wrong of ['910.5250244,125,7,5','910.5250244,62.5,8,5','910.5250244,62.5,7,6','910.524,62.5,7,5']){
    const link=mockLink({...actual,'get radio':wrong},command=>command.startsWith('set radio ')?'OK':undefined);
    const result=await restoreCommonCli(link,p);
    assert.equal(result.failed[0].label,'Primary radio');assert.match(result.failed[0].reason,/did not match/);
  }
  const wrongMode=mockLink({...actual,'get radio2':'911.1500244,250,7,5,rxtx,16'},command=>command.startsWith('set radio2 ')?'OK':undefined);
  const result=await restoreCommonCli(wrongMode,p);
  assert.equal(result.failed[0].label,'Secondary radio');assert.match(result.failed[0].reason,/did not match/);
});

test('unchanged values are verified without writes and unsupported targets are explicit skips',async()=>{
  const link=mockLink({'get name':'Same'}),result=await restoreCommonCli(link,snapshot({'get name':'> Same','get radio.rxgain':'> on'}));assert.deepEqual(writes(link),[]);assert.equal(result.restored[0].unchanged,true);assert.ok(result.skipped.some(row=>row.id==='radio.rxgain'));
  const noSupport=mockLink(),none=await restoreCommonCli(noSupport,snapshot({'get name':'> Name'}));assert.equal(none.restored.length,0);assert.ok(none.warnings.some(message=>/No target settings were changed/.test(message)));assert.deepEqual(writes(noSupport),[]);
});

test('target automatic secondary radio ownership is kept without blocking unrelated supported settings',async()=>{
  const link=mockLink({'get name':'Old','get radio2':'off (automatic allowed)'}),result=await restoreCommonCli(link,snapshot({'get name':'> New','get radio2':'> off'}));
  assert.deepEqual(writes(link),['set name New']);assert.ok(result.skipped.some(row=>row.id==='radio2'&&/automatic/.test(row.reason)));assert.equal(link.state['get radio2'],'off (automatic allowed)');
});

test('identity and role gates reject companion, wrong role, absent identity, or unauthorized replacement before mutation',async()=>{
  for(const [state,error] of [[{'get role':'companionFull'},/CommonCLI role/],[{'get role':'sensor'},/roles differ/],[{'get public.key':'not a key'},/CommonCLI application/],[{'get public.key':otherKey},/replacement approval/]]){
    const link=mockLink({'get name':'Old',...state});await assert.rejects(restoreCommonCli(link,snapshot({'get name':'> New'})),error);assert.deepEqual(writes(link),[]);
  }
  const link=mockLink({'get public.key':otherKey});await assert.rejects(restoreCommonCli(link,snapshot({'get name':'> New'}),{replaceIdentity:true}),/private key is unavailable/);assert.deepEqual(writes(link),[]);
});

test('captured board mismatch needs explicit hardware migration; catalog hints are not physical board proof',async()=>{
  const source=snapshot({'get name':'> New'}),link=mockLink({board:'RAK4631','get name':'Old'});await assert.rejects(restoreCommonCli(link,source),/Moving to different hardware/);assert.deepEqual(writes(link),[]);
  const result=await restoreCommonCli(link,source,{newHardware:true});assert.equal(result.restored[0].id,'name');
  const hinted=snapshot({'get name':'> New'},{nativeSource:{deviceHint:'Heltec v4'}});delete hinted.replies.board;const advisory=mockLink({'get name':'Old'});assert.ok((await restoreCommonCli(advisory,hinted)).warnings.some(message=>/board identity could not be compared/.test(message)));
});

test('private identity is staged last with explicit replacement and exact echoed ACK, never rebooted',async()=>{
  const source=snapshot({'get name':'> New','get prv.key':'> '+privateKey}),link=mockLink({'get public.key':otherKey,'get name':'Old'}),result=await restoreCommonCli(link,source,{replaceIdentity:true});
  assert.deepEqual(writes(link),['set name New','set prv.key '+privateKey]);assert.equal(result.identityPendingReboot,true);assert.equal(result.restartRequired,true);assert.equal(link.state['get public.key'],otherKey);assert.ok(result.warnings.some(message=>/not active or startup-verified/.test(message)));assert.ok(!link.calls.includes('reboot'));
});

test('identity save confirmation mismatch exposes no private key and never reboots',async()=>{
  const link=mockLink({'get public.key':otherKey},command=>command.startsWith('set prv.key ')?command+'\n -> OK, reboot to apply! New pubkey: '+otherKey:undefined);
  await assert.rejects(restoreCommonCli(link,snapshot({'get prv.key':'> '+privateKey}),{replaceIdentity:true}),error=>/not confirmed/.test(error.message)&&!error.message.includes(privateKey));assert.ok(!link.calls.includes('reboot'));
});

test('credential setters use correct console verbs; saved Wi-Fi changes are not claimed active',async()=>{
  const source=snapshot({'get password':reply('get password','secret123'),'get guest.password':reply('get guest.password',''),'get wifi.ssid':reply('get wifi.ssid','Network name'),'get wifi.pwd':reply('get wifi.pwd','wifi secret')}),link=mockLink({'get password':'old','get guest.password':'old','get wifi.ssid':'old','get wifi.pwd':'old'}),result=await restoreCommonCli(link,source);
  assert.deepEqual(writes(link),['password secret123','set guest.password ','set wifi.ssid Network name','set wifi.pwd wifi secret']);assert.equal(result.restartRequired,true);assert.ok(result.warnings.some(message=>/later manual reboot/.test(message)));assert.ok(!link.calls.includes('reboot'));
});

test('ACL restore merges only full-key permission rows without deleting existing entries',async()=>{
  const source=snapshot({'get acl':`ACL:\n03 ${otherKey}`}),link=mockLink({'get acl':`ACL:\n01 ${'33'.repeat(32)}`}),result=await restoreCommonCli(link,source);
  assert.deepEqual(writes(link),[`setperm ${otherKey} 3`]);assert.equal(result.restored[0].id,'acl');assert.ok(link.state['get acl'].includes('33'.repeat(32)));assert.ok(result.warnings.some(message=>/merged/.test(message)));
  for(const raw of [`ACL 1/2\n03 ${otherKey}`,`ACL:\n03 ${otherKey.slice(0,20)}`,`ACL:\n00 ${otherKey}`])assert.ok(!commonCliRestorePreview(snapshot({'get acl':raw})).operations.length);
});

test('archive insertion order cannot enable logging before core or ACL restoration',()=>{
  const plan=commonCliRestorePreview(snapshot({'get usb.logging':'> on','get acl':`ACL:\n01 ${otherKey}`,'get name':'> Name'}));assert.deepEqual(plan.operations.map(row=>row.id),['name','acl','usb.logging']);
});

test('read-only CommonCLI comparison and selective write protect secrets, target identity and omitted settings',async()=>{
  const source=snapshot({'get name':'> New','get lat':'> 47.6','get password':'> secretNew','get repeat':'> on'});
  const link=mockLink({'get name':'Old','get lat':'47.6','get password':'secretOld','get repeat':'off'});
  const diff=await restoreCommonCli(link,source,{compareOnly:true});
  assert.deepEqual(writes(link),[]);
  assert.equal(diff.rows.find(r=>r.id==='name').detail,'Old → New');
  assert.equal(diff.rows.find(r=>r.id==='lat').same,true);
  assert.doesNotMatch(JSON.stringify(diff),/secretOld|secretNew/);
  for(const fields of [[],['unknown']])await assert.rejects(restoreCommonCli(link,source,{fields}),/Choose settings/);
  await assert.rejects(restoreCommonCli(link,source,{fields:['repeat'],expectedTargetPublicKey:otherKey}),/radio changed/);
  const result=await restoreCommonCli(link,source,{fields:['repeat'],expectedTargetPublicKey:diff.targetKey});
  assert.deepEqual(writes(link),['set repeat on']);
  assert.deepEqual(result.restored.map(r=>r.id),['repeat']);
});

test('failed checks, rejected writes and readback mismatches are isolated without retry',async()=>{
  const source=snapshot({'get name':'> New','get lat':'> 47.6'});
  const unreadable=mockLink({'get name':'Old','get lat':'Error: query failed'});
  const result=await restoreCommonCli(unreadable,source);
  assert.deepEqual(result.failed.map(row=>row.id),['lat']);
  assert.match(result.failed[0].reason,/Initial check failed/);
  assert.deepEqual(writes(unreadable),['set name New']);
  for(const [answer,expected] of [['Error: rejected',/rejected/],['OK',/did not match/],['',/No usable serial reply/]]){
    const link=mockLink({'get name':'Old','get lat':'0'},command=>command.startsWith('set name ')?command+'\n -> '+answer:undefined);
    const result=await restoreCommonCli(link,source);
    assert.deepEqual(result.failed.map(row=>row.id),['name']);
    assert.match(result.failed[0].reason,expected);
    assert.deepEqual(result.restored.map(row=>row.id),['lat']);
    assert.deepEqual(writes(link),['set name New','set lat 47.6']);
  }
});

test('failures keep values private, skip dependent writes and allow unrelated settings',async()=>{
  const source=snapshot({'get wifi.ssid':'> PrivateSSID','get wifi.pwd':'> SecretPassword','get radio2':'> 911.15,250,7,5,rx,16','get radio2.cross':'> on','get usb.logging':'> off'});
  const link=mockLink({'get wifi.ssid':'Old','get wifi.pwd':'Old','get radio2':'off','get radio2.cross':'off','get usb.logging':'on'},
    command=>/^set (wifi.ssid|radio2) /.test(command)?command+'\n -> Error: rejected '+command:undefined);
  const messages=[],result=await restoreCommonCli(link,source,{},(_,message)=>messages.push(message));
  assert.deepEqual(result.failed.map(row=>row.id),['radio2','wifi.ssid']);
  assert.deepEqual(result.skipped.map(row=>row.id),['radio2.cross','wifi.pwd']);
  assert.deepEqual(result.restored.map(row=>row.id),['usb.logging']);
  assert.ok(!writes(link).some(command=>/^set (wifi.pwd|radio2.cross) /.test(command)));
  assert.doesNotMatch(JSON.stringify({messages,result}),/PrivateSSID|SecretPassword|911\.15/);
});

test('explicit retry re-saves an unconfirmed in-memory change without repeating other settings or identity',async()=>{
  const source=snapshot({'get prv.key':'> '+privateKey,'get name':'> New','get repeat':'> on'});
  let attempts=0;
  const link=mockLink({'get public.key':otherKey,'get name':'Old','get repeat':'off'},(command,link)=>{
    if(command==='set name New'&&++attempts<3){
      link.state['get name']='New';
      return 'Error: save unconfirmed; changes may be active; reboot may differ';
    }
  });
  let result=await restoreCommonCli(link,source,{replaceIdentity:true});
  assert.equal(result.identityPendingReboot,true);
  assert.deepEqual(writes(link),['set name New','set repeat on','set prv.key '+privateKey]);
  for(const remaining of [1,0]){
    link.calls.length=0;
    const previous=result;
    result=await restoreCommonCli(link,source,{replaceIdentity:true,retryOf:previous});
    assert.deepEqual(writes(link),['set name New']);
    assert.equal(result.failed.length,remaining);
    assert.equal(result.identityPendingReboot,true);
    assert.equal(result.restored.filter(row=>row.id==='repeat').length,1);
    await assert.rejects(restoreCommonCli(link,source,{replaceIdentity:true,retryOf:previous}),/Retry requires/);
  }
  assert.ok(result.restored.some(row=>row.id==='name'));
});

test('retry refuses another backup, changed restore options, a different target, or a fabricated result',async()=>{
  const source=snapshot({'get name':'> New','get prv.key':'> '+privateKey});
  const link=mockLink({'get public.key':otherKey,'get name':'Old'},command=>command==='set name New'?'Error: rejected':undefined);
  const retryOf=await restoreCommonCli(link,source,{replaceIdentity:true});
  link.calls.length=0;
  await assert.rejects(restoreCommonCli(link,source,{retryOf,replaceIdentity:true,newHardware:true}),/Retry requires/);
  await assert.rejects(restoreCommonCli(link,structuredClone(source),{retryOf,replaceIdentity:true}),/Retry requires/);
  await assert.rejects(restoreCommonCli(link,source,{retryOf:structuredClone(retryOf),replaceIdentity:true}),/Retry requires/);
  assert.deepEqual(link.calls,[]);
  link.state['get public.key']='33'.repeat(32);
  await assert.rejects(restoreCommonCli(link,source,{retryOf,replaceIdentity:true}),/radio changed/);
  assert.deepEqual(writes(link),[]);
});

test('retrying a Wi-Fi password cannot apply it to a different network',async()=>{
  const source=snapshot({'get wifi.ssid':'> Original','get wifi.pwd':'> NewSecret'});
  const link=mockLink({'get wifi.ssid':'Original','get wifi.pwd':'OldSecret'},command=>command==='set wifi.pwd NewSecret'?'Error: rejected':undefined);
  const retryOf=await restoreCommonCli(link,source);
  link.calls.length=0;link.state['get wifi.ssid']='Different';
  const result=await restoreCommonCli(link,source,{retryOf});
  assert.match(result.failed[0].reason,/Wi-Fi SSID has changed/);
  assert.deepEqual(writes(link),[]);
});

test('target identity changes still stop subsequent writes',async()=>{
  const source=snapshot({'get name':'> New','get lat':'> 47.6'});
  const switched=mockLink({'get name':'Old','get lat':'0'},(command,link)=>{if(command==='set name New')link.state['get public.key']=otherKey;});await assert.rejects(restoreCommonCli(switched,source),/Target identity changed/);assert.deepEqual(writes(switched),['set name New']);
});

test('context guard runs on both sides of every request and stale selections cannot write',async()=>{
  let current=true,checks=0;const link=mockLink({'get name':'Old'},()=>{current=false;});await assert.rejects(restoreCommonCli(link,snapshot({'get name':'> New'}),{assertCurrent:()=>{checks++;if(!current)throw Error('Selection changed');}}),/Selection changed/);assert.equal(checks,2);assert.equal(link.calls.length,1);assert.deepEqual(writes(link),[]);
});

test('transport failures and rejected secret setters never expose archived secrets in errors',async()=>{
  const secret='private-words',source=snapshot({'get password':reply('get password',secret)}),link=mockLink({'get password':'old'},command=>{if(command.startsWith('password '))throw Error(command+' denied');});
  await assert.rejects(restoreCommonCli(link,source),error=>!error.message.includes(secret)&&/Serial request failed/.test(error.message));
});

test('diagnostics-only archives cannot claim a supported-settings restore',async()=>{
  const link=mockLink();await assert.rejects(restoreCommonCli(link,snapshot({ver:'v1.18.0','region':'Regions:'})),/no supported settings/);assert.deepEqual(link.calls,[]);
});

const capReport=({get=[],set=[],fixed=[],na=[]}={})=>{const mask=keys=>keys.reduce((value,key)=>value+2**CAPABILITY_KEYS.indexOf(key),0).toString(16).padStart(8,'0');return `config.cap v1 get=${mask(get)} set=${mask(set)} fixed=${mask(fixed)} na=${mask(na)}`;};

test('new saved preambles are combined with the validated primary radio tuple, never a guessed standalone setter',()=>{
  for(const [value,expected]of [['64',64],['auto','auto'],['0','auto']]){
    const plan=commonCliRestorePreview(snapshot({'get radio':'> 911.3,125,10,5','get radio.preamble':'> '+value})),radio=plan.operations.find(row=>row.id==='radio');assert.equal(radio.preamble,expected);assert.deepEqual(radio.commands,[`set radio 911.3,125,10,5,${expected}`]);assert.ok(!plan.warnings.some(text=>/automatic preamble/.test(text)));assert.ok(!plan.operations.some(row=>row.id==='radio.preamble'));
  }
  const orphan=commonCliRestorePreview(snapshot({'get radio.preamble':'> 64'}));assert.equal(orphan.operations.length,0);assert.ok(orphan.skipped.some(row=>row.id==='radio.preamble'));
  for(const value of ['1','3','4','7','65529','65535','65536','4.5','64\0','32\nreboot','32\nError: read failed'])assert.throws(()=>commonCliRestorePreview(snapshot({'get radio':'> 911.3,125,10,5','get radio.preamble':'> '+value})),/preamble is invalid/);
});

test('a known failed saved preamble read cannot silently reset the CommonCLI primary radio to auto',async()=>{
  const link=mockLink({'get name':'Old','get radio':'910,125,10,5'}),result=await restoreCommonCli(link,snapshot({'get name':'> New','get radio':'> 911.3,125,10,5','get radio.preamble':'Error: query failed'}));assert.deepEqual(writes(link),['set name New']);assert.ok(result.skipped.some(row=>row.id==='radio'&&/query failed/.test(row.reason)));
});

test('saved custom and automatic preambles are restored and read back even when the radio tuple itself was unchanged',async()=>{
  for(const desired of ['64','auto']){
    const link=mockLink({'get radio':'911.3,125,10,5','get radio.preamble':'32'}),result=await restoreCommonCli(link,snapshot({'get radio':'> 911.3,125,10,5','get radio.preamble':'> '+desired}));assert.deepEqual(writes(link),[`set radio 911.3,125,10,5,${desired}`]);assert.equal(link.state['get radio.preamble'],desired);assert.ok(result.restored.some(row=>row.id==='radio'));assert.ok(link.calls.filter(command=>command==='get radio.preamble').length>=2);
  }
  const unchanged=mockLink({'get radio':'911.3,125,10,5','get radio.preamble':'64'});await restoreCommonCli(unchanged,snapshot({'get radio':'> 911.3,125,10,5','get radio.preamble':'> 64'}));assert.deepEqual(writes(unchanged),[]);
});

test('old targets retain their radio when a new backup contains a preamble they cannot verify',async()=>{
  const link=mockLink({'get name':'Before','get radio':'910,250,7,5'}),result=await restoreCommonCli(link,snapshot({'get name':'> After','get radio':'> 911.3,125,10,5','get radio.preamble':'> 64'}));assert.deepEqual(writes(link),['set name After']);assert.equal(link.state['get radio'],'910,250,7,5');assert.ok(result.skipped.some(row=>row.id==='radio'&&/cannot verify the saved preamble/.test(row.reason)));
});

test('CommonCLI cannot write a saved preamble to a confirmed fixed, unavailable or read-only target',async()=>{
  for(const report of [capReport({fixed:['radio.preamble'],get:['radio.preamble']}),capReport({na:['radio.preamble']}),capReport({get:['radio.preamble']})]){
    const link=mockLink({'get name':'Before','get radio':'910,250,7,5','get radio.preamble':'32','get config.cap':report}),result=await restoreCommonCli(link,snapshot({'get name':'> After','get radio':'> 911.3,125,10,5','get radio.preamble':'> 64'}));assert.deepEqual(writes(link),['set name After']);assert.ok(!link.calls.includes('get radio.preamble'));assert.ok(result.skipped.some(row=>row.id==='radio'&&/cannot configure/.test(row.reason)));
  }
});

test('a preamble that did not change after a radio acknowledgement cannot be reported as restored',async()=>{
  const link=mockLink({'get radio':'911.3,125,10,5','get radio.preamble':'32'},command=>command.startsWith('set radio ')?'OK':undefined);
  const result=await restoreCommonCli(link,snapshot({'get radio':'> 911.3,125,10,5','get radio.preamble':'> 64'}));
  assert.match(result.failed[0].reason,/preamble readback did not match/);assert.deepEqual(writes(link),['set radio 911.3,125,10,5,64']);
});

test('confirmed non-applicable, fixed and read-only settings are not written while legacy targets still use getter probes',async()=>{
  const report=capReport({fixed:['radio.cad'],na:['radio.fem.txgain'],get:['usb.logging.always']}),source=snapshot({'get name':'> New','get radio.cad':'radio.cad on, scan=auto(12) ms, retry=50 ms, max=500 ms','get radio.fem.txgain':'> on','get usb.logging.always':'> on'}),link=mockLink({'get name':'Old','get config.cap':report});
  const result=await restoreCommonCli(link,source);assert.deepEqual(writes(link),['set name New']);for(const id of ['radio.cad','radio.fem.txgain','usb.logging.always'])assert.ok(result.skipped.some(row=>row.id===id));assert.ok(!link.calls.includes('get radio.fem.txgain'));
  const typed=snapshot({'get radio.cad':'unparseable fixed diagnostic'},{capabilities:{state:'complete',data:parseSettingCapabilities(report)}}),preview=commonCliRestorePreview(typed);assert.equal(preview.operations.length,0);assert.ok(preview.skipped.some(row=>row.id==='radio.cad'));
  const malformed=structuredClone(typed);malformed.capabilities.data.version=99;assert.throws(()=>commonCliRestorePreview(malformed),/Invalid setting capability/);
});
