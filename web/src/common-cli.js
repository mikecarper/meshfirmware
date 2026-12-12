// Reviewed CommonCLI getter/setter pairs. Archive text is data, never a script.
// Formats are from MeshCore CommonCLI.cpp, RadioProfileCLI.cpp and the local
// ACL exporter. Unsupported or unstructured snapshots remain manual-only.
import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { fail } from './firmware.js';
import { SettingFailure, replyProblem } from './restore-diagnostics.js';
import { regionRestorePreview, prepareRegionRestore, restoreRegions } from './regions.js';
import { captureSettingCapabilities, settingCapability, validateSettingCapabilityRecord } from './setting-capabilities.js';

export const COMMON_CLI_OPTIONAL_COMMANDS=Object.freeze([
  'board','get system.watchdog','get storage.layout','get cad','get radio.cad','get radio.preamble',
  'get radio.rxgain','get radio.fem.rxgain','get radio.fem.txgain',
  'get radio.rxps.config','get radio.rxps.rfrx_disabled',
  'get bluetooth','get bluetooth.name','get display.rotation','get powersaving',
  'get usb.logging','get usb.logging.always','get usb.debug',
  'get password','get guest.password','get wifi.ssid','get wifi.pwd',
]);
export const COMMON_CLI_COMMANDS=Object.freeze([
  'ver','get role','get prv.key','get name','get radio','get lat','get lon',
  'get tx','get repeat','get rxdelay','get txdelay','get af','get multi.acks',
  'get advert.interval','get flood.advert.interval','get flood.max',
  'get flood.max.advert','get flood.max.unscoped','get flood.channel.data',
  'get allow.read.only','get telemetry.access','get radio2','get radio2.cross',
  ...COMMON_CLI_OPTIONAL_COMMANDS,'get acl','region',
]);
const allowedCommands=new Set([...COMMON_CLI_COMMANDS,'get public.key']);
const blankSecretQueries=new Set(['get guest.password','get wifi.pwd']);
const credentialQueries=new Set(['get password','get guest.password','get wifi.pwd','get wifi.ssid']);
const control=/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u2028\u2029]/;
const encode=value=>new TextEncoder().encode(value);

export function commonCliReplyState(raw,command=''){
  if(typeof raw!=='string'||raw.length>8192||control.test(raw.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g,'')))return {state:'error',text:'',reason:'Invalid or oversized serial reply.'};
  const clean=raw.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g,''),lines=clean.split(/[\r\n]+/).map(line=>line.trim().replace(/^(?:->\s*)+/,''));
  let text=lines.filter(line=>line!==command.trim()&&!(command===''&&allowedCommands.has(line))).map(line=>line.replace(/^>\s?/,'' )).filter(Boolean).join('\n').trim();
  // Wadamesh/Meshcomod's older CLI treats every "get <setting>" as the
  // general "get" command. Its eight-line summary is not proof that the
  // requested preference exists (or a safe value to replay as that setting).
  if(command.startsWith('get ')&&/^name: [^\n]*\nfreq: [^\n]+ MHz\nbw: [^\n]+ kHz\nsf: \d+\ncr: \d+\ntx: -?\d+ dBm\nlat: -?[\d.]+\nlon: -?[\d.]+$/i.test(text))return {state:'unsupported',text,reason:'Firmware returned its general settings summary instead of this preference.'};
  if(credentialQueries.has(command)){
    const values=clean.split(/[\r\n]+/).filter(line=>line.trim()&&line.trim()!==command).map(line=>{const match=/^\s*(?:->\s*)?> ?(.*)$/.exec(line);return match?match[1]:line;}).filter(line=>line!=='>');
    if(values.length===1)text=values[0];else if(values.length>1)return {state:'error',text:'',reason:'Ambiguous credential reply.'};
  }
  if(!text&&!(blankSecretQueries.has(command)&&lines.some(line=>/^>\s*$/.test(line))))return {state:'error',text:'',reason:'No usable serial reply was returned.'};
  if(/^(?:(?:(?:error|err)\b[:, -]*\s*)?unknown\s+(?:command|setting|get|config)|(?:error|err)\b[^\n]*(?:unsupported|not supported)|unsupported\b|not supported\b)/im.test(text))return {state:'unsupported',text,reason:'Setting is not supported by this firmware.'};
  if(/^(?:error|err|invalid|usage)\b/im.test(text))return {state:'error',text,reason:'Firmware reported a query error.'};
  return {state:'complete',text};
}
const one=value=>{if(typeof value!=='string'||/[\t\r\n]/.test(value)||control.test(value))throw Error();return value.trim();};
const decimal=(value,min,max,integer=false)=>{const s=one(value);if(!/^-?(?:\d+(?:\.\d*)?|\.\d+)$/.test(s))throw Error();const n=Number(s);if(!Number.isFinite(n)||n<min||n>max||(integer&&!Number.isInteger(n)))throw Error();return n;};
const choice=(value,values)=>{const s=one(value).toLowerCase();if(!values.includes(s))throw Error();return s;};
const flag=value=>choice(value,['on','off']);
const finiteText=(value,max,{empty=false}={})=>{const s=one(value);if((!empty&&!s)||encode(s).length>max)throw Error();return s;};
const credential=(value,max,{empty=false}={})=>{if(value!==value.trim())throw Error('manual-only');return finiteText(value,max,{empty});};
const radioTuple=value=>{const fields=one(value).split(',');if(fields.length!==4)throw Error();return [decimal(fields[0],100,3000),decimal(fields[1],1,1000),decimal(fields[2],5,12,true),decimal(fields[3],5,8,true)];};
const radioPreamble=value=>{const s=one(value).replace(/^radio\.preamble\s+/i,'');return s.toLowerCase()==='auto'||s==='0'?'auto':decimal(s,8,65528,true);};
const norm=value=>JSON.stringify(value);
// The CLI accepts plain decimals only, even for a coordinate near zero.
const cliDecimal=n=>String(n).replace(/^(-?)(\d)(?:\.(\d+))?e-(\d+)$/,(_,sign,first,rest='',exponent)=>sign+'0.'+'0'.repeat(Number(exponent)-1)+first+rest);
// MeshCore's parseDecimalStrict adds decimal digits in single precision.
// StrHelper::ftoa then prints up to seven digits from a 24-bit fraction.
// Match the actual conversion, without a blanket tolerance for nearby values.
function cliFloatMatches(actual,desired){
  if(actual===desired)return true;
  if(actual===0||desired===0)return false;
  const [whole,fraction='']=cliDecimal(Math.abs(desired)).split('.');
  let value=Number(whole),place=Math.fround(.1);
  for(const digit of fraction){
    value=Math.fround(value+Math.fround(Number(digit)*place));
    place=Math.fround(place*Math.fround(.1));
  }
  const printed=n=>Math.sign(desired)*Math.floor(Math.floor(n*2**24)/2**24*1e7)/1e7;
  return actual===printed(value)||actual===printed(Math.fround(Math.abs(desired)));
}
function radioMatches(actual,desired){
  return cliFloatMatches(actual[0],desired[0])&&actual.slice(1).every((value,index)=>value===desired[index+1]);
}
function parseCad(value){
  const match=/^(?:radio\.cad\s+)?(on|off),\s*scan=(auto|\d+)(?:\(\d+\))?\s*ms,\s*retry=(auto|\d+)\s*ms,\s*max=(auto|\d+)\s*ms(?:,\s*busy=\d+)?$/i.exec(one(value));
  if(!match)throw Error();return match.slice(1).map((s,index)=>index===0||s.toLowerCase()==='auto'?s.toLowerCase():decimal(s,0,60000,true));
}
function parseRadio2(value){
  const s=one(value);if(/auto-owned|automatic allowed|pending|;\s*@/i.test(s))throw Error('manual-only');
  if(/^off(?: \(manual\))?$/i.test(s))return {mode:'off'};
  const match=/^([^;,]+),([^;,]+),(\d+),(\d+),(rx|rxtx),(\d+)( \(auto\))?(?:;[^\r\n]*)?$/i.exec(s);
  if(!match)throw Error();return {tuple:radioTuple(match.slice(1,5).join(',')),mode:match[5].toLowerCase(),preamble:match[7]?0:decimal(match[6],4,65535,true)};
}
function parseRxps(value){
  const match=/^(on|off),level=(\d+),preamble=(\d+),rx=(\d+),sleep=(\d+)$/i.exec(one(value));
  if(!match)throw Error();const state=match[1].toLowerCase(),level=decimal(match[2],0,10,true),preamble=decimal(match[3],0,32,true),rx=decimal(match[4],1,0xffffff,true),sleep=decimal(match[5],1,0xffffff,true);
  if(![0,16,32].includes(preamble))throw Error();if(state==='off')return {state};return level?{state,level,preamble}:{state,rx,sleep};
}
function parseBluetoothName(value){
  const match=/^(.*?)\s+\((default from node name|custom)\)$/i.exec(one(value));if(!match)throw Error();return {name:finiteText(match[1],32),default:match[2].toLowerCase()!=='custom'};
}
function parseAcl(value){
  const lines=value.split('\n');if(!/^ACL:(?:\s*empty)?$/i.test(lines[0]))throw Error();
  const rows=[];const keys=new Set();for(const line of lines.slice(1)){const m=/^([a-f0-9]{2})\s+([a-f0-9]{64})$/i.exec(line);if(!m||m[1]==='00'||keys.has(m[2].toLowerCase()))throw Error();keys.add(m[2].toLowerCase());rows.push({key:m[2].toLowerCase(),permissions:parseInt(m[1],16)});}
  if(rows.length>350||(/empty/i.test(lines[0])&&rows.length))throw Error();return rows;
}
const scalar=(id,label,parse,{hardware=false,setter=null,equal}={})=>({id,label,get:`get ${id}`,parse,hardware,equal,commands:value=>[setter?setter(value):`set ${id} ${Array.isArray(value)?value.join(','):value}`]});
const floatSetting=(id,label,min,max)=>scalar(id,label,s=>decimal(s,min,max),{equal:cliFloatMatches,setter:value=>'set '+id+' '+cliDecimal(value)});
const specs=[
  scalar('name','Node name',s=>finiteText(s,31)),
  floatSetting('lat','Latitude',-90,90),floatSetting('lon','Longitude',-180,180),
  scalar('tx','TX power',s=>decimal(s,-20,40,true),{hardware:true}),
  scalar('radio','Primary radio',radioTuple,{equal:radioMatches}),scalar('repeat','Repeating',flag),
  floatSetting('rxdelay','RX delay',0,20),floatSetting('txdelay','TX delay',0,2),
  floatSetting('af','Airtime factor',0,10000),scalar('multi.acks','Multiple acknowledgements',s=>decimal(s,0,1,true)),
  scalar('advert.interval','Local advertisement interval',s=>decimal(s,0,240,true)),
  scalar('flood.advert.interval','Flood advertisement interval',s=>{const n=decimal(s,0,168,true);if(n>0&&n<3)throw Error();return n;}),
  ...['flood.max','flood.max.advert','flood.max.unscoped'].map(id=>scalar(id,id,s=>decimal(s,0,64,true))),
  {...scalar('flood.channel.data','Flood channel data',s=>{const m=/^(on|off)(?:\s+(h=all|h>[1-7]))?$/i.exec(one(s));if(!m)throw Error();return {enabled:m[1].toLowerCase(),hops:m[2]?(m[2].toLowerCase()==='h=all'?'all':m[2].slice(2)):null};}),commands:v=>[...(v.hops?[`set flood.channel.data.hops ${v.hops}`]:[]),`set flood.channel.data ${v.enabled}`]},
  scalar('allow.read.only','Read-only access',flag),scalar('telemetry.access','Telemetry access',s=>choice(s,['all','acl'])),
  {...scalar('radio2','Secondary radio',parseRadio2),equal:(a,b)=>a.mode===b.mode&&a.preamble===b.preamble&&(a.mode==='off'||radioMatches(a.tuple,b.tuple)),commands:v=>[`set radio2 ${v.mode==='off'?'off':[...v.tuple,v.mode,v.preamble||'auto'].join(',')}`]},
  scalar('radio2.cross','Radio crossing',s=>choice(s,['auto','on','off'])),
  scalar('cad','Channel activity detection',s=>{const m=/^(on|off)(?:\. # channel busy: \d+)?$/i.exec(one(s));if(!m)throw Error();return m[1].toLowerCase();},{hardware:true}),
  {...scalar('radio.cad','CAD timings',parseCad,{hardware:true}),commands:v=>[`set radio.cad timings ${v.slice(1).join(' ')}`,`set radio.cad ${v[0]}`]},
  ...['radio.rxgain','radio.fem.rxgain','radio.fem.txgain','radio.rxps.rfrx_disabled'].map(id=>scalar(id,id,flag,{hardware:true})),
  {...scalar('radio.rxps.config','RX power-saving configuration',parseRxps,{hardware:true}),commands:v=>[`set radio.rxps ${v.state==='off'?'off':v.level?`level ${v.level}${v.preamble?` preamble ${v.preamble}`:''}`:`${v.rx} ${v.sleep}`}`]},
  scalar('display.rotation','Display rotation',s=>{const value=one(s).replace(/^display\.rotation\s+/i,'');return value==='default'?0:decimal(choice(value,['0','90','180','270']),0,270,true);},{hardware:true}),
  scalar('powersaving','Power saving',flag,{hardware:true,setter:value=>`powersaving ${value}`}),
  {...scalar('bluetooth.name','Bluetooth name',parseBluetoothName),commands:v=>[`set bluetooth.name ${v.default?'default':v.name}`],equal:(a,b)=>a.default&&b.default||norm(a)===norm(b)},
  scalar('bluetooth','Bluetooth state',s=>{const m=/^(?:bluetooth\s+)?(on|off)(?:\s*\([^\r\n]*\))?$/i.exec(one(s));if(!m)throw Error();return m[1].toLowerCase();}),
  scalar('password','Administrator password',s=>credential(s,15),{setter:value=>`password ${value}`}),
  scalar('guest.password','Guest password',s=>credential(s,15,{empty:true})),
  scalar('wifi.ssid','Wi-Fi SSID',s=>{const value=credential(s,31);if(value==='(not configured)'||/\*{4,}|redacted/i.test(value))throw Error('manual-only');return value;}),
  scalar('wifi.pwd','Wi-Fi password',s=>{const value=credential(s,64,{empty:true});if((value.length===64&&!/^[a-f0-9]{64}$/i.test(value))||/\*{4,}|redacted|local connection only/i.test(value))throw Error('manual-only');return value;}),
  // Logging is restored last so a noisy USB stream cannot disrupt earlier reads.
  ...['usb.logging.always','usb.debug','usb.logging'].map(id=>scalar(id,id,value=>flag(one(value).replace(new RegExp('^'+id.replaceAll('.','\\.')+'\\s+','i'),'')))),
];
const specByQuery=new Map(specs.map(spec=>[spec.get,spec]));
export function isCommonCliScalarBackupQuery(command){
  return (specByQuery.has(command)&&!credentialQueries.has(command))||['ver','board','get role','get radio.preamble'].includes(command);
}
function sourceRole(p){const raw=p.replies?.['get role'],status=commonCliReplyState(raw,'get role'),role=status.state==='complete'?status.text:p.nativeSource?.role;return role?role.toLowerCase().replace(/[- ]/g,''):'commoncli';}
function privateIdentity(p){
  const status=commonCliReplyState(p.replies?.['get prv.key'],'get prv.key');if(status.state!=='complete')return null;
  if(!/^[a-f0-9]{128}$/i.test(status.text))fail('Saved private identity is invalid.');const key=hexToBytes(status.text);let scalar=0n;for(let i=31;i>=0;i--)scalar=scalar*256n+BigInt(key[i]);scalar%=ed25519.CURVE.n;
  if(!scalar||bytesToHex(ed25519.ExtendedPoint.BASE.multiply(scalar).toRawBytes())!==p.publicKey.toLowerCase())fail('Saved private identity does not match the backup public identity.');return status.text.toLowerCase();
}
export function commonCliRestorePreview(payload,{newHardware=false}={}){
  if(payload?.role!=='common-cli'||!/^[a-f0-9]{64}$/i.test(payload.publicKey||'')||!payload.replies||typeof payload.replies!=='object'||Array.isArray(payload.replies))fail('A verified CommonCLI settings backup is required.');
  const operations=[],skipped=[],warnings=[],role=sourceRole(payload);if(!['repeater','roomserver','sensor','commoncli'].includes(role))fail('The backup role is not a supported CommonCLI role.');
  if(payload.capabilities!==undefined)validateSettingCapabilityRecord(payload.capabilities);
  const savedPreamble=commonCliReplyState(payload.replies['get radio.preamble'],'get radio.preamble');
  const preambleReadFailed=Object.hasOwn(payload.replies,'get radio.preamble')&&savedPreamble.state==='error';
  if(preambleReadFailed&&(savedPreamble.reason==='Invalid or oversized serial reply.'||savedPreamble.text.includes('\n')))fail('Saved primary radio preamble is invalid; nothing was restored.');
  let preamble;if(savedPreamble.state==='complete')try{preamble=radioPreamble(savedPreamble.text);}catch{fail('Saved primary radio preamble is invalid; nothing was restored.');}
  const addSkip=(id,label,reason)=>skipped.push({id,label,reason});
  for(const [command,raw] of Object.entries(payload.replies)){
    if(typeof raw!=='string'||raw.length>8192)fail('Saved CommonCLI replies are invalid or oversized.');
    if(command==='get public.key'||command==='get prv.key'||command==='get radio.preamble')continue;
    const spec=specByQuery.get(command),status=commonCliReplyState(raw,command);
    if(!spec){if(!['ver','board','get role'].includes(command))addSkip(command,command==='region'?'Regions':command==='get acl'?'Access permissions':'Diagnostic snapshot',status.state==='complete'?'Not automatically restored from unstructured text.':status.reason);continue;}
    const capability=settingCapability(payload.capabilities,command.slice(4));
    if(capability&&(capability.state==='not_applicable'||capability.state==='fixed'||capability.readable&&!capability.writable)){addSkip(spec.id,spec.label,'This is not a configurable setting in the source firmware.');continue;}
    if(status.state!=='complete'){addSkip(spec.id,spec.label,status.reason);continue;}
    if(spec.id==='radio'&&preambleReadFailed){addSkip(spec.id,spec.label,'The saved primary-radio preamble query failed; radio settings are retained instead of guessing automatic preamble.');continue;}
    if(newHardware&&spec.hardware){addSkip(spec.id,spec.label,'Hardware-specific setting is retained on the new board.');continue;}
    let value;try{value=spec.parse(status.text);}catch(error){if(error.message==='manual-only'){addSkip(spec.id,spec.label,'Automatic or masked state needs manual review.');continue;}fail(`Saved ${spec.label} is invalid; nothing was restored.`);}
    operations.push({id:spec.id,label:spec.label,get:spec.get,desired:value,commands:spec.id==='radio'&&preamble!==undefined?[`set radio ${value.join(',')},${preamble}`]:spec.commands(value),...(spec.id==='radio'&&preamble!==undefined?{preamble}:{})});
    if(spec.id==='radio'&&preamble===undefined)warnings.push('The primary radio tuple does not record preamble length; restoring it selects the firmware’s automatic preamble.');
    if(spec.id==='wifi.ssid'||spec.id==='wifi.pwd')warnings.push('Wi-Fi credentials are saved and read back; applying the new network may require a later manual reboot.');
  }
  if(preamble!==undefined&&!operations.some(row=>row.id==='radio'))addSkip('radio.preamble','Primary radio preamble','The radio tuple is unavailable; a preamble is never applied to an unknown radio configuration.');
  if(payload.regions?.state==='complete'){
    const regionPlan=regionRestorePreview(payload.regions.data),index=skipped.findIndex(row=>row.id==='region');if(index>=0)skipped.splice(index,1);
    operations.push({id:'regions',label:'Region hierarchy and policies (merge)',get:null,desired:payload.regions.data,commands:[]});warnings.push(...regionPlan.warnings);
  }else if(payload.regions){
    const index=skipped.findIndex(row=>row.id==='region');if(index>=0)skipped.splice(index,1);
    addSkip('region','Regions','The backup does not contain a complete, supported region snapshot. Capture regions again on supported firmware.');
  }
  const aclStatus=commonCliReplyState(payload.replies['get acl'],'get acl');
  if(aclStatus.state==='complete')try{const rows=parseAcl(aclStatus.text);if(rows.length){const index=skipped.findIndex(row=>row.id==='get acl');if(index>=0)skipped.splice(index,1);operations.push({id:'acl',label:'Access permissions (merge)',get:'get acl',desired:rows,commands:rows.map(row=>`setperm ${row.key} ${row.permissions}`)});warnings.push('Access permissions are merged; existing target entries are not deleted. Permission writes may be persisted lazily by firmware.');}}catch{/* Unstructured, paged or truncated ACL remains explicitly manual-only. */}
  const key=privateIdentity(payload);if(key)warnings.push('Private identity replacement is optional and requires its separate checkbox. CommonCLI applies a saved replacement only after a manual reboot.');
  // The archive's object insertion order never determines write order. Keep
  // access permissions before logging and apply noisy logging preferences last.
  const order=new Map(specs.map((spec,index)=>[spec.id,index]));order.set('regions',-1);order.set('acl',specs.length-3.5);
  operations.sort((a,b)=>order.get(a.id)-order.get(b.id));
  return {operations,skipped,warnings:[...new Set(warnings)],privateIdentity:!!key,sourceRole:role};
}

function problemFor(status){
  if(status.state==='unsupported')return 'The radio does not support this command.';
  return status.text?replyProblem(status.text):status.reason||replyProblem('');
}

function matchesValue(operation,actual){
  const {id,desired,spec}=operation;
  if(id==='acl')return desired.every(row=>actual.some(candidate=>candidate.key===row.key&&candidate.permissions===row.permissions));
  return spec.equal?spec.equal(actual,desired):norm(actual)===norm(desired);
}
function comparisonRow(operation){
  const {id,label,actual,desired,actualPreamble,preamble,prepared}=operation;
  const same=prepared?prepared.unchanged:matchesValue(operation,actual)&&actualPreamble===preamble;
  const format=(value,prefix)=>Array.isArray(value)?value.join(' / ')+(prefix===undefined?'':' · preamble '+prefix):String(value);
  // Omit credentials, keys, ACLs and structured records from the UI.
  const simple=!credentialQueries.has(operation.get)&&(typeof desired!=='object'||id==='radio');
  const detail=simple?format(actual,actualPreamble)+' → '+format(desired,preamble):'';
  return {id,label,same,detail};
}

// Retry scope comes from an actual partial restore in this tab, never from
// imported JSON or arbitrary commands in the operation log.
const retries=new WeakMap();
export async function restoreCommonCli(link,payload,{newHardware=false,replaceIdentity=false,retryOf=null,fields=null,compareOnly=false,expectedTargetPublicKey=null,assertCurrent=()=>{},beforeWrite=()=>{}}={},progress=()=>{}){
  const plan=commonCliRestorePreview(payload,{newHardware}),key=privateIdentity(payload);
  const retry=retries.get(retryOf);
  if(fields!==null&&(!Array.isArray(fields)||!fields.length||fields.some(id=>!plan.operations.some(row=>row.id===id))))
    fail('Choose settings from the current backup.');
  if(retryOf&&(!retry||retry.payload!==payload||retry.newHardware!==newHardware||retry.replaceIdentity!==replaceIdentity))
    fail('Retry requires the same backup and restore options. Review the backup again.');
  const result={restored:[...(retryOf?.restored||[])],failed:[],skipped:[...(retryOf?.skipped||plan.skipped)],warnings:[...(retryOf?.warnings||plan.warnings)],
    identityPendingReboot:!!retryOf?.identityPendingReboot,restartRequired:!!retryOf?.restartRequired};
  const sourceKey=payload.publicKey.toLowerCase(),sourceBoard=commonCliReplyState(payload.replies.board,'board');
  if(!plan.operations.length&&!(replaceIdentity&&key))fail('This backup has no supported settings to restore.');
  const request=async(command,label,write=false)=>{
    assertCurrent();
    const scalarWrite=write&&/^set (?:name|lat|lon|tx|rxdelay|txdelay|af|repeat|radio) /.test(command);
    const framedReply=scalarWrite||isCommonCliScalarBackupQuery(command)||command==='get public.key'||command==='get config.cap';
    if(write)beforeWrite();
    let reply;
    try{reply=await link.command(command,scalarWrite?4000:1200,{framedReply});}
    catch{fail(`Serial request failed while ${write?'saving':'checking'} ${label}.`);}
    assertCurrent();return reply;
  };
  const getKey=async()=>{const s=commonCliReplyState(await request('get public.key','node identity'),'get public.key');if(s.state!=='complete'||!/^[a-f0-9]{64}$/i.test(s.text))fail('The selected port is not answering as a CommonCLI application.');return s.text.toLowerCase();};
  const targetKey=await getKey(),roleState=commonCliReplyState(await request('get role','node role'),'get role'),role=roleState.text.toLowerCase().replace(/[- ]/g,'');
  if(expectedTargetPublicKey&&targetKey!==expectedTargetPublicKey)fail('The radio changed. Compare the backup again.');
  if(roleState.state!=='complete'||!['repeater','roomserver','sensor'].includes(role))fail('The selected application is not a supported CommonCLI role.');
  if(plan.sourceRole!=='commoncli'&&plan.sourceRole!==role)fail('Backup and target roles differ. No settings were written.');
  if(!compareOnly&&targetKey!==sourceKey&&!replaceIdentity)fail('Target identity differs. Explicit identity replacement approval is required.');
  if(!compareOnly&&targetKey!==sourceKey&&!key)fail('This backup cannot replace the target identity because its private key is unavailable.');
  const boardStatus=commonCliReplyState(await request('board','board model'),'board'),hint=sourceBoard.state==='complete'?sourceBoard.text:null;
  const board=boardStatus.state==='complete'?boardStatus.text:null;
  if(retry&&(retry.targetKey!==targetKey||retry.role!==role||retry.board!==board))
    fail('The radio changed. Review the backup again before restoring.');
  if(!newHardware&&hint&&boardStatus.state==='complete'&&hint.trim().toLowerCase()!==boardStatus.text.trim().toLowerCase())fail('Target board differs. Select Moving to different hardware before restoring.');
  if(!retry&&(!hint||boardStatus.state!=='complete'))result.warnings.push('Exact board identity could not be compared; only validated supported settings are restored.');
  const checkIdentity=async()=>{if(await getKey()!==targetKey)fail('Target identity changed during restore. No further settings were written.');};
  const targetCapabilities=await captureSettingCapabilities({command:command=>request(command,'setting capabilities')},{assertCurrent});
  if(targetCapabilities.state==='error')fail('Serial request failed while checking setting capabilities.');
  const ready=[],unconfirmed=new Map(retry?.unconfirmed);
  const skip=({id,label},reason)=>{
    if(retry)throw new SettingFailure(reason);
    result.skipped.push({id,label,reason});
  };
  const recordFailure=async({id,label},error,position)=>{
    if(!(error instanceof SettingFailure))throw error;
    const row={id,label,reason:error.message};
    result.failed.push(row);
    progress(position,'Failed — '+label+'. '+row.reason,row);
    // A silent or resetting radio must prove it is still the approved target.
    await checkIdentity();
  };
  const read=async(operation,phase)=>{
    const {get,label,id}=operation,checking=phase!=='Readback';
    const status=commonCliReplyState(await request(get,label),get);
    if(checking&&status.state==='unsupported'){
      skip(operation,'Target firmware does not support this setting.');return null;
    }
    if(status.state!=='complete')throw new SettingFailure(phase+' failed. '+problemFor(status));
    const spec=specByQuery.get(get);
    let actual;
    try{actual=id==='acl'?parseAcl(status.text):spec.parse(status.text);}
    catch(error){
      if(checking&&error.message==='manual-only'){
        skip(operation,'Target automatic or masked state needs manual review.');return null;
      }
      throw new SettingFailure(phase+' failed. The reply format was not recognized.');
    }
    let actualPreamble;
    if(operation.preamble!==undefined){
      const saved=commonCliReplyState(await request('get radio.preamble','primary radio preamble'),'get radio.preamble');
      if(checking&&saved.state==='unsupported'){
        skip(operation,'Target firmware cannot verify the saved preamble. Primary radio settings were retained.');return null;
      }
      if(saved.state!=='complete')throw new SettingFailure(phase+' failed for the primary radio preamble. '+problemFor(saved));
      try{actualPreamble=radioPreamble(saved.text);}
      catch{throw new SettingFailure(phase+' failed. The primary radio preamble was not recognized.');}
    }
    return {actual,actualPreamble,spec};
  };
  const configurable=key=>{
    const capability=settingCapability(targetCapabilities,key);
    return !capability||!(capability.state==='not_applicable'||capability.state==='fixed'||capability.readable&&!capability.writable);
  };
  // All source validation and all target probes precede the first write.
  for(const operation of plan.operations){
    if(retry&&!retry.ids.has(operation.id))continue;
    if(fields&&!fields.includes(operation.id))continue;
    progress(0,'Checking '+operation.label);
    try{
      if(operation.id==='regions'){
        const prepared=await prepareRegionRestore(link,operation.desired,{assertCurrent});
        ready.push({...operation,prepared});continue;
      }
      if(!configurable(operation.get.slice(4))){skip(operation,'This is not a configurable setting on the target.');continue;}
      if(operation.preamble!==undefined&&!configurable('radio.preamble')){
        skip(operation,'Target firmware cannot configure the saved preamble. Primary radio settings were retained.');continue;
      }
      const current=await read(operation,'Initial check');
      if(current)ready.push({...operation,...current});
    }catch(error){
      if(!retry&&error instanceof SettingFailure&&error.regionsUnsupported)skip(operation,error.message);
      else await recordFailure(operation,error,0);
    }
  }
  await checkIdentity();
  if(compareOnly)return {targetKey,rows:ready.map(comparisonRow),unavailable:[...result.failed,...result.skipped]};
  if(!ready.length&&!result.failed.length&&!(replaceIdentity&&key&&targetKey!==sourceKey)){
    result.warnings.push('No target settings were changed. The saved settings are unsupported on this target.');
    progress(1,'No supported target settings were changed');return result;
  }
  let regionsAttempted=false;
  for(const [index,operation] of ready.entries()){
    const {id,label,desired,commands}=operation,position=index/ready.length;
    progress(position,'Restoring '+label);
    try{
      if(id==='regions'){
        // Even an unconfirmed save can leave changed settings in RAM.
        regionsAttempted=true;
        const regionResult=await restoreRegions(link,operation.desired,{prepared:operation.prepared,assertCurrent,beforeWrite:async()=>{await checkIdentity();beforeWrite();}},(value,message)=>progress((index+value)/ready.length,message));
        result.restored.push(...regionResult.restored);continue;
      }
      const dependency=id==='wifi.pwd'?'wifi.ssid':id==='radio2.cross'?'radio2':null;
      if(dependency&&[...result.failed,...result.skipped].some(row=>row.id===dependency)){
        skip(operation,dependency==='wifi.ssid'?'The Wi-Fi network was not verified.':'The secondary radio was not verified.');continue;
      }
      if((retry||fields)&&dependency){
        const previous=plan.operations.find(row=>row.id===dependency);
        if(previous){
          const {actual,spec}=await read(previous,'Prerequisite check');
          if(!(spec.equal?spec.equal(actual,previous.desired):norm(actual)===norm(previous.desired)))
            throw new SettingFailure(previous.label+' has changed. Review the backup again.');
        }
      }
      const current=regionsAttempted?await read(operation,'Check after region changes'):operation;
      if(!current)continue;
      // A rejected write can change RAM before persistence fails. Explicit
      // retry must reissue that step even if its getter already matches.
      if(!unconfirmed.has(id)&&matchesValue(operation,current.actual)&&current.actualPreamble===operation.preamble){
        result.restored.push({id,label,unchanged:true});continue;
      }
      const firstStep=unconfirmed.get(id)??0;
      for(const [step,command] of commands.entries()){
        if(step<firstStep)continue;
        await checkIdentity();
        const status=commonCliReplyState(await request(command,label,true),command);
        const accepted=status.state==='complete'&&(id==='password'?status.text==='password now: '+desired:/^OK\b/i.test(status.text));
        const stage=commands.length===1?'Write':'Write '+(step+1)+'/'+commands.length;
        if(!accepted){
          unconfirmed.set(id,step);
          throw new SettingFailure(stage+' failed. '+problemFor(status));
        }
        unconfirmed.delete(id);
        if(id!=='password'&&/reboot|restart/i.test(status.text)){
          result.restartRequired=true;
          if(!['wifi.ssid','wifi.pwd'].includes(id))throw new SettingFailure('The radio requested a manual restart. Verify this setting afterward.');
        }
      }
      const saved=await read(operation,'Readback');
      if(!matchesValue(operation,saved.actual))throw new SettingFailure('The value read back did not match the backup.');
      if(saved.actualPreamble!==operation.preamble)throw new SettingFailure('Primary radio preamble readback did not match.');
      result.restored.push({id,label});
    }catch(error){await recordFailure(operation,error,position);}
  }
  await checkIdentity();
  if(!retry&&replaceIdentity&&key&&targetKey!==sourceKey){
    progress(.98,'Saving private identity for manual reboot');
    const command=`set prv.key ${key}`,status=commonCliReplyState(await request(command,'private identity',true),command);
    const match=/^OK, reboot to apply! New pubkey: ([a-f0-9]{64})$/i.exec(status.text);
    if(status.state!=='complete'||!match||match[1].toLowerCase()!==sourceKey)fail('Private identity save was not confirmed. No reboot was sent; verify the target manually.');
    await checkIdentity();result.identityPendingReboot=true;result.restartRequired=true;result.warnings.push('Private identity was saved but is not active or startup-verified. Manually reboot and verify the expected public identity before using this radio.');
  }
  if(retry)retries.delete(retryOf);
  if(result.failed.length)retries.set(result,{payload,newHardware,replaceIdentity,targetKey,role,board,unconfirmed,ids:new Set(result.failed.map(row=>row.id))});
  progress(1,result.failed.length?`Restore finished with ${result.failed.length} failed. Check the restore report.`:'Supported CommonCLI settings restored and read back');return result;
}
