import { diagnosticText, recoveryInfo, dfuProfile, dfuProfileVersion, dfuImage } from './dfu-recovery.js';
import { fail, sleep, words, crc16, hash, nrfMetadataHash } from './firmware.js';
import {chooseConnection} from './connection-choice.js';
import {nrfApplicationUsbIds} from './nrf-usb-ids.js';

// Software USB-CDC applications can require DTR before they will answer. These
// are reviewed native USB interfaces, not UART bridges whose DTR may drive EN.
// A shared native ID is sufficient to assert host presence at 115200, never to
// infer a board or choose a reset mechanism. DFU/default opens remain unchanged.
// Meshtastic's T114 board declares 239a:4405; older Adafruit application IDs
// are 8029/802a. These are CDC host-presence signals only, never board hints.
// Zephyr CDC ACM (2fe3:0004) is the native serial shell on combined pet collars.
// https://github.com/meshtastic/firmware/blob/master/boards/heltec_mesh_node_t114.json
const applicationDtrIds=new Set(['2fe3:0004','303a:0002','303a:1001','2886:0059','239a:4405',...nrfApplicationUsbIds]);
function applicationDtr(port,baudRate,application){
  const info=port?.getInfo?.()||{};
  if(!application||baudRate!==115200||![info.usbVendorId,info.usbProductId].every(n=>Number.isInteger(n)&&n>=0&&n<=65535))return false;
  return applicationDtrIds.has([info.usbVendorId,info.usbProductId].map(n=>n.toString(16).padStart(4,'0')).join(':'));
}
function hasEspStartupBanner(buffer){
  // Inspect without consuming bytes. Match ROM line prefixes, not a log or
  // model name merely mentioning an ESP, and allow fragmented serial input.
  return /(?:^|[\r\n])(?:ESP-ROM:|ets (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s)/.test(new TextDecoder().decode(Uint8Array.from(buffer.slice(0,4096))));
}

function completeFramedReply(reply,command){
  const frame=reply.replace(/^[\r\n]+/,'');
  const prefix=`${command}\r\n  -> `;
  return frame.startsWith(prefix)&&frame.endsWith('\r\n')&&/^[^\r\n\0]+$/.test(frame.slice(prefix.length,-2));
}

export class SerialLink {
  // Wake readers directly on a Web Serial event. A 10 ms polling loop
  // otherwise adds a timer tick to almost every DFU packet acknowledgement.
  inputWaiters = new Set();
  waitForInput(ms) {
    return new Promise(resolve => {
      const finish = () => {
        clearTimeout(timer);
        this.inputWaiters.delete(finish);
        resolve();
      };
      const timer = setTimeout(finish, ms);
      this.inputWaiters.add(finish);
    });
  }
  wakeReaders() {
    for (const finish of this.inputWaiters) finish();
  }
  constructor(port) { this.port = port; this.buffer = []; this.error = null; this.reader = null; this.readTask = null; this.startupEvidence = null; }
  async open(baudRate = 115200,{application=false,delay=sleep,retryOpen=null,now=Date.now}={}) {
    if(typeof delay!=='function')fail('Invalid serial startup delay.');
    const uartApplication=application&&chooseConnection({usbInfo:this.port?.getInfo?.()||{}}).source==='uart-usb';
    this.buffer.length=0; this.error=null;this.startupEvidence=null;
    const retryInterval=250,retryTimeout=retryOpen?.timeoutMs;
    const retryLimit=retryTimeout===undefined?10:Math.ceil(retryTimeout/retryInterval);
    const retryStarted=retryTimeout===undefined?null:now();
    for(let retries=0;;retries++){
      retryOpen?.assertCurrent();
      try {
        await this.port.open({ baudRate, flowControl: 'none', bufferSize: 65536 });
        break;
      } catch(error) {
        if(!retryOpen||error?.name!=='NetworkError')throw error;
        retryOpen.assertCurrent();
        const elapsedMs=retryStarted===null?retries*retryInterval:now()-retryStarted;
        const remainingMs=retryTimeout===undefined?retryInterval:retryTimeout-elapsedMs;
        if(retries===retryLimit||remainingMs<=0)throw new Error(`The selected USB port could not be opened after ${retries} retries. Check the USB connection and close any other app or tab using the port, then select it again.`,{cause:error});
        retryOpen.onRetry(retries+1,retryLimit,elapsedMs);
        await delay(Math.min(retryInterval,remainingMs));
      }
    }
    try {
      await this.port.setSignals({ dataTerminalReady: applicationDtr(this.port,baudRate,application), requestToSend: false });
      this.reader = this.port.readable.getReader();
      this.readTask = (async () => {
        try {
          while (true) {
            const { value, done } = await this.reader.read();
            if (done) { this.error=new Error('Serial device disconnected.'); break; }
            if (this.buffer.length + value.length > (1 << 20)) fail('Serial receive limit exceeded.');
            for (const byte of value) this.buffer.push(byte);
            if (value.length) this.wakeReaders();
          }
        } catch (error) {
          this.error = error;
        } finally {
          this.wakeReaders();
          this.reader.releaseLock();
          this.reader = null;
        }
      })();
      if(uartApplication) {
        // Some USB-UART drivers reset the MCU when the application port opens,
        // even with DTR/RTS deasserted. Observe only the passive initial guard;
        // application detection owns any bounded readiness probes afterwards.
        await delay(100);if(this.error)throw this.error;
        if(hasEspStartupBanner(this.buffer))this.startupEvidence=Object.freeze({observedRomBoot:true});
      }
    } catch(error) {
      // open() has not returned, so its caller may not yet consider this link
      // owned. Release our reader and port if passive startup observation fails.
      await this.close().catch(()=>{});throw error;
    }
  }
  async write(data) { const writer = this.port.writable.getWriter(); try { await writer.write(data); } finally { writer.releaseLock(); } }
  async read(ms = 500, maxBytes = Infinity) {
    const deadline = Date.now() + ms;
    for (let remaining = ms; remaining > 0 && !this.buffer.length && !this.error; remaining = deadline - Date.now()) {
      await this.waitForInput(remaining);
    }
    if (this.error && !this.buffer.length) throw this.error;
    return Uint8Array.from(this.buffer.splice(0,maxBytes));
  }
  async close() { if (this.reader) await this.reader.cancel().catch(() => {}); await this.readTask; await this.port.close().catch(() => {}); }
  async command(command, ms = 800, {framedReply=false,onWritten,replyComplete}={}) {
    this.buffer.length=0;
    await this.write(new TextEncoder().encode(command+'\r\n'));
    onWritten?.();
    const decoder=new TextDecoder();
    if(framedReply){
      // Only opt in for commands with a known, single-line reply. An echo by itself,
      // an incomplete reply or an unknown format uses the original timeout.
      const deadline=Date.now()+ms;
      let seen=0;
      for(let remaining=ms;remaining>0;remaining=deadline-Date.now()){
        const length=this.buffer.length;
        if(length!==seen&&length<=8192&&this.buffer[length-1]===10){
          const reply=decoder.decode(Uint8Array.from(this.buffer));
          if((replyComplete || completeFramedReply)(reply,command))return decoder.decode(await this.read(0));
        }
        if(this.error)break;
        seen=length;
        await this.waitForInput(remaining);
      }
    }else await sleep(ms);
    return decoder.decode(await this.read(50));
  }
}

export function slipEncode(data) { const out = [0xc0]; for (const b of data) out.push(...(b === 0xc0 ? [0xdb,0xdc] : b === 0xdb ? [0xdb,0xdd] : [b])); return Uint8Array.from([...out,0xc0]); }
export function slipDecode(data) { const out = []; for (let i = 0; i < data.length; i++) { let b = data[i]; if (b === 0xdb) { b = data[++i]; if (![0xdc,0xdd].includes(b)) fail('Invalid DFU SLIP escape.'); b = b === 0xdc ? 0xc0 : 0xdb; } out.push(b); } return Uint8Array.from(out); }
function* slipFrames(pending, bytes) {
  if (pending.length + bytes.length > 4096) fail('DFU reply limit exceeded.');
  pending.push(...bytes);
  for (;;) {
    const start = pending.indexOf(0xc0);
    if (start < 0) { pending.length = 0; return; }
    if (start > 0) pending.splice(0, start);
    const end = pending.indexOf(0xc0, 1);
    if (end < 0) return;
    const frame = pending.slice(1, end);
    pending.splice(0, end);
    if (frame.length) yield frame;
  }
}
export function hciPacket(payload, sequence) {
  if(!Number.isInteger(sequence) || sequence<0 || sequence>7 || !payload.length || payload.length>4095) fail('Invalid DFU HCI payload length or sequence.');
  const header = [sequence | (((sequence + 1) & 7) << 3) | 0xc0, 0xe | ((payload.length & 15) << 4), payload.length >> 4, 0];
  header[3] = -(header[0] + header[1] + header[2]) & 255;
  const body = [...header,...payload], crc = crc16(body); return slipEncode([...body,crc & 255,crc >> 8]);
}
export function parseAck(frame) {
  if (frame.length < 4 || ((frame[0] + frame[1] + frame[2] + frame[3]) & 255) || (frame[1] & 15) || (frame[1] >> 4 | frame[2] << 4)) fail('Invalid DFU acknowledgement header.');
  const hasCrc = frame[0] & 0x40;
  if (frame.length !== 4 + (hasCrc ? 2 : 0) || (hasCrc && crc16(frame.subarray(0,4)) !== (frame[4] | frame[5] << 8))) fail('Invalid DFU acknowledgement CRC/length.');
  return (frame[0] >> 3) & 7;
}

// OTAFIX's optional unsequenced status header. Legacy serial DFU ignores
// packet type 13. These packets never replace a normal transport ACK.
const dfuStatusType=0x0d;
const dfuStatusQuery=slipEncode([0x2a,dfuStatusType,0,0xc9]);
const dfuStatuses=['idle','ready-for-init','ready-for-data','busy'];
function parseDfuStatus(frame){
  const [status,type,length,checksum]=frame;
  if(frame.length!==4||type!==dfuStatusType||length!==0||((status+type+checksum)&255)!==0)return null;
  return dfuStatuses[status-0x30]??null;
}

const dfuBootCapabilityQuery = slipEncode([0x2b, dfuStatusType, 0, 0xc8]);
function bootCapabilityMask(frame) {
  const [flags, type, length, checksum] = frame;
  if (frame.length !== 4 || type !== dfuStatusType || length !== 0 ||
      ((flags + type + checksum) & 0xff) !== 0) return null;
  // Saved slots require app startup; the shortcut requires saved slots.
  return [0x40, 0x41, 0x43, 0x47].includes(flags) ? flags & 7 : null;
}
export function readNrfBootCapabilities(link) {
  return readDfuQuery(link, dfuBootCapabilityQuery, frame => {
    const mask = bootCapabilityMask(frame);
    return mask === null ? null : {current:Boolean(mask & 1), slots:Boolean(mask & 2), button:Boolean(mask & 4)};
  });
}

const infoFrame = frame => frame.length === 28 && [0x50, 0x8d, 1, 0x22].every((v, i) => frame[i] === v);
const profileFrame = frame => frame.length === 16 && [0x51, 0xcd, 0, 0xe2].every((v, i) => frame[i] === v);
const imageFrame = frame => frame.length === 16 && [0x52, 0xcd, 0, 0xe1].every((v, i) => frame[i] === v);

export async function readUsbLoader(port,assertCurrent) {
  const link=new SerialLink(port);
  await link.open();
  try {
    assertCurrent();
    const report=await readNrfDfuInfo(link,{assertCurrent});
    assertCurrent();
    // Older normal loaders can still be identified by their INFO_UF2 file.
    const info=report?.info;
    if(info && info.version<dfuProfileVersion && !info.signed && info.idle && !info.low && !info.bootLoop)return null;
    return report;
  } finally { await link.close(); }
}

export async function readNrfDfuInfo(link, {preflight = false, assertCurrent, image = true} = {}) {
  const report = await readDfuQuery(link, slipEncode([0x2c, dfuStatusType, 0, 0xc7]), escaped => {
    const frame = slipDecode(escaped);
    if (!infoFrame(frame)) return null;
    const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
    return {info: recoveryInfo(view, 4), failure: frame[17], diagnostics: diagnosticText(view, 16, frame[17])};
  }, preflight, assertCurrent);
  if (report?.info.version >= dfuProfileVersion) {
    report.info.profile = await readDfuQuery(link, slipEncode([0x2d, dfuStatusType, 0, 0xc6]), escaped => {
      const frame = slipDecode(escaped);
      if (!profileFrame(frame)) return null;
      const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
      // Builds without a board ID cannot qualify for accelerated writes.
      if (!view.getUint32(8, true)) return null;
      return dfuProfile(view, 4);
    }, preflight, assertCurrent);
    // The last update can fail even when the separate DFU error byte is clear.
    if (!report.failure && report.info.profile?.lastUpdateIssue) report.diagnostics = report.info.profile.lastUpdateIssue;
    // The loader checks the entire application. Allow a slow response on
    // diagnostics only, never delay transfer preflight or startup requests.
    if (image && !preflight && report.info.profile && report.info.idle && report.info.version > dfuProfileVersion) {
      const result = await readDfuQuery(link, slipEncode([0x2e, dfuStatusType, 0, 0xc5]), escaped => {
        const frame = slipDecode(escaped);
        if (!imageFrame(frame)) return null;
        return dfuImage(new DataView(frame.buffer, frame.byteOffset, frame.byteLength), 4);
      }, false, assertCurrent, 2000, 1);
      if (result) report.info.image = result;
    }
  }
  return report;
}

// INFO can take over 200 ms on a RAK3401 with a full application. Allow
// the same response window before START as during initial identification.
async function readDfuQuery(link, query, parse, preflight = false, assertCurrent, timeout = 500, attempts = 2) {
  const pending = [];
  const byteLimit = 256;
  let budget = byteLimit;
  try {
    if (!preflight) await link.port.setSignals({dataTerminalReady:true, requestToSend:false});
    if (link.buffer) link.buffer.length = 0;
    // USB can enumerate before the BLE handoff finishes. Retry a silent
    // read-only query once, never a partial reply or a startup command.
    for (let attempt = 0; attempt < attempts; attempt++) {
      assertCurrent?.();
      await link.write(query);
      const deadline = performance.now() + timeout;
      for (let remaining = timeout; remaining > 0 && budget > 0; remaining = deadline - performance.now()) {
        const bytes = await link.read(remaining, budget);
        if (!bytes.length) break;
        if (bytes.length > budget) return null;
        budget -= bytes.length;
        for (const frame of slipFrames(pending, bytes)) {
          const report = parse(frame);
          if (report !== null) return report;
        }
      }
      if (budget !== byteLimit) break;
    }
  } catch (error) {
    // A diagnostic probe can disappear while enumerating. A failed transfer
    // preflight must not continue on a lost port or invalid report.
    if (preflight) throw error;
  }
  return null;
}

// OTAFIX extension: return to an already valid application only while all
// update transports are idle. Sequence zero leaves older idle bootloaders'
// expected sequence (one) untouched. The extension never advances it either.
// No ACK can prove support or startup; the caller must read the returning app.
export async function bootNrfApplication(link, slot = 'current') {
  if (!['current', 'A', 'B'].includes(slot)) fail('Choose current firmware, slot A or slot B.');
  await link.port.setSignals({dataTerminalReady:true,requestToSend:false});
  const command=Uint8Array.from([...words(6),...new TextEncoder().encode(slot === 'current' ? 'OTAFIX-EXIT1' : 'OTAFIX-SLOT' + slot)]);
  await link.write(hciPacket(command,0));
}

// A bundled updater is still one application BIN on the wire. The device
// checks the entire BIN at START, before it can run any embedded updater.
function nrfApplicationPayload(pkg) {
  return pkg?.kind==='application' && pkg.mode===4 && pkg.sdSize===0 && pkg.blSize===0 &&
    pkg.appSize>0 && pkg.appSize===pkg.payload?.length;
}
const bundledLoader = /with[-_]bootloader|bootloader[-_]updater/i;

export function checkNrfApplicationCapacity(pkg,info) {
  if (!nrfApplicationPayload(pkg) || !info?.idle || !Number.isSafeInteger(info.capacity) ||
      info.capacity<0 || pkg.appSize<=info.capacity) return;
  const advice=bundledLoader.test(pkg.name)
    ? 'Choose the matching application without the bundled bootloader.'
    : 'Choose a smaller build.';
  fail('The application needs '+pkg.appSize+' bytes. The bootloader allows '+info.capacity+' bytes. '+advice);
}

// Check the same init packet before a factory erase as before sending the
// application itself. A ZIP that fits can still target a different SoftDevice.
export function checkNrfApplicationTarget(pkg,profile) {
  const init=new DataView(pkg.init.buffer,pkg.init.byteOffset,pkg.init.byteLength);
  const required=Array.from({length:init.getUint16(8,true)},(_,i)=>init.getUint16(10+2*i,true));
  if(init.getUint16(0,true)!==0x52||!required.length)fail('OTAFIX requires an nRF52 ZIP with a SoftDevice list.');
  if(!required.includes(0xfffe)&&!required.includes(profile.fwid))fail('The application is incompatible with the installed SoftDevice (0x'+profile.fwid.toString(16)+'). Choose a matching ZIP.');
}

export async function flashNrf(link, pkg, onProgress, {delay = sleep, now = Date.now, ackTimeoutMs = 10000, activationCheck = null, checkProfile, requireProfile = false, beforeErase} = {}) {
  if(!Number.isInteger(ackTimeoutMs)||ackTimeoutMs<1||ackTimeoutMs>60000)fail('DFU acknowledgement timeout must be 1–60000 ms.');
  if(activationCheck!==null&&typeof activationCheck!=='function')fail('DFU activation check must be a function or null.');
  if (hash(pkg.payload) !== pkg.payloadHash || hash(pkg.init) !== pkg.initHash || nrfMetadataHash(pkg)!==pkg.metadataHash) fail('DFU bytes or component metadata changed after validation.');
  // A transport ACK confirms receipt of a packet, not flash validity or app
  // startup. Track accepted payload separately so timeout guidance can say
  // where the transfer stopped without claiming that the image is complete.
  let sequence = 0, acknowledgedBytes = 0;
  const receive = [];
  await link.port.setSignals({ dataTerminalReady: true, requestToSend: false });
  link.buffer.length = 0;
  function failureDetail(stage){
    const kind=['application','bootloader','softdevice','softdevice_bootloader'].includes(pkg.kind)?pkg.kind:'unknown';
    return Object.freeze({stage,acknowledgedBytes,totalBytes:pkg.payload.length,sequence,kind,erase:pkg.erase===true,activationWaitMs:activationWait});
  }
  function uncertainFailure(error,stage){
    if(error?.code==='NRF_DFU_ACK_TIMEOUT'&&error.nrfDfu?.stage===stage)return error;
    const detail=failureDetail(stage);
    if(error!==null&&(typeof error==='object'||typeof error==='function')){
      try{
        Object.defineProperty(error,'nrfDfu',{value:detail,enumerable:true,configurable:true});
        Object.defineProperty(error,'nrfDfuUncertain',{value:true,enumerable:true,configurable:true});
        if(error.nrfDfu===detail&&error.nrfDfuUncertain===true)return error;
      }catch{/* Non-extensible errors need a wrapper. */}
    }
    const message=typeof error?.message==='string'?error.message:String(error);
    const wrapped=new Error(message,{cause:error});
    if(typeof error?.name==='string')wrapped.name=error.name;
    if(error!=null&&'code' in Object(error))Object.defineProperty(wrapped,'code',{value:error.code,enumerable:true,configurable:true});
    wrapped.nrfDfu=detail;wrapped.nrfDfuUncertain=true;return wrapped;
  }
  async function readDfuStatus(timeoutMs=250){
    await link.write(dfuStatusQuery);
    const deadline=now()+timeoutMs;
    for(let remaining=timeoutMs;remaining>0;remaining=deadline-now()){
      const bytes=await link.read(remaining);
      if(!bytes.length)break;
      for(const frame of slipFrames(receive,bytes)){
        const status=parseDfuStatus(slipDecode(frame));
        if(status)return status;
      }
    }
    return null;
  }
  async function send(payload,stage) {
    sequence = (sequence + 1) & 7; const packet = hciPacket(payload, sequence);
    const firstDataBlock=stage==='data'&&acknowledgedBytes===0;
    const showTimeout=stage==='start'||firstDataBlock;
    const attempts=3,totalTimeout=attempts*ackTimeoutMs;
    const deadline=showTimeout?now()+totalTimeout:Infinity;
    // A prompt reply advances without briefly flashing a timeout countdown.
    let secondsShown=Math.ceil(totalTimeout/1000);
    if(firstDataBlock)onProgress(0,'Sending the first firmware block…',{preparing:true});
    for (let attempt = 0; attempt < attempts && now()<deadline; attempt++) {
      // Match the native CLI's bounded ten-second allowance for old
      // single-bank bootloaders which erase before acknowledging START.
      await link.write(packet); const until = Math.min(now()+ackTimeoutMs,deadline);
      for(let time=now();time<until;time=now()){
        if(showTimeout){
          const seconds=Math.ceil((deadline-time)/1000);
          if(seconds!==secondsShown){
            secondsShown=seconds;
            if(firstDataBlock){
              onProgress(0,'Waiting for the radio to acknowledge the first block. The flasher retries until the timer runs out.',{preparing:true,secondsRemaining:seconds});
            }else onProgress(0,`Waiting for DFU start · ${seconds}s until timeout.`,{preparing:true});
          }
        }
        for(const escaped of slipFrames(receive,await link.read(Math.min(100,until-time)))){
          const frame=slipDecode(escaped);
          if(parseDfuStatus(frame)||bootCapabilityMask(frame)!==null||infoFrame(frame)||profileFrame(frame)||imageFrame(frame))continue;
          if(parseAck(frame)===((sequence+1)&7))return;
        }
      }
    }
    const error=new Error(`DFU did not acknowledge packet ${sequence}. No reset will be attempted.`);
    error.code='NRF_DFU_ACK_TIMEOUT';
    error.nrfDfu=failureDetail(stage);
    throw error;
  }
  async function waitWithProgress(milliseconds,report){
    for(let remaining=milliseconds;remaining>0;){
      report(Math.ceil(remaining/1000));
      const interval=Math.min(1000,remaining);await delay(interval);remaining-=interval;
    }
  }
  const pages=Math.ceil(pkg.payload.length/4096)+1;
  const readinessTimeout=60000;
  const legacyPreparationWait=10000;
  const estimatedEraseWait=Math.min(30000,Math.max(500,Math.ceil(pages*89.7)));
  const activationWait=estimatedEraseWait+Math.ceil(pages*204.8);
  async function waitForDfuStatus(expected,phase,deadline){
    for(let time=now();time<deadline;time=now()){
      const next=Math.min(time+1000,deadline);
      onProgress(0,`${phase} · checking the bootloader · ${Math.ceil((deadline-time)/1000)}s until timeout.`,{preparing:true});
      if(await readDfuStatus(Math.min(250,deadline-time))===expected)return;
      await delay(Math.max(0,next-now()));
    }
    fail(`The bootloader did not report readiness within ${readinessTimeout/1000} seconds. No firmware data was sent.`);
  }
  // Confirm support and an idle session before allowing a readiness reply to
  // shorten the wait. A legacy loader simply stays silent on this request.
  onProgress(0,'Waiting for DFU start…',{preparing:true});
  const bootloaderStatus=await readDfuStatus();
  if(bootloaderStatus&&bootloaderStatus!=='idle')fail('The bootloader already has a DFU operation in progress. Re-enter DFU mode before trying again.');
  const applicationPayload=nrfApplicationPayload(pkg);
  const installableApp=applicationPayload&&!pkg.erase&&!pkg.expert&&!/^R_/i.test(pkg.name);
  const applicationOnly=installableApp&&!bundledLoader.test(pkg.name);
  // OTAFIX 2.4.16 reports capabilities and profile instead of the older
  // readiness states. Its USB ACK follows synchronous processing of each
  // packet, including any page erase. Never infer this from the USB ID.
  let profileConfirmed=false,info;
  if(!bootloaderStatus&&applicationPayload){
    const report=await readNrfDfuInfo(link,{preflight:!requireProfile&&!beforeErase,image:false});
    info=report?.info;
    if(info?.version>=dfuProfileVersion&&info.serial){
      if(!info.idle)fail('The bootloader is busy. Wait for the current update to finish.');
      if(info.low)fail('The bootloader reports low voltage. Connect power and restart the radio.');
      try{checkNrfApplicationCapacity(pkg,info);}
      catch(error){onProgress(0,'Application not sent. Choose a smaller build.');throw error;}
      if(info.signed&&pkg.dfuVersion!==0.8)fail('This bootloader requires a signed application ZIP.');
      const profile=info.profile;
      if(installableApp&&(applicationOnly||requireProfile)&&profile&&!profile.recovery){
        checkNrfApplicationTarget(pkg,profile);
        checkProfile?.(profile,info);
        profileConfirmed=true;
      }
    }
  }
  if(requireProfile&&(!profileConfirmed||!checkProfile))fail('Cannot confirm the returning DFU radio. Select the same port again. No firmware was sent.');
  // A bundled updater can pass the return check but still needs legacy timing.
  const pacedByAck=applicationOnly&&profileConfirmed;
  if(pacedByAck)onProgress(0,'OTAFIX ready. Starting the transfer…',{preparing:true});
  // The erase helper also has its own preflight. Recheck the pending final
  // application against that live response immediately before START.
  beforeErase?.(info);
  try{await send(words(3,pkg.mode,pkg.sdSize,pkg.blSize,pkg.appSize),'start');}
  catch(error){
    // START may have been accepted and triggered an erase even if the host
    // could not write/read or parse its acknowledgement. Keep the connection
    // stable for the estimated erase time, then report the failure.
    await waitWithProgress(estimatedEraseWait,seconds=>onProgress(0,`Preparation unconfirmed; waiting before closing USB · about ${seconds}s remaining. Keep USB and power connected.`,{preparing:true}));
    throw uncertainFailure(error,'start');
  }
  const preparationDeadline=now()+readinessTimeout;
  if(bootloaderStatus)await waitForDfuStatus('ready-for-init','Preparing DFU',preparationDeadline);
  else if(!pacedByAck)await waitWithProgress(legacyPreparationWait,secondsRemaining=>onProgress(0,'Preparing the radio. Writing starts automatically.',{preparing:true,secondsRemaining}));
  onProgress(0,'Sending firmware metadata…',{preparing:true});
  const initPadding = pkg.dfuVersion === 0.8 ? new Uint8Array((-pkg.init.length) & 3) : [0, 0];
  await send(Uint8Array.from([...words(1),...pkg.init,...initPadding]),'init');
  // Some bootloaders validate INIT before erasing. Be sure they can accept
  // payload data as well as the preceding metadata before transmitting it.
  if(bootloaderStatus)await waitForDfuStatus('ready-for-data','Preparing DFU flash space',preparationDeadline);
  else if(!pacedByAck)await delay(205);
  for (let offset = 0; offset < pkg.payload.length; offset += 512) {
    const end = Math.min(offset + 512,pkg.payload.length); await send(Uint8Array.from([...words(4),...pkg.payload.subarray(offset,end)]),'data'); acknowledgedBytes=end;
    onProgress(end / pkg.payload.length * .95,'Writing DFU'); if (!pacedByAck && (offset / 512 + 1) % 8 === 0) await delay(205);
  }
  if(!pacedByAck)await delay(205);
  try{await send(words(5),'activate');}
  catch(error){
    // STOP might have reached the bootloader even if the serial write, read,
    // acknowledgement parse, or timeout failed. Keep the link and power
    // stable for the full conservative activation interval; the outcome is
    // still unknown and must not be auto-retried.
    await waitWithProgress(activationWait,seconds=>onProgress(.95,`Activation unconfirmed; waiting before closing USB · about ${seconds}s remaining. Keep USB and power connected.`));
    throw uncertainFailure(error,'activate');
  }
  // STOP was acknowledged. The transfer is at 100%, but even an ACK cannot
  // establish that the bootloader has finished applying the firmware.
  const reportActivation=message=>onProgress(1,message,{transferAcknowledged:true});
  const activationMessage='Activating firmware. Keep USB and power connected until Done.';
  if(activationCheck&&applicationOnly){
    const started=now();let ready=false;
    // Native USB readiness checks may close the owned DFU link only after a
    // settings-page guard. The callback must prove the exact returning app;
    // it cannot infer completion from STOP's early transport acknowledgement.
    reportActivation('Waiting for the application to restart. Keep USB and power connected until Done.');
    await delay(250);
    const elapsed=()=>{const value=now()-started;return Number.isFinite(value)&&value>=0?value:0;};
    try{ready=await activationCheck({link,pkg,maxWaitMs:Math.max(0,activationWait-elapsed()),onProgress:(value,message)=>reportActivation(String(message??value))})===true;}
    catch{/* A failed optional readiness check never removes the safety wait. */}
    if(!ready){reportActivation(activationMessage);await delay(Math.max(0,activationWait-elapsed()));}
  }else{reportActivation(activationMessage);await delay(activationWait);}
  reportActivation('DFU transfer completed. Application / installed bootloader remains unverified.');
}

// Arduino TinyUSB's native-CDC reboot state machine is 2 -> 3 -> 1 -> 0
// (DTR is bit 0, RTS bit 1). Windows usbser.sys needs DTR re-applied after
// each combined signal update to flush the control request reliably. Keep
// 115200 throughout: a 1200-baud SET_LINE_CODING can leave older S3 USB
// endpoints stalled. This requests handoff only; the caller must explicitly
// select the same radio's ROM port and independently verify its chip identity.
function pendingTinyUsbHandoff(error,operation){
  const name=typeof error?.name==='string'?error.name:'Error',message=typeof error?.message==='string'?error.message:String(error||'TinyUSB control request was interrupted.');
  if(/^(?:NotAllowedError|SecurityError|PermissionDeniedError|AccessDeniedError)$/i.test(name)||/permission|access(?:\s+is)?[\s_-]*denied|not[\s_-]*allowed|security|unauthori[sz]ed|\b(?:EACCES|EPERM)\b/i.test(message))return error;
  // Arduino may reset before the final zero-state control transfer is ACKed.
  // Preserve the original failure and still throw: this only authorizes the
  // caller to present a pending handoff, never to claim ROM or repeat a reset.
  const pending=new Error(message,{cause:error});pending.name=name;
  pending.tinyUsbHandoffPending=true;
  pending.tinyUsbHandoffEvidence=Object.freeze({sequence:'2-3-1-0',phase:'final-zero',operation,baudRate:115200,priorPhasesComplete:true,romVerified:false});
  return pending;
}
export async function enterTinyUsbBootloader(port,{delay=sleep}={}) {
  try {
    await port.open({baudRate:115200,flowControl:'none'});
    const phases=[[false,false],[false,true],[true,true],[true,false],[false,false]];
    for(const [index,[dataTerminalReady,requestToSend]] of phases.entries()) {
      try{await port.setSignals({dataTerminalReady,requestToSend});}
      catch(error){throw index===phases.length-1?pendingTinyUsbHandoff(error,'combined-control'):error;}
      try{await port.setSignals({dataTerminalReady});}
      catch(error){throw index===phases.length-1?pendingTinyUsbHandoff(error,'dtr-flush'):error;}
      await delay(100);
    }
  } finally { await port.close().catch(() => {}); }
}

// User gesture only. A re-enumerated port is never silently substituted.
// Keep the public entry point for callers, but only nRF52 uses a baud touch.
function pendingNrf52Handoff(error){
  const name=typeof error?.name==='string'?error.name:'Error',message=typeof error?.message==='string'?error.message:String(error||'nRF52 control request was interrupted.');
  if(/^(?:NotAllowedError|SecurityError|PermissionDeniedError|AccessDeniedError)$/i.test(name)||/permission|access(?:\s+is)?[\s_-]*denied|not[\s_-]*allowed|security|unauthori[sz]ed|\b(?:EACCES|EPERM)\b/i.test(message))return error;
  // The final falling DTR edge can reboot native USB before its control
  // request is acknowledged. Earlier phases must already have completed.
  // A pending handoff is not proof of DFU and never authorizes another reset.
  if(!/^(?:NetworkError|NotFoundError)$/i.test(name)&&!/failed to set control signals|(?:device|port|usb|endpoint)[^\r\n]*(?:disconnect|removed|lost|not found|no longer available)/i.test(message))return error;
  const pending=new Error(message,{cause:error});pending.name=name;
  pending.nrf52HandoffPending=true;
  pending.nrf52HandoffEvidence=Object.freeze({sequence:'1200-dtr-fall',phase:'final-dtr-low',operation:'control-lines',baudRate:1200,priorPhasesComplete:true,dfuVerified:false});
  return pending;
}
export async function touch1200(port, kind, {delay=sleep}={}) {
  if(!['nrf52','tinyusb'].includes(kind))fail('Choose an explicit nRF52 or TinyUSB bootloader handoff.');
  if(kind==='tinyusb')return enterTinyUsbBootloader(port,{delay});
  try {
    await port.open({ baudRate: 1200 });
    await port.setSignals({ dataTerminalReady: true, requestToSend: false }); await delay(100);
    try{await port.setSignals({ dataTerminalReady: false, requestToSend: false });}
    catch(error){throw pendingNrf52Handoff(error);}
  } finally { await port.close().catch(() => {}); }
}
