import assert from 'node:assert/strict';
import {createHash, createPrivateKey, createPublicKey, verify} from 'node:crypto';
import {createServer} from 'node:http';
import {join} from 'node:path';
import {readFile, readdir} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {after, before, test} from 'node:test';
import {chromium} from 'playwright';
import {BOOTLOADER_REPOSITORY} from '../../src/bootloader-catalog.js';
import {nrfPackage} from '../../src/firmware.js';
import {slipDecode} from '../../src/serial.js';
import {publicFromPrivate,sealBackup} from '../../src/meshcore.js';
import {bootloaderUf2,legacyZip,trackerBootloader} from '../fixtures/legacy-dfu.js';
import {heltecReport, loaderSnapshot} from '../fixtures/loader-selection.js';

const dist = new URL('../../dist/', import.meta.url);
const site = new URL('http://127.0.0.1:4173/meshfirmware/');
const ipLookup = 'https://get.geojs.io/v1/ip/geo.json';
let browser;
let siteFiles;

before(async () => {
  const assets = await readdir(new URL('assets/', dist));
  siteFiles = new Set(['index.html', 'convert.html', 'catalog.json', 'reader/field-guides.json', ...assets.map(name => 'assets/' + name)]);
  browser = await chromium.launch();
});
after(async () => { await browser?.close(); });

async function openSite(t, address = site) {
  const context = await browser.newContext({serviceWorkers: 'block'});
  t.after(() => context.close());
  const unexpected = [];
  const requests = [];
  await context.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    const relative = url.pathname.slice(address.pathname.length) || 'index.html';
    const headers = await request.allHeaders();
    const body = request.postData();
    requests.push([request.url(), body, JSON.stringify(headers)]);
    const get = request.method() === 'GET' && body === null;
    if (get && url.href === ipLookup) {
      // Nearby scopes can request approximate location independently of signing.
      await route.fulfill({status: 503, headers: {'access-control-allow-origin': '*'}});
    } else if (get && url.href === 'https://api.meshcore.nz/api/v1/config') {
      await route.fulfill({status: 503, headers: {'access-control-allow-origin': '*'}});
    } else if (get && url.origin === 'https://tile.openstreetmap.org' && /^\/\d+\/\d+\/\d+\.png$/.test(url.pathname)) {
      const clearTile = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jT1sAAAAASUVORK5CYII=', 'base64');
      await route.fulfill({contentType:'image/png',body:clearTile});
    } else if (get && url.origin === address.origin && url.pathname.startsWith(address.pathname) &&
      (!url.search || (relative === 'index.html' && url.search === address.search)) && siteFiles.has(relative)) {
      await route.fulfill({path: fileURLToPath(new URL(relative, dist))});
    } else {
      unexpected.push(`${request.resourceType()} from ${url.origin}`);
      await route.abort();
    }
  });
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', error => errors.push(error.name));
  return {page, context, verifyTraffic(secrets = []) {
    assert.deepEqual(errors, [], 'The built app reported an uncaught browser error');
    assert.deepEqual(unexpected, [], 'Unexpected request outside static resources and the unrelated IP lookup');
    assert.ok(requests.length > 1, 'The built site made no observable resource requests');
    assert.ok(!requests.flat().some(value => value && secrets.some(secret => value.includes(secret))),
      'A request contained signing material');
  }};
}

async function visit(page, address = site) {
  await page.goto(address.href);
  await page.waitForFunction(() => /artifacts.*snapshot/.test(document.getElementById('catalog-status').textContent));
}

test('the version picker offers previews alongside the stable default', {timeout: 15000}, async t => {
  const {page,verifyTraffic}=await openSite(t);
  const hardware='Seeed Studio SenseCAP T1000-E';
  const stable='v1.19.0.1-halo-keymind-cascade-dev-01234567', preview='v1.19.0.2-preview.2';
  const items=[stable,preview].map(version=>{
    const name=`t1000e_companion_radio_full-${version}.zip`;
    return {project:'MeshCore',provider:'Keymind Cascade',hardware,role:'companionFull',architecture:'nrf52',
      action:'flash',version,name,url:`https://example.test/${name}`};
  });
  await page.route('**/catalog.json',route=>route.fulfill({json:{generatedAt:new Date().toISOString(),warnings:[],items}}));
  await visit(page);
  await page.locator('#firmware-choices > summary').click();
  await page.locator('#hardware').selectOption(hardware);
  await page.locator('#role').selectOption('companionFull');
  const versions=page.locator('#version');
  assert.equal(await versions.inputValue(),stable);
  assert.equal(await versions.locator('optgroup[label="Previews"] option').textContent(),'1.19.0.2 Preview 2');
  await page.locator('#advanced-options > summary').click();
  await versions.selectOption(preview);
  assert.equal(await versions.inputValue(),preview);
  assert.match(await page.locator('#artifact option:checked').textContent(),/preview\.2/);
  verifyTraffic();
});

test('built flasher matches a shared USB DFU port and forgets its bootloader on disconnect',async t=>{
  const {page,verifyTraffic}=await openSite(t);
  await page.route('**/catalog.json',route=>route.fulfill({json:{
    items:[],warnings:[],generatedAt:new Date().toISOString(),bootloaderCatalog:loaderSnapshot(),
  }}));
  const {info,profile}=heltecReport('t114');
  await page.addInitScript(({info,profile})=>{
    const serial=new EventTarget(),writes=[];
    let rx;
    const port={
      getInfo:()=>({usbVendorId:0x239a,usbProductId:0x0071}),
      async open({baudRate}){
        if(baudRate!==115200)throw Error('Unexpected baud rate');
        this.readable=new ReadableStream({start(controller){rx=controller;}});
        this.writable=new WritableStream({write(bytes){
          writes.push([...bytes]);
          const reply=bytes[1]===45?[81,205,0,226,...profile]:[80,141,1,34,...info,1,...Array(11).fill(0)];
          rx.enqueue(Uint8Array.of(192,...reply,192));
        }});
      },
      async setSignals(){},async close(){},
    };
    serial.requestPort=async()=>port;
    Object.defineProperty(navigator,'serial',{value:serial});
    window.profileWrites=writes;
    window.unplugLoader=()=>serial.dispatchEvent(Object.assign(new Event('disconnect'),{port}));
  },{info:[...info],profile:[...profile]});
  await visit(page);
  await page.locator('#select-port').click();
  await page.locator('#detected-loader-status').waitFor({timeout:5000});
  assert.match(await page.locator('#detected-loader-status').textContent(),/Heltec T114.*up to date/);
  assert.match(await page.locator('#bootloader-source').inputValue(),/heltec_t114_bootloader/);
  assert.equal(await page.locator('#hardware').inputValue(),'');
  assert.deepEqual(await page.evaluate(()=>window.profileWrites),[[192,44,13,0,199,192],[192,45,13,0,198,192]]);
  await page.evaluate(()=>window.unplugLoader());
  assert.ok(await page.locator('#detected-loader').isHidden());
  assert.equal(await page.locator('#bootloader-source').inputValue(),'');
  verifyTraffic();
});

async function loadApplicationZip(page, payload) {
  await page.locator('#firmware-choices > summary').click();
  await page.locator('#provider').selectOption('Custom');
  await page.locator('#firmware-file').setInputFiles({
    name: 'fixture-app.zip', mimeType: 'application/zip', buffer: Buffer.from(legacyZip(payload, 'application'))
  });
  await page.locator('#advanced-options > summary').click();
  await page.locator('#dfu-key-options:visible > summary').click();
}

async function downloadFrom(page, selector) {
  const [file] = await Promise.all([page.waitForEvent('download'), page.locator(selector).click()]);
  return {name: file.suggestedFilename(), bytes: await readFile(await file.path())};
}

test('display font link opens the loader on a fresh visit and accepts only compatible ZIPs', {timeout:20000}, async t=>{
  const address=new URL('#display-font',site);
  const {page,verifyTraffic}=await openSite(t,address);
  await page.setViewportSize({width:390,height:844});
  await visit(page,address);
  const panel=page.locator('#display-font');
  const picker=page.locator('#font-zip');
  await picker.waitFor({state:'visible',timeout:3000});
  assert.ok(await panel.evaluate(p=>p.open&&p.closest('#advanced-options').open));
  assert.ok(await picker.evaluate(p=>p.getBoundingClientRect().top>=0&&p.getBoundingClientRect().bottom<=innerHeight));
  assert.ok(await page.locator('#font-check').isHidden());
  assert.ok(await page.locator('#font-editor').isHidden());
  const provider=await page.locator('#provider').inputValue();
  const payload=Buffer.alloc(1024);
  const chooseZip=()=>picker.setInputFiles({name:'screen.zip',mimeType:'application/zip',buffer:Buffer.from(legacyZip(payload,'application'))});
  await chooseZip();
  await page.locator('#font-zip-error').waitFor({state:'visible',timeout:3000});
  assert.equal(await page.locator('#provider').inputValue(),provider);
  assert.ok(await page.locator('#font-editor').isHidden());
  await page.locator('#display-font > summary').click();
  await page.goto(new URL('#advanced-options',site).href);
  await panel.waitFor({state:'hidden',timeout:3000});
  await page.goBack();
  await picker.waitFor({state:'visible',timeout:3000});
  payload.write('MCDISPLAYFONT01',256);
  await chooseZip();
  await page.locator('#font-preview').click({timeout:3000});
  await page.locator('#font-use').waitFor({timeout:3000});
  assert.equal(await page.locator('#provider').inputValue(),'Custom');
  assert.ok(await picker.isHidden());
  assert.match(await page.locator('#font-usage').textContent(),/1026 characters/);
  verifyTraffic();
});

test('nRF52 display preview, ZIP download and restore stay local', {timeout:20000}, async t=>{
  const {page,verifyTraffic}=await openSite(t);
  const payload=Buffer.alloc(1024);
  payload.write('MCDISPLAYFONT01',256);
  const source=Buffer.from(legacyZip(payload,'application'));
  await visit(page);
  await page.locator('#firmware-choices > summary').click();
  await page.locator('#provider').selectOption('Custom');
  await page.locator('#firmware-file').setInputFiles({
    name:'screen.zip',mimeType:'application/zip',buffer:source
  });
  await page.locator('#advanced-options > summary').click();
  await page.locator('#display-font > summary').click();
  await page.locator('#font-preview').click();
  await page.locator('#font-use').waitFor();
  assert.match(await page.locator('#font-usage').textContent(),/1026 characters/);
  await page.locator('#font-subset').selectOption('ascii');
  assert.ok(await page.locator('#font-use').isHidden());
  await page.locator('#font-extra').fill('Ω');
  await page.locator('#font-preview').click();
  await page.locator('#font-use').click();
  const file=await downloadFrom(page,'#font-save');
  const pkg=nrfPackage(file.name,file.bytes);
  assert.equal(pkg.payload.length,1024+96*11);
  assert.equal(Buffer.from(pkg.payload).readUInt32LE(276),96);
  assert.equal(await page.locator('#image-sha').textContent(),pkg.sha256);
  await page.locator('#font-restore').click();
  await page.locator('#font-save').waitFor({state:'hidden'});
  assert.equal(await page.locator('#image-sha').textContent(),createHash('sha256').update(source).digest('hex'));
  verifyTraffic();
});

test('radio presets keep the LoRa base intact in a downloaded V2 application ZIP', {timeout:20000}, async t=>{
  const {page,verifyTraffic}=await openSite(t);
  const payload=Buffer.alloc(1024),tail=payload.length-56;
  payload.write('MCRDEFAULTS0002',128);
  payload.write('mOTALay1',tail-24);
  payload.set([1,16,24,0],tail-16);
  payload.writeUInt32LE(0x26000,tail-12);
  payload.writeUInt32LE(0xed000,tail-8);
  payload.writeUInt32LE(0xed000,tail-4);
  payload.write('EndF',tail);payload.writeUInt32LE(tail,tail+4);
  createHash('sha256').update(payload.subarray(0,tail)).digest().copy(payload,tail+8,0,8);
  payload.writeUInt32LE(0x01130001,tail+16);payload.write('Heltec_t114',tail+24);
  await visit(page);
  await page.locator('#firmware-choices > summary').click();
  await page.locator('#provider').selectOption('Custom');
  await page.locator('#firmware-file').setInputFiles({
    name:'preset.zip',mimeType:'application/zip',buffer:Buffer.from(legacyZip(payload,'application'))
  });
  await page.locator('#advanced-options > summary').click();
  await page.locator('#radio-defaults > summary').click();
  await page.locator('#radio-defaults-load').click();
  await page.locator('#radio-defaults-enabled').check();
  assert.ok(await page.locator('#radio-defaults-usb-option').isHidden());
  await page.locator('#radio-defaults-frequency').fill('869.525');
  await page.locator('#radio-defaults-apply').click();
  const {bytes,name}=await downloadFrom(page,'#radio-defaults-download');
  const result=Buffer.from(nrfPackage(name,bytes).payload);
  assert.deepEqual(result.subarray(0,payload.length),payload);
  assert.equal(result.subarray(payload.length,payload.length+4).toString(),'RDF2');
  assert.equal(result.readUInt32LE(payload.length+20),869525000);
  verifyTraffic();
});

// Check the viewport before a Playwright click can scroll the button itself.
async function expectActionNearTop(page,id){
  await page.waitForFunction(id=>{
    const target=document.querySelector('button.next-action');
    if(target?.id!==id)return false;
    const rect=target.getBoundingClientRect();
    return rect.top>=0 && rect.top<60 && rect.bottom<=innerHeight;
  },id,{timeout:4000});
}

for (const [mode,title] of [
  ['legacy','Bluefy reconnects a T1000-E during identification, backs it up, then updates and checks settings'],
  ['bootloader','Bluefy offers a newer bootloader, backs up and sends only its 40 KiB over Secure DFU'],
  ['directLoader','Bluetooth DFU without a backup asks before using application flash and can cancel or continue'],
  ['failedBackup','Bluefy can continue a bootloader update after a failed Companion backup only with confirmation'],
  ['loadBootloader','Bluefy Load bootloader ZIP switches the main action and sends only the selected bootloader'],
  ['currentBootloader','Bluefy Load bootloader ZIP shows an installed version without sending the Companion app'],
  ['customBootloader','Bluefy backs up and sends only the bootloader from a local ZIP without fetching the release'],
  ['lostBootloader','Bluefy can verify the bootloader after a missing final receipt without repeating the update'],
  ['reloadFinal','Bluefy reload during a missing final receipt offers verification before another DFU connection'],
  ['stoppedHandoff','Bluefy can reconnect to the application after a stopped bootloader handoff'],
  ['lostFinal','Bluefy verifies the running app after a missing final receipt without resending the image'],
  ['cancel','Bluefy cancels an interrupted update on the same bootloader before erase'],
  ['interrupted','Bluefy keeps retry visible after an interruption once cancellation is unavailable'],
  ['diagnostics','Bluefy reads the last DFU fault without a firmware or Companion connection'],
  ['local','Bluefy updates a T1000-E from a custom ZIP and checks settings'],
  ['trial','Bluefy automatically stages a slot trial and checks promotion on reconnect'],
  ['protected','Bluefy backs up the T1000-E and uses in-place DFU below an occupied recovery page'],
]) test(title, {timeout: 30000}, async t => {
  const trial=mode==='trial',protectedPage=mode==='protected',local=mode==='local';
  const hardware='Seeed Studio SenseCAP T1000-E', version='v1.19.0.1-fixture';
  const payload=Buffer.from(Array.from({length:8196},(_,index)=>index&255));
  payload.writeUInt32LE(0x20020000,0);
  payload.writeUInt32LE(0x27009,4);
  if(trial){
    const tail=payload.length-56;
    payload.write('MC2TRAP1',48);payload.write('mOTALay1',tail-24);
    payload.fill(0,tail);payload.write('EndF',tail);payload.writeUInt32LE(tail,tail+4);
    createHash('sha256').update(payload.subarray(0,tail)).digest().copy(payload,tail+8,0,8);
    payload.writeUInt32LE(0x01190001,tail+16);payload.write('t1000e',tail+24);
  }
  const bytes=Buffer.from(legacyZip(payload,'application',{},{softDeviceId:0x123}));
  const name=`t1000e_companion_radio_full-${version}.zip`, url=`https://example.test/${name}`;
  const publishedName=local?'t1000e_companion_radio_full-v1.18.0.1.zip':name;
  const provider='Keymind Cascade',role='companionFull',address=new URL(site);
  const customBootloader=mode==='customBootloader';
  const direct=mode==='directLoader',release=direct?'2.4.20':'2.4.17';
  const selfUpdate=mode==='bootloader'||mode==='lostBootloader'||mode==='loadBootloader'||mode==='failedBackup'||customBootloader||direct,bl=trackerBootloader(direct?0x020414ff:undefined);
  const tag='v0.11.0-OTAFIX'+release,repo=`https://github.com/${BOOTLOADER_REPOSITORY}`;
  const releaseUrl=`${repo}/releases/tag/${tag}`,download=`${repo}/releases/download/${tag}/`;
  const zipName=`t1000_e_bootloader-${tag}_s140_7.3.0.zip`;
  const zip={name:zipName,url:download+zipName,size:bl.zip.length,sha256:createHash('sha256').update(bl.zip).digest('hex')};
  const bootloaderCatalog={schemaVersion:1,checkedAt:'2026-12-01T00:00:00Z',
    release:{tag_name:tag,html_url:releaseUrl,draft:false,prerelease:false,assets:[
      {name:'bootloader-manifest.json',browser_download_url:download+'bootloader-manifest.json',size:100,digest:'sha256:'+'b'.repeat(64)},
      {name:zip.name,browser_download_url:zip.url,size:zip.size,digest:'sha256:'+zip.sha256},
    ]},manifest:{schemaVersion:1,repository:BOOTLOADER_REPOSITORY,tag,version:release,releaseUrl,prerelease:false,profiles:[
      {id:'t1000_e',label:hardware,meshcoreHardware:['t1000e'],deviceName:'T1KE_DFU',storage:'internal',files:{zip}},
    ]}};
  const {page,context,verifyTraffic}=await openSite(t,address);
  const sha256=createHash('sha256').update(bytes).digest('hex');
  const item={project:'MeshCore',provider,hardware,role,version:local?'v1.18.0.1':version,architecture:'nrf52',
    action:'flash',name:publishedName,url:`https://example.test/${publishedName}`};
  await context.route('**/catalog.json',route=>route.fulfill({json:{generatedAt:'2026-12-01T00:00:00Z',warnings:[],bootloaderCatalog,items:[{...item,sha256}]}}));
  let loaderRequests=0;
  if((selfUpdate&&!customBootloader)||mode==='legacy'||mode==='currentBootloader')await context.route(zip.url,route=>{
    loaderRequests++;
    return route.fulfill({body:bl.zip,headers:{'access-control-allow-origin':'*'}});
  });
  if(!selfUpdate&&!local)await context.route(url,route=>route.fulfill({body:bytes,headers:{'access-control-allow-origin':'*'}}));
  await context.route('**/firmware/index.json',route=>route.fulfill({status:404}));
  await page.setViewportSize({width:390,height:844});
  await page.addInitScript(({imageLength,version,key,trial,protectedPage,imageHash,savedCustom,selfUpdate,currentBootloader,cancel,interrupted,lostFinal,reloadFinal,direct})=>{
    Object.defineProperties(navigator,{
      platform:{value:'iPhone'},userAgent:{value:'Mozilla/5.0 (iPhone) Bluefy'},maxTouchPoints:{value:5},
    });
    delete Navigator.prototype.serial;
    if(savedCustom)localStorage.setItem('meshfirmware.selections',JSON.stringify(savedCustom));
    const radio=Object.assign(new EventTarget(),{name:'T1KE_DFU',id:'fixture-t1000-dfu'}),control=new EventTarget();
    const objects=[null,{maximum:256,offset:0,crc:0},{maximum:4096,offset:0,crc:0}];
    const result=window.dfuFixture={chooser:0,connections:0,rejections:0,resumedAt:null,firstRetryReceiptInterval:null,received:[],packetLengths:[],activated:sessionStorage.getItem('fixture-activated')==='yes'};
    const continueTransfer=new Promise(resolve=>{window.continueDfuTransfer=resolve;});
    let selected,interval,packetCount;
    const notify=(op,status,...words)=>{
      const value=new DataView(new ArrayBuffer(3+4*words.length));
      [0x60,op,status].forEach((byte,index)=>value.setUint8(index,byte));
      words.forEach((word,index)=>value.setUint32(3+index*4,word,true));
      control.value=value;control.dispatchEvent(new Event('characteristicvaluechanged'));
    };
    control.startNotifications=async()=>{};
    control.writeValue=async bytes=>{
      const [op,arg]=bytes;
      if(op===1||op===6)selected=arg;
      if(op===1||op===2)packetCount=0;
      if(op===2)interval=arg;
      const object=objects[selected];
      if(direct&&op===0xd0)notify(op,1,1);
      else if(direct&&op===0xd2)notify(op,1,0x00017501,820*1024,0x020413ff);
      else if(direct&&op===0xd4)notify(op,1,0x0123b101,0x3ff78eb5,0);
      else if(direct&&op===0xd6)notify(op,1,0x101,0,0);
      else if(op===0xd0)notify(op,1,1|(4<<8)|(40960<<16));
      else if(op===0xd1)notify(op,1,0x0a020401,228123,710296);
      else if(op===0xd2)notify(op,1,(cancel||interrupted)?0x00007001:0x00017501,(cancel||interrupted)?0:655360,cancel||interrupted||selfUpdate||trial?0x020410ff:0x02040fff);
      else if(op===0xd4)notify(op,1,0x01233101,0x3ff78eb5,cancel?0x01020402:0x00020402);
      else if(op===0xd3||op===0xd5){result.boot=[...bytes];notify(op,1);radio.gatt.disconnect();}
      else if(op===6)notify(op,1,object.maximum,object.offset,object.crc);
      else if(op===3)notify(op,1,object.offset,object.crc);
      else{
        if(!lostFinal||op!==4||selected!==2||object.offset!==imageLength)notify(op,1);
        if(op===4&&selected===2&&object.offset===imageLength){
          result.checkpoint=JSON.parse(sessionStorage.getItem('meshfirmware.wireless-update.v1'));
          result.activated=true;
          sessionStorage.setItem('fixture-activated','yes');
          channel[34]=8;
          if(!reloadFinal)radio.gatt.disconnect();
        }
      }
    };
    const packet={writeValue:async bytes=>{
      if(!protectedPage&&!selfUpdate&&bytes.length>20)throw new Error('Invalid Bluefy packet size');
      const object=objects[selected];
      if(selected===2){
        if(protectedPage&&object.offset===0)await new Promise(resolve=>setTimeout(resolve,1100));
        if(protectedPage&&object.offset===180)await continueTransfer;
        if(!protectedPage&&result.connections===2&&object.offset===160){result.rejections++;notify(8,8);return;}
        if(result.connections===3&&result.resumedAt===null){result.resumedAt=object.offset;result.firstRetryReceiptInterval=interval;}
        result.packetLengths.push(bytes.length);
        result.received.push(...bytes);
      }
      let crc=object.crc^0xffffffff;
      for(const byte of bytes){
        crc^=byte;
        for(let bit=0;bit<8;bit++)crc=(crc>>>1)^((crc&1)?0xedb88320:0);
      }
      object.crc=(crc^0xffffffff)>>>0;
      object.offset+=bytes.length;
      if(interval&&++packetCount===interval){packetCount=0;notify(3,1,object.offset,object.crc);}
    }};
    radio.gatt={
      connected:false,
      async connect(){
        if(interrupted && result.chooser===2)throw new Error('No response from second radio');
        if(result.failConnect)throw new Error('Bootloader disconnected before transfer');
        this.connected=true;result.connections++;return this;
      },
      disconnect(){this.connected=false;radio.dispatchEvent(new Event('gattserverdisconnected'));},
      async getPrimaryService(id){
        if(direct&&!id.startsWith('0000fe59'))throw new DOMException('No app service','NotFoundError');
        return {uuid:id,getCharacteristic:async uuid=>uuid.startsWith('8ec90001')?control:packet};
      },
    };
    const app=Object.assign(new EventTarget(),{name:'MeshCore T1000-E',id:'fixture-t1000-companion'});
    const companion=window.companionFixture={chooser:0,connections:0,wroteBeforeReconnect:false};
    const companionUuid='6e400001-b5a3-f393-e0a9-e50e24dcca9e';
    const tx=Object.assign(new EventTarget(),{properties:{notify:true},startNotifications:async()=>{}});
    const encoder=new TextEncoder(),decoder=new TextDecoder();
    const self=new Uint8Array(67),info=new Uint8Array(82),channel=new Uint8Array(50);
    self.set([5,1,10,22]);self.set(key,4);self.set(encoder.encode('Test node'),58);
    new DataView(self.buffer).setUint32(48,910525,true);
    new DataView(self.buffer).setUint32(52,62500,true);
    self.set([7,5],56);
    info.set([13,14,100,1]);info.set(encoder.encode('Seeed Tracker T1000-E'),20);info.set(encoder.encode('v1.18.0.2'),60);
    channel[0]=18;channel.set(encoder.encode('Fixture channel'),2);channel[34]=7;
    window.channelWrites=0;
    const send=values=>{
      tx.value=new DataView(Uint8Array.from(values).buffer);
      tx.dispatchEvent(new Event('characteristicvaluechanged'));
    };
    const rx={properties:{write:true},writeValueWithResponse:async frame=>{
      if(companion.connections===1)companion.wroteBeforeReconnect=true;
      switch(frame[0]){
        case 1: {
          const identity=self.slice();
          if(window.wrongCompanion)identity[4]^=1;
          send(identity);break;
        }
        case 22: send(info);break;
        case 4: if(window.failContacts){send([1,1]);break;}send([2,0,0,0,0]);send([4,0,0,0,0]);break;
        case 31: send(channel);break;
        case 32: window.channelWrites++;channel.set(frame.subarray(1),1);send([0]);break;
        case 0x4b:{
          if(protectedPage){
            if(frame[1]!==0x20)throw Error('Unexpected slot write with a protected page');
            window.checkedProtectedPage=true;
            send([0,0x20,2,0,0xc0,0x0a,0]);break;
          }
          if(!trial){send([1,1]);break;}
          const op=frame[1],ack=new Uint8Array(6),view=new DataView(frame.buffer,frame.byteOffset,frame.byteLength);
          ack[1]=op;
          if(op===0x20){send([0,op,1]);break;}
          if(op===0x21 && view.getUint32(2,true)!==imageLength)throw Error('Wrong candidate length');
          if(op===0x22){
            if(view.getUint32(2,true)!==result.received.length)throw Error('Wrong offset');
            result.received.push(...frame.subarray(6));
          }
          if(op===0x23){
            const sum=await crypto.subtle.digest('SHA-256',Uint8Array.from(result.received));
            if(!new Uint8Array(sum).every((b,i)=>b===frame[2+i]))throw Error('Wrong candidate hash');
            result.activated=true;
          }
          new DataView(ack.buffer).setUint32(2,result.received.length,true);send(ack);break;
        }
        case 66: {
          const command=decoder.decode(frame.subarray(1));
          if(command==='start ota'||command==='start ota secure'){
            window.dfuRequested=true;
            (window.dfuCommands??=[]).push(command);
          }
          const reply=command==='version'?`Companion ${result.activated?version:'v1.18.0.2'} (protocol 14, build 13-Nov-2026)`
            :command==='get bootloader.ver'?(selfUpdate&&!result.activated?'> v0.11.0-OTAFIX2.4.16':savedCustom?'OTAFIX2.4.15':trial||selfUpdate||currentBootloader?'OTAFIX2.4.17':'Unknown command')
            :command==='start ota secure'&&selfUpdate?'OK - Secure Bluetooth DFU scheduled'
            :command==='start ota'&&protectedPage?'OK - Bluetooth DFU scheduled'
            :command==='ota slots'&&trial?`DUALBOOT1 active=A a=${result.activated&&window.healthyTrial?imageHash.slice(0,8):'11223344'} b=${result.activated&&!window.healthyTrial?imageHash.slice(0,8):'-'}`:'Unknown command';
          send([29,...encoder.encode(reply)]);break;
        }
        default: send([1,1]);
      }
    }};
    app.gatt={
      connected:false,
      async connect(){this.connected=true;companion.connections++;return this;},
      disconnect(){this.connected=false;app.dispatchEvent(new Event('gattserverdisconnected'));},
      async getPrimaryService(uuid){
        if(uuid!==companionUuid)throw new Error('No buttonless service');
        if(companion.connections===1){
          setTimeout(()=>this.disconnect(),30);
          return new Promise(()=>{});
        }
        return {uuid:companionUuid.toUpperCase(),getCharacteristic:async id=>id.startsWith('6e400002')?rx:tx};
      },
      async getPrimaryServices(){throw new Error('Use the exact Companion service');},
    };
    Object.defineProperty(navigator,'bluetooth',{value:{requestDevice:async ({filters})=>{
      if(direct){result.chooser++;return radio;}
      // Connect offers running radios and DFU together. In these update
      // scenarios the user selects the running Companion first.
      if(!filters.some(filter=>filter.namePrefix==='MeshCore')&&filters.some(filter=>filter.services?.includes('0000fe59-0000-1000-8000-00805f9b34fb'))){
        // Simulate scan responses with the expected bootloader name and
        // no service list. Diagnostics without a board still use FE59.
        if ((selfUpdate || protectedPage) && !filters.some(filter=>filter.name===radio.name)) {
          throw new DOMException('No matching scan result', 'NotFoundError');
        }
        result.chooser++;app.gatt.disconnect();return radio;
      }
      companion.chooser++;
      return app;
    }}});
  },{cancel:mode==='cancel',interrupted:mode==='interrupted',lostFinal:['lostFinal','lostBootloader','reloadFinal'].includes(mode),reloadFinal:mode==='reloadFinal',imageLength:selfUpdate?bl.image.length:payload.length,selfUpdate,version,key:Array.from(Buffer.from(publicFromPrivate(Buffer.alloc(64,5)),'hex')),trial,protectedPage,imageHash:createHash('sha256').update(payload).digest('hex'),
    direct,currentBootloader:mode==='currentBootloader',savedCustom:mode==='legacy'?{provider:'Custom',providerExplicit:true,hardware,role}:null});
  await visit(page,address);
  if(direct){
    await page.locator('#connect-bluetooth').click();
    const update=page.locator('#detected-loader-bluetooth');
    await update.click({timeout:5000});
    await page.locator('#confirm-submit').waitFor({timeout:4000});
    assert.match(await page.locator('#confirm-warning').textContent(),/No settings backup.*overwrite the application/);
    await page.keyboard.press('Escape');
    await update.click();
    assert.equal(await page.evaluate(()=>window.dfuFixture.received.length),0);
    await page.locator('#confirm-submit').click();
    await page.waitForFunction(()=>window.dfuFixture.activated,null,{timeout:12000});
    assert.deepEqual(Buffer.from(await page.evaluate(()=>window.dfuFixture.received)),bl.image);
    assert.match(await page.locator('#log').textContent(),/No separate staging space/);
    assert.equal(await page.evaluate(()=>window.dfuFixture.chooser),1);
    verifyTraffic();return;
  }
  if(['diagnostics','cancel','interrupted'].includes(mode)){
    await page.locator('#advanced-options > summary').click();
    await page.locator('#bluetooth-diagnostics > summary').click();
    await page.locator('#read-dfu-diagnostics').click();
    await page.locator('#dfu-diagnostics-status').getByText(/T1KE_DFU/).waitFor({timeout:4000});
    assert.ok(await page.locator('#ble-dfu-info').isHidden());
    if(mode==='interrupted'){
      assert.match(await page.locator('#dfu-diagnostics-status').textContent(), /retry with the same firmware/);
      assert.ok(await page.locator('#ble-boot-cancel').isHidden());
      assert.ok(await page.locator('#ble-boot-current').isHidden());
      assert.equal(await page.locator('#hardware').inputValue(),hardware);
      await page.locator('#read-dfu-diagnostics').click();
      await page.waitForFunction(()=>window.dfuFixture.chooser===2&&!document.getElementById('read-dfu-diagnostics').disabled);
      assert.match(await page.locator('#dfu-diagnostics-status').textContent(),/No response from second radio/);
      assert.equal(await page.locator('#hardware').inputValue(),'');
      assert.equal(await page.locator('#recovery-profile').inputValue(),'');
      assert.ok(await page.locator('#ble-dfu-details').isHidden());
      assert.deepEqual(await page.evaluate(()=>window.dfuFixture.received),[]);
      verifyTraffic();
      return;
    }
    assert.ok(await page.locator('#read-dfu-diagnostics').isHidden());
    assert.match(await page.locator('#ble-dfu-info').textContent(), /Secure BLE · receiving firmware · 228123 of 710296 bytes/);
    const result=await page.evaluate(()=>window.dfuFixture);
    assert.equal(result.chooser,1);
    assert.equal(result.connections,1);
    assert.equal(result.activated,false);
    if(mode==='cancel'){
      assert.ok(await page.locator('#ble-boot-current').isHidden());
      assert.match(await page.locator('#dfu-diagnostics-status').textContent(), /interrupted before erase/);
      assert.match(await page.locator('#ble-dfu-info').textContent(),/t1000_e.*SoftDevice 0x123/);
      assert.equal(await page.locator('#hardware').inputValue(), hardware);
      await page.locator('#ble-boot-cancel').click();
      await page.locator('#dfu-diagnostics-status').getByText(/Cancellation accepted/).waitFor({timeout:4000});
      assert.deepEqual(await page.evaluate(()=>window.dfuFixture.boot),[0xd5,1,0,0xa5]);
      assert.deepEqual(await page.evaluate(()=>window.dfuFixture.received),[]);
      assert.equal(await page.evaluate(()=>window.dfuFixture.chooser),1);
      verifyTraffic();
      return;
    }
    assert.ok(await page.locator('#ble-boot-cancel').isHidden());
    assert.ok(await page.locator('#ble-boot-current').isVisible());
    assert.ok(await page.locator('#ble-boot-A').isHidden());
    assert.ok(await page.locator('#ble-boot-B').isHidden());
    await page.locator('#ble-dfu-details > summary').click();
    await page.locator('#ble-boot-B').click();
    await page.locator('#dfu-diagnostics-status').getByText(/Start request accepted/).waitFor({timeout:4000});
    assert.deepEqual(await page.evaluate(()=>window.dfuFixture.boot),[0xd3,1,2,0xa5]);
    assert.equal(await page.evaluate(()=>window.dfuFixture.chooser),1);
    assert.deepEqual(result.received,[]);
    assert.equal(await page.evaluate(()=>window.companionFixture.chooser),0);
    verifyTraffic();
    return;
  }
  if(mode==='legacy'){
    assert.equal(await page.locator('#provider').inputValue(),provider);
    assert.equal(await page.locator('#hardware').inputValue(),'');
    assert.equal(await page.locator('#firmware-choices').evaluate(details=>details.open),false);
    assert.equal(await page.locator('#firmware-file').isVisible(),false);
    assert.equal(await page.locator('#connect-bluetooth.next-action').isVisible(),true);
  }
  if(local){
    await page.locator('#firmware-choices > summary').click();
    await page.locator('#provider').selectOption('Custom',{timeout:5000});
    await page.locator('#hardware').selectOption(hardware,{timeout:5000});
    assert.equal(await page.locator('#firmware-file').isVisible(),true);
    assert.equal(await page.locator('#connect-bluetooth.next-action').isVisible(),true);
    const upload=async (filename,buffer)=>{
      await page.locator('#firmware-file').setInputFiles({name:filename,mimeType:'application/zip',buffer},{timeout:5000});
      await page.waitForFunction(name=>document.getElementById('image-name').textContent===name,filename,{timeout:5000});
    };
    const wrongBoard=Buffer.from(payload);
    wrongBoard.write('\0Heltec T096\0',100,'ascii');
    await upload('wrong-board.zip',Buffer.from(legacyZip(wrongBoard,'application',{},{softDeviceId:0x123})));
    await page.locator('#manual-bluetooth-dfu > summary').click();
    await page.locator('#flash-secure-bluetooth').click({timeout:5000});
    await page.locator('#notice.error').getByText(/firmware identifies Heltec Mesh Node T096/i).waitFor({timeout:5000});
    assert.equal(await page.evaluate(()=>window.dfuFixture.connections),0);
    await page.evaluate(()=>{window.dfuFixture.chooser=0;});
    await upload(name,bytes);
    assert.equal(await page.locator('#artifact').inputValue(),'');
  }
  const connect=page.getByRole('button',{name:'Connect via Bluetooth',exact:true});
  assert.equal(await page.locator('#update-firmware').isVisible(),false);
  await connect.click();
  const update=page.locator('#update-firmware.next-action');
  await update.waitFor();
  if(!local)assert.equal(await page.locator('#firmware-choices').evaluate(el=>el.open),false);
  assert.equal(await page.locator('#flash').isVisible(),false);
  assert.equal(await page.locator('#flash-secure-bluetooth').isVisible(),false);
  const bootloader=page.locator('#quick-bootloader-update');
  assert.equal(await bootloader.isVisible(),selfUpdate||mode==='legacy');
  if(selfUpdate)assert.ok((await bootloader.boundingBox()).y>(await update.boundingBox()).y);
  if(customBootloader||mode==='legacy'){
    await page.locator('#advanced-options > summary').click();
    await page.locator('#custom-bootloader-options > summary').click();
    if(customBootloader){
      // Leave the file picker near the bottom of the screen with its action below the fold.
      await page.locator('#custom-bootloader-file').evaluate(input=>window.scrollBy(0,input.getBoundingClientRect().bottom-innerHeight+16));
    }
    await page.locator('#custom-bootloader-file').setInputFiles({name:'local-tracker.zip',mimeType:'application/zip',buffer:bl.zip});
    assert.equal(await page.locator('#custom-bootloader-update').isEnabled(),customBootloader);
    if(!customBootloader){
      assert.match(await page.locator('#custom-bootloader-status').textContent(),/Use USB.*2.4.16/);
      await page.locator('#advanced-options > summary').click();
    }
  }
  if(mode==='legacy'){
    await bootloader.click();
    await page.getByRole('button',{name:'Got it'}).click({timeout:3000});
    assert.equal(await page.evaluate(()=>!!window.dfuRequested),false);
  }
  if(['loadBootloader','currentBootloader','legacy'].includes(mode)){
    await page.locator('#advanced-options > summary').click();
    await page.locator('#bootloader-options > summary').click();
    await page.locator('#load-bootloader').click();
    const main=page.locator('#update-firmware'),status=page.locator('#wireless-update-status');
    await page.getByRole('button',{name:'Update bootloader',exact:true}).and(main).waitFor({timeout:4000});
    assert.equal(await bootloader.isVisible(),false);
    assert.match(await status.textContent(),/OTAFIX .*2\.4\.17/);
    assert.equal(await page.locator('#artifact-release-version').textContent(),'OTAFIX 2.4.17');
    assert.equal(await page.locator('#firmware-inspection').isVisible(),false);
    assert.equal(await page.locator('#image-warning').isVisible(),false);
    assert.equal(await page.locator('#install-mode-hint').isVisible(),false);
    assert.equal(await page.locator('#download-bluetooth-update').isDisabled(),true);
    assert.doesNotMatch(await status.textContent(),/v1\.19|v1\.18/);
    assert.equal(await page.evaluate(()=>!!window.dfuRequested),false);
    assert.equal(loaderRequests,1);
    // The button alone can fit on screen with the version and USB warning clipped.
    await page.waitForFunction(()=>{
      const status=document.querySelector('#wireless-update-status').getBoundingClientRect();
      const action=document.querySelector('#wireless-update .next-action')?.getBoundingClientRect();
      return status.top>=0&&action?.bottom<=innerHeight;
    },null,{timeout:4000});
    if(mode==='loadBootloader'){
      assert.match(await status.textContent(),/2\.4\.16 → 2\.4\.17 · Bootloader only/);
    }else{
      assert.equal(await main.isDisabled(),true);
      assert.match(await status.textContent(),mode==='legacy'?/2\.4\.15 → 2\.4\.17.*Use USB.*2\.4\.16/:/already installed/);
      assert.equal(await page.locator('#dismiss-wireless.next-action').isVisible(),true);
      await page.getByRole('button',{name:'Back to firmware'}).click();
      assert.equal(await update.textContent(),'Update firmware');
      assert.match(await status.textContent(),/v1\.19/);
      assert.equal(await page.locator('#artifact-release-version').textContent(),version);
      assert.equal(await page.locator('#download-bluetooth-update').isEnabled(),true);
      assert.equal(await page.evaluate(()=>window.dfuFixture.chooser),0);
      if(mode==='currentBootloader'){verifyTraffic();return;}
    }
  }
  if(selfUpdate){
    assert.equal(await page.locator('#quick-bootloader-version').textContent(),'2.4.16 → OTAFIX 2.4.17');
    if(customBootloader){
      await expectActionNearTop(page,'custom-bootloader-update');
      await page.locator('#custom-bootloader-update').click();
    }
    else if(mode==='loadBootloader')await update.click();
    else await bootloader.click();
    await page.locator('#confirm-submit').waitFor({timeout:4000}).catch(async err=>{throw Error(err.message+' '+await page.locator('#notice').textContent());});
    assert.equal(await page.evaluate(()=>!!window.dfuRequested),false);
    if(customBootloader)assert.match(await page.locator('dialog[open]').textContent(),/Custom ZIP.*local-tracker.zip/);
    if(mode==='failedBackup'){
      await page.evaluate(()=>{window.failContacts=true;});
      await page.locator('#confirm-submit').click();
      const proceed=page.locator('#confirm-submit').filter({hasText:'Continue without backup'});
      await proceed.waitFor({timeout:5000}).catch(async err=>{throw Error(err.message+' '+await page.locator('#notice').textContent()+' '+await page.locator('dialog[open]').allTextContents());});
      assert.match(await page.locator('#confirm-warning').textContent(),/No settings backup.*reinstall/);
      assert.equal(await page.evaluate(()=>!!window.dfuRequested),false);
      await proceed.click();
    }else{
      const [backup]=await Promise.all([page.waitForEvent('download'),page.locator('#confirm-submit').click()]);
      assert.match(backup.suggestedFilename(),/^mc\.config_backup\.bluetooth\..*\.json$/);
    }
    const select=page.locator('#question-actions button[value="continue"]');
    await select.waitFor({timeout:5000}).catch(async err=>{throw Error(err.message+' '+await page.locator('#notice').textContent());});
    assert.match(await select.textContent(),/Select T1KE_DFU/);
    assert.equal(await page.evaluate(()=>window.dfuRequested),true);
    assert.deepEqual(await page.evaluate(()=>window.dfuCommands),['start ota secure']);
    await select.click();
    const verifyBootloader=page.locator('#flash-progress-reconnect.next-action');
    await verifyBootloader.waitFor({timeout:8000});
    assert.equal(await verifyBootloader.textContent(),'Reconnect & verify bootloader');
    assert.equal(await page.locator('#flash-progress-title').textContent(),mode==='lostBootloader'?'Update unconfirmed':'DONE',await page.locator('#notice').textContent());
    assert.deepEqual(Buffer.from(await page.evaluate(()=>window.dfuFixture.received)),bl.image);
    assert.equal(loaderRequests,customBootloader?0:1);
    assert.match(await page.locator('#log').textContent(),/Previous DFU issue: Bluetooth connection lost/);
    assert.match(await page.locator('#log').textContent(),/40960 bytes available, 40960 required/);
    const check=await page.evaluate(()=>window.dfuFixture.checkpoint);
    assert.equal(check.phase,'unconfirmed');
    assert.equal(check.component,'bootloader');
    assert.equal(check.item.version,'2.4.17');
    assert.equal(check.sha256,zip.sha256);
    assert.doesNotMatch(JSON.stringify(check),/archive|privateKey|channels|contacts/);
    if(mode==='lostBootloader'){
      // Once DFU has finished, checking the running radio needs no download.
      await context.route('**/catalog.json',route=>route.fulfill({status:503}));
      await page.reload();
      const retry=page.locator('#reconnect-wireless.next-action');
      await retry.waitFor({timeout:5000});
      assert.equal(await retry.textContent(),'Reconnect & verify bootloader');
      assert.equal(await page.locator('#update-firmware').isVisible(),false);
      await page.evaluate(()=>{window.wrongCompanion=true;});
      await retry.click();
      await page.locator('#notice').getByText(/Choose the same radio/).waitFor({timeout:5000});
      await page.evaluate(()=>{window.wrongCompanion=false;});
      await retry.click();
      assert.equal(await page.evaluate(()=>window.dfuFixture.chooser),0);
    }else await verifyBootloader.click();
    await page.locator('#notice').getByText(/Bootloader verified · OTAFIX 2\.4\.17/).waitFor({timeout:4000});
    assert.equal(await bootloader.isVisible(),false);
    if(customBootloader)await expectActionNearTop(page,'update-firmware');
    verifyTraffic();
    return;
  }
  const [backup]=await Promise.all([
    page.waitForEvent('download',{predicate:file=>/^mc\.config_backup\.bluetooth\..*\.json$/.test(file.suggestedFilename())}),
    update.click({timeout:5000}),
  ]);
  const archive=JSON.parse(await readFile(await backup.path(),'utf8'));
  assert.deepEqual(await page.evaluate(()=>window.companionFixture),{chooser:1,connections:2,wroteBeforeReconnect:false});
  const savedChannel=Buffer.from(archive.payload.channels[0],'hex');
  assert.equal(savedChannel.subarray(2,34).toString().split('\0')[0],'Fixture channel');
  assert.equal(savedChannel[34],7);
  assert.deepEqual(archive.channels,[{name:'Fixture channel',secret:'07'+'00'.repeat(15),
    region_scope_name:null,region_scope_key:null,message_retention_duration_seconds:null}]);
  if(trial){
    await page.locator('#flash-progress-reconnect.next-action').waitFor({timeout:8000});
    assert.deepEqual(await page.evaluate(()=>({dfu:!!window.dfuRequested,chooser:window.dfuFixture.chooser})),{dfu:false,chooser:0});
    assert.deepEqual(Buffer.from(await page.evaluate(()=>window.dfuFixture.received)),payload);
    assert.match(await page.locator('#flash-progress-rate').innerText(),/^\d+\.\d kbps average$/);
    await page.locator('#flash-progress-reconnect').click();
    await page.locator('#wireless-update-status').getByText(/previous firmware is running/).waitFor({timeout:5000});
    await page.evaluate(()=>window.healthyTrial=true);
    await page.locator('#reconnect-wireless').click();
    await page.locator('#wireless-update-status').getByText(/Installed version verified/).waitFor({timeout:5000});
    verifyTraffic();
    return;
  }
  const nextDfu=protectedPage?page.getByRole('button',{name:'Select T1KE_DFU',exact:true}).first():page.locator('#wireless-dfu-step.next-action');
  await nextDfu.waitFor({timeout:10000}).catch(async error=>{
    throw new Error(`${error.message}\n${await page.locator('#notice').textContent()}`);
  });
  assert.equal(await page.evaluate(()=>window.dfuRequested),true);
  assert.equal(await page.evaluate(()=>window.dfuFixture.connections),0);
  if(protectedPage){
    assert.deepEqual(await page.evaluate(()=>window.dfuCommands),['start ota secure','start ota']);
    assert.equal(await page.evaluate(()=>window.checkedProtectedPage),true);
    assert.equal(await page.locator('#wireless-dfu-step').isVisible(),false);
    assert.equal(await page.locator('#connect-bluetooth').isVisible(),false);
  }else{
    assert.match(await page.locator('#wireless-dfu-title').innerText(),/Restart the radio into Bluetooth DFU/);
    assert.match(await page.locator('#wireless-dfu-instructions').innerText(),/turn the tracker off.*hold its button for three seconds.*T1KE_DFU/);
  }
  if(mode==='reloadFinal'){
    await page.evaluate(()=>caches.delete('meshfirmware-wireless-images-v1'));
    await page.reload();
    await page.locator('#wireless-dfu-step.next-action').waitFor({timeout:5000});
    assert.match(await page.locator('#wireless-update-status').innerText(),/original ZIP/);
  }
  assert.doesNotMatch(await page.locator('#wireless-update-status').innerText(),/hold its button/);
  if(mode==='stoppedHandoff')await page.evaluate(()=>{window.dfuFixture.failConnect=true;});
  await page.getByRole('button',{name:'Select T1KE_DFU',exact:true}).first().click({timeout:5000});
  await page.getByRole('button',{name:'Install over Bluetooth'}).click({timeout:5000}).catch(async error=>{
    throw new Error(`${error.message}\n${await page.locator('#notice').textContent()}`);
  });
  if(mode==='stoppedHandoff'){
    await page.locator('#flash-progress-warning').getByText(/T1KE_DFU.*resume.*Connect via Bluetooth/).waitFor({timeout:5000});
    await page.locator('#flash-progress-close').click();
    assert.equal(await page.getByRole('button',{name:'Select T1KE_DFU',exact:true}).first().isVisible(),true);
    await connect.click({timeout:5000});
    await page.locator('#bluetooth-status').getByText(/Bluetooth connected.*1\.18\.0\.2/).waitFor({timeout:5000});
    assert.equal(await page.locator('#save-bluetooth-update-backup').isVisible(),true);
    assert.equal(await page.evaluate(()=>window.dfuFixture.chooser),1);
    assert.deepEqual(await page.evaluate(()=>window.dfuFixture.received),[]);
    verifyTraffic();
    return;
  }
  if(mode==='reloadFinal'){
    await page.waitForFunction(()=>window.dfuFixture.activated,null,{timeout:5000});
    const check=await page.evaluate(()=>window.dfuFixture.checkpoint);
    assert.equal(check.phase,'unconfirmed');
    assert.equal(check.sha256,sha256);
    await page.reload();
    const retry=page.locator('#reconnect-wireless.next-action');
    await retry.waitFor({timeout:5000});
    assert.match(await page.locator('#wireless-update-status').textContent(),/Final reply missing/);
    await retry.click();
    await page.locator('#wireless-update-status').getByText(/Installed version verified.*import the pre-update JSON/).waitFor({timeout:5000});
    // The same radio rolls back after an initial success. A reload must offer
    // another read without restoring the stale result or resuming DFU.
    await page.evaluate(()=>{window.dfuFixture.activated=false;});
    await page.getByRole('button',{name:'Check settings again'}).click();
    await page.locator('#wireless-update-status').getByText(/Radio reports v?1\.18\.0\.2/).waitFor({timeout:5000});
    await page.reload();
    await retry.waitFor({timeout:5000});
    assert.doesNotMatch(await page.locator('#wireless-update-status').textContent(),/Installed version verified|Final reply missing/);
    assert.doesNotMatch(await page.locator('#step-guidance').textContent(),/Firmware startup verified/);
    assert.equal(await page.locator('#update-firmware').isVisible(),false);
    await retry.click();
    await page.locator('#wireless-update-status').getByText(/Installed version verified/).waitFor({timeout:5000});
    assert.equal(await page.evaluate(()=>window.dfuFixture.chooser),0);
    assert.equal(await page.evaluate(()=>window.channelWrites),0);
    verifyTraffic();
    return;
  }
  if(mode==='lostFinal'){
    const reconnect=page.locator('#flash-progress-reconnect.next-action');
    await reconnect.waitFor({timeout:5000});
    assert.equal(await page.locator('#flash-progress-title').textContent(),'Update unconfirmed');
    assert.match(await page.locator('#flash-progress-warning').textContent(),/check the version/);
    assert.notEqual(await page.locator('#flash-progress-percent').textContent(),'100%');
    await page.locator('#flash-progress-close').click();
    assert.match(await page.locator('#wireless-update-status').textContent(),/Final reply missing/);
    assert.equal(await page.locator('#reconnect-wireless.next-action').isVisible(),true);
    assert.equal(await page.locator('#update-firmware').textContent(),'Resume with T1KE_DFU');
    await page.locator('#reconnect-wireless').click();
    await page.locator('#wireless-update-status').getByText(/Installed version verified.*Channels differ/).waitFor({timeout:5000});
    assert.equal(await page.evaluate(()=>window.dfuFixture.chooser),1);
    assert.equal(await page.evaluate(()=>window.channelWrites),0);
    assert.deepEqual(Buffer.from(await page.evaluate(()=>window.dfuFixture.received)),payload);
    verifyTraffic();
    return;
  }
  if(protectedPage){
    const rate=page.locator('#flash-progress-rate');
    await rate.waitFor({state:'visible'});
    const first=await rate.innerText();
    assert.match(first,/^\d+\.\d kbps average · About (?:\d+m )?\d+s left$/);
    await page.waitForFunction(previous=>{
      const text=document.getElementById('flash-progress-rate').textContent;
      return text!==previous&&text.endsWith(' left');
    },first,{timeout:2500});
    assert.equal(await page.locator('#flash-progress-title').innerText(),'Flashing firmware');
    await page.evaluate(()=>window.continueDfuTransfer());
  }
  await page.waitForFunction(()=>document.getElementById('flash-progress-title').textContent==='DONE'||
    document.getElementById('notice').classList.contains('error'),{},{timeout:5000});
  assert.equal(await page.locator('#flash-progress-title').textContent(),'DONE',await page.locator('#notice').textContent());
  const {received,packetLengths,checkpoint,...result}=await page.evaluate(()=>window.dfuFixture);
  assert.equal(checkpoint.phase,'unconfirmed');
  assert.equal(checkpoint.sha256,sha256);
  assert.equal(checkpoint.item.hardware,hardware);
  assert.equal(checkpoint.bluetoothTarget.deviceName,'T1KE_DFU');
  assert.deepEqual(result,protectedPage
    ?{chooser:1,connections:1,rejections:0,resumedAt:null,firstRetryReceiptInterval:null,activated:true}
    :{chooser:1,connections:3,rejections:1,resumedAt:160,firstRetryReceiptInterval:1,activated:true});
  assert.deepEqual(Buffer.from(received),payload);
  assert.equal(await page.locator('#flash-progress-percent').textContent(),'100%');
  assert.match(await page.locator('#flash-progress-rate').innerText(),/^\d+\.\d kbps average$/);
  if(protectedPage){
    assert.equal(packetLengths[0],180);
    assert.equal(packetLengths.length,47);
  }else{
    assert.ok(packetLengths.every(length=>length<=20));
    assert.match(await page.locator('#flash-progress-log').textContent(),/rejected a firmware packet.*Reconnecting to the same bootloader/);
  }
  await page.getByRole('button',{name:'Done',exact:true}).and(page.locator('#flash-progress-close.next-action')).waitFor();
  await page.locator('#flash-progress-reconnect').click({timeout:5000});
  await page.locator('#wireless-update-status').getByText(/Channels differ/).waitFor({timeout:5000});
  assert.equal(await page.evaluate(()=>window.channelWrites),0);
  assert.equal(await page.locator('#wireless-restore-channels').isChecked(),true);
  assert.equal(await page.locator('#wireless-restore-contacts').isChecked(),false);
  assert.equal(await page.locator('#wireless-restore-settings').isChecked(),false);
  await page.locator('#apply-wireless-restore.next-action').click({timeout:5000});
  await page.locator('#confirm-submit').click();
  await page.locator('#wireless-update-status').getByText(/Restored and checked Channels/).waitFor({timeout:5000});
  assert.equal(await page.evaluate(()=>window.channelWrites),1);
  await page.locator('#reconnect-wireless').click({timeout:5000});
  await page.locator('#wireless-restore').waitFor({state:'hidden',timeout:5000});
  await page.locator('#wireless-update-status').getByText(/Installed version verified/).waitFor({timeout:5000});
  assert.doesNotMatch(await page.locator('#wireless-update-status').textContent(),/Channels differ|settings match/i);
  assert.equal(await page.evaluate(()=>window.channelWrites),1);
  if(mode==='local'){
    const channels=[{name:'#caf\u00e9\u{1f4fb}',secret:'07'+'00'.repeat(15),
      region_scope_name:'#region',region_scope_key:'18'.repeat(16),message_retention_duration_seconds:21600}];
    await page.locator('#backup-file').setInputFiles({name:'exported-config.json',mimeType:'application/json',
      buffer:Buffer.from(JSON.stringify({channels,name:'Must stay unchanged'}),'utf8')});
    await page.locator('#restore-summary').getByText(/MeshCore app config ready/).waitFor({timeout:5000});
    assert.match(await page.locator('#restore-report').textContent(),new RegExp(channels[0].name));
    assert.equal(await page.locator('#replace-identity').isDisabled(),true);
    await page.locator('#selective-import').click();
    await page.locator('#import-rows input[value=name]').uncheck({timeout:4000});
    assert.doesNotMatch(await page.locator('#import-rows').textContent(),/0700000000|1818181818/);
    await page.locator('#import-selected').click();
    assert.doesNotMatch(await page.locator('#confirm-detail').textContent(),/Node name/);
    await page.locator('#confirm-submit').click();
    await page.locator('#restore-summary').getByText(/Channels changed: 1. Contacts changed: 0/).waitFor({timeout:5000});
    assert.equal(await page.evaluate(()=>window.channelWrites),2);
    const [updatedBackup]=await Promise.all([
      page.waitForEvent('download'),page.locator('#backup-bluetooth').click(),
    ]);
    const updated=JSON.parse(await readFile(await updatedBackup.path(),'utf8'));
    assert.deepEqual(updated.channels,channels);
    assert.equal(updated.public_key,archive.public_key);
    await page.locator('#backup-file').setInputFiles({name:'original.json',mimeType:'application/json',
      buffer:Buffer.from(JSON.stringify(archive),'utf8')});
    await page.locator('#restore-summary').filter({hasText:'Companion backup'}).waitFor({timeout:5000});
    await page.locator('#selective-import').click({timeout:3000});
    await page.locator('#import-rows input[value=channel-0]').waitFor({timeout:6000});
    await page.locator('#import-clear').click();
    await page.locator('#import-rows input[value=channel-0]').check();
    await page.locator('#import-selected').click();
    assert.match(await page.locator('#confirm-detail').textContent(),/Channel · Fixture channel/);
    await page.locator('#confirm-submit').click();
    await page.locator('#restore-summary').filter({hasText:'Selected settings restored and checked'}).waitFor({timeout:5000});
    assert.equal(await page.evaluate(()=>window.channelWrites),3);
  }
  verifyTraffic(local?['07'+'00'.repeat(15),'18'.repeat(16)]:[]);
});

test('switch Bluetooth DFU either way before choosing firmware', {timeout:15000}, async t=>{
  const {page,verifyTraffic}=await openSite(t);
  await page.addInitScript(()=>{
    const device=new EventTarget(), control=new EventTarget();
    let dual=false, next=null, cancel=true;
    window.modeWrites=[];
    control.startNotifications=async()=>{};
    control.writeValueWithResponse=async bytes=>{
      window.modeWrites.push([...bytes]);
      next=bytes[1]===0xab;
      control.value=new DataView(Uint8Array.of(0x10,0xd7,1).buffer);
      control.dispatchEvent(new Event('characteristicvaluechanged'));
    };
    device.gatt={
      async connect(){this.connected=true;return this;},
      async getPrimaryService(uuid){
        if(uuid.startsWith('00001530'))return {getCharacteristic:async()=>control};
        if(dual)return {};
        throw new DOMException('Absent','NotFoundError');
      },
      disconnect(){this.connected=false;dual=next??dual;next=null;},
    };
    Object.defineProperty(navigator,'bluetooth',{value:{async requestDevice(){
      if(cancel){cancel=false;return null;}
      return device;
    }}});
  });
  await visit(page,new URL('#bluetooth-dfu-modes',site));
  assert.equal(await page.locator('#bluetooth-dfu-modes').evaluate(details=>details.open),true);
  for(const [mode,message] of [
    ['secure',/No bootloader selected/],['secure',/Secure DFU request accepted/],
    ['secure',/Secure DFU is already available/],['legacy',/Legacy DFU request accepted.*Nordic app/],
  ]){
    await page.locator('#request-'+mode+'-dfu').click();
    await page.locator('#dfu-mode-status').filter({hasText:message}).waitFor({timeout:3000});
  }
  assert.deepEqual(await page.evaluate(()=>window.modeWrites),[[0xd7,0xab],[0xd7,0x72]]);
  verifyTraffic();
});

test('closing the Bluetooth picker explains how to retry without showing a raw Bluefy error', {timeout:10000}, async t=>{
  const {page,verifyTraffic}=await openSite(t);
  await page.addInitScript(()=>{
    Object.defineProperty(navigator,'platform',{value:'iPhone'});
    delete Navigator.prototype.serial;
    const outcomes=[2,Error('2'),new DOMException('User cancelled the chooser','NotFoundError'),null];
    Object.defineProperty(navigator,'bluetooth',{value:{async requestDevice(){
      const result=outcomes.shift();
      if(result!==null)throw result;
      return null;
    }}});
  });
  await visit(page);
  const connect=page.locator('#connect-bluetooth.next-action');
  for(let attempt=0;attempt<4;attempt++){
    await connect.click({timeout:3000});
    await page.locator('#notice:not(.error)').getByText(/No radio selected.*disconnect it in the MeshCore app and try again/i).waitFor({timeout:3000});
    await page.locator('#connect-bluetooth.next-action:not(:disabled)').waitFor({timeout:3000});
  }
  assert.equal(await page.locator('#flash-progress-dialog').isHidden(),true);
  verifyTraffic();
});

test('a second lost Companion connection unlocks Connect via Bluetooth without flashing', {timeout:10000}, async t=>{
  const {page,context,verifyTraffic}=await openSite(t);
  await context.route('**/catalog.json',route=>route.fulfill({json:{generatedAt:'2026-12-01T00:00:00Z',warnings:[],items:[]}}));
  await page.addInitScript(()=>{
    const radio=Object.assign(new EventTarget(),{name:'MeshCore-TEST'});
    const results=window.connectionFixture={choosers:0,opens:0};
    radio.gatt={
      connected:false,
      async connect(){this.connected=true;results.opens++;return this;},
      disconnect(){this.connected=false;radio.dispatchEvent(new Event('gattserverdisconnected'));},
      getPrimaryServices(){setTimeout(()=>this.disconnect(),20);return new Promise(()=>{});},
    };
    Object.defineProperty(navigator,'bluetooth',{value:{requestDevice:async()=>{results.choosers++;return radio;}}});
    Object.defineProperty(navigator,'platform',{value:'iPhone'});
    delete Navigator.prototype.serial;
  });
  await visit(page,site);
  await page.locator('#connect-bluetooth.next-action').click({timeout:3000});
  await page.locator('#bluetooth-status').getByText(/disconnected before it could be identified/).waitFor({timeout:3000});
  await page.locator('#connect-bluetooth.next-action:not(:disabled)').waitFor({timeout:3000});
  assert.deepEqual(await page.evaluate(()=>window.connectionFixture),{choosers:1,opens:2});
  assert.equal(await page.locator('#flash-progress-dialog').isHidden(),true);
  verifyTraffic();
});

test('phone Wi-Fi update verifies the file and hands off the intended Companion hotspot', {timeout: 60000}, async t => {
  const image=Buffer.alloc(64);
  image[0]=0xe9;
  image[1]=1;
  image[12]=9;
  image.writeUInt32LE(16,28);
  image.writeUInt32LE(0xabcd5432,32);
  image[63]=image.subarray(32,48).reduce((checksum,value)=>checksum^value,0xef);
  const hosted=new URL('https://mikecarper.github.io/meshfirmware/');
  const radioOrigin='http://192.168.4.1:8080';
  for(const [os,mode,expected] of [
    ['iPhone','legacy','Settings > Wi-Fi'],['Android','legacy','Network & internet > Internet'],
    ['iPhone','relay','Settings > Wi-Fi'],['Android','direct','Network & internet > Internet'],
    ['Android','expansion','Network & internet > Internet'],
  ]){
    const modern=mode!=='legacy';
    const guided=mode==='direct';
    const binding={session:'0123456789abcdef0123456789abcdef',device:'02aabbccdd11',chip:9,
      slot:mode==='expansion'?96:2097152,hardware:modern?'heltec_v3':'heltec_v4'};
    const trailer=Buffer.alloc(56);
    trailer.write('EndF');
    trailer.writeUInt32LE(image.length,4);
    createHash('sha256').update(image).digest().copy(trailer,8,0,8);
    trailer.writeUInt32LE(0x01120002,16);
    trailer.writeUInt32LE(1,20);
    trailer.write(binding.hardware,24);
    const bytes=modern?Buffer.concat([image,trailer]):image;
    const stem=modern?'heltec_v3_companion_radio_full':'heltec_v4_2_v4_3_companion_radio_full_femon';
    const name=`${stem}-v1.18.0.2.bin`,appUrl='https://example.test/'+name;
    const item={project:'MeshCore',provider:'Keymind Cascade',hardware:modern?'Heltec v3':'Heltec v4',architecture:'esp32',role:'companionFull',action:'flash-update',version:'v1.18.0.2',name,url:appUrl,sha256:createHash('sha256').update(bytes).digest('hex'),erase:[],bootloader:[],
      releaseNotes:`SETUP - https://mikecarper.github.io/MeshCore/firmware_picker/?hardware=${binding.hardware}`};
    const catalog={generatedAt:'2026-12-01T00:00:00Z',warnings:[],items:[item]};
    const {page,context,verifyTraffic}=await openSite(t,modern?hosted:site);
    const errors=[];
    page.on('pageerror',error=>errors.push(error.message));
    const downloads=[];
    page.on('download',download=>downloads.push(download.suggestedFilename()));
    await page.setViewportSize({width:390,height:844});
    await context.route('**/catalog.json', route=>route.fulfill({json:catalog}));
    await context.route('**/firmware/index.json', route=>route.fulfill({status:404}));
    let firmwareDownloads=0;
    await context.route(appUrl, route=>{firmwareDownloads++;return route.fulfill({body:bytes,headers:{'access-control-allow-origin':'*'}});});
    if(mode==='relay')await context.route(radioOrigin+'/update',route=>route.fulfill({contentType:'text/html',body:`<!doctype html><div id="result"></div><script>
      const identity=${JSON.stringify(binding)}, flasher=window.opener;
      window.addEventListener('message',event=>{
        if(event.source!==flasher||event.origin!==${JSON.stringify(hosted.origin)}||event.data?.type!=='meshfw.ota.image')return;
        document.getElementById('result').textContent=event.data.name+' '+event.data.bytes.byteLength;
      });
      flasher.postMessage({type:'meshfw.ota.ready',identity},${JSON.stringify(hosted.origin)});
    </script>`}));
    await page.addInitScript(({os,key,mode,binding,proof,radioOrigin})=>{
      if(location.origin===radioOrigin)return;
      Object.defineProperties(navigator,{
        platform:{value:os==='iPhone'?'iPhone':'Linux armv8l'},
        userAgent:{value:os==='iPhone'?'Mozilla/5.0 (iPhone) Bluefy':'Mozilla/5.0 (Linux; Android 15) Chrome'},
        maxTouchPoints:{value:5}
      });
      delete Navigator.prototype.serial;
      const serviceId='6e400001-b5a3-f393-e0a9-e50e24dcca9e';
      const encoder=new TextEncoder(),decoder=new TextDecoder();
      const notify=Object.assign(new EventTarget(),{properties:{notify:true},startNotifications:async()=>{}});
      const send=values=>{
        notify.value=new DataView(Uint8Array.from(values).buffer);
        notify.dispatchEvent(new Event('characteristicvaluechanged'));
      };
      const self=new Uint8Array(67),deviceInfo=new Uint8Array(82);
      self.set([5,1,10,22]);
      self.set(key,4);
      new DataView(self.buffer).setUint32(48,910525,true);
      new DataView(self.buffer).setUint32(52,62500,true);
      self.set([7,5],56);
      self.set(encoder.encode('Test node'),58);
      deviceInfo.set([13,14,100,1]);
      deviceInfo.set(encoder.encode(mode==='legacy'?'Heltec V4.3 OLED':'Heltec v3'),20);
      deviceInfo.set(encoder.encode('v1.18.0.1'),60);
      window.hotspotCommands=[];
      const channel=new Uint8Array(50);
      channel[0]=18;channel.set(encoder.encode('Fixture channel'),2);channel[34]=7;
      window.channelWrites=0;
      window.changeChannelKey=()=>{channel[34]=8;};
      window.reportedVersion='1.18.0.1';
      const writer={properties:{write:true},writeValueWithResponse:async frame=>{
        if(frame[0]===1)send(self);
        else if(frame[0]===22)send(deviceInfo);
        else if(frame[0]===4){send([2,0,0,0,0]);send([4,0,0,0,0]);}
        else if(frame[0]===31)send(channel);
        else if(frame[0]===32){window.channelWrites++;channel.set(frame.subarray(1),1);send([0]);}
        else if(frame[0]===66){
          const command=decoder.decode(frame.subarray(1));
          let reply='Unknown command';
          if(command==='version')reply=`Companion ${window.reportedVersion} (protocol 14, build Nov 25 2026)`;
          if(command==='get ota.browser'&&mode!=='legacy')reply=`OTA1 s=${binding.session} d=${binding.device} c=${binding.chip} slot=${binding.slot} hw=${binding.hardware}`;
          if(command==='start ota ap'){
            window.hotspotCommands.push(command);
            reply=mode==='legacy'&&os==='Android'&&window.hotspotCommands.length===1?'ERR: wireless change pending; retry start ota':
              'Started: http://192.168.4.1:8080/update; Join WiFi MeshCore-OTA (admin password); Login: admin / node admin password';
          }
          send([29,...encoder.encode(reply)]);
        }else send([1,1]);
      }};
      if(mode==='direct'){
        if(!('targetAddressSpace' in Request.prototype))Object.defineProperty(Request.prototype,'targetAddressSpace',{value:'local'});
        const realFetch=window.fetch.bind(window);
        window.otaRequests=[];
        window.fetch=async(url,opts)=>{
          if(typeof url!=='string'||!url.startsWith(radioOrigin+'/ota/browser'))return realFetch(url,opts);
          window.otaRequests.push({url,method:opts.method||'GET',targetAddressSpace:opts.targetAddressSpace,
            length:opts.body?.byteLength||0,session:opts.headers?.['X-MeshCore-OTA-Session']||null});
          return new Response(opts.method==='POST'?'OK - firmware installed; rebooting':proof);
        };
      }
      const radio=Object.assign(new EventTarget(),{id:'fixture-radio',name:'MeshCore Heltec V4'});
      radio.gatt={connected:false,async connect(){this.connected=true;return this;},disconnect(){this.connected=false;},async getPrimaryServices(){
        return [{uuid:os==='iPhone'?serviceId.toUpperCase():serviceId,async getCharacteristic(uuid){return uuid.startsWith('6e400002')?writer:notify;}}];
      }};
      Object.defineProperty(navigator,'bluetooth',{value:{requestDevice:async()=>radio}});
    },{os,mode,binding,proof:createHash('sha256').update(binding.session).digest('hex'),radioOrigin,key:Array.from(Buffer.from(publicFromPrivate(Buffer.alloc(64,5)),'hex'))});
    await visit(page,modern?hosted:site);
    assert.ok(await page.evaluate(()=>!!navigator.bluetooth?.requestDevice),errors.join('\n'));
    const backupDownload=mode==='expansion'?null:page.waitForEvent('download',{
      predicate:file=>/^mc\.config_backup\.bluetooth\..*\.json$/.test(file.suggestedFilename()),
    });
    await page.locator('#connect-bluetooth').click();
    if(guided)await page.locator('#update-firmware.next-action').click();
    const section=page.locator('#wifi-companion-update');
    await page.waitForFunction(()=>document.getElementById('connect-bluetooth').textContent==='Disconnect Bluetooth',{},{timeout:5000});
    await page.waitForFunction(()=>document.getElementById('artifact').value==='0',{},{timeout:5000});
    assert.deepEqual(await page.locator('#artifact option').evaluateAll(options=>options.map(option=>option.value)),['0']);
    if(!guided){
      assert.equal(await page.locator('#bluetooth-status').textContent(),'Bluetooth connected: Test node.');
      assert.match(await page.locator('#wireless-update-status').textContent(),/^Heltec v[34] · Companion v?1\.18\.0\.1.* → v1\.18\.0\.2/);
      assert.equal(await page.locator('#notice').isHidden(),true);
      const prepare=section.getByRole('button',{name:'Prepare Wi-Fi update'});
      await section.locator(':scope > summary').click();
      assert.ok(await prepare.isVisible(),await section.locator('#wifi-companion-status').textContent());
      await prepare.click();
    }
    if(mode==='expansion'){
      await section.getByText(/too large for the radio's update slot/).waitFor();
      assert.equal(await section.getByRole('button',{name:'Copy update link for a computer'}).isVisible(),true);
      assert.deepEqual(await page.evaluate(()=>window.hotspotCommands),[]);
      assert.deepEqual(downloads,[]);
      verifyTraffic();
      continue;
    }
    const backup=await backupDownload;
    assert.equal(await page.getByRole('dialog').isVisible(),false,await page.locator('#notice').textContent());
    const start=section.getByRole('button',{name:modern?'Start update hotspot':'Save firmware & start hotspot'});
    if(!guided){
      await start.waitFor();
      assert.deepEqual(await page.evaluate(()=>window.hotspotCommands),[]);
    }
    const screenshotDirectory=process.env.MESH_WIFI_UPDATE_SCREENSHOTS;
    if(screenshotDirectory&&!modern)await section.screenshot({path:join(screenshotDirectory,`heltec-v4-${os.toLowerCase()}-prepare.png`)});
    if(modern){
      if(!guided)await start.click();
      await section.getByText('Hotspot started.').waitFor();
      assert.ok((await section.locator('#wifi-companion-os').textContent()).includes(expected));
      if(mode==='relay'){
        const [popup]=await Promise.all([page.waitForEvent('popup'),section.getByRole('button',{name:'Open radio updater'}).click()]);
        await popup.locator('#result').getByText(`${name} ${bytes.length}`,{exact:true}).waitFor();
        await section.getByText(/Firmware sent to the radio page/).waitFor();
        await page.evaluate(()=>{window.reportedVersion='1.18.0.2';window.changeChannelKey();});
        await page.locator('#reconnect-wireless').click();
        await page.locator('#wireless-update-status').getByText(/Installed version verified/).waitFor();
        await page.locator('#wireless-update-status').getByText(/Channels differ \(1 on radio, 1 in backup\)/).waitFor();
        assert.equal(await page.evaluate(()=>window.channelWrites),0);
        assert.equal(await page.locator('#wireless-restore').evaluate(details=>details.open),true);
        assert.equal(await page.locator('#wireless-restore-channels').isChecked(),true);
        assert.equal(await page.locator('#wireless-restore-contacts').isChecked(),false);
        assert.equal(await page.locator('#wireless-restore-settings').isChecked(),false);
        await page.locator('#apply-wireless-restore').click();
        await page.locator('#confirm-submit').click();
        await page.locator('#wireless-update-status').getByText(/Restored and checked Channels/).waitFor();
        assert.equal(await page.evaluate(()=>window.channelWrites),1);
        await page.getByRole('button',{name:'Check settings again'}).click();
        await page.locator('#notice').getByText('Installed version verified: 1.18.0.2.',{exact:true}).waitFor();
        assert.match(await page.locator('#wireless-update-status').textContent(),/Installed version verified: 1\.18\.0\.2\.$/);
        assert.equal(await page.locator('#wireless-restore').isHidden(),true);
        assert.equal(await page.evaluate(()=>window.channelWrites),1);
      }else{
        assert.deepEqual(await page.evaluate(()=>window.hotspotCommands),['start ota ap']);
        await page.reload();
        await section.getByText('Hotspot started.').waitFor();
        await section.getByLabel('Node admin password').fill('fixture-password');
        await section.getByRole('button',{name:'Send firmware'}).click();
        await section.getByText(/Reconnect over Bluetooth to check the installed version/).waitFor();
        assert.deepEqual(await page.evaluate(()=>window.otaRequests),[
          {url:radioOrigin+'/ota/browser',method:'GET',targetAddressSpace:'local',length:0,session:null},
          {url:radioOrigin+'/ota/browser/update',method:'POST',targetAddressSpace:'local',length:bytes.length,session:binding.session},
        ]);
        assert.equal(firmwareDownloads,1);
        await page.locator('#reconnect-wireless').waitFor();
        await page.getByRole('button',{name:'Done',exact:true}).click();
        assert.equal(await page.locator('#reconnect-wireless').isVisible(),false);
      }
      assert.deepEqual(downloads,[backup.suggestedFilename()]);
      assert.deepEqual(await page.evaluate(()=>window.hotspotCommands),guided?[]:['start ota ap']);
      verifyTraffic(['fixture-password',binding.session]);
      continue;
    }
    const downloaded=await downloadFrom(page,'#start-wifi-companion');
    assert.equal(downloaded.name,name);
    assert.deepEqual(downloaded.bytes,bytes);
    assert.deepEqual(downloads,[backup.suggestedFilename(),name]);
    const open=section.getByRole('link',{name:'Open radio update page'});
    if(os==='Android'){
      await section.getByText(/could not start its update hotspot/).waitFor();
      assert.equal(await open.isVisible(),false);
      await section.getByRole('button',{name:'Retry hotspot'}).click();
    }
    await open.waitFor();
    assert.equal(await open.getAttribute('href'),'http://192.168.4.1:8080/update');
    assert.ok((await section.locator('#wifi-companion-os').textContent()).includes(expected));
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
    assert.deepEqual(await page.evaluate(()=>window.hotspotCommands),Array(os==='Android'?2:1).fill('start ota ap'));
    await page.locator('#connect-bluetooth').click();
    assert.equal(await open.isVisible(),true);
    if(screenshotDirectory)await section.screenshot({path:join(screenshotDirectory,`heltec-v4-${os.toLowerCase()}-join.png`)});
    verifyTraffic();
  }
});

test('the prepared update page can reload on a hotspot with no internet',async t=>{
  const worker=await readFile(new URL('wireless-update-sw.js',dist));
  let offline=false;
  const server=createServer((request,response)=>{
    if(offline){request.socket.destroy();return;}
    const path=new URL(request.url,'http://localhost').pathname;
    if(path==='/meshfirmware/wireless-update-sw.js'){
      response.writeHead(200,{'Content-Type':'text/javascript'}).end(worker);
    }else if(path==='/meshfirmware/assets/fixture-hashed.js'){
      response.writeHead(200,{'Content-Type':'text/javascript'}).end("document.body.textContent='Update page ready';");
    }else if(path==='/meshfirmware/'){
      response.writeHead(200,{'Content-Type':'text/html'}).end('<!doctype html><body><script src="./assets/fixture-hashed.js"></script>');
    }else response.writeHead(404).end();
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  t.after(()=>{server.closeAllConnections();return new Promise(resolve=>server.close(resolve));});
  const context=await browser.newContext();
  t.after(()=>context.close());
  const page=await context.newPage(),root=`http://127.0.0.1:${server.address().port}/meshfirmware/`;
  await page.goto(root);
  await page.evaluate(async()=>{
    await navigator.serviceWorker.register('./wireless-update-sw.js');
    await navigator.serviceWorker.ready;
    const cache=await caches.open('meshfirmware-wireless-shell-v1');
    await cache.addAll([location.href,new URL('./assets/fixture-hashed.js',location.href).href]);
  });
  await page.waitForFunction(()=>!!navigator.serviceWorker.controller);
  offline=true;
  await page.goto(root+'?resume=1');
  assert.equal(await page.locator('body').textContent(),'Update page ready');
});

test('a phone backup downloads automatically as a one-time browser-local attachment',async t=>{
  const worker=await readFile(new URL('wireless-update-sw.js',dist));
  const client=await readFile(new URL('../../src/local-backup-download.js',import.meta.url));
  const requests=[];
  const server=createServer((request,response)=>{
    const route=new URL(request.url,'http://localhost').pathname;
    requests.push(route);
    if(route==='/meshfirmware/wireless-update-sw.js'){
      response.writeHead(200,{'Content-Type':'text/javascript'}).end(worker);
    }else if(route==='/meshfirmware/fixture-backup.js'){
      response.writeHead(200,{'Content-Type':'text/javascript'}).end(client);
    }else if(route==='/meshfirmware/'){
      response.writeHead(200,{'Content-Type':'text/html'}).end('<!doctype html><body>Flasher</body>');
    }else response.writeHead(404).end();
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  t.after(()=>{server.closeAllConnections();return new Promise(resolve=>server.close(resolve));});
  const context=await browser.newContext(),page=await context.newPage();
  t.after(()=>context.close());
  await page.goto(`http://127.0.0.1:${server.address().port}/meshfirmware/`);
  const name='mc.config_backup.bluetooth.2026-12-05T01-00-00-000Z.json';
  const json=JSON.stringify({payload:{privateKey:'fixture-only-identity',name:'Test ž'}});
  const pending=page.waitForEvent('download',{timeout:8000});
  const started=await page.evaluate(async({name,json})=>{
    const {requestLocalBackupDownload}=await import('./fixture-backup.js');
    return requestLocalBackupDownload(name,json);
  },{name,json});
  const file=await pending;
  assert.equal(started,true);
  assert.equal(file.suggestedFilename(),name);
  assert.equal(await readFile(await file.path(),'utf8'),json);
  assert.deepEqual(await page.evaluate(()=>caches.keys()),[]);
  const handle=await page.locator('iframe').getAttribute('src');
  const otherTab=await context.newPage();
  const replay=await otherTab.goto(handle+'?replay=1');
  assert.equal(replay.status(),404);
  assert.ok(requests.every(route=>!route.includes('.settings-backup')));
});

test('the flasher generates and exports a MeshCore identity locally', async t => {
  const {page, verifyTraffic} = await openSite(t);
  await visit(page);
  await page.locator('#meshcore-keygen > summary').click();
  await page.locator('#meshcore-key-prefix').fill('F8');
  await page.locator('#meshcore-key-generate').click();
  await page.locator('#meshcore-key-output').waitFor({state:'visible'});
  const {bytes} = await downloadFrom(page, '#meshcore-key-download');
  const identity = JSON.parse(bytes);
  assert.match(identity.public_key, /^f8[a-f0-9]{62}$/);
  assert.match(identity.private_key, /^[a-f0-9]{128}$/);
  assert.equal(publicFromPrivate(Buffer.from(identity.private_key, 'hex')), identity.public_key);
  assert.equal(await page.locator('#meshcore-key-private').getAttribute('type'), 'password');
  await page.locator('#meshcore-key-reveal').click();
  assert.equal(await page.locator('#meshcore-key-private').getAttribute('type'), 'text');
  await page.locator('#meshcore-key-clear').click();
  assert.equal(await page.locator('#meshcore-key-private').inputValue(), '');
  await page.locator('#meshcore-key-prefix').fill('AAAAFFFF');
  await page.locator('#meshcore-key-generate').click();
  await page.locator('#meshcore-key-clear').click();
  assert.equal(await page.locator('#meshcore-key-status').textContent(), 'Key search canceled.');
  verifyTraffic([identity.private_key]);
});

test('the map fills the advertised location without connecting to a radio', async t => {
  const {page, verifyTraffic} = await openSite(t);
  await visit(page);
  await page.locator('#quick-node-map-toggle').click();
  await page.locator('#quick-node-map .leaflet-tile').first().waitFor({state:'attached'});
  await page.locator('#quick-node-map-center').click();
  const latitude = await page.locator('#quick-node-latitude').inputValue();
  const longitude = await page.locator('#quick-node-longitude').inputValue();
  assert.ok(latitude && Math.abs(Number(latitude) - 20) < 0.4);
  assert.ok(longitude && Math.abs(Number(longitude)) < 0.4);
  assert.ok(await page.locator('#quick-node-location-save').isDisabled());
  assert.ok(await page.locator('#quick-radio-settings').evaluate(element => element === element.parentElement.lastElementChild));
  verifyTraffic();
});

async function verifySignature(page, publicKey, payload) {
  const {name, bytes} = await downloadFrom(page, '#dfu-key-sign');
  assert.equal(name, 'fixture-app-signed.zip');
  const signed = nrfPackage(name, bytes);
  assert.equal(signed.dfuVersion, 0.8);
  assert.deepEqual(signed.payload, payload);
  assert.ok(verify('sha256', signed.init.subarray(0, -64), {key: publicKey, dsaEncoding: 'ieee-p1363'}, signed.init.subarray(-64)));
}

test('built flasher keeps advanced controls out of the default desktop and phone layout', {timeout: 30000}, async t => {
  for (const width of [1200, 390]) {
    const {page, verifyTraffic} = await openSite(t);
    await page.setViewportSize({width, height: 850});
    await visit(page);
    assert.equal(await page.locator('#flash').isVisible(), false);
    assert.equal(await page.locator('#update-firmware').isVisible(), false);
    assert.equal(await page.locator('#select-port.next-action').isVisible(), true);
    assert.equal(await page.locator('#firmware-choices').evaluate(el=>el.open), false);
    assert.equal(await page.locator('#advanced-options').evaluate(details => details.open), false);
    for (const id of ['version', 'skip-backup', 'install-mode-switch', 'prepare', 'verify-app']) {
      assert.equal(await page.locator('#' + id).isVisible(), false, id);
    }
    await page.locator('#advanced-options > summary').click();
    assert.equal(await page.locator('#version').isVisible(), true);
    assert.equal(await page.locator('#dfu-boot-menu').isHidden(), true);
    assert.ok(await page.locator('#usb-dfu-details').isHidden());
    assert.ok(await page.locator('#ble-dfu-details').isHidden());
    assert.ok(await page.locator('#display-font').isHidden());
    for (const summary of await page.locator('#advanced-options details:not(#dfu-boot-menu,#usb-dfu-details,#ble-dfu-details,#display-font) > summary').all()) {
      assert.equal(await summary.isVisible(), true, await summary.textContent());
    }
    for (const id of ['load-bootloader', 'dfu-key-install', 'dfu-key-sign', 'dfu-key-recover', 'read-bootloader-info', 'download-bluetooth-update', 'erase-file', 'dfu-boot-current', 'dfu-boot-A', 'dfu-boot-B']) {
      assert.equal(await page.locator('#' + id).isDisabled(), true, id);
    }
    assert.equal(await page.locator('#install-mode-update').isChecked(), true);
    assert.equal(await page.locator('#install-mode-install').isChecked(), false);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    verifyTraffic();
  }
});

test('Android offers Chrome and a clean copy link only when Web Bluetooth is unavailable', async t => {
  const address = new URL('https://mikecarper.github.io/meshfirmware/?hardware=LilyGo+T-Echo&private=omit-me#flasher');
  for(const bluetooth of [false,true]){
    const {page,verifyTraffic}=await openSite(t,address);
    await page.setViewportSize({width:375,height:740});
    await page.addInitScript(bluetooth=>{
      delete Navigator.prototype.serial;
      delete Navigator.prototype.bluetooth;
      Object.defineProperties(navigator,{
        userAgent:{value:'Mozilla/5.0 (Android 15; Mobile) Gecko/129.0 Firefox/129.0'},
        clipboard:{value:{writeText:async text=>{window.copied=text;}}},
      });
      if(bluetooth)Object.defineProperty(navigator,'bluetooth',{value:{requestDevice(){}}});
    },bluetooth);
    await visit(page,address);
    assert.equal(await page.isVisible('#connect-bluetooth'),bluetooth);
    assert.equal(await page.isVisible('#select-port'),false);
    assert.equal(await page.isVisible('#open-chrome'),!bluetooth);
    assert.equal(await page.isVisible('#copy-chrome'),!bluetooth);
    if(!bluetooth){
      assert.match(await page.textContent('#step-guidance'),/Chrome/);
      assert.equal(await page.getAttribute('#open-chrome','aria-current'),'step');
      const intent=await page.getAttribute('#open-chrome','href');
      assert.match(intent,/^intent:\/\/mikecarper\.github\.io\/meshfirmware\/.*#Intent;scheme=https;package=com\.android\.chrome;end$/);
      assert.doesNotMatch(intent,/omit-me|private/);
      await page.click('#copy-chrome');
      const copied=await page.evaluate(()=>window.copied);
      assert.equal(copied,intent.split('#')[0].replace('intent:','https:'));
      assert.equal(new URL(copied).searchParams.get('hardware'),'LilyGo T-Echo');
      await page.evaluate(()=>{navigator.clipboard.writeText=async()=>{throw new Error('denied');};});
      await page.click('#copy-chrome');
      assert.ok(await page.isVisible('#chrome-link'));
      assert.equal(await page.inputValue('#chrome-link'),copied);
    }
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    verifyTraffic();
  }
});

test('Apple mobile browsers offer collapsed Bluetooth help and show Bluefy links when needed', {timeout: 30000}, async t => {
  const address = new URL('https://mikecarper.github.io/meshfirmware/?hardware=LilyGo+T-Echo#flasher');
  for (const [platform, maxTouchPoints, bluetooth] of [['iPhone', 5, false], ['MacIntel', 5, false], ['iPhone', 5, true], ['MacIntel', 0, false]]) {
    const {page, verifyTraffic} = await openSite(t, address);
    if (maxTouchPoints) await page.setViewportSize({width: 390, height: 844});
    await page.addInitScript(({platform, maxTouchPoints, bluetooth}) => {
      delete Navigator.prototype.serial;
      delete Navigator.prototype.bluetooth;
      Object.defineProperties(navigator, {
        platform: {value: platform},
        maxTouchPoints: {value: maxTouchPoints}
      });
      if (bluetooth) Object.defineProperty(navigator, 'bluetooth', {value: {requestDevice() {}}});
    }, {platform, maxTouchPoints, bluetooth});
    await visit(page, address);
    const appleMobile = maxTouchPoints > 0;
    const showLinks = appleMobile && !bluetooth;
    const open = page.locator('#open-bluefy');
    const get = page.locator('#get-bluefy');
    assert.equal(await open.isVisible(), showLinks);
    if(showLinks)assert.equal(await open.getAttribute('aria-current'),'step');
    assert.equal(await get.isVisible(), showLinks);
    assert.equal(await page.locator('#select-port').isVisible(), !appleMobile);
    assert.equal(await page.locator('#connect-bluetooth').isVisible(), bluetooth);
    const help = page.locator('#iphone-bluetooth-help');
    const directions = help.locator('fieldset');
    assert.equal(await help.isVisible(), appleMobile);
    assert.equal(await directions.isVisible(), false);
    if (appleMobile) {
      await help.locator('summary').click();
      assert.equal(await directions.isVisible(), true);
      assert.match(await directions.textContent(), /OTAFIX 2\.4\.13 or later/);
      assert.match(await directions.locator('li').first().textContent(), /Disconnect the radio in the MeshCore app/);
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
      await help.locator('summary').click();
      assert.equal(await directions.isVisible(), false);
    }
    if (showLinks) {
      const target = new URL(await open.getAttribute('href'));
      assert.equal(target.protocol, 'bluefy:');
      assert.equal(target.host, 'open');
      assert.equal(target.searchParams.get('url'), address.href);
      assert.equal(await get.getAttribute('href'), 'https://apps.apple.com/app/bluefy-web-ble-browser/id1492822055');
    }
    verifyTraffic();
  }
});

test('Windows USB help opens after an empty selection and highlights the driver for the chosen radio', {timeout: 30000}, async t => {
  const {page, verifyTraffic} = await openSite(t);
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'userAgentData', {value: {platform: 'Windows'}});
    Object.defineProperty(navigator, 'serial', {value: Object.assign(new EventTarget(), {
      async requestPort() { throw new DOMException('No port selected by the user.', 'NotFoundError'); }
    })});
  });
  await visit(page);
  const help = page.locator('#usb-driver-help');
  const cp210x = help.getByRole('link', {name: 'Silicon Labs CP210x Universal Windows Driver'});
  const selected = help.locator('.driver-match');
  assert.equal(await help.isVisible(), true);
  assert.equal(await help.evaluate(details => details.open), false);
  await page.locator('#select-port').click();
  await cp210x.waitFor({state:'visible'});
  const troubleshooting = help.locator('#usb-driver-troubleshooting');
  const instructions = troubleshooting.locator('fieldset[data-driver-os="windows"]');
  assert.equal(await instructions.isVisible(), false);
  await troubleshooting.locator('summary').click();
  assert.equal(await instructions.isVisible(), true);
  assert.equal(await troubleshooting.getByRole('link', {name: 'Code 28'}).isVisible(), true);
  await troubleshooting.locator('summary').click();
  assert.equal(await instructions.isVisible(), false);
  assert.match(await page.locator('#notice').textContent(), /If your radio was missing from the list/);
  const driverLinks = help.locator('.usb-driver-list a:visible');
  const driverUrls = [
    'https://www.silabs.com/software-and-tools/usb-to-uart-bridge-vcp-drivers',
    'https://www.wch-ic.com/downloads/CH343SER_ZIP.html',
    'https://docs.espressif.com/projects/esp-techpedia/en/latest/esp-friends/get-started/try-firmware/try-firmware-usb-driver.html',
    'https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/usb-driver-installation-based-on-compatible-ids',
    'https://www.wch-ic.com/downloads/CH341SER_EXE.html',
    'https://ftdichip.com/drivers/vcp-drivers/'
  ];
  assert.deepEqual(await driverLinks.evaluateAll(links => links.map(link => link.href)), driverUrls);
  assert.equal(await selected.count(), 0);
  await page.locator('#firmware-choices > summary').click();
  for (const [hardware, driver] of [['Heltec v2', 0], ['Heltec v3', 0], ['LilyGo T-Beam 1.2 (SX1276)', 1], ['Heltec v4', 2], ['Seeed Studio SenseCAP T1000-E', 3]]) {
    await page.locator('#hardware').selectOption(hardware);
    assert.equal(await selected.count(), 1, hardware);
    assert.equal(await selected.locator('a:visible').getAttribute('href'), driverUrls[driver], hardware);
    assert.equal(await driverLinks.count(), driverUrls.length);
  }
  await page.locator('#hardware').selectOption('');
  assert.equal(await selected.count(), 0);
  await page.setViewportSize({width: 390, height: 844});
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  verifyTraffic();
});

test('USB drivers default to the desktop OS and keep the selected troubleshooting fieldset collapsed', {timeout: 30000}, async t => {
  for (const [platform, initialOs] of [['macOS', 'macos'], ['Linux', 'linux']]) {
    const {page, verifyTraffic} = await openSite(t);
    await page.addInitScript(platform => {
      Object.defineProperty(navigator, 'userAgentData', {value: {platform}});
      delete Navigator.prototype.serial;
    }, platform);
    await visit(page);
    const help = page.locator('#usb-driver-help');
    await help.locator(':scope > summary').click();
    const select = help.getByLabel('Operating system');
    assert.equal(await select.inputValue(), initialOs);
    const troubleshooting = help.locator('#usb-driver-troubleshooting');
    for (const [os, link, label] of [
      ['macos', 'https://www.wch-ic.com/downloads/CH341SER_MAC_ZIP.html', 'macOS USB troubleshooting'],
      ['linux', null, 'Linux USB troubleshooting'],
      ['windows', 'https://www.wch-ic.com/downloads/CH341SER_EXE.html', 'Windows USB troubleshooting']
    ]) {
      await select.selectOption(os);
      assert.equal(await troubleshooting.locator('fieldset:visible').count(), 0);
      const driverLinks = help.locator('.usb-driver-list a:visible');
      if (link) assert.ok(await driverLinks.evaluateAll((links, url) => links.some(a => a.href === url), link));
      else assert.equal(await driverLinks.count(), 0);
      await troubleshooting.locator('summary').click();
      assert.deepEqual(await troubleshooting.locator('legend:visible').allTextContents(), [label]);
      await troubleshooting.locator('summary').click();
    }
    verifyTraffic();
  }
});

test('built Chromium flasher derives, reopens, and restores a signing key locally', {timeout: 60000}, async t => {
  const phrase = 'Controlled interoperability fixture';
  const fingerprint = 'BD41EE0E3709FDEA';
  const payload = new Uint8Array(16).fill(42);
  const first = await openSite(t);
  const {page} = first;
  await visit(page);
  await loadApplicationZip(page, payload);
  assert.equal(await page.evaluate(() => isSecureContext), true);
  const blockedDirective = await page.evaluate(() => new Promise(resolve => {
    const timer = setTimeout(() => resolve(null), 1000);
    document.addEventListener('securitypolicyviolation', event => {
      clearTimeout(timer);
      resolve(event.effectiveDirective);
    }, {once: true});
    const inline = document.createElement('script');
    inline.textContent = 'document.body.dataset.inlineScriptRan = "yes"';
    document.head.append(inline);
  }));
  assert.match(blockedDirective || '', /^script-src/);
  assert.equal(await page.locator('body').getAttribute('data-inline-script-ran'), null);

  assert.equal(await page.locator('#dfu-key-phrase').isVisible(), true);
  await page.locator('#dfu-key-phrase').fill(phrase);
  const backup = await downloadFrom(page, '#dfu-key-derive');
  assert.equal(backup.name, `otafix-dfu-${fingerprint}.pem`);
  assert.equal(await page.locator('#dfu-key-phrase').inputValue(), '');
  const privateKey = createPrivateKey(backup.bytes);
  const publicKey = createPublicKey(privateKey);
  const der = privateKey.export({type: 'pkcs8', format: 'der'});
  const scalar = privateKey.export({format: 'jwk'}).d;
  const secrets = [phrase, encodeURIComponent(phrase), der.toString('base64'), scalar, Buffer.from(scalar, 'base64url').toString('hex')];

  await page.reload();
  await page.waitForFunction(value => document.getElementById('dfu-key-status').textContent.includes(value), fingerprint);
  await loadApplicationZip(page, payload);
  await verifySignature(page, publicKey, payload);
  first.verifyTraffic(secrets);

  const restored = await openSite(t);
  await visit(restored.page);
  await loadApplicationZip(restored.page, payload);
  await restored.page.locator('#dfu-key-import').setInputFiles({name: backup.name, mimeType: 'application/x-pem-file', buffer: backup.bytes});
  await restored.page.waitForFunction(value => document.getElementById('dfu-key-status').textContent.includes(value), fingerprint);
  await verifySignature(restored.page, publicKey, payload);
  restored.verifyTraffic(secrets);
});

test('dual boot offers only radio-reported slots and confirms the image before restarting', {timeout: 40000}, async t => {
  const {page, context, verifyTraffic} = await openSite(t);
  await context.route('https://www.cloudflare.com/cdn-cgi/trace*', route => route.fulfill({status:503}));
  const hardware = 'Seeed Studio SenseCAP T1000-E';
  await context.route('**/catalog.json', route => route.fulfill({json:{generatedAt:'2026-12-01T00:00:00Z',
    warnings:[],items:[{hardware, project:'MeshCore', provider:'Keymind Cascade', role:'repeater', architecture:'nrf52',
      action:'flash', version:'1.20-test', name:'fixture.zip', url:'https://example.test/fixture.zip'}]}}));
  await page.addInitScript(() => {
    const key = 'ab'.repeat(32);
    const radio = window.slotFixture = {active:'-', A:'-', B:'55443322', commands:[]};
    const replies = {'get public.key':key, 'get name':'Test radio', ver:'MeshCore test', board:'Seeed Tracker T1000-E', 'get role':'repeater'};
    const port = {
      getInfo:()=>({usbVendorId:0x239a,usbProductId:0x8029}),
      async open() {
        let receive;
        this.readable = new ReadableStream({start(controller) { receive = controller; }});
        this.writable = new WritableStream({write(bytes) {
          const command = new TextDecoder().decode(bytes).trim();
          radio.commands.push(command);
          let response = replies[command] || 'Unknown command';
          const space = state => `SLOTSPACE1 state=${state} capacity=8388608 free=7000000 slot=1048576 loader=1`;
          if (command === 'ota slots') response = radio.reserved ? `DUALBOOT1 active=${radio.active} a=${radio.A} b=${radio.B}` : space('unchecked');
          if (command === 'ota slots check') response = space('ready');
          if (command === 'ota slots setup') { radio.reserved = true; response = space('owned'); }
          if (command === 'ota slot save A') { radio.A = '11223344'; radio.active = 'A'; response = 'OK saved'; }
          if (command === 'ota boot B 55443322') response = 'OK rebooting';
          receive.enqueue(new TextEncoder().encode(`${command}\r\n  -> ${response}\r\n`));
        }});
      },
      async close() {}, async setSignals() {},
    };
    const serial = new EventTarget();
    serial.requestPort = async () => port;
    Object.defineProperty(navigator, 'serial', {value:serial});
  });
  await visit(page);
  await page.locator('#backup-role').evaluate(select => { select.value = 'common-cli'; });
  assert.equal(await page.locator('#dual-boot').isHidden(),true);
  await page.locator('#select-port').click();
  await page.locator('#slot-storage-check').waitFor({state:'visible'});
  assert.equal(await page.locator('#slot-storage-setup').isHidden(),true);
  await page.locator('#slot-storage-check').click();
  await page.locator('#slot-storage-setup').waitFor({state:'visible'});
  assert.equal(await page.evaluate(()=>window.slotFixture.commands.includes('ota slots setup')),false);
  await page.locator('#slot-storage-setup').click();
  await page.locator('#save-slot-A').waitFor({state:'visible'});
  assert.equal(await page.locator('#start-slot-A').isHidden(),true);
  assert.equal(await page.locator('#start-slot-B').isHidden(),true);
  await page.locator('#save-slot-B').click();
  await page.getByRole('button',{name:'Cancel',exact:true}).last().click();
  assert.equal(await page.evaluate(()=>window.slotFixture.commands.includes('ota slot save B')),false);
  await page.locator('#save-slot-A').click();
  await page.waitForFunction(() => document.getElementById('dual-boot-current').textContent.includes('slot A'));
  assert.match(await page.locator('#boot-slot-A').textContent(),/11223344/);
  assert.equal(await page.locator('#save-slot-B').isHidden(),true);
  await page.locator('#start-slot-B').click();
  await page.waitForFunction(()=>window.slotFixture.commands.includes('ota boot B 55443322'));
  await page.locator('#dual-boot').waitFor({state:'hidden'});
  verifyTraffic();
});

test('CURRENT.UF2 link works offline without a selected port and shares only diagnostic fields', {timeout:15000}, async t => {
  const address = new URL('#check-uf2',site);
  const {page,context,verifyTraffic}=await openSite(t,address);
  await context.grantPermissions(['clipboard-read','clipboard-write']);
  await visit(page,address);
  const file = page.locator('#current-uf2-file'), button = page.locator('#read-current-uf2');
  assert.equal(await button.isVisible(),true);
  const count=(0x26000-0x1000)/256+1, buffer=Buffer.alloc(count*512);
  for(let i=0;i<count;i++){
    [0x0a324655,0x9e5d5157,0x2000,0x1000+i*256,256,i,count,0x239a0029].forEach((v,j)=>buffer.writeUInt32LE(v,i*512+4*j));
    buffer.writeUInt32LE(0x0ab16f30,i*512+508);
  }
  buffer.writeUInt32LE(0x51b1e5db,0x4000+36);
  buffer.writeUInt32LE(0x26000,0x4000+40);
  buffer.write('private-radio-marker',buffer.length-380);
  const [picker]=await Promise.all([page.waitForEvent('filechooser'),button.click()]);
  await picker.setFiles({name:'CURRENT.UF2',mimeType:'application/octet-stream',buffer});
  await page.locator('#copy-radio-report').click();
  const report=await page.evaluate(()=>navigator.clipboard.readText());
  assert.match(report,/Selected CURRENT.UF2.*invalid application startup address/);
  assert.doesNotMatch(report,/private-radio-marker/);
  assert.equal(await page.locator('#image-name').textContent(),'No image loaded');
  await file.setInputFiles({name:'CURRENT.UF2',mimeType:'application/octet-stream',buffer:buffer.subarray(0,512)});
  await page.waitForFunction(()=>document.getElementById('copy-radio-report').disabled);
  assert.equal(await page.locator('#radio-report-result').isHidden(),true);
  verifyTraffic(['private-radio-marker']);
});

test('built RAK3401 flasher handles a rejected 2.4.16 update, eraser and application-only recovery', {timeout: 35000},async t=>{
  const {page,context,verifyTraffic}=await openSite(t);
  page.setDefaultTimeout(5000);
  const profile='wiscore_rak3401_auto',bootloaderCatalog=loaderSnapshot('2.4.15');
  const model=bootloaderCatalog.manifest.profiles[0],zip=model.files.zip;
  const source=model.id;
  Object.assign(model,{id:profile,label:'RAK3401',meshcoreHardware:['RAK_3401'],deviceName:'3401_DFU',storage:'adaptive'});
  zip.name=zip.name.replace(source,profile);
  zip.url=zip.url.replace(source,profile);
  Object.assign(bootloaderCatalog.release.assets[1],{name:zip.name,browser_download_url:zip.url});
  const template={project:'MeshCore',provider:'Keymind Cascade',architecture:'nrf52',action:'flash',role:'repeater',
    hardware:'RAK WisMesh 1W Booster (3401 + 13302)',version:'v1.19.0.1',bootloaderInfo:{profile,url:zip.url}};
  const files=['large','small'].map((variant,i)=>{
    const payload=Buffer.alloc(i?1024:743280);
    payload.write('WisCore RAK3401 Board');
    const body=Buffer.from(legacyZip(payload,'application'));
    const name='RAK_3401_repeater_'+variant+'-'+template.version+'.zip';
    const url='https://example.test/'+name;
    return {body,item:{...template,name,url,sha256:createHash('sha256').update(body).digest('hex')}};
  });
  await context.route('**/catalog.json',route=>route.fulfill({json:{generatedAt:new Date().toISOString(),warnings:[],bootloaderCatalog,items:files.map(f=>f.item)}}));
  await context.route('**/firmware/index.json',route=>route.fulfill({status:404}));
  for(const {item,body} of files)await context.route(item.url,route=>route.fulfill({body,headers:{'access-control-allow-origin':'*'}}));
  await page.addInitScript(()=>{
    const serial=new EventTarget(),radio=window.rak={version:16,current:0,writes:[]};
    const port={
      getInfo:()=>({usbVendorId:0x239a,usbProductId:0x002a}),
      async open(){
        let rx;
        this.readable=new ReadableStream({start(controller){rx=controller;}});
        this.writable=new WritableStream({write(bytes){
          const query=bytes[1],send=reply=>rx.enqueue(Uint8Array.of(0xc0,...reply,0xc0));
          if(bytes.length===6){
            if(query===0x2b)send([0x41,0x0d,0,0xb2]);
            // The 2.4.16 rejection appears only in the profile. The failure byte is zero.
            if(query===0x2c)send([0x50,0x8d,1,0x22,1,0x78|radio.current,1,0,0,0xe0,10,0,0xff,radio.version,4,2,1,...Array(11).fill(0)]);
            if(query===0x2d)send([0x51,0xcd,0,0xe2,1,0xab,0xb6,0,0xc5,0x7d,0x17,0x54,...(radio.current?[1,0]:[3,3]),4,0]);
            if(query===0x2e)send([0x52,0xcd,0,0xe1,1,10,0x84,64,0x60,0xe9,0,0,0x32,0x3c,0x5a,0x83]);
            return;
          }
          radio.writes.push([...bytes]);
          const ack=(((bytes[1]&7)+1)&7)<<3;
          send([ack,0,0,(-ack)&255]);
        }});
      },async setSignals(){},async close(){}
    };
    serial.requestPort=async()=>port;
    Object.defineProperty(navigator,'serial',{value:serial});
  });
  const click=async id=>page.locator('#'+id).click();
  const approve=async title=>{
    await page.locator('#confirm-title').getByText(title).waitFor();
    await click('confirm-submit');
  };
  await visit(page);
  await click('select-port');
  await page.locator('#notice').getByText(/Image rejected.*No bootable application.*Skip factory erase/).waitFor();
  await page.locator('#artifact').selectOption('0');
  for(let attempt=0;attempt<2;attempt++){
    await click('flash');
    if(!attempt){
      await page.locator('#question-dialog').waitFor();
      assert.equal(await page.locator('#question-actions button[value=application]').count(),0);
      await click('question-actions button[value=skip]');
    }
    await approve(/Board compatibility/);
    await approve(/Write this firmware/);
    await page.locator('#notice').getByText(/743280.*712704/).waitFor();
    await page.locator('#flash:enabled').waitFor();
    assert.doesNotMatch(await page.locator('#progress-label').textContent(),/Waiting for DFU start/);
    assert.deepEqual(await page.evaluate(()=>window.rak.writes),[]);
    assert.equal(await page.evaluate(()=>localStorage.getItem('meshfirmware.nrfRecovery')),null);
  }
  // After a separate erase, .16 sees a current image. Newer loaders can identify the utility.
  await page.evaluate(()=>window.rak.current=1);
  await click('select-port');
  await page.locator('#notice').getByText(/eraser again/).waitFor();
  await page.evaluate(()=>window.rak.version=17);
  await click('select-port');
  await page.locator('#notice').getByText(/Factory erase utility.*Do not erase again/).waitFor();
  assert.deepEqual(await page.evaluate(()=>window.rak.writes),[]);
  // Reload a pre-fix interrupted installation. The original ZIP cannot fit.
  await page.evaluate(({name,sha256,hardware})=>localStorage.setItem('meshfirmware.nrfRecovery',
    JSON.stringify({name,sha256,hardware,phase:'reselect-dfu',eraseComplete:true})),files[0].item);
  await visit(page);
  await page.evaluate(()=>Object.assign(window.rak,{current:1,version:17}));
  await click('select-port');
  await approve(/Re-select the erased radio/);
  await page.locator('#notice').getByText(/matching application-only/).waitFor();
  assert.ok(await page.locator('#nrf-actions').isHidden());
  await page.locator('#artifact').selectOption('1');
  await click('flash');
  await approve(/Replace the pending application/);
  await approve(/Board compatibility/);
  await approve(/Write this firmware/);
  await page.locator('#notice').getByText(/DFU transfer completed/).waitFor();
  assert.equal(await page.locator('#install-mode-update').isChecked(),true);
  assert.doesNotMatch(await page.locator('#flash-label').textContent(),/erase/i);
  const frames=(await page.evaluate(()=>window.rak.writes)).map(bytes=>slipDecode(bytes.slice(1,-1)));
  assert.deepEqual(frames.map(frame=>frame[4]),[3,1,4,4,5]);
  const data=Buffer.concat(frames.filter(frame=>frame[4]===4).map(frame=>frame.slice(8,-2)));
  assert.deepEqual(data,Buffer.from(nrfPackage(files[1].item.name,files[1].body).payload));
  assert.equal(await page.evaluate(()=>localStorage.getItem('meshfirmware.nrfRecovery')),null);
  assert.equal(await page.evaluate(()=>JSON.parse(localStorage.getItem('meshfirmware.verifyApplication')).sha256),files[1].item.sha256);
  verifyTraffic();
});

test('idle RAK3401 reports an eraser even when the previous transfer showed no failure', {timeout:15000},async t=>{
  const {page,verifyTraffic}=await openSite(t);
  await page.addInitScript(()=>{
    window.imageQueries=[];
    const serial=new EventTarget();
    serial.requestPort=async()=>window.testDfuPort=({
      getInfo:()=>({usbVendorId:0x239a,usbProductId:0x002a}),
      async open(){
        let receive;
        this.readable=new ReadableStream({start(controller){receive=controller;}});
        this.writable=new WritableStream({write(bytes){
          window.imageQueries.push(bytes[1]);
          const replies={
            0x2b:[0x41,0x0d,0,0xb2],
            0x2c:[0x50,0x8d,1,0x22, 1,0x78,1,0, 0,0xe0,10,0, 0xff,17,4,2, 1,0,0,0, 0,0,0,0, 0,0,0,0],
            0x2d:[0x51,0xcd,0,0xe2, 1,0xab,0xb6,0, 0xc5,0x7d,0x17,0x54, 0,0,0,0],
            0x2e:[0x52,0xcd,0,0xe1, 1,10,0x84,64, 0x60,0xe9,0,0, 0x32,0x3c,0x5a,0x83],
          };
          receive.enqueue(Uint8Array.of(0xc0,...replies[bytes[1]],0xc0));
        }});
      },
      async setSignals(){},async close(){}
    });
    Object.defineProperty(navigator,'serial',{value:serial});
  });
  await visit(page);
  await page.locator('#select-port').click();
  await page.waitForFunction(()=>document.getElementById('notice').textContent.includes('Factory erase utility'));
  assert.deepEqual(await page.evaluate(()=>window.imageQueries),[0x2c,0x2d,0x2e]);
  await page.locator('#check-uf2-link').click();
  await page.locator('#check-radio').click();
  const report=await page.locator('#radio-report-text').inputValue();
  assert.match(report,/OTAFIX 2.4.17.*Factory erase utility.*59744 bytes.*835A3C32.*software.*application unavailable/);
  assert.equal(await page.locator('#dfu-boot-current').isHidden(),true);
  await page.evaluate(()=>navigator.serial.dispatchEvent(Object.assign(new Event('disconnect'),{port:window.testDfuPort})));
  const snapshot=await page.locator('#radio-report-text').inputValue();
  assert.match(snapshot,/USB DFU snapshot/);
  assert.match(snapshot,/Factory erase utility.*835A3C32/);
  assert.equal(await page.locator('#copy-radio-report').isEnabled(),true);
  assert.ok(await page.evaluate(()=>window.imageQueries.every(q=>q>=0x2b&&q<=0x2e)));
  verifyTraffic();
});

test('DFU boot controls follow the capabilities of each selected radio sharing the same USB ID', {timeout: 20000}, async t => {
  const {page, verifyTraffic} = await openSite(t);
  await page.addInitScript(() => {
    const radio = window.dfuFixture = {mask: 1, writes: [], closed: false};
    const serial = new EventTarget();
    serial.requestPort = async () => ({
      getInfo: () => ({usbVendorId: 0x239a, usbProductId: 0x0071}),
      async open() {
        let receive;
        this.readable = new ReadableStream({start(controller) { receive = controller; }});
        this.writable = new WritableStream({write(bytes) {
          radio.writes.push(Array.from(bytes));
          if (bytes[1] === 0x2c) {
            const targets = radio.mask === 7 ? 5 : radio.mask === 3 ? 7 : 1;
            receive.enqueue(Uint8Array.of(0xc0,0x50,0x8d,1,0x22, 1,0x78|targets,1,0, 0,0,10,0, 0xff,radio.mask===7?16:15,4,2,
              1,4,2,10, 0,16,0,0, 0,0,10,0, 0xc0));
          }
          if (bytes[1] === 0x2d) {
            receive.enqueue(Uint8Array.of(0xc0,0x51,0xcd,0,0xe2, 1,0x81,0xb6,0, 0xab,0x68,0xb6,0xc8, 4,1,5,0,0xc0));
          }
          const query = [0xc0, 0x2b, 0x0d, 0, 0xc8, 0xc0];
          if (radio.mask !== null && bytes.length === query.length && query.every((byte, i) => bytes[i] === byte)) {
            const flags = 0x40 | radio.mask;
            receive.enqueue(Uint8Array.of(0xc0, flags, 0x0d, 0, -(flags + 0x0d) & 0xff, 0xc0));
          }
        }});
      },
      async setSignals() {}, async close() { radio.closed = true; }
    });
    Object.defineProperty(navigator, 'serial', {value: serial});
  });
  await visit(page);
  const advanced = page.locator('#advanced-options');
  const menu = page.locator('#dfu-boot-menu');
  assert.ok(await menu.isHidden());
  async function connect(mask) {
    await page.evaluate(mask => Object.assign(window.dfuFixture, {mask, writes: [], closed: false}), mask);
    const automatic=[[0xc0,0x2c,0x0d,0,0xc7,0xc0]];
    if(mask===7)automatic.push([0xc0,0x2d,0x0d,0,0xc6,0xc0]);
    await page.locator('#select-port').click();
    if (!(await advanced.evaluate(details => details.open))) {
      await page.waitForFunction(() => document.getElementById('port-status').textContent === 'DFU port' && !document.getElementById('select-port').disabled);
      assert.deepEqual(await page.evaluate(() => window.dfuFixture.writes), automatic);
      await advanced.locator(':scope > summary').click();
    }
    await page.waitForFunction(() => window.dfuFixture.writes.some(frame=>frame[1]===0x2b) && window.dfuFixture.closed && !document.getElementById('select-port').disabled);
    const queries = Array(mask === null ? 2 : 1).fill([0xc0, 0x2b, 0x0d, 0, 0xc8, 0xc0]);
    if (mask) queries.push([0xc0, 0x2c, 0x0d, 0, 0xc7, 0xc0]);
    if (mask === 7) queries.push([0xc0, 0x2d, 0x0d, 0, 0xc6, 0xc0]);
    assert.deepEqual(await page.evaluate(() => window.dfuFixture.writes), [...automatic,...queries]);
  }
  for (const mask of [1, 3, 7]) {
    await connect(mask);
    await menu.waitFor({state:'visible'});
    if (!(await menu.evaluate(details => details.open))) await menu.locator(':scope > summary').click();
    assert.ok(await page.locator('#dfu-boot-current').isVisible());
    assert.ok(await page.locator('#dfu-boot-B').isHidden());
    await page.locator('#usb-dfu-details > summary').click();
    assert.equal(await page.locator('#dfu-boot-A').isVisible(), mask === 3);
    assert.equal(await page.locator('#dfu-boot-B').isVisible(), Boolean(mask & 2));
    assert.equal(await page.locator('#dfu-boot-button-hint').isVisible(), Boolean(mask & 4));
  }
  assert.match(await page.locator('#usb-dfu-status').textContent(), /rolled back.*startup was not confirmed/);
  await page.locator('#dfu-boot-current').click();
  await page.locator('#confirm-dialog').waitFor({state:'visible'});
  assert.match(await page.locator('#confirm-warning').textContent(), /eraser/);
  await page.locator('#confirm-dialog button[value=cancel]').click();
  assert.equal(await page.evaluate(() => window.dfuFixture.writes.some(packet => packet.length > 6)), false);
  assert.match(await page.locator('#usb-dfu-info').textContent(), /Secure BLE · receiving firmware · 4096 of 655360/);
  const selected = await page.locator('#hardware').inputValue();
  assert.match(selected,/T096/);
  await page.locator('#read-usb-dfu-info').click();
  await page.waitForFunction(() => !document.getElementById('select-port').disabled);
  assert.equal(await page.locator('#hardware').inputValue(), selected);
  assert.deepEqual(await page.evaluate(() => window.dfuFixture.writes.map(frame=>frame[1])), [0x2c,0x2d,0x2b,0x2c,0x2d,0x2c,0x2d]);
  await page.locator('#usb-dfu-details > summary').click();
  assert.ok(await page.locator('#dfu-boot-A').isHidden());
  await page.getByRole('button', {name: 'Start saved slot B'}).click();
  await page.waitForFunction(() => document.getElementById('notice').textContent.includes('Requested saved slot B'));
  const bootPackets = await page.evaluate(() => window.dfuFixture.writes.filter(packet => packet.length > 6));
  assert.equal(bootPackets.length, 1);
  assert.ok(Buffer.from(bootPackets[0]).includes(Buffer.from('OTAFIX-SLOTB')));
  await connect(null);
  assert.notEqual(await page.locator('#hardware').inputValue(), selected);
  assert.ok(await menu.isHidden());
  verifyTraffic();
});

test('a G3 in radio recovery gets its console instructions and a direct link to the recovery panel', {timeout: 15000}, async t => {
  const {page,verifyTraffic}=await openSite(t);
  await page.addInitScript(()=>{
    window.commands=[];
    const port={
      getInfo:()=>({usbVendorId:0x303a,usbProductId:0x1001}),
      async open(){
        let receive;
        this.readable=new ReadableStream({start(controller){receive=controller;}});
        this.writable=new WritableStream({write(bytes){
          window.commands.push(new TextDecoder().decode(bytes).trim());
          receive.enqueue(new TextEncoder().encode('\r\nStation G3 radio unavailable; USB recovery is active.\r\nPress Enter, then send !g3 help (no erase required).\r\n'));
        }});
      },
      async setSignals(){},async close(){}
    };
    Object.defineProperty(navigator,'serial',{value:Object.assign(new EventTarget(),{requestPort:async()=>port})});
  });
  await visit(page);
  await page.locator('#select-port').click();
  await page.locator('#notice').filter({hasText:'!g3 help'}).waitFor({timeout:5000});
  assert.deepEqual(await page.evaluate(()=>window.commands),['get public.key']);
  await visit(page,new URL('#esp32-boot-loop',site));
  assert.equal(await page.locator('#esp32-boot-loop p').filter({hasText:'Station G3'}).isVisible(),true);
  verifyTraffic();
});

test('a G3 restore in the built flasher reports region save failure and still verifies the node name', {timeout:30000}, async t=>{
  const {page,verifyTraffic}=await openSite(t);
  await page.addInitScript(()=>{
    window.commands=[];
    const values={'get public.key':'11'.repeat(32),'get role':'repeater',board:'Station G3 ESP32',
      'get name':'Original','get repeat':'off','set repeat on':'OK',region:'*^ F\n','region home':'home is *','region default':'default scope is <null>',
      'region get *':'* F','region save':'Err - save failed','set name Restored':'OK'};
    const port={
      getInfo:()=>({usbVendorId:0x303a,usbProductId:0x1001}),
      async open(){
        let receive;
        this.readable=new ReadableStream({start(controller){receive=controller;}});
        this.writable=new WritableStream({write(bytes){
          const command=new TextDecoder().decode(bytes).trim();
          window.commands.push(command);
          if(command==='set name Restored')values['get name']='Restored';
          if(command==='set repeat on')values['get repeat']='on';
          receive.enqueue(new TextEncoder().encode(command+'\r\n  -> '+(values[command]??'Unknown command')+'\r\n'));
          if(command==='region save')values[command]='OK';
        }});
      },
      async setSignals(){},async close(){}
    };
    Object.defineProperty(navigator,'serial',{value:Object.assign(new EventTarget(),{requestPort:async()=>port})});
  });
  await visit(page);
  await page.locator('#advanced-options > summary').click();
  await page.locator('#connection-options > summary').click();
  await page.locator('#auto-detect-board').uncheck();
  await page.locator('#select-port').click();
  await page.locator('#backups > summary').click();
  const archive=sealBackup({role:'common-cli',publicKey:'11'.repeat(32),safeForWipe:false,
    replies:{'get role':'> repeater',board:'Station G3 ESP32','get name':'> Restored'},
    regions:{state:'complete',data:{schema:'org.meshfirmware.regions/v1',entries:[],wildcardFloodAllowed:true,home:'*',default:null}}});
  await page.locator('#backup-file').setInputFiles({name:'g3.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(archive))});
  await page.locator('#restore').click({timeout:5000});
  await page.locator('#confirm-submit').click({timeout:5000});
  await page.locator('#restore-summary').filter({hasText:'1 restored · 0 unchanged · 1 failed'}).waitFor({timeout:15000});
  assert.match(await page.locator('#restore-report').textContent(),/^Failed .*region save.*Err - save failed.*\nRestored: Node name/);
  assert.match(await page.locator('#log').textContent(),/region save.*Err - save failed/);
  const commands=await page.evaluate(()=>window.commands);
  assert.equal(commands.filter(c=>c==='region save').length,1);
  assert.ok(commands.indexOf('set name Restored')>commands.indexOf('region save'));
  assert.ok(commands.lastIndexOf('get name')>commands.indexOf('set name Restored'));
  await page.locator('#retry-restore').click({timeout:3000});
  await page.locator('#restore-summary').filter({hasText:'1 restored · 1 unchanged · 0 failed'}).waitFor({timeout:12000});
  assert.equal(await page.locator('#retry-restore').isVisible(),false);
  assert.doesNotMatch(await page.locator('#restore-report').textContent(),/Failed|Err - save failed/);
  const retryCommands=await page.evaluate(count=>window.commands.slice(count),commands.length);
  assert.equal(retryCommands[0],'get public.key');
  assert.deepEqual(retryCommands.filter(c=>c==='region save'||c.startsWith('set ')),['region save']);
  assert.ok(!retryCommands.includes('get name'));
  const partial=sealBackup({...archive.payload,replies:{...archive.payload.replies,'get name':'> Leave this out','get repeat':'> on'}});
  await page.locator('#backup-file').setInputFiles({name:'selective.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(partial))});
  await page.locator('#selective-import').click({timeout:3000});
  const since=commands.length+retryCommands.length;
  await page.locator('#import-rows input[value=repeat]').waitFor({timeout:5000});
  assert.equal(await page.locator('#import-rows input[value=regions]').isChecked(),false);
  assert.match(await page.locator('#import-rows').textContent(),/Restored → Leave this out/);
  await page.locator('#import-clear').click();
  assert.equal(await page.locator('#import-selected').isDisabled(),true);
  await page.locator('#import-rows input[value=repeat]').check();
  await page.locator('#import-selected').click();
  assert.match(await page.locator('#confirm-detail').textContent(),/^Repeating\nKeep the target identity/);
  await page.locator('#confirm-submit').click();
  await page.locator('#restore-report').filter({hasText:'Restored: Repeating'}).waitFor({timeout:4000});
  const selective=await page.evaluate(n=>window.commands.slice(n),since);
  assert.deepEqual(selective.filter(c=>c==='region save'||c.startsWith('set ')),['set repeat on']);
  verifyTraffic();
});

test('built radio check uses read-only serial commands and shares only support fields', {timeout: 30000}, async t => {
  const {page, context, verifyTraffic} = await openSite(t);
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await page.addInitScript(() => {
    const replies = {
      'get public.key': 'ab'.repeat(32), 'get name': 'Private test node',
      ver: 'MeshCore v1.18.0.2 (Build: Secret build note)', board: 'Heltec T096',
      'get role': 'repeater', 'get bootloader.ver': '0.11.0-OTAFIX2.4.13'
    };
    const commands = [];
    const signals = [];
    let selection = 'application';
    const serial = new EventTarget();
    function port(info, failOpen = false) {
      return {
        getInfo: () => info,
        async open({baudRate}) {
          signals.push(baudRate);
          if (failOpen) throw new DOMException('Private USB driver detail', 'NetworkError');
          let receive;
          this.readable = new ReadableStream({start(controller) { receive = controller; }});
          this.writable = new WritableStream({write(bytes) {
            const command = new TextDecoder().decode(bytes).trim();
            commands.push(command);
            if (!Object.hasOwn(replies, command)) throw new Error('Unexpected serial write');
            receive.enqueue(new TextEncoder().encode(`> ${replies[command]}\r\n`));
          }});
        },
        async setSignals(value) { signals.push(value); },
        async close() {}
      };
    }
    const ports = {
      application: port({usbVendorId: 0x239a, usbProductId: 0x8029}),
      broken: port({usbVendorId: 0x239a, usbProductId: 0x802a}, true),
      dfu: port({usbVendorId: 0x239a, usbProductId: 0x0071}, true)
    };
    serial.requestPort = async () => ports[selection];
    Object.defineProperty(navigator, 'serial', {value: serial});
    window.testRadio = {commands, signals, select: value => { selection = value; }};
  });
  await visit(page);
  await page.locator('#advanced-options > summary').click();
  await page.locator('#connection-options > summary').click();
  await page.locator('#auto-detect-board').uncheck();
  await page.locator('#radio-check > summary').click();
  await page.locator('#select-port').click();
  await page.locator('#check-radio').click();
  await page.locator('#copy-radio-report').click();
  const report = await page.evaluate(() => navigator.clipboard.readText());
  assert.match(report, /^Connection: USB serial \(239a:8029\)$/m);
  assert.match(report, /^Board: Heltec Mesh Node T096$/m);
  assert.match(report, /^Firmware: MeshCore v1\.18\.0\.2$/m);
  assert.match(report, /^Bootloader: 0\.11\.0-OTAFIX2\.4\.13$/m);
  assert.doesNotMatch(report, /Private test node|Secret build note|(?:ab){32}/);
  assert.equal(await page.locator('#device-meta').textContent(), 'Port permission granted. Firmware and board identity are not yet verified.');
  assert.deepEqual(await page.evaluate(() => window.testRadio.commands), [
    'get public.key', 'get name', 'ver', 'board', 'get role', 'get bootloader.ver'
  ]);
  assert.deepEqual(await page.evaluate(() => window.testRadio.signals), [115200, {dataTerminalReady: true, requestToSend: false}]);

  await page.evaluate(() => window.testRadio.select('broken'));
  await page.locator('#select-port').click();
  assert.equal(await page.locator('#radio-report-result').isHidden(), true);
  await page.locator('#check-radio').click();
  await page.waitForFunction(() => /Last failed step: USB connection/.test(document.getElementById('radio-report-text').value));
  assert.doesNotMatch(await page.locator('#radio-report-text').inputValue(), /Private USB driver detail|Heltec Mesh Node T096/);
  await page.locator('#probe').click();
  await page.waitForFunction(() => /Retrying the selected port/.test(document.getElementById('notice').textContent));
  assert.equal(await page.locator('#notice').evaluate(el=>el.classList.contains('error')),false);
  await page.locator('#check-radio').click();
  await page.waitForFunction(() => /Last failed step: Application identification/.test(document.getElementById('radio-report-text').value));
  assert.doesNotMatch(await page.locator('#radio-report-text').inputValue(), /Private USB driver detail/);
  assert.deepEqual(await page.evaluate(() => window.testRadio.signals.filter(value => typeof value === 'number')), Array(14).fill(115200));

  await page.evaluate(() => window.testRadio.select('dfu'));
  await page.locator('#select-port').click();
  await page.locator('#check-radio').click();
  await page.waitForFunction(() => /Radio state: DFU port/.test(document.getElementById('radio-report-text').value));
  assert.ok(await page.locator('#dfu-boot-menu').isHidden());
  verifyTraffic();
});


test('standalone ZIP converter identifies a bootloader and refuses an unverified stack', async t => {
  const {page,verifyTraffic} = await openSite(t);
  await page.setViewportSize({width:375, height:740});
  await page.route('**/firmware/index.json', route => route.fulfill({json:{schemaVersion:1,entries:[],warnings:[]}}));
  await page.goto(new URL('convert.html', site).href);
  await page.waitForFunction(() => !document.querySelector('#zip').disabled);
  const {image} = trackerBootloader();
  await page.setInputFiles('#zip', {name:'my-private-loader.uf2', mimeType:'application/octet-stream', buffer:bootloaderUf2(image)});
  await page.waitForSelector('#rebuild');
  assert.ok(await page.isHidden('#manual'));
  assert.match(await page.textContent('#rebuild'), /S140 7\.3\.0/);
  const secure = await downloadFrom(page,'#save');
  assert.equal(secure.name,'t1000_e_bootloader-OTAFIX2.4.17-secure-dfu.zip');
  await page.setInputFiles('#zip', {name:secure.name, mimeType:'application/zip', buffer:secure.bytes});
  await page.waitForFunction(() => document.querySelector('#input-format').textContent === 'Nordic Secure DFU');
  assert.ok(await page.isHidden('#rebuild'));
  assert.match(await page.textContent('#save'), /Legacy ZIP with S140 7\.3\.0/);
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await page.click('#save');
  await page.waitForFunction(() => /unavailable/.test(document.querySelector('#status').textContent));
  assert.ok(await page.isEnabled('#save'));
  verifyTraffic(['my-private-loader',secure.name]);
});

test('standalone ZIP converter downloads both directions locally without a radio', async t => {
  const {page, context, verifyTraffic} = await openSite(t);
  await page.setViewportSize({width:375, height:740});
  await page.goto(new URL('convert.html', site).href);
  await page.waitForFunction(() => !document.querySelector('#zip').disabled);
  const image = Buffer.alloc(4096, 0x47);
  image.writeUInt32LE(0x20030000);
  image.writeUInt32LE(0x26011, 4);
  const choose = (name,buffer) => page.setInputFiles('#zip', {name, mimeType:'application/zip', buffer});
  await choose('private-test.zip', Buffer.from(legacyZip(image, 'application')));
  await page.waitForSelector('#manual');
  assert.ok(await page.isDisabled('#save'));
  await page.selectOption('#board','gat562');
  const secure = await downloadFrom(page,'#save');
  assert.equal(secure.name,'private-test-secure-dfu.zip');
  await choose(secure.name,secure.bytes);
  await page.waitForFunction(() => document.querySelector('#input-format').textContent === 'Nordic Secure DFU');
  assert.ok(await page.isHidden('#manual'));
  assert.match(await page.textContent('#board-info'), /GAT562/);
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  const legacy = await downloadFrom(page,'#save');
  assert.equal(legacy.name,'legacy_private-test.zip');
  assert.deepEqual(Buffer.from(nrfPackage(legacy.name, new Uint8Array(legacy.bytes)).payload),image);
  await choose('broken.zip', Buffer.from('bad zip'));
  await page.waitForSelector('#result', {state:'hidden'});
  assert.ok(await page.isDisabled('#save'));
  await context.setOffline(true);
  await page.waitForFunction(() => /internet/.test(document.querySelector('#status').textContent));
  verifyTraffic(['private-test','broken.zip']);
});
