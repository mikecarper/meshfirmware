import assert from 'node:assert/strict';
import test from 'node:test';
import {fileLoader, reportedLoader, selectLoader, supportsProfileQuery} from '../src/bootloader-selection.js';
import {readUsbLoader, slipEncode} from '../src/serial.js';
import {heltecReport, loaderSnapshot, decodedReport} from './fixtures/loader-selection.js';
import {xiaoBootloaderSnapshot} from './fixtures/xiao-bootloader.js';

test('shared USB identity needs an exact hardware ID, storage, S140 and unique verified release',()=>{
  assert.ok(supportsProfileQuery('239a:0071'));
  assert.ok(!supportsProfileQuery('239a:8029'));
  for(const model of ['t096','t114']){
    const installed=reportedLoader(decodedReport(heltecReport(model)),'239a:0071');
    const match=selectLoader(loaderSnapshot(),installed);
    assert.equal(match.item.bootloaderInfo.profile,'heltec_'+model);
    assert.equal(match.assessment.status,'current');
    assert.equal(match.item.hardware,undefined);
    assert.equal(selectLoader(loaderSnapshot('2.4.17'),installed).assessment.offerUpdate,true);
    assert.equal(selectLoader(loaderSnapshot('2.4.15'),installed).assessment.status,'newer');
    assert.equal(reportedLoader(decodedReport(heltecReport(model)),'239a:0029'),null);
    const catalog=loaderSnapshot();
    catalog.manifest.profiles.push(catalog.manifest.profiles[0]);
    assert.equal(selectLoader(catalog,installed),null);
    const bad=loaderSnapshot();
    bad.release.assets[1].digest='sha256:'+'f'.repeat(64);
    assert.equal(selectLoader(bad,installed),null);
  }
});

test('RAK3401 serial-only DFU identifies the same profile as the UF2 interface',()=>{
  const report=decodedReport(heltecReport());
  Object.assign(report.info.profile,{hardwareVersion:0x54177dc5,flags:0xab,fwid:0xb6});
  assert.ok(supportsProfileQuery('239a:002a'));
  assert.equal(reportedLoader(report,'239a:002a').id,'wiscore_rak3401_auto');
  assert.deepEqual(reportedLoader(report,'239a:002a'),reportedLoader(report,'239a:0029'));
  assert.equal(reportedLoader(report,'239a:0071'),null);
  assert.equal(reportedLoader(decodedReport(heltecReport()),'239a:002a'),null);
});

test('unsigned normal recommendation is withheld on incomplete, conflicting or non-standard reports',()=>{
  for(const [key,index,value] of [['info',0,2],['info',1,248],['info',1,32],['info',2,0],['info',2,3],['info',2,5],
    ['info',3,1],['info',8,3],['info',9,15],['profile',0,2],['profile',1,34],
    ['profile',2,0],['profile',5,0],['profile',11,1],['profile',11,2],['profile',11,4]]){
    const pair=heltecReport();pair[key][index]=value;
    let parsed;
    try{parsed=decodedReport(pair);}catch(e){assert.match(e.message,/Invalid DFU/);continue;}
    assert.equal(selectLoader(loaderSnapshot(),reportedLoader(parsed)),null,[key,index,value].join(' '));
  }
  assert.equal(reportedLoader({info:heltecReport().info}),null);
  assert.equal(reportedLoader({...heltecReport(),profile:new Uint8Array(11)}),null);
});

test('legacy file identity requires reviewed release, full pair, matching USB and stack, including joint Sense migration',()=>{
  const info={model:'HT-n5262',boardId:'HT-n5262',version:'v0.11.0-OTAFIX2.4.15',softDevice:'S140 0x00B6'};
  const match=fileLoader(info,'239a:0071');
  assert.equal(selectLoader(loaderSnapshot(),match).item.bootloaderInfo.profile,'heltec_t114');
  assert.equal(fileLoader(info,'239a:0029'),null);
  assert.equal(fileLoader({...info,version:'R_0x02040FFF'},'239a:0071'),null);
  assert.equal(fileLoader({...info,model:'HT-n5262G'},'239a:0071'),null);
  assert.equal(fileLoader({...info,model:'Heltec MeshTower V2'},'239a:0071').id,'heltec_mesh_tower_v2_sdcard');
  assert.equal(fileLoader({...info,model:'RAK4631',boardId:'4631A',version:'BL_0x02040FFF'},'239a:0029').id,'wiscore_rak4631_auto');
  const sense=fileLoader({...info,model:'Seeed XIAO nRF52840',boardId:'nRF52840-SeeedXiaoSense-v1',softDevice:'S140 0x0123'},'2886:0045');
  const catalog=xiaoBootloaderSnapshot();
  assert.equal(selectLoader(catalog,sense),null);
  catalog.manifest.profiles.pop();
  catalog.manifest.profiles[0].meshcoreHardware.push('Xiao_nrf52_Sense');
  assert.equal(selectLoader(catalog,sense).item.bootloaderInfo.profile,'xiao_nrf52840_ble');
});

test('2.4.17 accepts the exact release tag and packed RAK4631 identity, keeping unknown and nonstandard files manual',()=>{
  const info={model:'HT-n5262G',boardId:'HT-n5262G',version:'v0.11.0-OTAFIX2.4.17',softDevice:'S140 0x00B6'};
  const installed=fileLoader(info,'239a:0071');
  assert.deepEqual(installed,{id:'heltec_t096',version:'2.4.17',fwid:0xb6});
  assert.equal(selectLoader(loaderSnapshot('2.4.17'),installed).assessment.status,'current');
  assert.equal(selectLoader(loaderSnapshot('2.4.16'),installed).assessment.offerUpdate,false);
  const rak={model:'RAK4631',boardId:'4631A',version:'BL_0x020411FF',softDevice:'S140 0x00B6'};
  assert.deepEqual(fileLoader(rak,'239a:0029'),{id:'wiscore_rak4631_auto',version:'2.4.17',fwid:0xb6});
  assert.equal(fileLoader(rak,'239a:002a'),null);
  for(const version of ['v0.11.0-OTAFIX2.4.20-preview.1','v0.11.0-OTAFIX2.4.27','R_0x020414FF','TEST_0x020414FF','BL_0x02041401','BL_0x02041BFF'])
    assert.equal(fileLoader({...rak,version},'239a:0029'),null,version);
  assert.equal(fileLoader({...info,model:'Seeed XIAO nRF52840',boardId:'nRF52840-SeeedXiaoSense-v1'},'2886:0045'),null);
});

test('2.4.22 recognizes tagged and packed releases and upgrades only older loaders',()=>{
  const snapshot=loaderSnapshot('2.4.22');
  for(const [version,packed] of [['2.4.18','BL_0x020412FF'],['2.4.19','BL_0x020413FF'],['2.4.20','BL_0x020414FF'],['2.4.21','BL_0x020415FF'],['2.4.22','BL_0x020416FF']]){
    const info={model:'HT-n5262G',boardId:'HT-n5262G',version:'v0.11.0-OTAFIX'+version,softDevice:'S140 0x00B6'};
    const loader=fileLoader(info,'239a:0071');
    assert.deepEqual(fileLoader({...info,version:packed},'239a:0071'),loader);
    assert.equal(loader.version,version);
    const match=selectLoader(snapshot,loader);
    assert.equal(match.assessment.offerUpdate,version!=='2.4.22');
    assert.equal(match.item.bootloaderInfo.version,'2.4.22');
    assert.match(match.item.bootloaderInfo.url,/heltec_t096_bootloader-v0\.11\.0-OTAFIX2\.4\.22_s140_6\.1\.1\.zip$/);
  }
});

test('2.4.24 T096 uses the bootloader-only ZIP and recognizes both INFO_UF2 versions',()=>{
  const snapshot=loaderSnapshot('2.4.24');
  for(const [patch,packed] of [[22,'BL_0x020416FF'],[23,'BL_0x020417FF'],[24,'BL_0x020418FF']]){
    const info={model:'HT-n5262G',boardId:'HT-n5262G',version:'v0.11.0-OTAFIX2.4.'+patch,softDevice:'S140 0x00B6'};
    const loader=fileLoader(info,'239a:0071');
    assert.deepEqual(loader,{id:'heltec_t096',version:'2.4.'+patch,fwid:0xb6});
    assert.deepEqual(fileLoader({...info,version:packed},'239a:0071'),loader);
    assert.equal(fileLoader(info,'239a:0029'),null);
    const match=selectLoader(snapshot,loader);
    assert.equal(match.assessment.offerUpdate,patch<24);
    assert.match(match.item.bootloaderInfo.url,/heltec_t096_bootloader-v0\.11\.0-OTAFIX2\.4\.24-bl\.zip$/);
  }
});

test('installed 2.4.23 through 2.4.25 T096 loaders skip downgrades and upgrade directly to 2.4.26',()=>{
  for(const patch of [23,24,25]){
    const report=heltecReport('t096');
    report.info[9]=patch;
    const installed=reportedLoader(decodedReport(report),'239a:0071');
    assert.deepEqual(installed,{id:'heltec_t096',version:'2.4.'+patch,fwid:0xb6});
    const info={model:'HT-n5262G',boardId:'HT-n5262G',softDevice:'S140 0x00B6'};
    for(const version of ['v0.11.0-OTAFIX2.4.'+patch,'BL_0x0204'+patch.toString(16)+'FF']){
      assert.deepEqual(fileLoader({...info,version},'239a:0071'),installed);
    }
    const stable=selectLoader(loaderSnapshot('2.4.22'),installed);
    assert.equal(stable.assessment.status,'newer');
    assert.equal(stable.assessment.offerUpdate,false);
    const next=selectLoader(loaderSnapshot('2.4.26'),installed);
    assert.equal(next.assessment.offerUpdate,true);
    assert.match(next.item.bootloaderInfo.url,/heltec_t096_bootloader-v0\.11\.0-OTAFIX2\.4\.26-bl\.zip$/);
  }
});

function dfuPort(replies){
  let rx;
  return {writes:[],closed:false,async open({baudRate}){assert.equal(baudRate,115200);},async setSignals(){},
    readable:new ReadableStream({start(controller){rx=controller;}}),
    get writable(){return new WritableStream({write:bytes=>{
      this.writes.push([...bytes]);const reply=replies.shift();rx.enqueue(reply.slice(0,5));rx.enqueue(reply.slice(5));
    }});},async close(){this.closed=true;}};
}
test('USB reader sends only two read-only queries, handles fragmented SLIP and closes the port',async()=>{
  const pair=heltecReport();pair.profile[8]=3;pair.profile[9]=192;pair.profile[10]=4;
  const profile=slipEncode([81,205,0,226,...pair.profile]);
  const info=slipEncode([80,141,1,34,...pair.info,1,...Array(11).fill(0)]);
  const port=dfuPort([info,profile]);
  assert.deepEqual((await readUsbLoader(port,()=>{})).info,decodedReport(pair).info);
  assert.deepEqual(port.writes,[[192,44,13,0,199,192],[192,45,13,0,198,192]]);
  assert.ok(port.closed);
  const malformed=dfuPort([slipEncode([81,205,0,226,1,2])]);
  assert.equal(await readUsbLoader(malformed,()=>{}),null);
  assert.equal(malformed.writes.length,1);
  assert.ok(malformed.closed);
  const changed=dfuPort([info]);
  await assert.rejects(readUsbLoader(changed,()=>{if(changed.writes.length)throw Error('port changed');}),/port changed/);
  assert.equal(changed.writes.length,1);
  assert.ok(changed.closed);
});

for(const release of ['2.4.25','2.4.26']) test(release+' XIAO bootloader-only ZIP requires the matching 7.3.0 stack',()=>{
  const snapshot=xiaoBootloaderSnapshot({shared:true,version:release});
  for (const version of ['2.4.22','2.4.23','2.4.24','2.4.25']) {
    const installed={id:'xiao_nrf52840_ble',version,fwid:0x123};
    const match=selectLoader(snapshot,installed);
    assert.equal(match.assessment.offerUpdate,version!==release);
    assert.ok(match.item.bootloaderInfo.url.endsWith('xiao_nrf52840_ble_bootloader-v0.11.0-OTAFIX'+release+'-bl.zip'));
    assert.equal(selectLoader(snapshot,{...installed,fwid:0xb6}),null);
  }
});
