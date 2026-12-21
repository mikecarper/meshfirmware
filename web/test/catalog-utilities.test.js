import test from 'node:test';
import assert from 'node:assert/strict';
import {inheritOfficialUtilities,validateCatalog,getCatalog} from '../src/catalog.js';
import {buildCatalog} from '../scripts/catalog-build.mjs';

const erase='https://flasher.meshcore.io/firmware/FLASH_ERASE_nrf52_softdevice_v7.zip';
const boot='https://flasher.meshcore.io/firmware/t1000_e_bootloader-0.9.2-OTAFIX2.2.zip';
const official={project:'MeshCore',provider:'MeshCore',hardware:'Seeed Studio SenseCAP T1000-E',architecture:'nrf52',role:'companionBle',name:'official.zip',url:'https://example.test/official.zip',erase:[erase],bootloader:[boot]};
const provider={...official,provider:'Keymind Cascade',role:'companionFull',version:'v1.18.0.1',name:'keymind.zip',url:'https://example.test/keymind.zip',erase:[],bootloader:[]};
const snapshot=items=>({generatedAt:'2026-10-27T00:00:00Z',items,warnings:[]});

test('a Tracker Pro room server linked from the stock 30S list stays on the Tracker Pro only',()=>{
  const tracker={...official,hardware:'GAT-IoT GAT562 Tracker',role:'roomServer',name:'GAT562_Mesh_Tracker_Pro_room_server-v1.19.0-a292187.zip'};
  const wrong={...tracker,hardware:'GAT-IoT GAT562 30s'};
  const kit={...wrong,name:'GAT562_30S_Mesh_Kit_room_server-v1.19.0.zip'};
  assert.deepEqual(validateCatalog(snapshot([wrong,tracker,kit])).items.map(i=>i.name),[tracker.name,kit.name]);
});

test('missing provider utilities inherit only exact official board/architecture matches without replacing firmware metadata',()=>{
  const before=JSON.stringify(provider),items=inheritOfficialUtilities([official,{...official,role:'repeater'},provider]);
  assert.deepEqual(items[2],{...provider,erase:[erase],bootloader:[boot]});assert.equal(JSON.stringify(provider),before);
  for(const mismatch of [{hardware:'Seeed Studio SenseCAP T1000-E alternative'},{architecture:'esp32'},{hardwareVersion:'v2'}]){
    const source={...official,hardwareVersion:'v1'},target={...provider,...mismatch};
    assert.equal(inheritOfficialUtilities([source,target])[1],target);
  }
  for(const missing of [{hardware:''},{architecture:undefined},{architecture:'unknown'}]){
    const target={...provider,...missing};assert.equal(inheritOfficialUtilities([{...official,...missing},target])[1],target);
  }
  const own={...provider,erase:['https://example.test/own-erase.zip']};
  assert.deepEqual(inheritOfficialUtilities([official,own])[1],{...own,bootloader:[boot]});
});

test('conflicting official hints are not guessed and unrelated providers cannot become utility sources',()=>{
  const conflict={...official,erase:['https://example.test/different-erase.zip']};
  const item=inheritOfficialUtilities([official,conflict,provider])[2];
  assert.deepEqual(item.erase,[]);assert.deepEqual(item.bootloader,[boot]);
  const other={...official,provider:'Other firmware provider'};
  assert.equal(inheritOfficialUtilities([other,provider])[1],provider);
  const multiple={...official,bootloader:[boot,'https://example.test/second.zip']};
  assert.deepEqual(inheritOfficialUtilities([multiple,{...multiple,bootloader:[...multiple.bootloader].reverse()},provider])[2].bootloader,[...multiple.bootloader].sort());
});

test('old browser snapshots and offline caches receive the same exact-board fallback without mutation',async()=>{
  const raw=snapshot([official,provider]),before=JSON.stringify(raw),fixed=validateCatalog(raw);
  assert.deepEqual(fixed.items[1].erase,[erase]);assert.deepEqual(fixed.items[1].bootloader,[]);assert.ok(fixed.items[1].bootloaderUnavailable);assert.equal(JSON.stringify(raw),before);
  const cached=await getCatalog({fetchImpl:async()=>{throw Error('offline');},storage:{getItem:()=>JSON.stringify(raw)}});
  assert.equal(cached.cached,true);assert.deepEqual(cached.items[1].erase,[erase]);assert.deepEqual(cached.items[1].bootloader,[]);assert.ok(cached.items[1].bootloaderUnavailable);
});

test('fresh provider firmware can use validated cached official metadata during official outage',async()=>{
  const config={device:[{name:provider.hardware,type:'nrf52',firmware:[{role:'companionFull',version:{v1:{files:[{name:'keymind.zip',url:provider.url,type:'flash'}]}}}]}]};
  const result=await buildCatalog({previous:async()=>snapshot([official]),readJson:async url=>{if(url.includes('/git/trees/'))return{tree:[]};if(url.includes('raw.githubusercontent.com/'))return config;throw Error('official outage');}});
  for(const item of result.items.filter(item=>item.provider!=='MeshCore')){
    assert.deepEqual(item.erase,[erase]);assert.deepEqual(item.bootloader,[]);assert.ok(item.bootloaderUnavailable);assert.equal(item.url,provider.url);assert.equal(item.role,'companionFull');
  }
  assert.equal(result.items.filter(item=>item.provider!=='MeshCore').length,1);
});

test('fully cached provider firmware also gains the official utility fallback at build time',async()=>{
  const result=await buildCatalog({previous:async()=>snapshot([official,provider]),readJson:async()=>{throw Error('offline');}});
  const item=result.items.find(item=>item.provider==='Keymind Cascade');assert.deepEqual(item.erase,[erase]);assert.deepEqual(item.bootloader,[]);assert.ok(item.bootloaderUnavailable);
});

test('reviewed Keymind builds gain matching erase ZIPs only for their exact released profiles',()=>{
  const version='v1.18.0.2-halo-keymind-cascade-dev-a723af94';
  const name='radio-'+version+'.zip';
  const released={...provider,version,name,action:'flash',url:`https://github.com/mikecarper/MeshCore/releases/download/lora-ota-${version}/${name}`};
  const examples=[
    ['GAT-IoT GAT562 EVB Pro','FLASH_ERASE_nrf52_softdevice_v6.zip'],
    ['Minewsemi ME25LS01','FLASH_ERASE_nrf52_softdevice_v7.zip'],
    ['SolarXiao','Xiao_nrf52_QSPIFlash_Format-v1.2.zip'],
    ['Seeed WioTracker L1 1W','WioTrackerL1_QSPIFlash_Format-v1.2.zip'],
  ];
  for(const [hardware,filename] of examples){
    const item={...released,hardware};
    const url='https://flasher.meshcore.io/firmware/'+filename;
    assert.deepEqual(inheritOfficialUtilities([item])[0].erase,[url]);
    assert.deepEqual(validateCatalog(snapshot([item])).items[0].erase,[url]);
    for(const currentVersion of [
      'v1.19.0.1-halo-keymind-cascade-dev-d63a64a0',
      'v1.19.0.2-halo-keymind-cascade-dev-86ece2b4',
    ]){
      const current={...item,version:currentVersion,name:name.replace(version,currentVersion),
        url:item.url.replaceAll(version,currentVersion)};
      assert.deepEqual(inheritOfficialUtilities([current])[0].erase,[url]);
      assert.deepEqual(validateCatalog(snapshot([current])).items[0].erase,[url]);
    }
  }
  const item={...released,hardware:'SolarXiao'};
  for(const variant of [
    {...item,hardware:'Muzi Works Base Duo'}, {...item,name:'another.zip'},
    {...item,url:provider.url}, {...item,version:'v1.18.0.3'}, {...item,architecture:'esp32'},
    {...item,erase:[erase]},
  ]) assert.deepEqual(inheritOfficialUtilities([variant])[0].erase,variant.erase);
  const stock={...item,provider:'MeshCore'};
  assert.deepEqual(inheritOfficialUtilities([{...stock,erase:[erase]},{...stock,erase:[boot]},item])[2].erase,[]);
  const archivedVersion='v1.18.0.1-halo-keymind-cascade-dev-03214a16';
  const archivedName='solarxiao_30S_repeater-with-bootloader-2.4.12-full-ota-v1.18.0.1-halo-keymind-cascade-dev-40dd42de.zip';
  const archived={...item,version:archivedVersion,name:archivedName,
    url:`https://github.com/mikecarper/MeshCore/releases/download/lora-ota-2-${archivedVersion}/${archivedName}`};
  assert.match(inheritOfficialUtilities([archived])[0].erase[0],/Xiao_nrf52_QSPIFlash_Format/);
});
