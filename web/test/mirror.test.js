import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,mkdir,readFile,writeFile,readdir,rm,symlink} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {resolve,join,basename} from 'node:path';
import {createHash} from 'node:crypto';
import {gzipSync,gunzipSync} from 'node:zlib';
import {zipSync} from 'fflate';
import {buildMirror,selectMirrorSources,githubAsset,MIRROR_MAX_ASSET_BYTES,MIRROR_MAX_BYTES} from '../scripts/mirror.mjs';
import {publicEraseUtilities} from '../src/public-erase-utilities.js';

const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const bytes=value=>new TextEncoder().encode(value);
const releaseUrl=(tag,name,owner='meshcore-dev',repository='MeshCore')=>`https://github.com/${owner}/${repository}/releases/download/${tag}/${name}`;
function application({name='board_repeater-v1.18.0.bin',version='v1.18.0',...patch}={}){
  return {project:'MeshCore',provider:'MeshCore',hardware:'Board',architecture:'esp32',role:'repeater',action:'flash-update',name,version,url:releaseUrl(version,name),bootloader:[],erase:[],...patch};
}
function inventory(items,contents=new Map()){
  const releases=new Map(),repositories=new Map(),assetRequests=[],apiRequests=[];
  for(const item of items){
    const route=githubAsset(item.url);if(!route)continue;
    const data=contents.get(item.url)||bytes(item.name||route.name),api=`https://api.github.com/repos/${route.owner}/${route.repository}/releases/tags/${encodeURIComponent(route.tag)}`;
    repositories.set(`https://api.github.com/repos/${route.owner}/${route.repository}`,{full_name:`${route.owner}/${route.repository}`,private:false,visibility:'public'});
    if(!releases.has(api))releases.set(api,{tag_name:route.tag,draft:false,assets:[]});
    releases.get(api).assets.push({name:route.name,browser_download_url:route.url,size:data.length,digest:'sha256:'+hash(data)});contents.set(item.url,data);
  }
  const fetchImpl=async(url,options)=>{
    if(url.startsWith('https://api.github.com/')){apiRequests.push({url,options});return releases.has(url)?Response.json(releases.get(url)):repositories.has(url)?Response.json(repositories.get(url)):new Response('missing',{status:404});}
    assetRequests.push({url,options});return contents.has(url)?new Response(contents.get(url)):new Response('missing',{status:404});
  };
  return {releases,repositories,contents,fetchImpl,assetRequests,apiRequests};
}
async function output(t){
  const root=await mkdtemp(join(tmpdir(),'meshfirmware-mirror-'));
  t.after(async()=>{const absolute=resolve(root),base=resolve(tmpdir());assert.ok(absolute.startsWith(base+'\\')||absolute.startsWith(base+'/'));assert.ok(basename(absolute).startsWith('meshfirmware-mirror-'));await rm(absolute,{recursive:true,force:true});});
  return join(root,'firmware');
}
const build=(catalog,outputDir,fixture,options={})=>buildMirror({catalog:{items:catalog},outputDir,fetchImpl:fixture.fetchImpl,waitForRetry:async()=>{},now:()=> '2026-10-27T00:00:00Z',...options});

test('the GitHub route parser accepts only complete public HTTPS release assets',()=>{
  const url=releaseUrl('v1.2.3','board.zip');assert.deepEqual(githubAsset(url),{url,owner:'meshcore-dev',repository:'MeshCore',tag:'v1.2.3',name:'board.zip'});
  for(const value of ['http://github.com/a/b/releases/download/t/x.zip','https://u:p@github.com/a/b/releases/download/t/x.zip','https://github.com:444/a/b/releases/download/t/x.zip','https://github.com/a/b/releases/download/t/x.zip?q=secret','https://github.com/a/b/releases/download/t/x.zip#hash','https://raw.githubusercontent.com/a/b/main/x.zip','https://api.github.com/repos/a/b/releases/1','https://github.com/a/b/releases/download/t/subtag/file.zip','https://github.com/a/b/releases/download/t/a%2fb.zip','https://github.com/a/b/releases/download/t/a%5cb.zip','C:\\backups\\node.json'])assert.equal(githubAsset(value),null,value);
});

test('selection keeps newest exact profiles plus optional previous stable and both modes while excluding embedded bootloader apps',()=>{
  const old=application({name:'board_repeater-full-v1.17.0-abcdef0.bin',version:'v1.17.0'}),current=application({name:'board_repeater-full-v1.18.0-abcdef1.bin'}),reduced=application({name:'board_repeater-reduced-v1.18.0-abcdef1.bin'}),merged=application({name:'board_repeater-full-v1.18.0-abcdef1-merged.bin',action:'flash-wipe'}),other=application({hardware:'Other',name:'other_repeater-full-v1.18.0-abcdef1.bin'}),nrf=application({architecture:'nrf52',action:'flash',name:'nrf_repeater-v1.18.0.zip'}),embedded={...nrf,name:'nrf_repeater-with-bootloader-2.4.12-v1.18.0.zip'};
  const result=selectMirrorSources({items:[old,current,reduced,merged,other,nrf,embedded]});
  assert.equal(result.selectedApplications,5);assert.equal(result.selectedHistoryApplications,1);assert.deepEqual(new Set(result.sources.map(source=>source.url)),new Set([current,reduced,merged,other,nrf,old].map(item=>item.url)));
  assert.ok(result.sources.slice(0,5).every(source=>source.priority===1));assert.equal(result.sources.at(-1).url,old.url);assert.equal(result.sources.at(-1).priority,2);
});

test('previous stable means only the nearest older numeric version of each exact profile, retaining same-version aliases',()=>{
  const item=(version,hash='abcdef0',patch={})=>application({version,name:`board_repeater-full-${version}-${hash}.bin`,...patch});
  const latest=item('v1.18.0'),older=item('v1.17.1'),alias=item('v1.17.1','abcdef1'),ancient=item('v1.17.0'),preview=item('v1.17.2-preview1'),other=item('v1.17.0','abcdef2',{hardware:'Another board'}),merged=item('v1.17.0','abcdef0',{action:'flash-wipe',name:'board_repeater-full-v1.17.0-abcdef0-merged.bin'});
  const result=selectMirrorSources({items:[ancient,alias,preview,latest,older,other,merged]});
  assert.deepEqual(new Set(result.sources.filter(source=>source.priority===2).map(source=>source.url)),new Set([older.url,alias.url]));
  assert.deepEqual(new Set(result.sources.filter(source=>source.priority===1).map(source=>source.url)),new Set([latest.url,other.url,merged.url]));
  assert.ok(!result.sources.some(source=>source.url===ancient.url||source.url===preview.url));
});

test('the pinned Keymind 1.18.0.1 family uses its separate historical mirror, including old-only board profiles',()=>{
  const old=application({provider:'Keymind Cascade',version:'v1.18.0.1-halo-keymind-cascade-dev-03214a16',name:'board_repeater-v1.18.0.1-halo-keymind-cascade-dev-03214a16.bin',url:'https://github.com/mikecarper/MeshCore/releases/download/full-profiles-v1.18.0.1-halo-keymind-cascade-dev-03214a16/board_repeater-v1.18.0.1-halo-keymind-cascade-dev-03214a16.bin'});
  const onlyOld={...old,hardware:'Old-only board',name:'old_only-v1.18.0.1-halo-keymind-cascade-dev-03214a16.bin',url:old.url.replace('board_repeater','old_only')};
  const newer={...old,version:'v1.18.0.2-halo-keymind-cascade-dev-a723af94',name:'board_repeater-v1.18.0.2-halo-keymind-cascade-dev-a723af94.bin',url:old.url.replaceAll('1.18.0.1','1.18.0.2').replaceAll('03214a16','a723af94')};
  const stock={...old,provider:'MeshCore',url:'https://github.com/meshcore-dev/MeshCore/releases/download/v1.18.0.1/stock.bin'};
  const result=selectMirrorSources({items:[old,onlyOld,newer,stock]});
  assert.ok(!result.sources.some(source=>source.url===old.url||source.url===onlyOld.url));
  assert.ok(result.sources.some(source=>source.url===newer.url));assert.ok(result.sources.some(source=>source.url===stock.url));
  assert.deepEqual(result.utilityReleases.map(source=>source.tag),['utility-v1.18.0.2-halo-keymind-cascade-dev-a723af94']);
});

test('optional history cannot fill source slots before current profiles or expand historical utility discovery',()=>{
  const items=[];for(let index=0;index<2050;index++)for(const version of ['v1.18.0','v1.17.1'])items.push(application({version,name:`board_${index}_repeater-${version}.bin`,bootloader:version==='v1.17.1'?[releaseUrl('old-utility','obsolete_bootloader.zip')]:[]}));
  const result=selectMirrorSources({items});assert.equal(result.sources.length,4096);assert.equal(result.sources.filter(source=>source.priority===1).length,2050);assert.equal(result.sources.filter(source=>source.priority===2).length,2046);assert.equal(result.skippedHistorySources,4);
  assert.ok(!result.sources.some(source=>source.name==='obsolete_bootloader.zip'));assert.equal(result.utilityReleases.length,0);
});

test('explicit separate utility references survive without guessing a board or profile',()=>{
  const boot=releaseUrl('v0.11.0-OTAFIX2.4.12','board_bootloader.zip','mikecarper','Adafruit_nRF52_Bootloader_OTAFIX'),erase=releaseUrl('utility-v1','FLASH_ERASE.zip'),recovery=releaseUrl('v0.11.0-OTAFIX2.4.12','R_recovery.zip','mikecarper','Adafruit_nRF52_Bootloader_OTAFIX');
  const app=application({bootloader:[boot],erase:[erase],bootloaderInfo:{url:boot,sha256:'a'.repeat(64),size:100}}),result=selectMirrorSources({items:[app],recoveryCatalog:{bundle:{url:recovery,sha256:'b'.repeat(64),size:120}}});
  assert.deepEqual(result.sources.filter(source=>source.priority===0).map(source=>source.kind).sort(),['bootloader','erase','recovery']);
  assert.equal(result.sources.find(source=>source.url===boot).sha256,'a'.repeat(64));assert.equal(result.sources.find(source=>source.url===recovery).size,120);
  assert.throws(()=>selectMirrorSources({items:[app,{...app,bootloaderInfo:{...app.bootloaderInfo,sha256:'c'.repeat(64)}}]}),/Conflicting catalog SHA/);
});

test('a detected OTAFIX board can download its ZIP without an application or signing template',()=>{
  const url=releaseUrl('v0.11.0-OTAFIX2.4.20','pca10056_bootloader.zip','mikecarper','Adafruit_nRF52_Bootloader_OTAFIX');
  const zip={url,sha256:'a'.repeat(64),size:100};
  const profiles=[{id:'pca10056',files:{zip}}];
  const {sources}=selectMirrorSources({items:[],bootloaderCatalog:{manifest:{profiles}}});
  assert.deepEqual(sources.map(({kind,priority,url,sha256,size})=>({kind,priority,url,sha256,size})),[{kind:'bootloader',priority:0,...zip}]);
});

test('only exact registered official erase references qualify as pinned static-host mirror sources',()=>{
  const app=application({erase:publicEraseUtilities.map(utility=>utility.url)}),result=selectMirrorSources({items:[app]});
  const sources=result.sources.filter(source=>source.kind==='erase');assert.equal(sources.length,7);
  for(const utility of publicEraseUtilities){const source=sources.find(source=>source.url===utility.url);assert.ok(source);assert.equal(source.priority,0);assert.equal(source.sha256,utility.sha256);assert.equal(source.size,utility.size);assert.equal(source.payloadHash,utility.payloadHash);assert.equal(source.name,utility.name);assert.equal(source.owner,undefined);}
  const utility=publicEraseUtilities[0];
  for(const value of [utility.url+'?token=private',utility.url+'#fragment',utility.url.replace('https:','http:'),utility.url.replace('flasher.meshcore.io','flasher.meshcore.io.evil.test'),utility.url.replace('/firmware/','/private/'),utility.url.replace('.zip','-other.zip'),'https://flasher.meshcore.io/firmware/.env']){
    assert.deepEqual(selectMirrorSources({items:[application({erase:[value]})]}).sources.map(source=>source.kind),['application']);
  }
  assert.deepEqual(selectMirrorSources({items:[application({bootloader:[utility.url]})]}).sources.map(source=>source.kind),['application']);
  assert.deepEqual(selectMirrorSources({items:[application({url:utility.url})]}).sources,[],'An erase allowlist entry cannot become an ordinary application mirror');
});

test('pinned erase downloads use no GitHub credentials or redirects and fail closed on missing, altered or overlarge bytes',async t=>{
  const utility=publicEraseUtilities[0];
  for(const failure of ['network','http','redirect','size','hash']){
    const app=application({erase:[utility.url]}),fixture=inventory([app]),directory=await output(t),original=fixture.fetchImpl,requests=[];
    fixture.fetchImpl=async(url,options)=>{
      if(url!==utility.url)return original(url,options);
      requests.push({url,options});assert.equal(options.credentials,'omit');assert.equal(options.redirect,'error');assert.equal(options.headers.Authorization,undefined);
      if(failure==='network')throw Error('PRIVATE_NETWORK_DETAILS');
      if(failure==='http')return new Response('missing',{status:404});
      const response=new Response(new Uint8Array(failure==='size'?1:utility.size),{headers:failure==='size'?{'content-length':String(utility.size+1)}:{}});
      Object.defineProperty(response,'url',{value:failure==='redirect'?'https://flasher.meshcore.io/firmware/unreviewed.zip':utility.url});return response;
    };
    await assert.rejects(build([app],directory,fixture,{token:'GITHUB_TOKEN_MUST_NOT_LEAK'}),error=>{assert.match(error.message,/Required pinned erase utility|exact URL|exceeds|SHA-256/);assert.doesNotMatch(error.message,/PRIVATE_NETWORK_DETAILS|GITHUB_TOKEN_MUST_NOT_LEAK/);return true;},failure);
    assert.equal(requests.length,failure==='network'?4:1);assert.ok(fixture.apiRequests.every(request=>request.url.startsWith('https://api.github.com/repos/meshcore-dev/MeshCore')));assert.ok(!(await readdir(directory)).includes('index.json'));
  }
});

test('a known local public erase fixture is mirrored, budget-prioritized and revalidated from cache without network fallback',async t=>{
  const utility=publicEraseUtilities[0];let raw;
  try{raw=await readFile(new URL('../../meshcore-dev_MeshCore/downloads/FLASH_ERASE_nrf52_softdevice_v6.zip',import.meta.url));}catch(error){if(error.code==='ENOENT'){t.skip('Optional official public erase reference is absent; registry selection and fail-closed downloads remain hermetic.');return;}throw error;}
  assert.equal(raw.length,utility.size);assert.equal(hash(raw),utility.sha256);
  const app=application({erase:[utility.url]}),fixture=inventory([app]),directory=await output(t),original=fixture.fetchImpl,requests=[];
  fixture.fetchImpl=async(url,options)=>{if(url!==utility.url)return original(url,options);requests.push({url,options});const response=new Response(raw);Object.defineProperty(response,'url',{value:utility.url});return response;};
  const first=await build([app],directory,fixture,{token:'PUBLIC_METADATA_ONLY'}),entry=first.index.entries.find(entry=>entry.url===utility.url);assert.ok(entry);assert.equal(first.index.entries[0],entry);assert.equal(entry.sha256,utility.sha256);assert.equal(entry.size,utility.size);assert.deepEqual(gunzipSync(await readFile(join(directory,entry.path))),raw);assert.equal(requests.length,1);assert.equal(requests[0].options.headers.Authorization,undefined);assert.equal(requests[0].options.redirect,'error');assert.equal(fixture.apiRequests.length,2,'Only the application uses GitHub metadata');
  requests.length=0;const second=await build([app],directory,fixture,{maxBytes:entry.gzipSize});assert.deepEqual(second.index.entries.map(entry=>entry.url),[utility.url]);assert.equal(second.skipped,1);assert.equal(requests.length,0,'Verified pinned erase cache avoids a new source request');
  const snapshot=await readFile(join(directory,'index.json'),'utf8');await assert.rejects(build([app],directory,fixture,{maxBytes:1}),/Required pinned erase utility exceeds/);assert.equal(await readFile(join(directory,'index.json'),'utf8'),snapshot,'A required utility cannot be omitted from a new deployment');
  await writeFile(join(directory,entry.path),bytes('corrupt pinned cache'));await assert.rejects(build([app],directory,fixture),/Cached public mirror/);assert.equal(requests.length,0,'A corrupt pinned cache is never silently replaced or trusted');
});

test('mirror verifies GitHub bytes then writes deterministic content-addressed gzip and a public index',async t=>{
  const app=application(),raw=bytes('a public signed-release application payload'),fixture=inventory([app],new Map([[app.url,raw]])),directory=await output(t),result=await build([app],directory,fixture,{token:'test-only-token'});
  assert.equal(result.index.schemaVersion,1);assert.equal(result.index.generatedAt,'2026-10-27T00:00:00Z');assert.equal(result.index.entries.length,1);
  const entry=result.index.entries[0],compressed=await readFile(join(directory,entry.path));
  assert.deepEqual(entry,{url:app.url,sha256:hash(raw),size:raw.length,gzipSha256:hash(compressed),gzipSize:compressed.length,path:hash(raw)+'.gz'});
  assert.deepEqual(gunzipSync(compressed),Buffer.from(raw));assert.deepEqual([...compressed.subarray(0,4)],[31,139,8,0]);assert.equal(compressed.readUInt32LE(compressed.length-4),raw.length);
  assert.deepEqual(JSON.parse(await readFile(join(directory,'index.json'),'utf8')),result.index);assert.equal(result.bytes,compressed.length);
  assert.equal(fixture.apiRequests.length,2);assert.ok(fixture.apiRequests.every(request=>request.options.headers.Authorization==='Bearer test-only-token'));assert.equal(fixture.assetRequests[0].options.headers.Authorization,undefined);assert.equal(fixture.assetRequests[0].options.credentials,'omit');
  assert.equal(fixture.apiRequests[0].options.redirect,'error');
  assert.ok(!JSON.stringify(result.index).includes('test-only-token'));assert.deepEqual((await readdir(directory)).sort(),['index.json',hash(raw)+'.gz'].sort());
});

test('same content aliases share one file and one budget charge; metadata is cached per release',async t=>{
  const a=application({name:'board_repeater-full-v1.18.0.bin'}),b=application({name:'board_repeater-reduced-v1.18.0.bin'}),raw=bytes('same immutable release bytes'),fixture=inventory([a,b],new Map([[a.url,raw],[b.url,raw]])),directory=await output(t),compressed=gzipSync(raw,{level:9,mtime:0});
  const result=await build([a,b],directory,fixture,{maxBytes:compressed.length});
  assert.equal(result.index.entries.length,2);assert.equal(result.files,1);assert.equal(result.bytes,compressed.length);assert.equal(fixture.apiRequests.length,2);assert.equal(result.skipped,0);
});

test('an existing generated mirror is rechecked against current authoritative hashes without redownloading bytes',async t=>{
  const app=application(),fixture=inventory([app]),directory=await output(t),first=await build([app],directory,fixture);fixture.assetRequests.length=0;
  const second=await build([app],directory,fixture);assert.deepEqual(second.index,first.index);assert.equal(fixture.assetRequests.length,0);
  await writeFile(join(directory,first.index.entries[0].path),bytes('corrupt cache'));
  await assert.rejects(build([app],directory,fixture),/Cached public mirror/);assert.equal(fixture.assetRequests.length,0);
});

test('catalog SHA, size, exact asset URL and downloaded bytes fail closed on inconsistency',async t=>{
  for(const failure of ['catalog hash','catalog size','asset URL','bytes','declared limit','stream limit']){
    const app=application(),fixture=inventory([app]),directory=await output(t),asset=[...fixture.releases.values()][0].assets[0];
    if(failure==='catalog hash')app.sha256='f'.repeat(64);
    if(failure==='catalog size'){const boot=app.url;app.bootloader=[boot];app.bootloaderInfo={url:boot,size:asset.size+1};}
    if(failure==='asset URL')asset.browser_download_url=releaseUrl('v1.18.0','different.bin');
    if(failure==='bytes')fixture.contents.set(app.url,bytes('x'.repeat(asset.size)));
    if(failure==='declared limit'){const original=fixture.fetchImpl;fixture.fetchImpl=async(url,options)=>url===app.url?new Response(bytes('x'),{headers:{'content-length':String(asset.size+1)}}):original(url,options);}
    if(failure==='stream limit')fixture.contents.set(app.url,bytes('x'.repeat(asset.size+1)));
    await assert.rejects(build([app],directory,fixture),/differs|exceeds|invalid/,failure);
    assert.ok(fixture.assetRequests.length<=1,'Integrity failures must not be retried');
    assert.ok(!(await readdir(directory)).includes('index.json'),failure);
  }
});

test('missing assets or missing authoritative digests are honest omissions, not trusted fallbacks',async t=>{
  for(const failure of ['missing','digest','network']){
    const app=application(),fixture=inventory([app]),directory=await output(t),release=[...fixture.releases.values()][0];
    if(failure==='missing')release.assets=[];if(failure==='digest')release.assets[0].digest=null;
    if(failure==='network')fixture.fetchImpl=async()=>{throw new Error('Do not expose this private transport detail');};
    const result=await build([app],directory,fixture);assert.deepEqual(result.index.entries,[]);assert.equal(result.index.warnings.length,1);assert.ok(!JSON.stringify(result.index).includes('private transport detail'));assert.equal(fixture.assetRequests.length,0);
  }
});

test('budget selection is deterministic even when higher-priority asset fetches resolve later',async t=>{
  const a=application({name:'a_repeater-v1.18.0.bin'}),b=application({name:'b_repeater-v1.18.0.bin'}),fixture=inventory([a,b]),directory=await output(t),firstSize=gzipSync(fixture.contents.get(a.url),{level:9,mtime:0}).length,original=fixture.fetchImpl;
  fixture.fetchImpl=async(url,options)=>{if(url===a.url)await new Promise(resolve=>setTimeout(resolve,10));return original(url,options);};
  const result=await build([b,a],directory,fixture,{maxBytes:firstSize,concurrency:2});
  assert.deepEqual(result.index.entries.map(entry=>entry.url),[a.url]);assert.equal(result.skipped,1);assert.match(result.index.warnings.at(-1),/did not fit.*budget/);
});

test('latest application wins the budget before optional history regardless of URL ordering or fetch completion',async t=>{
  const latest=application(),old=application({version:'v1.17.1',name:'board_repeater-v1.17.1.bin'}),fixture=inventory([latest,old]),original=fixture.fetchImpl,directory=await output(t);
  fixture.fetchImpl=async(url,options)=>{if(url===latest.url)await new Promise(resolve=>setTimeout(resolve,10));return original(url,options);};
  const budget=gzipSync(fixture.contents.get(latest.url),{level:9,mtime:0}).length,result=await build([old,latest],directory,fixture,{maxBytes:budget,requireApplications:true,minimumApplicationRatio:1});
  assert.deepEqual(result.index.entries.map(entry=>entry.url),[latest.url]);assert.equal(result.appRequested,1);assert.equal(result.appResolved,1);assert.equal(result.appMirrored,1);assert.equal(result.historyRequested,1);assert.equal(result.historyResolved,1);assert.equal(result.historyMirrored,0);assert.equal(result.skipped,1);
});

test('missing optional history metadata or downloads cannot lower required latest application coverage',async t=>{
  for(const failure of ['missing','digest','metadata-network','download-network']){
    const latest=application(),old=application({version:'v1.17.1',name:'board_repeater-v1.17.1.bin'}),fixture=inventory([latest,old]),original=fixture.fetchImpl,directory=await output(t),oldRelease=[...fixture.releases.values()].find(release=>release.tag_name==='v1.17.1');
    if(failure==='missing')oldRelease.assets=[];if(failure==='digest')oldRelease.assets[0].digest=null;
    fixture.fetchImpl=async(url,options)=>{if(failure==='metadata-network'&&url.includes('/tags/v1.17.1')||failure==='download-network'&&url===old.url)throw Error('PRIVATE_HISTORY_TRANSPORT_DETAIL');return original(url,options);};
    const result=await build([latest,old],directory,fixture,{requireApplications:true,minimumApplicationRatio:1});
    assert.deepEqual(result.index.entries.map(entry=>entry.url),[latest.url],failure);assert.equal(result.appRequested,1);assert.equal(result.appResolved,1);assert.equal(result.appMirrored,1);assert.equal(result.historyRequested,1);assert.equal(result.historyMirrored,0);assert.ok(result.index.warnings.length>0);assert.ok(!JSON.stringify(result.index).includes('PRIVATE_HISTORY_TRANSPORT_DETAIL'));
  }
});

test('adding previous stable reuses verified latest payload cache and downloads only the added history',async t=>{
  const latest=application(),old=application({version:'v1.17.1',name:'board_repeater-v1.17.1.bin'}),fixture=inventory([latest,old]),directory=await output(t);
  await build([latest],directory,fixture);fixture.assetRequests.length=0;
  const result=await build([old,latest],directory,fixture,{requireApplications:true,minimumApplicationRatio:1});
  assert.deepEqual(fixture.assetRequests.map(request=>request.url),[old.url]);assert.equal(result.appMirrored,1);assert.equal(result.historyMirrored,1);assert.equal(result.index.entries.length,2);
});

test('optional history still fails closed on authoritative or downloaded integrity conflicts',async t=>{
  for(const failure of ['catalog-hash','download-hash','private-repository']){
    const latest=application(),old=application({version:'v1.17.1',name:'board_repeater-v1.17.1.bin',...(failure==='private-repository'?{url:releaseUrl('v1.17.1','board_repeater-v1.17.1.bin','other-owner')}: {})}),fixture=inventory([latest,old]),directory=await output(t);
    await build([latest],directory,fixture);const previous=await readFile(join(directory,'index.json'),'utf8');
    if(failure==='catalog-hash')old.sha256='f'.repeat(64);
    if(failure==='download-hash')fixture.contents.set(old.url,new Uint8Array(fixture.contents.get(old.url).length).fill(42));
    if(failure==='private-repository')Object.assign(fixture.repositories.get('https://api.github.com/repos/other-owner/MeshCore'),{private:true,visibility:'private'});
    await assert.rejects(build([latest,old],directory,fixture,{requireApplications:true,minimumApplicationRatio:1}),/SHA-256|repository is private/);assert.equal(await readFile(join(directory,'index.json'),'utf8'),previous);
  }
});

test('all latest release metadata is resolved before optional history can use the hard release request allowance',async t=>{
  const latest=[],history=[],contents=new Map(),raw=bytes('shared public bytes');
  for(let index=0;index<127;index++){
    const current=application({version:`v9.0.${index}`,name:`board_${index}_repeater-v9.0.${index}.bin`}),old=application({version:`v8.0.${index}`,name:`board_${index}_repeater-v8.0.${index}.bin`});
    latest.push(current);history.push(old);contents.set(current.url,raw);contents.set(old.url,raw);
  }
  const fixture=inventory([...history,...latest],contents),result=await build([...history,...latest],await output(t),fixture,{requireApplications:true,minimumApplicationRatio:1});
  assert.equal(result.appRequested,127);assert.equal(result.appResolved,127);assert.equal(result.appMirrored,127);assert.equal(result.historyRequested,127);assert.equal(result.historyResolved,1);assert.equal(result.historyMirrored,1);
  const releases=fixture.apiRequests.filter(request=>request.url.includes('/releases/tags/'));assert.equal(releases.length,128);assert.ok(releases.slice(0,127).every(request=>request.url.includes('/tags/v9.0.')));assert.match(releases.at(-1).url,/\/tags\/v8\.0\./);
});

test('Keymind utility discovery uses its exact tag and migration asset inventory only',async t=>{
  const app=application({provider:'Keymind Cascade',version:'v1.18.0.1-halo-keymind-cascade-dev-abcdef12',name:'board_repeater-v1.18.0.1-halo-keymind-cascade-dev-abcdef12.bin',url:releaseUrl('full-profiles-v1.18.0.1-halo-keymind-cascade-dev-abcdef12','board_repeater-v1.18.0.1-halo-keymind-cascade-dev-abcdef12.bin','mikecarper')}),migration={url:releaseUrl('utility-'+ 'v1.18.0.1-halo-keymind-cascade-dev-abcdef12','board-v1.18.0.1-halo-keymind-cascade-dev-abcdef12-migration.zip','mikecarper'),name:'board-v1.18.0.1-halo-keymind-cascade-dev-abcdef12-migration.zip'},fixture=inventory([app,migration]),directory=await output(t);
  const result=await build([app],directory,fixture);
  assert.equal(result.index.entries.length,3);assert.ok(result.index.entries.some(entry=>entry.url===migration.url));assert.ok(fixture.apiRequests.some(request=>request.url.includes('/tags/utility-v1.18.0.1-halo-keymind-cascade-dev-abcdef12')));assert.ok(result.index.warnings.some(warning=>warning.includes('meshcore-usb-partition-bridges.zip')));
  assert.notEqual(result.index.entries[0].url,app.url,'Required migration discovery and archives precede optional application profiles');
  const metadata=result.index.entries.find(entry=>entry.url.startsWith('https://api.github.com/'));
  assert.ok(metadata);const value=JSON.parse(gunzipSync(await readFile(join(directory,metadata.path))));
  assert.equal(value.tag_name,'utility-v1.18.0.1-halo-keymind-cascade-dev-abcdef12');assert.equal(value.assets[0].browser_download_url,migration.url);
});

test('migration ZIP parts and merged images share original application bytes and remain cache-verifiable',async t=>{
  const raw=Uint8Array.from({length:0x20000},(_,at)=>(at*31+Math.floor(at/251))%256),name='board_repeater-v1.18.0.bin',app=application({name}),merged=application({name:'board_repeater-v1.18.0-merged.bin',action:'flash-wipe'}),migration={name:'board-v1.18.0-migration.zip',url:releaseUrl('utility-v1.18.0','board-v1.18.0-migration.zip')};
  const zip=zipSync({'full-application.bin':raw,'full-application.mota':Buffer.concat([bytes('MOTA'),raw]),'wifi-bridge.bin':bytes('public bridge')},{level:0}),directory=await output(t);
  // An explicit reviewed erase reference is still an opaque ZIP, so use the
  // Keymind discovery path to exercise migration-member splitting itself.
  app.provider='Keymind Cascade';app.url=releaseUrl('v1.18.0',name,'mikecarper');migration.url=releaseUrl('utility-v1.18.0',migration.name,'mikecarper');
  const complete=inventory([app,merged,migration],new Map([[app.url,raw],[merged.url,Buffer.concat([new Uint8Array(0x10000).fill(255),raw])],[migration.url,zip]]));
  const first=await build([app,merged],directory,complete),appEntry=first.index.entries.find(entry=>entry.url===app.url),zipEntry=first.index.entries.find(entry=>entry.url===migration.url),mergedEntry=first.index.entries.find(entry=>entry.url===merged.url);
  assert.ok(zipEntry.parts?.length>2);assert.equal(mergedEntry.parts.length,2);
  assert.ok(zipEntry.parts.some(piece=>piece.path===appEntry.path));assert.equal(mergedEntry.parts[1].path,appEntry.path);
  const reconstruct=async entry=>Buffer.concat(await Promise.all((entry.parts||[entry]).map(async piece=>gunzipSync(await readFile(join(directory,piece.path))))));
  assert.deepEqual(await reconstruct(zipEntry),Buffer.from(zip));assert.deepEqual(await reconstruct(mergedEntry),Buffer.concat([new Uint8Array(0x10000).fill(255),raw]));
  complete.assetRequests.length=0;const second=await build([app,merged],directory,complete);assert.deepEqual(second.index,first.index);assert.equal(complete.assetRequests.length,0,'Composite cache is revalidated without redownloading');
});

test('the mirror retries a dropped request, HTTP 503 and a broken stream before verifying the RAK3112 migration ZIP',async t=>{
  const version='v1.19.0.1-halo-keymind-cascade-dev-d63a64a0';
  const app=application({version,provider:'Keymind Cascade',name:'rak-3112-sensor.bin',url:releaseUrl(version,'rak-3112-sensor.bin','mikecarper')});
  const name='rak-3112-sensor-'+version+'-migration.zip',url=releaseUrl('utility-'+version,name,'mikecarper');
  const raw=zipSync({'full-application.bin':bytes('complete RAK3112 application')},{level:0});
  const fixture=inventory([app,{name,url}],new Map([[url,raw]])),original=fixture.fetchImpl,signals=[],retries=[],events=[];
  fixture.fetchImpl=async(target,options)=>{
    if(target!==url)return original(target,options);
    signals.push(options.signal);
    assert.equal(options.headers.Authorization,undefined);
    if(signals.length===1)throw new TypeError('private network detail');
    if(signals.length===2)return new Response(null,{status:503,headers:{'Retry-After':'3'}});
    if(signals.length===3)return new Response(new ReadableStream({
      start(controller){controller.enqueue(raw.slice(0,10));},
      pull(controller){controller.error(new Error('interrupted stream'));}
    }));
    return original(target,options);
  };
  const result=await build([app],await output(t),fixture,{token:'test-token',waitForRetry:async ms=>retries.push(ms),onProgress:event=>events.push(event)});
  assert.deepEqual(retries,[1000,3000,4000]);
  assert.deepEqual(events.filter(event=>event.retry===name).map(event=>event.attempt),[2,3,4]);
  assert.doesNotMatch(JSON.stringify(events),/private network detail|test-token|interrupted stream/);
  assert.equal(new Set(signals).size,4,'Each attempt needs a fresh timeout');
  assert.equal(result.index.entries.find(entry=>entry.url===url).sha256,hash(raw));
  assert.equal(fixture.assetRequests.filter(request=>request.url===app.url).length,1);
});

test('the mirror respects metadata rate limits and skips retries for permanent errors or excessive delays',async t=>{
  for(const status of [429,404,403,503]){
    const app=application(),fixture=inventory([app]),original=fixture.fetchImpl,delays=[];
    let attempts=0;
    fixture.fetchImpl=async(url,options)=>{
      if(url.includes('/releases/tags/')&&++attempts===1)
        return new Response(null,{status,headers:{'Retry-After':status===503?'3600':'2'}});
      return original(url,options);
    };
    const result=await build([app],await output(t),fixture,{waitForRetry:async ms=>delays.push(ms)});
    assert.deepEqual(delays,status===429?[2000]:[]);
    assert.equal(result.appMirrored,status===429?1:0);
  }
});

test('a widespread outage has a shared retry limit and cannot publish an under-covered mirror',async t=>{
  const apps=Array.from({length:16},(_,i)=>application({name:'radio_'+i+'_repeater-v1.18.0.bin'}));
  const fixture=inventory(apps),original=fixture.fetchImpl,directory=await output(t);
  let requests=0;
  fixture.fetchImpl=async(url,options)=>{
    if(url.startsWith('https://api.github.com/'))return original(url,options);
    requests++;
    return new Response(null,{status:502});
  };
  await assert.rejects(build(apps,directory,fixture,{requireApplications:true}),/No verified public application payloads/);
  assert.equal(requests,apps.length+32);
  assert.ok(!(await readdir(directory)).includes('index.json'));
});

test('published migration archives cannot be silently omitted for space, download or missing digest',async t=>{
  for(const failure of ['budget','network','digest']){
    const app=application({provider:'Keymind Cascade',url:releaseUrl('v1.18.0','board_repeater-v1.18.0.bin','mikecarper')}),migration={name:'board-v1.18.0-migration.zip',url:releaseUrl('utility-v1.18.0','board-v1.18.0-migration.zip','mikecarper')},fixture=inventory([app,migration]),directory=await output(t),original=fixture.fetchImpl;
    if(failure==='digest')[...fixture.releases.values()].find(release=>release.tag_name==='utility-v1.18.0').assets[0].digest=null;
    if(failure==='network')fixture.fetchImpl=async(url,options)=>url===migration.url?new Response('missing',{status:503}):original(url,options);
    await assert.rejects(build([app],directory,fixture,failure==='budget'?{maxBytes:1}:{}),/Required partition migration asset/);
    assert.ok(!(await readdir(directory)).includes('index.json'),'Do not publish a silently incomplete migration set');
  }
});

test('missing utility publications remain unsupported but discovery outages cannot publish incomplete coverage',async t=>{
  for(const failure of ['unpublished','network','http']){
    const app=application({provider:'Keymind Cascade',url:releaseUrl('v1.18.0','board_repeater-v1.18.0.bin','mikecarper')}),fixture=inventory([app]),directory=await output(t),original=fixture.fetchImpl;
    fixture.fetchImpl=async(url,options)=>{if(url.includes('/tags/utility-v1.18.0')){if(failure==='network')throw Error('private network detail');return new Response('unavailable',{status:failure==='unpublished'?404:503});}return original(url,options);};
    if(failure==='unpublished'){const result=await build([app],directory,fixture);assert.ok(result.index.entries.some(entry=>entry.url===app.url));assert.ok(result.index.warnings.some(warning=>warning.includes('utility-v1.18.0')));}
    else{await assert.rejects(build([app],directory,fixture),error=>{assert.match(error.message,/Partition migration discovery.*unavailable/);assert.doesNotMatch(error.message,/private network detail/);return true;});assert.ok(!(await readdir(directory)).includes('index.json'));}
  }
});

test('output refuses arbitrary folders, unowned hashes, pending files and symlinks; only a valid previous index proves cleanup ownership',async t=>{
  const app=application(),fixture=inventory([app]),directory=await output(t);
  await assert.rejects(build([app],resolve(directory,'..'),fixture),/dedicated firmware/);
  await mkdir(directory);await writeFile(join(directory,'private-backup.json'),'not public');await assert.rejects(build([app],directory,fixture),/Unexpected file/);assert.equal(await readFile(join(directory,'private-backup.json'),'utf8'),'not public');
  await rm(join(directory,'private-backup.json'));const unknown='f'.repeat(64)+'.gz';await writeFile(join(directory,unknown),'unknown user file');await assert.rejects(build([app],directory,fixture),/Unowned hash/);assert.equal(await readFile(join(directory,unknown),'utf8'),'unknown user file');await rm(join(directory,unknown));
  await writeFile(join(directory,'index.json.pending'),'incomplete index');await assert.rejects(build([app],directory,fixture),/Unexpected file/);assert.equal(await readFile(join(directory,'index.json.pending'),'utf8'),'incomplete index');await rm(join(directory,'index.json.pending'));
  const previous=await build([app],directory,fixture),stale=previous.index.entries[0].path,next=application({name:'new_repeater-v1.19.0.bin',version:'v1.19.0'}),nextFixture=inventory([next]);
  await build([next],directory,nextFixture);assert.ok(!(await readdir(directory)).includes(stale));
  const linked=await output(t);try{await symlink(directory,linked,'junction');}catch(error){if(error.code==='EPERM'){t.diagnostic('Symlink creation is unavailable on this host');return;}throw error;}
  await assert.rejects(build([app],linked,fixture),/symlink/);
});

test('cache files and owned index sizes are checked before loading them into memory',async t=>{
  const app=application(),fixture=inventory([app]),directory=await output(t),result=await build([app],directory,fixture),entry=result.index.entries[0];
  const {open}=await import('node:fs/promises');let handle=await open(join(directory,entry.path),'r+');await handle.truncate(MIRROR_MAX_ASSET_BYTES+1);await handle.close();
  await assert.rejects(build([app],directory,fixture),/bounded regular file/);
  await writeFile(join(directory,entry.path),gzipSync(fixture.contents.get(app.url),{level:9,mtime:0}));
  handle=await open(join(directory,'index.json'),'r+');await handle.truncate((4<<20)+1);await handle.close();await assert.rejects(build([app],directory,fixture),/index exceeds its safe size/);
});

test('CI coverage policy rejects an empty or under-covered application mirror without inventing fallback entries',async t=>{
  const app=application(),fixture=inventory([app]),directory=await output(t);[...fixture.releases.values()][0].assets[0].digest=null;
  await assert.rejects(build([app],directory,fixture,{requireApplications:true,minimumApplicationRatio:0.9}),/No verified public application assets/);
  const a=application({name:'a_repeater-v1.18.0.bin'}),b=application({name:'b_repeater-v1.18.0.bin'}),partial=inventory([a,b]);[...partial.releases.values()][0].assets[1].digest=null;
  await assert.rejects(build([a,b],await output(t),partial,{requireApplications:true,minimumApplicationRatio:0.9}),/metadata coverage/);
  const good=inventory([a]),complete=await build([a],await output(t),good,{requireApplications:true,minimumApplicationRatio:0.9});assert.equal(complete.appRequested,1);assert.equal(complete.appResolved,1);assert.equal(complete.appMirrored,1);
  const tiny=inventory([a]);await assert.rejects(build([a],await output(t),tiny,{requireApplications:true,minimumApplicationRatio:0.9,maxBytes:1}),/No verified public application payloads/);
});

test('authoritative metadata never follows redirects or accepts a redirected API response',async t=>{
  const app=application(),fixture=inventory([app]),original=fixture.fetchImpl;
  fixture.fetchImpl=async(url,options)=>{const response=await original(url,options);if(url.startsWith('https://api.github.com/')){assert.equal(options.redirect,'error');Object.defineProperty(response,'url',{value:'https://untrusted.test/fake-release.json'});}return response;};
  await assert.rejects(build([app],await output(t),fixture,{token:'do-not-forward'}),/Authoritative GitHub API metadata redirected/);assert.equal(fixture.assetRequests.length,0);
});

test('only an explicitly public exact repository can supply authenticated release metadata or cached payloads',async t=>{
  for(const change of [{private:true,visibility:'private'},{private:false,visibility:'internal'},{private:false},{private:false,visibility:'public',full_name:'someone/another-repository'}]){
    const app=application(),fixture=inventory([app]),directory=await output(t);
    fixture.repositories.set([...fixture.repositories.keys()][0],change);
    await assert.rejects(build([app],directory,fixture,{token:'public-only-token'}),/repository is private|public identity/);assert.equal(fixture.assetRequests.length,0);assert.equal(fixture.apiRequests.length,1,'A non-public repository never reaches authenticated release metadata');
  }
  const app=application(),fixture=inventory([app]),directory=await output(t),first=await build([app],directory,fixture,{token:'public-only-token'}),snapshot=await readFile(join(directory,'index.json'),'utf8');fixture.assetRequests.length=0;fixture.apiRequests.length=0;
  Object.assign([...fixture.repositories.values()][0],{private:true,visibility:'private'});
  await assert.rejects(build([app],directory,fixture,{token:'public-only-token'}),/repository is private|public identity/);assert.equal(fixture.assetRequests.length,0);assert.equal(fixture.apiRequests.length,1);assert.equal(await readFile(join(directory,'index.json'),'utf8'),snapshot);assert.deepEqual((await readdir(directory)).sort(),[first.index.entries[0].path,'index.json'].sort());
});

test('hard asset/site bounds and redirect restrictions cannot be overridden by caller input',async t=>{
  const app=application(),fixture=inventory([app]),directory=await output(t);
  await assert.rejects(build([app],directory,fixture,{maxBytes:MIRROR_MAX_BYTES+1}),/850 MiB/);await assert.rejects(build([app],directory,fixture,{concurrency:0}),/concurrency/);
  [...fixture.releases.values()][0].assets[0].size=MIRROR_MAX_ASSET_BYTES+1;await assert.rejects(build([app],directory,fixture),/size.*64 MiB/);
  [...fixture.releases.values()][0].assets[0].size=fixture.contents.get(app.url).length;const original=fixture.fetchImpl;
  for(const target of ['http://127.0.0.1/private','https://release-assets.githubusercontent.com:444/file']){
    fixture.fetchImpl=async(url,options)=>{const response=await original(url,options);if(url===app.url)Object.defineProperty(response,'url',{value:target});return response;};
    await assert.rejects(build([app],directory,fixture),/unapproved origin/);
  }
});
