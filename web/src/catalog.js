import {gzipSync,gunzipSync,strToU8,strFromU8} from 'fflate';
import {validateBootloaderSnapshot,applyBootloaderCatalog} from './bootloader-catalog.js';
import {validateRecoveryCatalog} from './bootloader-recovery.js';
import {canonicalHardware} from './hardware-aliases.js';
import {reviewedEraseUrl} from './catalog-erase.js';

export function httpsUrl(value, base) {
  const url = new URL(value, base);
  if (url.protocol !== 'https:' || url.username || url.password) throw new Error('Firmware URLs must use HTTPS without credentials.');
  return url.href;
}
const officialRepository='https://github.com/meshcore-dev/MeshCore';
// Upstream publishes repository-relative release routes, not origin-relative
// routes. URL('/releases/...', repository) incorrectly drops owner/repository.
export function githubReleaseUrl(value,repository=officialRepository) {
  if(typeof value!=='string')throw new Error('Missing firmware release URL.');
  const repo=new URL(httpsUrl(repository));
  if(repo.hostname!=='github.com'||!/^\/[^/]+\/[^/]+\/?$/.test(repo.pathname)||repo.search||repo.hash)throw new Error('Invalid GitHub repository base.');
  const route=value.trim();
  return httpsUrl(/^\/?releases\/download\//.test(route)?repo.href.replace(/\/$/,'')+'/'+route.replace(/^\//,''):route,repo.href.replace(/\/$/,'')+'/');
}
export function validateFirmwareUrl(value) {
  if(typeof value!=='string')throw new Error('Missing firmware asset URL.');
  const url=new URL(httpsUrl(value));
  if(url.hostname==='github.com' && (/^\/releases(?:\/|$)/.test(url.pathname) || (url.pathname.includes('/releases/download/')&&!/^\/[^/]+\/[^/]+\/releases\/download\/[^/]+\/.+/.test(url.pathname))))throw new Error('GitHub release URL is missing owner/repository, release tag, or asset path.');
  return url.href;
}
function artifactUrl(value,base='https://flasher.meshcore.io') {if(typeof value!=='string')throw new Error('Missing firmware asset URL.');return validateFirmwareUrl(/^\/?releases\/download\//.test(value)?githubReleaseUrl(value):httpsUrl(value,base));}
export function compareVersions(a,b) {
  const parts=value=>{const match=String(value).match(/(?:^|\bv?)(\d+(?:\.\d+){0,3})(.*)$/i);return match?{numbers:match[1].split('.').map(Number),suffix:match[2]}:null;};
  const x=parts(a),y=parts(b);
  if(x&&y) {for(let i=0;i<Math.max(x.numbers.length,y.numbers.length);i++){const delta=(y.numbers[i]||0)-(x.numbers[i]||0);if(delta)return delta;}if(!x.suffix&&y.suffix)return -1;if(x.suffix&&!y.suffix)return 1;}
  return String(b).localeCompare(String(a),undefined,{numeric:true,sensitivity:'base'});
}
export const isPreviewVersion=version=>/^v\d+(?:\.\d+){2,3}-preview\.[1-9]\d*$/.test(version||'');
export const latestStableFirmwareVersion=versions=>versions.filter(version=>version&&!isPreviewVersion(version)).sort(compareVersions)[0];
export const MINIMUM_OTAFIX_VERSION='2.4.13';
export const supportsOtafixCatalogVersion=version=>/^\d+\.\d+\.\d+$/.test(version)&&compareVersions(version,MINIMUM_OTAFIX_VERSION)<=0;
function assets(value,config) {return (Array.isArray(value)?value:value?[value]:[]).map(name=>artifactUrl(/^[a-z][a-z0-9+.-]*:|^\/|^releases\/download\//i.test(name)?name:`${config.staticPath||'/firmware'}/${name}`));}
function metadata(config,device,firmware,release={}) {
  const role=config.role?.[firmware.role]||{},bootloader=assets(device.bootloader,config).filter(url=>device.type!=='nrf52'||/\.zip(?:[?#]|$)/i.test(url));
  let notice=config.notice?.[firmware.notice]||firmware.notice||'';
  notice=String(notice).replace(/\$\{(\w+)\}/g,(_,field)=>field==='bootloader'?bootloader[0]||'':String(Array.isArray(device[field])?device[field][0]||'':device[field]||''));
  return {title:firmware.title||role.title||firmware.role,subtitle:firmware.subTitle||firmware.subtitle||role.subTitle||role.subtitle||'',notice:notice.replace(/<[^>]*>/g,' ').replace(/\s+/g,' ').trim(),bootloader,erase:assets(device.erase,config),releaseNotes:release.notes||release.description||'',maker:device.maker||'',hardwareVersion:device.version||device.hardwareVersion||''};
}
const publishedHash=file=>{const value=file.sha256||String(file.digest||'').replace(/^sha256:/,'');return /^[a-f0-9]{64}$/i.test(value||'')?value.toLowerCase():undefined;};
// The historical Logging provider URL remains valid for external clients, but
// current Full images expose logging at runtime rather than as a separate fork.
export const catalogProvider=value=>value==='Keymind Cascade Logging'?'Keymind Cascade':value;
const ordered=value=>Array.isArray(value)?value.map(ordered):value&&typeof value==='object'?Object.fromEntries(Object.keys(value).sort().map(key=>[key,ordered(value[key])])):value;
export const catalogItemKey=item=>JSON.stringify(ordered({...item,provider:catalogProvider(item.provider),hardware:canonicalHardware(item.hardware)}));
export function combineProviderItems(items) {
  const seen=new Set();
  return items.flatMap(source=>{
    const provider=catalogProvider(source.provider),hardware=canonicalHardware(source.hardware),item=provider===source.provider&&hardware===source.hardware?source:{...source,provider,hardware};
    // Stock Room Server metadata also lists the Tracker Pro image under
    // the 30S. The two share an OTAFIX profile, but use different apps.
    if(provider==='MeshCore'&&hardware==='GAT-IoT GAT562 30s'&&/^GAT562_Mesh_Tracker_Pro_/i.test(item.name))return [];
    // Compare all metadata, not just the download URL: distinct historical
    // profiles, exact-target restrictions and utility hints must survive.
    const key=catalogItemKey(item);if(seen.has(key))return [];seen.add(key);return [item];
  });
}
export function catalogItems(config, releases = [], provider = 'MeshCore') {
  provider=catalogProvider(provider);
  const items = [];
  for (const device of config.device || []) for (const firmware of device.firmware || []) {
    if (firmware.github?.files) for (const [action, pattern] of Object.entries(firmware.github.files)) {
      if (String(pattern).length > 512) continue;
      let re; try { re = new RegExp(`^(?:${pattern})$`,'i'); } catch { continue; }
      for (const release of releases.filter(r => r.type === firmware.github.type)) for (const file of release.files || []) {
        if (!re.test(file.name)) continue;
        items.push({ project: 'MeshCore', provider, hardware: canonicalHardware(device.name), architecture: device.type, role: firmware.role, version: release.version, action, name: file.name, url: validateFirmwareUrl(githubReleaseUrl(file.url)),sha256:publishedHash(file),...metadata(config,device,firmware,release) });
      }
    }
    for (const [version, release] of Object.entries(firmware.version || {})) for (const file of release.files || []) {
      const raw = file.url || (typeof file.name === 'string' && /^https:/.test(file.name) ? file.name : `${config.staticPath || '/firmware'}/${file.name}`);
      items.push({ project: 'MeshCore', provider, hardware: canonicalHardware(device.name), architecture: device.type, role: firmware.role, version, action: file.type, name: String(file.name).split('/').pop(), url: artifactUrl(raw),sha256:publishedHash(file),...metadata(config,device,firmware,release),artifactTitle:file.title||'' });
    }
  }
  // nRF52 is always the CLI-style serial DFU path, never a UF2 drive action.
  return items.filter(item => item.architecture !== 'nrf52' || /\.zip$/i.test(item.name));
}
// Provider manifests often publish only application files. Borrow only missing
// board-wide utilities from an exact official board/architecture match. A
// conflicting official inventory is not permission to choose one arbitrarily.
export function inheritOfficialUtilities(items) {
  const official=new Map();
  const key=item=>typeof item.hardware==='string'&&item.hardware.trim()&&['nrf52','esp32'].includes(item.architecture)?JSON.stringify([canonicalHardware(item.hardware),item.architecture]):null;
  for(const item of items)if(item.provider==='MeshCore'&&key(item)!==null){
    const id=key(item);if(!official.has(id))official.set(id,[]);official.get(id).push(item);
  }
  let changed=false;
  const result=items.map(item=>{
    if(item.provider==='MeshCore'||key(item)===null)return item;
    const matches=(official.get(key(item))||[]).filter(source=>!item.hardwareVersion||!source.hardwareVersion||item.hardwareVersion===source.hardwareVersion);
    let enriched=item;
    for(const field of ['erase','bootloader']){
      if(item[field]?.length)continue;
      const choices=new Map();
      for(const source of matches)if(Array.isArray(source[field])&&source[field].length){
        const urls=[...new Set(source[field])].sort();choices.set(JSON.stringify(urls),urls);
      }
      if(choices.size===1){enriched={...enriched,[field]:[...choices.values()][0]};changed=true;}
    }
    if(!enriched.erase?.length && !matches.some(source => source.erase?.length)) {
      const eraseUrl = reviewedEraseUrl(enriched);
      if (eraseUrl) { enriched = {...enriched, erase:[eraseUrl]}; changed = true; }
    }
    return enriched;
  });
  return changed?result:items;
}
export function validateCatalog(value) {
  if(!value||!Array.isArray(value.items)||value.items.length>50000||!Array.isArray(value.warnings)||!Number.isFinite(Date.parse(value.generatedAt)))throw new Error('Invalid catalog snapshot.');
  let repaired=0;
  const items=value.items.map(item=>{
    if(item.project!=='MeshCore'||typeof item.name!=='string'||typeof item.hardware!=='string')throw new Error('Invalid catalog entry.');
    let url=httpsUrl(item.url);const parsed=new URL(url);
    // Only the historical official-provider bug has a provable destination.
    // Other provider/origin paths are rejected, never guessed into another repo.
    if(parsed.hostname==='github.com'&&parsed.pathname.startsWith('/releases/download/')&&item.provider==='MeshCore'){url=githubReleaseUrl(parsed.pathname+parsed.search+parsed.hash);repaired++;}
    validateFirmwareUrl(url);for(const source of [...(item.erase||[]),...(item.bootloader||[])])validateFirmwareUrl(source);
    return url===item.url?item:{...item,url};
  });
  const linked=combineProviderItems(repaired?items:value.items),enriched=inheritOfficialUtilities(linked);
  let recoveryCatalog=null;const warnings=repaired?[...value.warnings,`Repaired ${repaired} legacy official release URLs missing the repository path.`]:[...value.warnings];
  let bootloaderCatalog=value.bootloaderCatalog?validateBootloaderSnapshot({...value.bootloaderCatalog,cached:value.cached===true||value.bootloaderCatalog.cached===true}):null;
  if(bootloaderCatalog&&!supportsOtafixCatalogVersion(bootloaderCatalog.manifest.version)){
    warnings.push(`Automatic bootloader selection requires OTAFIX ${MINIMUM_OTAFIX_VERSION} or later.`);
    bootloaderCatalog=null;
  }
  const recommended=combineProviderItems(applyBootloaderCatalog(enriched,bootloaderCatalog));
  if(value.recoveryCatalog)try{recoveryCatalog=validateRecoveryCatalog({...value.recoveryCatalog,cached:value.cached===true||value.recoveryCatalog.cached===true});}catch{warnings.push('Recovery catalog could not be verified; recovery recommendations are disabled. Normal bootloader and application firmware remain available.');}
  if(recoveryCatalog&&!supportsOtafixCatalogVersion(recoveryCatalog.version)){
    warnings.push(`Built-in recovery selection requires OTAFIX ${MINIMUM_OTAFIX_VERSION} or later.`);
    recoveryCatalog=null;
  }
  return {...value,bootloaderCatalog,recoveryCatalog,items:recommended,warnings};
}
function encodeCache(value) {
  const bytes=gzipSync(strToU8(JSON.stringify(value)),{level:6});let binary='';
  for(let i=0;i<bytes.length;i+=8192)binary+=String.fromCharCode(...bytes.subarray(i,i+8192));
  return JSON.stringify({encoding:'gzip-base64',data:btoa(binary)});
}
function decodeCache(raw) {
  if(typeof raw!=='string'||raw.length>(4<<20))throw new Error('Invalid cached catalog size.');
  const value=JSON.parse(raw);if(value?.encoding!=='gzip-base64')return value;
  const binary=atob(value.data),bytes=Uint8Array.from(binary,c=>c.charCodeAt(0));
  if(bytes.length<18||bytes.length>(2<<20)||bytes[0]!==31||bytes[1]!==139)throw new Error('Invalid compressed catalog.');
  const length=new DataView(bytes.buffer).getUint32(bytes.length-4,true);if(!length||length>(32<<20))throw new Error('Cached catalog expansion exceeds limit.');
  const expanded=gunzipSync(bytes);if(expanded.length!==length)throw new Error('Cached catalog length mismatch.');return JSON.parse(strFromU8(expanded));
}
export async function getCatalog({fetchImpl=fetch,storage}={}) {
  const key='meshfirmware.publicCatalog.v1';
  if(storage===undefined)try{storage=globalThis.localStorage;}catch{}
  try {
    const response = await fetchImpl(new URL('../catalog.json', import.meta.url),{cache:'no-cache'});
    if (!response.ok) throw new Error('Catalog snapshot unavailable.');
    const value=validateCatalog(await response.json());try{storage?.setItem(key,encodeCache(value));}catch{}return value;
  } catch(error) {
    try {const value=validateCatalog({...decodeCache(storage?.getItem(key)),cached:true});return {...value,warnings:[...value.warnings,`Using cached public catalog from ${value.generatedAt}; refresh unavailable.`]};}catch{}
    throw new Error(`${error.message} Choose a local firmware file or an HTTPS URL.`);
  }
}
