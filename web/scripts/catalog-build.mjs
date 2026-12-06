import {catalogItems,catalogProvider,combineProviderItems,compareVersions,isPreviewVersion,validateCatalog,inheritOfficialUtilities,MINIMUM_OTAFIX_VERSION,supportsOtafixCatalogVersion} from '../src/catalog.js';
import {BOOTLOADER_LATEST_URL,bootloaderManifestAsset,validateBootloaderSnapshot,applyBootloaderCatalog,signedOnlyReleaseUrl} from '../src/bootloader-catalog.js';
import {recoveryBundleAsset,createRecoveryCatalog,validateRecoveryCatalog} from '../src/bootloader-recovery.js';
import {WADAMESH_PROVIDER,WADAMESH_LATEST_URL,wadameshBoardsUrl,wadameshCatalog} from './wadamesh-catalog.mjs';
import {keymindPreviews} from './keymind-previews.mjs';

const raw='https://raw.githubusercontent.com/mikecarper/MeshCore/keymindCascade/';
const treeURL='https://api.github.com/repos/mikecarper/MeshCore/git/trees/keymindCascade?recursive=1';
// This immutable pre-1.18.0.2 provider contains the exact historical board,
// role, files and migration notes. Do not relabel current files as an old build.
export const KEYMIND_11801={
  url:'https://raw.githubusercontent.com/mikecarper/MeshCore/a66f95b0892b0b845e198679464b68e4195908be/mesh-america/keymind-cascade-v1.16.0-provider.json',
  sha256:'353fb3c04c173d76333dabf71fb10b9b7e1646b54b3bf0835128795bea2320dd',
  size:1792619,
  version:'v1.18.0.1-halo-keymind-cascade-dev-03214a16',
};
export function keymindProviderPaths(tree,variant) {
  const logging=variant==='logging',pattern=logging?/^mesh-america\/keymind-cascade-logging-v([0-9]+(?:\.[0-9]+){1,3})[^/]*-provider\.json$/:/^mesh-america\/keymind-cascade-v([0-9]+(?:\.[0-9]+){1,3})[^/]*-provider\.json$/;
  const fallback=`mesh-america/keymind-cascade-${logging?'logging-':''}v1.16.0-provider.json`;
  return [...new Set([...(tree?.tree||[]).filter(entry=>entry.type==='blob'&&pattern.test(entry.path)).map(entry=>entry.path),fallback])].sort((a,b)=>compareVersions(pattern.exec(a)?.[1]||'',pattern.exec(b)?.[1]||''));
}
export async function buildCatalog({readJson,readBytes,previous=async()=>null,now=()=>new Date().toISOString()}) {
  const warnings=[],items=[];let cached,bootloaderCatalog=null,recoveryCatalog=null;
  const latestRelease=Promise.resolve().then(async()=>{
    const release=await readJson(BOOTLOADER_LATEST_URL),version=/OTAFIX(\d+\.\d+\.\d+)$/.exec(release?.tag_name)?.[1];
    if(!supportsOtafixCatalogVersion(version))throw new Error(`OTAFIX ${MINIMUM_OTAFIX_VERSION} or later is required for catalog downloads.`);
    return release;
  });
  const prior=async()=>{if(cached===undefined){try{cached=validateCatalog(await previous());}catch{cached=null;}}return cached;};
  async function source(urls,validate,label) {
    const failures=[];
    for(const url of urls)try{const value=await readJson(url);if(!validate(value))throw new Error('invalid metadata');if(failures.length)warnings.push(`${label}: primary source unavailable; using fallback.`);return value;}catch(error){failures.push(error.message);}
    throw new Error(`${label}: ${failures.join('; ')}`);
  }
  async function reuse(provider,error) {warnings.push(`${provider}: ${error.message}`);const old=(await prior())?.items.filter(item=>catalogProvider(item.provider)===catalogProvider(provider)&&!isPreviewVersion(item.version))||[];if(old.length){items.push(...old);warnings.push(`${provider}: retained last known public entries.`);}}
  await Promise.all([
    (async()=>{try{const [config,releases]=await Promise.all([
      source(['https://flasher.meshcore.io/config.json','https://apps.meshamerica.com/proxy/flasher/config.json'],v=>Array.isArray(v?.device)&&v.device.length>0,'MeshCore config'),
      source(['https://flasher.meshcore.io/releases','https://apps.meshamerica.com/proxy/flasher/releases'],v=>Array.isArray(v)&&v.length>0,'MeshCore releases')
    ]);items.push(...catalogItems(config,releases));}catch(error){await reuse('MeshCore',error);}})(),
    (async()=>{let tree;try{tree=await readJson(treeURL);if(!Array.isArray(tree?.tree)||tree.truncated)throw new Error('incomplete tree');}catch(error){warnings.push(`Keymind provider discovery: ${error.message}; trying published fallback paths.`);}
      await Promise.all([['Keymind Cascade','cascade'],['Keymind Cascade Logging','logging']].map(async([provider,variant])=>{try{const paths=keymindProviderPaths(tree,variant),config=await source(paths.map(path=>raw+path),v=>Array.isArray(v?.device)&&v.device.length>0,provider);items.push(...catalogItems(config,[],provider));}catch(error){await reuse(provider,error);}}));
    })(),
    (async()=>{
      try {
        const previews=await keymindPreviews(readJson);
        items.push(...previews.items);warnings.push(...previews.warnings);
      } catch(error) {
        warnings.push(`Keymind Cascade previews: ${error.message}`);
        items.push(...((await prior())?.items.filter(item=>item.provider==='Keymind Cascade'&&isPreviewVersion(item.version))||[]));
      }
    })(),
    (async()=>{try{
      const config=await readJson(KEYMIND_11801.url,{sha256:KEYMIND_11801.sha256,size:KEYMIND_11801.size,maxSize:2<<20});
      const historical=catalogItems(config,[],'Keymind Cascade');
      if(!historical.length||historical.some(item=>item.version!==KEYMIND_11801.version||!item.url.startsWith('https://github.com/mikecarper/MeshCore/releases/download/')))throw new Error('historical provider does not contain the expected version and release routes');
      items.push(...historical);
    }catch(error){warnings.push(`Keymind Cascade 1.18.0.1: historical catalog unavailable (${error.message}); use a matching local file or release URL.`);}})(),
    (async()=>{try{
      const release=await readJson(WADAMESH_LATEST_URL),manifest=await readJson(wadameshBoardsUrl(release));
      const result=wadameshCatalog(release,manifest);items.push(...result.items);warnings.push(...result.warnings);
    }catch(error){await reuse(WADAMESH_PROVIDER,error);}})(),
    (async()=>{try{
      const release=await latestRelease,asset=bootloaderManifestAsset(release);
      const manifest=await readJson(asset.browser_download_url,{sha256:asset.digest.slice(7),size:asset.size});
      bootloaderCatalog=validateBootloaderSnapshot({schemaVersion:1,checkedAt:now(),release,manifest});
      try {
        const signedOnlyRelease=await readJson(signedOnlyReleaseUrl(release.tag_name));
        bootloaderCatalog=validateBootloaderSnapshot({...bootloaderCatalog,signedOnlyRelease});
      } catch {
        const signedOnlyRelease=(await prior())?.bootloaderCatalog?.signedOnlyRelease;
        if(signedOnlyRelease)try{
          bootloaderCatalog=validateBootloaderSnapshot({...bootloaderCatalog,signedOnlyRelease});
        }catch{}
      }
    }catch(error){
      warnings.push(`OTAFIX latest stable release: ${error.message}`);
      try{const old=(await prior())?.bootloaderCatalog;if(old)bootloaderCatalog={...validateBootloaderSnapshot(old),cached:true};}catch{}
      warnings.push(bootloaderCatalog?`OTAFIX ${bootloaderCatalog.manifest.version}: using the last verified public release; the latest release could not be checked.`:'OTAFIX: automatic bootloader recommendations disabled because no verified latest or cached release is available. Application firmware remains available.');
    }})(),
    (async()=>{try{
      if(typeof readBytes!=='function')throw new Error('No verified recovery-bundle byte loader is configured.');
      const release=await latestRelease,asset=recoveryBundleAsset(release);
      const bundle=await readBytes(asset.browser_download_url,{sha256:asset.digest.slice(7),size:asset.size});
      recoveryCatalog=createRecoveryCatalog(release,bundle,now());
    }catch(error){
      warnings.push(`OTAFIX recovery catalog: ${error.message}`);
      try{const old=(await prior())?.recoveryCatalog;if(old)recoveryCatalog={...validateRecoveryCatalog(old),cached:true};}catch{}
      warnings.push(recoveryCatalog?`OTAFIX recovery ${recoveryCatalog.version}: using the last verified public recovery catalog; the latest recovery bundle could not be checked.`:'OTAFIX recovery: built-in recovery selection is unavailable; normal bootloader and application firmware selection are independent.');
    }})()
  ]);
  if(!items.length)throw new Error('No fresh or validated cached MeshCore catalog entries are available. Existing deployed site was not replaced.');
  // Fresh and cached copies can become identical only after current utility
  // and verified bootloader metadata replace their previous recommendations.
  const enriched=applyBootloaderCatalog(inheritOfficialUtilities(combineProviderItems(items)),bootloaderCatalog);
  return {generatedAt:now(),bootloaderCatalog,recoveryCatalog,items:combineProviderItems(enriched).sort((a,b)=>a.provider.localeCompare(b.provider)||a.hardware.localeCompare(b.hardware)||a.role.localeCompare(b.role)||compareVersions(a.version,b.version)||a.name.localeCompare(b.name)),warnings};
}
