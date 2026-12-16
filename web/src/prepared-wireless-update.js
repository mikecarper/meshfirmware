import {hash} from './firmware.js';

const storageKey='meshfirmware.wireless-update.v1';
const imageCache='meshfirmware-wireless-images-v1';
const shellCache='meshfirmware-wireless-shell-v1';
const root=()=>new URL('./',globalThis.location.href);
const imageUrl=id=>new URL(`.prepared-wireless/${id}`,root()).href;
const validId=id=>typeof id==='string'&&/^[0-9a-f-]{36}$/.test(id);
const validHash=value=>typeof value==='string'&&/^[0-9a-f]{64}$/.test(value);

function metadata(){
  const value=JSON.parse(sessionStorage.getItem(storageKey)||'null');
  return validId(value?.id)?value:null;
}

export function sameWirelessTarget(previous,update){
  return !!previous&&validHash(update.sha256)&&previous.sha256===update.sha256&&
    previous.publicKey===update.publicKey&&previous.method===update.method&&previous.component===update.component;
}

async function removeImage(id){
  try{await (await caches.open(imageCache)).delete(imageUrl(id));}
  catch{/* Storage may be disabled. */}
}

export async function savePreparedWirelessUpdate(update,bytes){
  let id,previous;
  try{
    previous=metadata();
    id=!bytes&&sameWirelessTarget(previous,update)?previous.id:crypto.randomUUID();
    // Never leave an earlier radio's update selected if image caching fails.
    sessionStorage.setItem(storageKey,JSON.stringify({...update,id}));
    if(previous&&previous.id!==id)void removeImage(previous.id);
    if(bytes){
      const cache=await caches.open(imageCache);
      await cache.put(imageUrl(id),new Response(bytes));
    }
    return true;
  }catch{
    try{
      if(id&&metadata()?.id!==id)await clearPreparedWirelessUpdate();
    }catch{/* Metadata may also be unavailable. */}
    return false;
  }
}

export async function loadPreparedWirelessUpdate(){
  try{
    const update=metadata();
    if(!update)return null;
    if(['transferred','unverified','verified'].includes(update.phase))return {update};
    // A missing final receipt permits verification even when this browser has
    // evicted the image. Only offer a resume with the original, checked bytes.
    const check=update.phase==='unconfirmed';
    if(check&&(update.method!=='bluetooth'||update.trialImageHash||update.component==='bootloader'))return {update};
    if(!validHash(update.sha256))return check?{update}:null;
    // Before transfer, a catalog ZIP can be fetched again if its original
    // digest, board and build still match. Never substitute another build.
    const fallback=check||(update.method==='bluetooth'&&update.phase==='handoff')?{update}:null;
    try{
      const file=await (await caches.open(imageCache)).match(imageUrl(update.id));
      if(!file)return fallback;
      const bytes=new Uint8Array(await file.arrayBuffer());
      return bytes.length>0&&bytes.length<=64<<20&&hash(bytes)===update.sha256?{update,bytes}:fallback;
    }catch{return fallback;}
  }catch{return null;}
}

export async function clearPreparedWirelessUpdate(){
  try{
    const update=metadata();
    sessionStorage.removeItem(storageKey);
    if(update)await (await caches.open(imageCache)).delete(imageUrl(update.id));
  }catch{/* Storage can be disabled in a private tab. */}
}

let offlineShell;
export function warmWirelessUpdatePage(){
  if(!navigator.serviceWorker||!globalThis.caches)return Promise.resolve(false);
  return offlineShell??=(async()=>{
    const base=root(),signal=AbortSignal.timeout(6000);
    try{
      await Promise.race([navigator.serviceWorker.register(new URL('wireless-update-sw.js',base),{updateViaCache:'none'}).then(()=>navigator.serviceWorker.ready),
        new Promise((_,reject)=>signal.addEventListener('abort',()=>reject(signal.reason),{once:true}))]);
      const response=await fetch(base,{cache:'reload',signal});
      if(!response.ok)return false;
      const html=new DOMParser().parseFromString(await response.clone().text(),'text/html');
      const assets=[...new Set([...html.querySelectorAll('script[src],link[rel="stylesheet"],link[rel="modulepreload"]')]
        .map(node=>new URL(node.getAttribute('src')||node.getAttribute('href'),base))
        .filter(url=>url.origin===base.origin&&url.pathname.startsWith(`${base.pathname}assets/`)).map(url=>url.href))];
      if(!assets.length)return false;
      const cache=await caches.open(shellCache);
      await cache.addAll(assets.map(url=>new Request(url,{signal})));
      await cache.put(base.href,response);
      return true;
    }catch{return false;}
  })().then(result=>{if(!result)offlineShell=null;return result;});
}
