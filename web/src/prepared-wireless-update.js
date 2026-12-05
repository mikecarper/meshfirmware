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

export async function savePreparedWirelessUpdate(update,bytes){
  try{
    const previous=metadata(),id=bytes?crypto.randomUUID():previous?.id||crypto.randomUUID();
    if(bytes){
      const cache=await caches.open(imageCache);
      await cache.put(imageUrl(id),new Response(bytes));
    }
    sessionStorage.setItem(storageKey,JSON.stringify({...update,id}));
    if(previous&&previous.id!==id)void caches.open(imageCache).then(cache=>cache.delete(imageUrl(previous.id))).catch(()=>{});
    return true;
  }catch{return false;}
}

export async function loadPreparedWirelessUpdate(){
  try{
    const update=metadata();
    if(!update)return null;
    if(['transferred','unconfirmed','verified'].includes(update.phase))return {update};
    if(!validHash(update.sha256))return null;
    const file=await (await caches.open(imageCache)).match(imageUrl(update.id));
    if(!file)return null;
    const bytes=new Uint8Array(await file.arrayBuffer());
    return bytes.length>0&&bytes.length<=64<<20&&hash(bytes)===update.sha256?{update,bytes}:null;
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
