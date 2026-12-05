const shellCache='meshfirmware-wireless-shell-v1';
const base=new URL(self.registration.scope);

self.addEventListener('install',event=>event.waitUntil(self.skipWaiting()));
self.addEventListener('activate',event=>event.waitUntil(self.clients.claim()));
self.addEventListener('fetch',event=>{
  const {request}=event,url=new URL(request.url);
  if(request.method!=='GET'||url.origin!==base.origin)return;
  const entry=request.mode==='navigate'&&(url.pathname===base.pathname||url.pathname===`${base.pathname}index.html`);
  if(!entry&&!url.pathname.startsWith(`${base.pathname}assets/`))return;
  event.respondWith((async()=>{
    const saved=await caches.match(entry?base.href:request.url,{cacheName:shellCache}).catch(()=>null);
    if(!saved)return fetch(request);
    if(!entry)return saved; // The fallback only caches content-addressed assets.
    try{return await fetch(request,{signal:AbortSignal.timeout(2200)});}
    catch{return saved;}
  })());
});
