const shellCache='meshfirmware-wireless-shell-v1';
const base=new URL(self.registration.scope);
const backupDirectory=`${base.pathname}.settings-backup/`;
const pendingBackups=new Map();
const backupKey=/^[a-f0-9-]{36}$/;
const backupFilename=/^mc\.config_backup\.bluetooth\.[0-9TZ-]+\.json$/;

self.addEventListener('install',event=>event.waitUntil(self.skipWaiting()));
self.addEventListener('activate',event=>event.waitUntil(self.clients.claim()));
self.addEventListener('message',event=>{
  if(event.data?.type!=='stage-settings-backup')return;
  const port=event.ports[0],source=event.source?.url&&new URL(event.source.url);
  const {key,filename,json}=event.data;
  if(!port)return;
  if(source?.origin!==base.origin||![base.pathname,`${base.pathname}index.html`].includes(source.pathname)||
    typeof key!=='string'||!backupKey.test(key)||typeof filename!=='string'||!backupFilename.test(filename)||
    typeof json!=='string'||!json.length||json.length>4*1024*1024||pendingBackups.size>=8){
    port.postMessage(false);
    return;
  }
  pendingBackups.set(key,{filename,json});
  setTimeout(()=>pendingBackups.delete(key),30000);
  port.postMessage(true);
});
self.addEventListener('fetch',event=>{
  const {request}=event,url=new URL(request.url);
  if(request.method!=='GET'||url.origin!==base.origin)return;
  if(url.pathname.startsWith(backupDirectory)){
    const key=url.pathname.slice(backupDirectory.length),backup=request.mode==='navigate'?pendingBackups.get(key):null;
    const headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'",'Content-Type':'text/plain; charset=utf-8'};
    if(!backup){
      event.respondWith(new Response('Settings backup unavailable.',{status:404,headers}));
      return;
    }
    pendingBackups.delete(key);
    headers['Content-Type']='application/json; charset=utf-8';
    headers['Content-Disposition']=`attachment; filename="${backup.filename}"`;
    event.respondWith(new Response(backup.json,{headers}));
    return;
  }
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
