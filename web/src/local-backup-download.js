const appRoot=()=>new URL('./',location.href);

export function prepareLocalBackupDownloads(){
  return navigator.serviceWorker?.register(new URL('wireless-update-sw.js',appRoot()),{updateViaCache:'none'});
}

export async function requestLocalBackupDownload(filename,json){
  if(!navigator.serviceWorker||!globalThis.MessageChannel)return false;
  let channel;
  try{
    const key=crypto.randomUUID(),timeout=AbortSignal.timeout(2500);
    const staged=(async()=>{
      const registration=await prepareLocalBackupDownloads();
      const worker=registration.installing||registration.waiting||registration.active||(await navigator.serviceWorker.ready).active;
      if(!worker||timeout.aborted)return false;
      if(worker.state!=='activated'){
        await new Promise(resolve=>{
          const changed=()=>{
            if(['activated','redundant'].includes(worker.state))resolve();
          };
          worker.addEventListener('statechange',changed,{signal:timeout});
          timeout.addEventListener('abort',resolve,{once:true});
          changed();
        });
      }
      if(timeout.aborted||worker.state!=='activated')return false;
      channel=new MessageChannel();
      return new Promise(resolve=>{
        channel.port1.onmessage=event=>resolve(event.data===true);
        worker.postMessage({type:'stage-settings-backup',key,filename,json},[channel.port2]);
      });
    })();
    const ready=await Promise.race([staged,new Promise(resolve=>timeout.addEventListener('abort',()=>resolve(false),{once:true}))]);
    if(!ready)return false;
    // The attachment response comes from the local worker. Keeping navigation
    // in a separate frame preserves the flasher if the browser declines it.
    const frame=document.createElement('iframe');
    frame.hidden=true;
    frame.title='Settings backup download';
    frame.src=new URL('.settings-backup/'+key,appRoot());
    document.body.append(frame);
    setTimeout(()=>frame.remove(),30000);
    return true;
  }catch{return false;}
  finally{channel?.port1.close();}
}
