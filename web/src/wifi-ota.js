import {endfIdentity} from './board-safety.js';
import {hash} from './firmware.js';

export const WIFI_OTA_FLASHER_ORIGIN='https://mikecarper.github.io';
export const WIFI_OTA_RADIO_ORIGIN='http://192.168.4.1:8080';
export const WIFI_OTA_PREPARE='get ota.browser';

export function wifiOtaIdentity(reply){
  const fields=/^OTA1 s=([a-f0-9]{32}) d=([a-f0-9]{12}) c=(\d{1,5}) slot=(\d{1,10}) hw=([A-Za-z0-9_.-]{1,32})$/.exec(reply);
  if(!fields)return null;
  const [,session,device,chip,slot,hardware]=fields;
  if(Number(chip)>=65535||Number(slot)<1||Number(slot)>0xffffffff)return null;
  return {session,device,chip:Number(chip),slot:Number(slot),hardware};
}

export function checkWifiOtaImage(identity,pkg){
  // Companion images need the hardware ID for Wi-Fi OTA. They may omit a
  // LoRa OTA receiver target because they do not install updates over LoRa.
  if(pkg.chipId!==identity.chip||endfIdentity(pkg.payload,{allowZeroTarget:true})?.hardware!==identity.hardware){
    throw new Error('The selected firmware identity differs from the running radio. Choose its matching application build.');
  }
  if(pkg.payload.length>identity.slot)throw Object.assign(new Error('The verified firmware is too large for the radio\'s update slot.'),{wifiOtaExpansionRequired:true});
}

export function sameWifiOtaIdentity(expected,actual){
  return actual&&['session','device','chip','slot','hardware'].every(key=>expected[key]===actual[key]);
}

async function shortReply(response){
  const reader=response.body?.getReader();
  if(!reader)throw new Error('The radio returned an empty response.');
  const buffer=new Uint8Array(256);
  let length=0;
  try{
    for(;;){
      const {done,value}=await reader.read();
      if(done)return new TextDecoder().decode(buffer.subarray(0,length));
      if(length+value.length>buffer.length)throw new Error('The radio returned an unexpected response.');
      buffer.set(value,length);
      length+=value.length;
    }
  }finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
}

export async function sendWifiOta({identity,bytes,password,fetchImpl=fetch}){
  const encoder=new TextEncoder();
  const secret=encoder.encode(password);
  if(!secret.length||secret.length>15)throw new Error('Enter the node admin password.');
  const local={targetAddressSpace:'local',credentials:'omit',redirect:'error',cache:'no-store',referrerPolicy:'no-referrer'};
  try{
    const response=await fetchImpl(`${WIFI_OTA_RADIO_ORIGIN}/ota/browser`,{...local,signal:AbortSignal.timeout(8000)});
    if(!response.ok||await shortReply(response)!==hash(encoder.encode(identity.session)))throw new Error();
  }catch{
    throw new Error('Could not confirm the paired radio on Wi-Fi. Join MeshCore-OTA and allow local network access, or open the radio updater.');
  }
  let response,result;
  try{
    response=await fetchImpl(`${WIFI_OTA_RADIO_ORIGIN}/ota/browser/update`,{
      ...local,method:'POST',signal:AbortSignal.timeout(180000),body:bytes,
      headers:{Authorization:'Basic '+btoa(String.fromCharCode(...encoder.encode('admin:'),...secret)),
        'Content-Type':'application/octet-stream','X-MeshCore-OTA-Session':identity.session},
    });
    if(response.ok)result=await shortReply(response);
  }catch{
    throw Object.assign(new Error('Lost contact during upload. Reconnect to the radio and check the installed version before retrying.'),{wifiOtaUnconfirmed:true});
  }
  if(response.status===401)throw new Error('The radio declined the admin password.');
  if(response.status===429)throw new Error('Too many login attempts. Wait 30 seconds before retrying.');
  if(!response.ok)throw new Error('The radio declined the upload. Check its update page before retrying.');
  if(result!=='OK - firmware installed; rebooting')throw Object.assign(
    new Error('The upload result is unclear. Reconnect to the radio and check the installed version.'),{wifiOtaUnconfirmed:true});
}
