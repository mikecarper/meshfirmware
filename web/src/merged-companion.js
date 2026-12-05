import {zipSync} from 'fflate';
import {hash} from './firmware.js';
import {cleanCliReply,verifyBackup} from './meshcore.js';

export const MERGED_COMPANION_MAC_COMMAND='get usb.chip.mac';

export function mergedCompanionBackup(archive,publicKey){
  const payload=verifyBackup(archive);
  if(payload.role!=='companion'||payload.publicKey!==publicKey||!payload.privateKey){
    throw new Error('A verified backup containing this Companion\'s private key is required before erase.');
  }
  return payload;
}

export function mergedCompanionMac(reply){
  const mac=/^chip mac: ([a-f0-9]{2}(?::[a-f0-9]{2}){5})$/i.exec(cleanCliReply(reply,MERGED_COMPANION_MAC_COMMAND))?.[1]?.toLowerCase();
  return mac&&mac!=='00:00:00:00:00:00'&&mac!=='ff:ff:ff:ff:ff:ff'?mac:null;
}

export function requireExpandedCompanionSlots(parts,applicationBytes){
  const slotFits=subtype=>parts.some(part=>part.type===0&&part.subtype===subtype&&part.size>=applicationBytes);
  if(!slotFits(0x10)||!slotFits(0x11)){
    throw new Error('This merged image would not provide two slots large enough for the selected Wi-Fi update. Nothing was erased.');
  }
}

export function mergedCompanionBackupZip({bytes,mac,hardware,settingsJson}){
  const encode=value=>new TextEncoder().encode(value);
  const flashSha256=hash(bytes);
  const manifest={format:'meshfirmware-esp32-flash-backup/v1',mac,hardware,flashOffset:0,flashBytes:bytes.length,flashSha256};
  return zipSync({'flash-offset-0x0.bin':bytes,'meshcore-settings.json':encode(settingsJson),
    'manifest.json':encode(JSON.stringify(manifest,null,2)+'\n')},{level:0});
}
