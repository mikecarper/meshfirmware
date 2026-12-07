import {activeOta,crc32,fail} from './firmware.js';

export const otaSectorBytes=4096;

export function otaSlotAUpdate(parts,data,slotA){
  const sectors=[0,otaSectorBytes].map(offset=>{
    const view=new DataView(data.buffer,data.byteOffset+offset,32);
    const sequence=view.getUint32(0,true),state=view.getUint32(24,true);
    const valid=sequence!==0xffffffff&&state!==3&&state!==4&&view.getUint32(28,true)===crc32(data.subarray(offset,offset+4),0xffffffff);
    return {offset,sequence:valid?sequence:0};
  });
  const slots=parts.filter(part=>part.type===0&&part.subtype>=0x10&&part.subtype<=0x1f).length;
  const active=sectors[1].sequence>sectors[0].sequence?sectors[1]:sectors[0];
  if(activeOta(parts,data,{allowUnknown:true})===slotA&&(!active.sequence||(active.sequence-1)%slots===0))return null;
  const offset=active.sequence?otaSectorBytes-active.offset:0;
  const sequence=Math.ceil(active.sequence/slots)*slots+1;
  if(sequence>=0xffffffff)fail('OTA boot metadata has no higher sequence available for slot A.');
  // Keep the previously selected sector intact until the new entry is verified.
  const bytes=new Uint8Array(otaSectorBytes).fill(255),view=new DataView(bytes.buffer);
  view.setUint32(0,sequence,true);
  view.setUint32(24,2,true); // ESP_OTA_IMG_VALID for a verified serial write.
  view.setUint32(28,crc32(bytes.subarray(0,4),0xffffffff),true);
  const updated=data.slice();
  updated.set(bytes,offset);
  if(activeOta(parts,updated)!==slotA)fail('The inspected OTA metadata cannot safely select slot A.');
  return {offset,bytes};
}

const choices=new Set(['a','b','both']);
const address=value=>'0x'+value.toString(16);
const immutable=value=>Object.freeze(value);
const validAddress=value=>Number.isSafeInteger(value)&&value>=0x10000&&value%0x10000===0;
const sourceAddresses=plan=>Array.isArray(plan?.allSlotAddresses)?plan.allSlotAddresses:Array.isArray(plan?.addresses)?plan.addresses:[];
const sameSet=(left,right)=>left.length===right.length&&left.every(value=>right.includes(value));

// A and B mean partition identities ota_0/ota_1, never "first written" and
// "second written". The normal plan deliberately writes the boot slot last.
export function espSlotChoices(pkg,plan){
  const selected=choices.has(plan?.slotSelection)?plan.slotSelection:'both',all=sourceAddresses(plan),parts=Array.isArray(plan?.parts)?plan.parts:[];
  const apps=parts.filter(part=>part?.type===0),a=apps.find(part=>part.subtype===0x10),b=apps.find(part=>part.subtype===0x11);
  // A write-order convention is not evidence of the board's boot selection.
  // Preserve an explicit unknown rather than guessing from the last address.
  const bootAddress=plan?.bootSlotA??(Number.isSafeInteger(plan?.slotBootAddress)?plan.slotBootAddress:Number.isSafeInteger(plan?.active_offset)?plan.active_offset:null);
  const bootKnown=bootAddress!==null;
  let reason='',canSelect=true;
  if(pkg?.architecture!=='esp32'||!plan){canSelect=false;reason='Slot selection is available only for an inspected ESP32 application.';}
  else if(pkg.merged||plan.merged){canSelect=false;reason='A merged install erases the whole chip and writes its bootloader and partition table. Keep all required application slots.';}
  else if(pkg.expert||plan.expert){canSelect=false;reason='Component and bootloader images use their explicit inspected address, not OTA slot selection.';}
  else if(plan.needed||plan.verified||plan.recovered||plan.bridge||plan.format==='meshcore-usb-partition-expansion-v2'){canSelect=false;reason='Partition expansion and its final update require the complete approved slot plan.';}
  else if(plan.chunkedRecovery){canSelect=false;reason='Interrupted-write recovery must retain the exact slots from its original write.';}
  else if(plan.segments){canSelect=false;reason='This segmented write must retain every inspected segment.';}
  else if(apps.length!==2||!a||!b||!validAddress(a.offset)||!validAddress(b.offset)||a.offset===b.offset||!sameSet(all,[a.offset,b.offset])||new Set(all).size!==2||!Number.isSafeInteger(pkg?.payload?.length)||[a,b].some(part=>!Number.isSafeInteger(part.size)||part.size<pkg.payload.length)){
    canSelect=false;reason='This device does not expose exactly the two fitting OTA application slots A and B. Keep the inspected layout.';
  }
  if(canSelect&&bootKnown&&!all.includes(bootAddress)){canSelect=false;reason='The current OTA boot slot does not match the inspected application plan.';}
  if(canSelect&&!bootKnown)reason='The boot-selected slot could not be determined. Slot A is the default; startup and queued settings cannot be verified from this selection alone.';
  const targets={both:[...all],a:a&&validAddress(a.offset)?[a.offset]:[],b:b&&validAddress(b.offset)?[b.offset]:[]};
  const writesBootSlot=selection=>pkg?.merged||pkg?.expert?selection==='both':!bootKnown?null:targets[selection].includes(bootAddress);
  const bothLabel=canSelect?'Both slots':selected==='both'?'Required targets (fixed)':'Both slots (unavailable)';
  const options=['both','a','b'].map(value=>immutable({value,label:value==='both'?bothLabel:`Slot ${value.toUpperCase()}${targets[value].length?` · ${address(targets[value][0])}`:''}`,addresses:immutable(targets[value]),available:canSelect||value===selected,writesBootSlot:writesBootSlot(value)}));
  const selectedAddresses=selected==='both'?[...all]:[...targets[selected]];
  const bootNote=plan?.bootSlotA===undefined?'Boot selection stays as it is.':'The board is set to boot from A after flashing.';
  return immutable({visible:pkg?.architecture==='esp32',selected,canSelect,reason:reason||bootNote,bootAddress,bootKnown,writesBootSlot:writesBootSlot(selected),selectedAddresses:immutable(selectedAddresses),options:immutable(options)});
}

// This only narrows a previously inspected ordinary app plan. The session
// rechecks compatibility and seals the result before it can be flashed.
export function selectEspWriteSlots(pkg,plan,selection='both'){
  if(!choices.has(selection))fail('Choose ESP32 slot A, slot B, or both.');
  if(pkg?.architecture!=='esp32'||!plan)fail('Inspect the ESP32 application before selecting slots.');
  const inspected=espSlotChoices(pkg,plan),option=inspected.options.find(item=>item.value===selection);
  if(!option?.available)fail(inspected.reason);
  if(!inspected.canSelect&&selection!==inspected.selected)fail(inspected.reason);
  const all=[...sourceAddresses(plan)],addresses=selection==='both'?all:all.filter(value=>option.addresses.includes(value));
  if(!addresses.length||addresses.some(value=>!all.includes(value)))fail('The selected OTA slot is not part of the inspected flash plan.');
  return {...plan,addresses,allSlotAddresses:all,slotSelection:selection,slotBootAddress:inspected.bootAddress,writesBootSlot:option.writesBootSlot};
}
