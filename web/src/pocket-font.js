import { crc32, hash, text } from './firmware.js';
import { endfIdentity } from './board-safety.js';
import { applicationZip, repackApplication } from './radio-defaults.js';
import { readBitmap, encodeGlyph, writeBitmap } from './pocket-bitmap.js';

const prefix=new TextEncoder().encode('MCPOCKETFONT');
// Standard FHSS and expanded builds share the same glyph layout. Each
// pair is pinned to its actual generated storage, including after edits.
const capacities=[[9461,12594],[13931,18695]];
const view=b=>new DataView(b.buffer,b.byteOffset,b.byteLength);
function requireFont(ok){
  if(!ok)throw new Error('Choose an unmodified MeshPocket Full Companion ZIP with both editable font sizes.');
}

// The slot size and offset rules are shared with generate_message_fonts.py.
// Reject ambiguous tags, truncated data and wrapped provisioning payloads.
export function pocketFonts(pkg){
  requireFont(pkg.architecture==='nrf52'&&pkg.kind==='application'&&pkg.dfuVersion===0.5&&!pkg.destructive&&!pkg.erase);
  const p=pkg.payload,d=view(p),bodyEnd=p.length-80;
  const identity=endfIdentity(p,{allowZeroTarget:true});
  requireFont(identity?.hardware==='Mesh_pocket'&&identity.target===0&&bodyEnd>0&&
    text(p.subarray(bodyEnd,bodyEnd+8))==='mOTALay1'&&p[bodyEnd+8]===1&&d.getUint16(bodyEnd+10,true)===24&&
    text(p.subarray(-144,-140))!=='RDF2');
  const slots=[];
  for(let at=p.indexOf(prefix[0]);at>=0;at=p.indexOf(prefix[0],at+1)){
    if(!prefix.every((v,i)=>p[at+i]===v))continue;
    const height=p[at+14],offset=at+24;
    requireFont(at>=256&&offset<=bodyEnd&&text(p.subarray(at+12,at+14))==='01'&&p[at+15]===0);
    const end=offset+d.getUint32(at+16,true);
    requireFont((height===8||height===11)&&end<=bodyEnd&&slots.every(s=>s.height!==height&&s.end<=at));
    const data=p.subarray(offset,end);
    requireFont(d.getUint32(at+20,true)===crc32(data));
    slots.push({...readBitmap(data,height),offset,end});
  }
  slots.sort((a,b)=>a.height-b.height);
  requireFont(slots.length===2&&slots[0].glyphs.size===slots[1].glyphs.size&&
    capacities.some(pair=>pair[0]===slots[0].capacity&&pair[1]===slots[1].capacity));
  for(const code of slots[0].glyphs.keys())requireFont(slots[1].glyphs.has(code));
  return slots;
}

export function fontCodes(available,{subset='all',extra=''}={}){
  const codes=new Set();
  for(const c of available){
    if(subset==='all'||c<127||(subset!=='ascii'&&(c<256||c>=0x2000))||
      (subset==='latin'&&(c<=0x292||(c>=0x1e80&&c<0x1f00))))codes.add(c);
  }
  for(const char of extra.normalize('NFC')){
    const code=char.codePointAt(0);
    if(/\s/u.test(char))continue;
    if(code>=0xfffe||/[\p{C}\p{M}]/u.test(char))throw new Error('Use printable BMP characters without standalone combining marks.');
    codes.add(code);
  }
  if(codes.size>1500)throw new Error('Choose fewer extra characters.');
  return codes;
}

export function buildPocketFonts(slots,raster,options){
  const codes=fontCodes(slots[0].glyphs.keys(),options);
  let fallback=0,changed=0;
  const tables=slots.map(()=>new Map());
  for(const code of codes){
    const replacement=slots.map(slot=>code===32||code===160?null:raster(code,slot.height));
    const useLocal=replacement.every(Boolean);
    if(!useLocal&&!slots[0].glyphs.has(code))throw new Error('The font is missing '+String.fromCodePoint(code)+' (U+'+code.toString(16).toUpperCase()+').');
    if(useLocal)changed++;
    else if(code!==32&&code!==160)fallback++;
    slots.forEach((slot,i)=>tables[i].set(code,useLocal?encodeGlyph(slot.height,replacement[i]):slot.glyphs.get(code)));
  }
  if(!changed)throw new Error('No usable characters were found in the chosen font.');
  const fonts=slots.map((slot,i)=>writeBitmap(slot,tables[i]));
  return {fonts,count:codes.size,fallback};
}

export function customizePocketFont(name,bytes,expectedHash,fonts){
  if(hash(bytes)!==expectedHash)throw new Error('The source firmware changed. Select the build again.');
  const source=applicationZip(name,bytes),slots=pocketFonts(source.pkg);
  const payload=source.pkg.payload.slice();
  requireFont(fonts?.length===2);
  slots.forEach(({offset,capacity},i)=>{
    const data=fonts[i];
    requireFont(data instanceof Uint8Array&&data.length===capacity);
    payload.set(data,offset);
    view(payload).setUint32(offset-4,crc32(data),true);
  });
  // Only the EndF body digest changes. Preserve layout, hardware, version,
  // target and any radio preset in the application.
  const result=finishFontZip(name,source,payload);
  pocketFonts(result.pkg);
  requireFont(result.pkg.payload.length===source.pkg.payload.length);
  return result;
}

export function finishFontZip(name,source,payload,hasFooter=true){
  if(hasFooter){
    const length=payload.length-56;
    view(payload).setUint32(length+4,length,true);
    const digest=hash(payload.subarray(0,length)).slice(0,16);
    payload.set(Uint8Array.from(digest.match(/../g),v=>parseInt(v,16)),length+8);
  }
  const result=repackApplication(source,payload);
  const checked=applicationZip(name,result);
  requireFont(checked.pkg.payloadHash===hash(payload));
  return {bytes:result,pkg:checked.pkg};
}
