import { hash, text } from './firmware.js';
import { endfIdentity } from './board-safety.js';
import { applicationZip } from './radio-defaults.js';
import { finishFontZip, fontCodes, pocketFonts, customizePocketFont, buildPocketFonts } from './pocket-font.js';
import { readBitmap, decodeGlyph } from './pocket-bitmap.js';

const marker=new TextEncoder().encode('MCDISPLAYFONT');
const view=b=>new DataView(b.buffer,b.byteOffset,b.byteLength);
const aligned=n=>(n+3)&~3;
const recordSize=11;
function check(ok){
  if(!ok)throw new Error('This image has no compatible display font area. Use a newer nRF52 application ZIP for a board with a display.');
}

// Resolve the display ABI from the validated application, never its filename.
export function displayFontInfo(pkg){
  check(pkg.architecture==='nrf52'&&pkg.kind==='application'&&pkg.dfuVersion===0.5&&!pkg.destructive&&!pkg.erase);
  const p=pkg.payload,d=view(p);
  const identity=endfIdentity(p,{allowZeroTarget:true});
  const trailer=identity?80:0,end=p.length-trailer;
  check(end>256&&text(p.subarray(-144,-140))!=='RDF2');
  // Non-OTA companions ship as plain application binaries. Use the smaller
  // portable region shared by S140 v6/v7 when no layout is declared.
  let limit=0xd4000-0x27000;
  if(identity){
    check(text(p.subarray(end,end+8))==='mOTALay1'&&p[end+8]===1&&d.getUint16(end+10,true)===24);
    const start=d.getUint32(end+12,true),appEnd=d.getUint32(end+16,true),stage=d.getUint32(end+20,true);
    const flags=p[end+9],external=flags&5;
    check([0x1c000,0x26000,0x27000].includes(start)&&[0xd4000,0xe0000,0xed000].includes(appEnd)&&
      [0xd4000,0xed000].includes(stage)&&!(flags&~63)&&external!==5&&
      !(external&&(flags&0x32))&&!(flags&2&&flags&0x30));
    limit=Math.min(appEnd,stage)-start;
    // Match MeshCore check_repeater_size. Internal and AUTO profiles must
    // leave ExtraFS and the extra S113 delta workspace available after DFU.
    if(!external||/heltec_tower_v2/i.test(identity.hardware))
      limit=Math.min(limit,0xd4000-Math.max(start,0x26000));
  }else {
    check(text(p.subarray(-80,-72))!=='mOTALay1'&&text(p.subarray(-56,-52))!=='EndF');
  }
  let offset=-1;
  for(let at=p.indexOf(marker[0]);at>=0;at=p.indexOf(marker[0],at+1)){
    if(!marker.every((v,i)=>p[at+i]===v))continue;
    check(offset===-1&&at>=256&&at+24<=end&&text(p.subarray(at+13,at+16))==='01\0');
    offset=at;
  }
  if(offset<0){
    check(identity?.hardware==='Mesh_pocket');
    return {kind:'pocket',slots:pocketFonts(pkg)};
  }
  const distance=d.getUint32(offset+16,true),count=d.getUint32(offset+20,true);
  const table=count?offset+distance:end;
  check(count?count>=95&&count<=4096&&distance>=24&&table+aligned(count*recordSize)===end:distance===0);
  const capacity=limit-table-trailer;
  check(capacity>=0);
  return {kind:'bitmap',offset,table,capacity,count,trailer};
}

export function bundledFont(bytes){
  check(hash(bytes)==='9210f2a96cfaefad1ac5907fd810c90b238afd4e3a4d108ac5bdedd85e65ca0c');
  return readBitmap(bytes,8).glyphs;
}

export async function loadBundledFont(){
  const response=await fetch(new URL('./mplus8.bin',import.meta.url));
  if(!response.ok)throw new Error('Could not load the included M+ font.');
  return bundledFont(new Uint8Array(await response.arrayBuffer()));
}

// Fit the bundled M+ regular into the shared 8-row display cell. Preserve
// short punctuation and the baseline while reducing tall accent stacks.
function compactGlyph(g){
  const {width,rows,bottom,pixels}=g;
  if(!width)return {width:0,advance:3,pixels:[]};
  const w=Math.min(8,Math.max(1,Math.round(width*0.74)));
  const top=Math.max(0,Math.min(7,6-Math.round((bottom+rows)*0.75)));
  const h=Math.max(1,Math.min(8-top,6-Math.round(bottom*0.75)-top));
  const result=new Array(w*8).fill(0);
  for(let y=0;y<h;y++)for(let x=0;x<w;x++){
    let ink=0,n=0;
    for(let j=Math.floor(y*rows/h);j<Math.floor((y+1)*rows/h);j++)
      for(let i=Math.floor(x*width/w);i<Math.floor((x+1)*width/w);i++){
        ink+=pixels[j*width+i];n++;
      }
    result[(y+top)*w+x]=ink*3>=n?1:0;
  }
  return {width:w,advance:w+1,pixels:result};
}

export function makeDisplayFont(info,stock,raster,options){
  if(info.kind==='pocket'){
    if(!raster)throw new Error('Choose a local font. This build already includes M+ Regular.');
    const result=buildPocketFonts(info.slots,raster,options);
    const faces=result.fonts.map((data,i)=>readBitmap(data,info.slots[i].height));
    return {...result,faces:faces.map(f=>({...f,get:code=>f.glyphs.has(code)&&decodeGlyph(f.height,f.glyphs.get(code))}))};
  }
  const codes=[...fontCodes(stock.keys(),options)].sort((a,b)=>a-b);
  const data=new Uint8Array(aligned(codes.length*recordSize));
  if(data.length>info.capacity)throw new Error('The chosen characters need '+data.length+' bytes. This build has '+info.capacity+' free. Choose fewer characters.');
  const glyphs=new Map();
  let fallback=0;
  codes.forEach((code,i)=>{
    let g=code!==32&&code!==160&&raster?.(code,6);
    if(!g){
      if(!stock.has(code))throw new Error('The chosen font does not include '+String.fromCodePoint(code)+'.');
      g=compactGlyph(decodeGlyph(8,stock.get(code)));
      if(raster&&code!==32&&code!==160)fallback++;
    }
    const offset=i*recordSize;
    check(g.width<=8&&g.advance>=1&&g.advance<=9&&g.pixels.length===g.width*8);
    view(data).setUint16(offset,code,true);
    data[offset+2]=g.advance;
    for(let y=0;y<8;y++)for(let x=0;x<g.width;x++)
      if(g.pixels[y*g.width+x])data[offset+3+y]|=128>>x;
    glyphs.set(code,{...g,rows:8,bottom:-2});
  });
  return {data,count:codes.length,fallback,
    faces:[{height:6,used:data.length,capacity:info.capacity,get:c=>glyphs.get(c)}]};
}

export function applyDisplayFont(name,bytes,expectedHash,font){
  if(hash(bytes)!==expectedHash)throw new Error('Firmware changed. Check the selected build again.');
  if(font.fonts)return customizePocketFont(name,bytes,expectedHash,font.fonts);
  const source=applicationZip(name,bytes),p=source.pkg.payload;
  const {offset,table,capacity,kind,trailer}=displayFontInfo(source.pkg);
  const {data,count}=font;
  check(kind==='bitmap'&&data instanceof Uint8Array&&data.length<=capacity&&count>=95&&count<=4096&&
    data.length===aligned(recordSize*count));
  let last=0;
  for(let i=0;i<count;i++){
    const code=view(data).getUint16(i*recordSize,true),advance=data[i*recordSize+2];
    check((i<95?code===32+i:code>last)&&advance>0&&advance<=9);
    last=code;
  }
  const payload=new Uint8Array(table+data.length+trailer);
  payload.set(p.subarray(0,table));
  payload.set(data,table);
  if(trailer)payload.set(p.subarray(-trailer),table+data.length);
  view(payload).setUint32(offset+16,table-offset,true);
  view(payload).setUint32(offset+20,count,true);
  const result=finishFontZip(name,source,payload,!!trailer);
  check(displayFontInfo(result.pkg).count===count);
  return result;
}
