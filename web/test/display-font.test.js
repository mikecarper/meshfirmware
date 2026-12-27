import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {crc32,hash,inspectFirmware} from '../src/firmware.js';
import {endfIdentity} from '../src/board-safety.js';
import {displayFontInfo,makeDisplayFont,applyDisplayFont,bundledFont} from '../src/display-font.js';
import {decodeGlyph,encodeGlyph,readBitmap,writeBitmap} from '../src/pocket-bitmap.js';
import {customizeRadioDefaults,inspectRadioDefaults} from '../src/radio-defaults.js';
import {legacyZip} from './fixtures/legacy-dfu.js';

const name='companion.zip';
const bitmap=await readFile(new URL('../src/mplus8.bin',import.meta.url));
const stock=bundledFont(bitmap);
function trailer(body,hardware='Heltec_t114'){
  const p=Buffer.concat([body,Buffer.alloc(80)]),tail=p.length-56;
  p.write('mOTALay1',tail-24);p.set([1,2,24,0],tail-16);
  p.writeUInt32LE(0x26000,tail-12);p.writeUInt32LE(0xd4000,tail-8);p.writeUInt32LE(0xd4000,tail-4);
  p.write('EndF',tail);p.writeUInt32LE(tail,tail+4);
  p.set(Buffer.from(hash(p.subarray(0,tail)).slice(0,16),'hex'),tail+8);
  p.writeUInt32LE(0x01130002,tail+16);p.write(hardware,tail+24);
  return p;
}
function app(size=1024){
  const bytes=Buffer.alloc(size);
  bytes.write('MCDISPLAYFONT01',256);
  return bytes;
}
function load(p){
  const bytes=legacyZip(p,'application'),pkg=inspectFirmware(name,bytes);
  return {bytes,pkg,info:displayFontInfo(pkg)};
}

test('nRF52 converts selected characters once and preserves radio defaults and the validated layout',()=>{
  const payload=app();payload.write('MCRDEFAULTS0002',512);
  for(const p of [payload,trailer(payload)]){
    const {bytes,pkg,info}=load(p);
    const font=makeDisplayFont(info,stock,null,{subset:'all'});
    const result=applyDisplayFont(name,bytes,pkg.sha256,font);
    assert.deepEqual(Buffer.from(pkg.payload),p);
    assert.equal(result.pkg.payload.length,p.length+11288);
    assert.equal(displayFontInfo(result.pkg).count,1026);
    const table=Buffer.from(result.pkg.payload).subarray(1024,1024+11288);
    const codes=Array.from({length:1026},(_,i)=>table.readUInt16LE(i*11));
    for(const ch of 'AřΩЇЯ')assert.ok(codes.includes(ch.codePointAt(0)));
    assert.deepEqual(codes.slice(0,95),Array.from({length:95},(_,i)=>32+i));
    const smaller=makeDisplayFont(displayFontInfo(result.pkg),stock,null,{subset:'ascii',extra:'ŽΩ'});
    const changed=applyDisplayFont(name,result.bytes,result.pkg.sha256,smaller);
    assert.equal(displayFontInfo(changed.pkg).count,97);
    if(p!==payload){
      assert.deepEqual(endfIdentity(result.pkg.payload,{allowZeroTarget:true}),endfIdentity(p,{allowZeroTarget:true}));
      assert.equal(inspectRadioDefaults(name,result.bytes).supported,true);
      const preset=customizeRadioDefaults(name,result.bytes,{enabled:true,frequencyHz:869525000,
        bandwidthHz:250000,spreadingFactor:8,codingRate:5,preambleSymbols:0,txPowerDbm:null});
      assert.deepEqual(inspectFirmware(name,preset.bytes).payload.subarray(0,-144),result.pkg.payload);
      assert.throws(()=>displayFontInfo(inspectFirmware(name,preset.bytes)));
    }
  }
});

test('invalid or absent descriptors, changed builds and overflows never produce an image',()=>{
  const {bytes,pkg,info}=load(app());
  const font=makeDisplayFont(info,stock,null,{subset:'ascii'});
  assert.throws(()=>applyDisplayFont(name,bytes,'bad',font));
  assert.throws(()=>applyDisplayFont('bootloader.zip',bytes,pkg.sha256,font));
  assert.throws(()=>load(Buffer.alloc(1024)));
  const duplicate=app();duplicate.write('MCDISPLAYFONT01',768);assert.throws(()=>load(duplicate));
  const bad=trailer(app());bad[123]=1;assert.throws(()=>load(bad));
  const short=load(trailer(app(0xd4000-0x26000-128)));
  assert.throws(()=>makeDisplayFont(short.info,stock,null,{}),/fewer characters/);
  assert.throws(()=>makeDisplayFont(info,stock,null,{extra:'😀'}));
  assert.throws(()=>makeDisplayFont(info,stock,null,{extra:'字'}));
  assert.throws(()=>displayFontInfo(inspectFirmware(name,legacyZip(app(),'bootloader'))));
});

test('internal and AUTO layouts preserve the portable limit and S113 workspace',()=>{
  for(const start of [0x1c000,0x26000,0x27000]){
    const p=trailer(app()),tail=p.length-56;
    p[tail-15]=0x30;
    p.writeUInt32LE(start,tail-12);
    p.writeUInt32LE(0xed000,tail-8);
    p.writeUInt32LE(0xed000,tail-4);
    p.set(Buffer.from(hash(p.subarray(0,tail)).slice(0,16),'hex'),tail+8);
    assert.equal(load(p).info.capacity,0xd4000-Math.max(start,0x26000)-p.length);
  }
});

test('every bundled glyph survives the U8g2 codec and directory rebuild',()=>{
  const source=readBitmap(bitmap,8);
  assert.equal(source.glyphs.size,1026);
  const table=new Map();
  for(const [code,data] of stock){
    const g=decodeGlyph(8,data),encoded=encodeGlyph(8,g);
    assert.deepEqual(decodeGlyph(8,encoded),g);
    table.set(code,encoded);
  }
  const result=readBitmap(writeBitmap({...source,capacity:16000},table),8);
  assert.deepEqual([...result.glyphs.keys()],[...stock.keys()]);
  assert.throws(()=>writeBitmap({...source,capacity:5000},table),/more bytes/);
  assert.throws(()=>readBitmap(bitmap.subarray(0,100),8));
});

function pocket(compact=false){
  const body=Buffer.alloc(36000);
  for(const [offset,height,capacity] of [[512,8,compact?9461:13931],[15000,11,compact?12594:18695]]){
    const glyphs=new Map();
    for(const [code,data] of stock){
      if(compact&&code>0x17f&&code<0x400)continue;
      glyphs.set(code,height===8?data:encodeGlyph(height,decodeGlyph(8,data)));
    }
    const data=height===8&&!compact?bitmap.subarray(0,capacity):writeBitmap({height,capacity},glyphs);
    body.write('MCPOCKETFONT01',offset);body[offset+14]=height;
    body.writeUInt32LE(capacity,offset+16);body.writeUInt32LE(crc32(data),offset+20);body.set(data,offset+24);
  }
  return body;
}
test('the smaller FHSS pair can add a new glyph in both sizes without growing the ZIP payload',()=>{
  const {bytes,pkg,info}=load(trailer(pocket(true),'Mesh_pocket'));
  const font=makeDisplayFont(info,null,(code,h)=>code===0x3a9?decodeGlyph(h,info.slots[h===8?0:1].glyphs.get(65)):null,
    {subset:'basic',extra:'Ω'});
  const result=applyDisplayFont(name,bytes,pkg.sha256,font);
  assert.equal(result.pkg.payload.length,pkg.payload.length);
  for(const slot of displayFontInfo(result.pkg).slots){
    assert.ok(slot.glyphs.has(0x3a9));
    assert.equal(font.count,slot.glyphs.size);
  }
  assert.equal(font.count,font.fallback+3); // Omega and both spaces
});
test('MeshPocket edits both slots in place and rejects bad CRCs and mismatched sets',()=>{
  const body=pocket(),{bytes,pkg,info}=load(trailer(body,'Mesh_pocket'));
  const font=makeDisplayFont(info,null,(code,h)=>code===65?decodeGlyph(h,info.slots[h===8?0:1].glyphs.get(66)):null,{subset:'latin'});
  const result=applyDisplayFont(name,bytes,pkg.sha256,font);
  assert.equal(result.pkg.payload.length,pkg.payload.length);
  for(const s of displayFontInfo(result.pkg).slots)assert.deepEqual(s.glyphs.get(65),s.glyphs.get(66));
  assert.throws(()=>load(trailer(body,'Heltec_t114')));
  body[610]^=1;
  assert.throws(()=>load(trailer(body,'Mesh_pocket')));
  font.fonts[1]=pkg.payload.slice(15024,15024+18695);
  assert.throws(()=>applyDisplayFont(name,bytes,pkg.sha256,font));
});
