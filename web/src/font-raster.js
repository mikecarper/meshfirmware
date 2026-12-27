// Check Unicode cmap 4/12 directly. A browser's text metrics also include
// system fallbacks, which could otherwise be silently embedded in a ZIP.
function characterMap(buffer){
  const d=new DataView(buffer),u16=i=>d.getUint16(i),u32=i=>d.getUint32(i);
  const maps=[];
  for(let i=0;i<u16(4);i++){
    const entry=12+16*i;
    if(u32(entry)!==0x636d6170)continue;
    const cmap=u32(entry+8);
    for(let j=0;j<u16(cmap+2);j++){
      const rec=cmap+4+8*j,platform=u16(rec),encoding=u16(rec+2);
      if(platform!==0&&!(platform===3&&(encoding===1||encoding===10)))continue;
      const start=cmap+u32(rec+4),format=u16(start);
      if(format===12)maps.push(c=>{
        let lo=0,hi=u32(start+12);
        while(lo<hi){
          const mid=Math.floor((lo+hi)/2),at=start+16+mid*12;
          if(c<u32(at))hi=mid;
          else if(c>u32(at+4))lo=mid+1;
          else return u32(at+8)+c-u32(at)>0;
        }
        return false;
      });
      if(format===4)maps.push(c=>{
        const span=u16(start+6),ends=start+14;
        let lo=0,hi=span/2;
        while(lo<hi){
          const mid=Math.floor((lo+hi)/2);
          if(c>u16(ends+mid*2))lo=mid+1;
          else hi=mid;
        }
        if(lo*2>=span)return false;
        const at=ends+span+2+lo*2,first=u16(at),delta=u16(at+span),range=at+span*2;
        if(c<first)return false;
        const glyph=u16(range)?u16(range+u16(range)+(c-first)*2):c;
        return glyph>0&&((glyph+delta)&65535)!==0;
      });
    }
    break;
  }
  if(!maps.length)throw new Error('Choose a TTF or OTF with a Unicode character map.');
  return code=>maps.some(has=>has(code));
}

export async function rasterizeFont(file,convert){
  if(!file||!file.size||file.size>24*1024*1024||!/[.](?:ttf|otf)$/i.test(file.name))
    throw new Error('Choose a local TTF or OTF file up to 24 MB.');
  const buffer=await file.arrayBuffer();
  const face=new FontFace('MeshFirmwareLocal'+crypto.randomUUID().replaceAll('-',''),buffer);
  await face.load();
  const has=characterMap(buffer);
  document.fonts.add(face);
  try{
    const canvas=document.createElement('canvas');
    canvas.width=canvas.height=96;
    const ctx=canvas.getContext('2d',{willReadFrequently:true});
    ctx.font='48px '+face.family;
    const caps=ctx.measureText('H').actualBoundingBoxAscent||34;
    const widths={6:1,8:1,11:1};
    const cache=new Map();
    const raster=(code,height)=>{
      if(!has(code))return null;
      const key=code+'-'+height+'-'+widths[height];
      if(cache.has(key))return cache.get(key);
      const c=String.fromCodePoint(code);
      const m=ctx.measureText(c),w=m.actualBoundingBoxLeft+m.actualBoundingBoxRight;
      const h=m.actualBoundingBoxAscent+m.actualBoundingBoxDescent;
      if(!(w>0&&h>0))return null;
      const [maxWidth,top,descent]=height===6?[8,6,2]:height===8?[13,10,2]:[19,13,3];
      const ratio=Math.min(height/caps,maxWidth/w,(top+descent)/h);
      const width=Math.max(1,Math.round(w*ratio*widths[height])),rows=Math.max(1,Math.round(h*ratio));
      // The small U8g2 format stores a signed four-bit vertical offset.
      const bottom=Math.max(-descent,Math.min(height===8?7:top,top-rows,Math.round(-m.actualBoundingBoxDescent*ratio)));
      const advance=Math.min(maxWidth+1,Math.max(width+1,Math.round(m.width*ratio*widths[height])));
      // Oversample, then threshold to the same single-bit grid as the panel.
      ctx.clearRect(0,0,96,96);
      ctx.save();
      ctx.scale(width*4/w,rows*4/h);
      ctx.fillText(c,m.actualBoundingBoxLeft,m.actualBoundingBoxAscent);
      ctx.restore();
      const rgba=ctx.getImageData(0,0,width*4,rows*4).data;
      const pixels=new Array(width*(height===6?8:rows)).fill(0);
      const shift=height===6?top-bottom-rows:0;
      let ink=false;
      for(let y=0;y<rows;y++)for(let x=0;x<width;x++){
        let alpha=0;
        for(let j=0;j<4;j++)for(let i=0;i<4;i++)
          alpha+=rgba[((y*4+j)*width*4+x*4+i)*4+3];
        if(alpha>=16*(height===6?93:88)){pixels[(y+shift)*width+x]=1;ink=true;}
      }
      const glyph=ink?{width,rows,bottom,advance,pixels}:null;
      cache.set(key,glyph);
      return glyph;
    };
    // Narrow only the size that overflowed. Keep the baseline and every
    // selected character. Beyond 25% compression ask for a smaller subset.
    for(;;){
      try{
        const result=convert(raster);
        result.fit=result.faces.filter(f=>widths[f.height]<1)
          .map(f=>f.height+' px at '+Math.round(100*widths[f.height])+'% width').join(' · ');
        return result;
      }catch(error){
        const h=error.fontOverflow;
        if(!h||widths[h]<=0.75)throw error;
        widths[h]=widths[h]===1?0.9:widths[h]===0.9?0.8:0.75;
      }
    }
  }finally{document.fonts.delete(face);}
}

export function previewFont(canvas,faces,sample){
  const scale=3;
  canvas.width=250*scale;
  canvas.height=(faces.length===1?16:40)*scale;
  const ctx=canvas.getContext('2d');
  ctx.fillStyle='#fff';
  ctx.fillRect(0,0,canvas.width,canvas.height);
  ctx.fillStyle='#101519';
  let y=4;
  for(const face of faces){
    let x=4;
    const baseline=y+(face.height===6?6:face.height===8?10:13);
    for(const c of sample.normalize('NFC')){
      const glyph=face.get(c.codePointAt(0))||face.get(face.height===6?63:42);
      if(x+glyph.width>246)break;
      for(let i=0;i<glyph.pixels.length;i++){
        if(glyph.pixels[i])ctx.fillRect((x+i%glyph.width)*scale,
          (baseline-glyph.bottom-glyph.rows+Math.floor(i/glyph.width))*scale,scale,scale);
      }
      x+=glyph.advance;
    }
    y+=16;
  }
}
