// U8g2 bitmap format used by MeshPocket. Version 1 fixes the field widths,
// baseline and line box in each size. Runs and metrics are packed LSB first.
const layouts={
  8:[0,3,2,4,4,1,4,5,13,12,0,254,8,254,9,254],
  11:[0,3,2,5,5,1,5,6,19,16,0,253,11,253,11,254]
};
const word=(b,i)=>b[i]*256+b[i+1];
function check(ok){if(!ok)throw new Error('Invalid MeshPocket bitmap or glyph metrics.');}

export function decodeGlyph(height,record){
  const l=layouts[height];
  let bit=0;
  function read(n){
    check(bit+n<=record.length*8);
    let value=0;
    for(let i=0;i<n;i++,bit++)value|=((record[bit>>3]>>(bit&7))&1)<<i;
    return value;
  }
  const signed=n=>read(n)-(1<<(n-1));
  const width=read(l[3]),rows=read(l[4]),left=signed(l[5]),bottom=signed(l[6]),advance=signed(l[7]);
  check(left===0&&width<=l[8]&&advance>width&&advance<=24&&bottom>=l[13]-256&&bottom+rows<=l[9]+l[13]-256);
  const pixels=[];
  while(pixels.length<width*rows){
    const a=read(l[1]),b=read(l[2]);
    check(a+b>0);
    do {
      check(pixels.length+a+b<=width*rows);
      for(let i=0;i<a;i++)pixels.push(0);
      for(let i=0;i<b;i++)pixels.push(1);
    }while(read(1));
  }
  return {width,rows,bottom,advance,pixels};
}

export function encodeGlyph(height,{width,rows,bottom,advance,pixels}){
  const l=layouts[height],data=[];
  let bit=0;
  function write(n,value){
    check(Number.isInteger(value)&&value>=0&&value<(1<<n));
    for(let i=0;i<n;i++,bit++)data[bit>>3]=(data[bit>>3]||0)|(((value>>i)&1)<<(bit&7));
  }
  const signed=(n,v)=>write(n,v+(1<<(n-1)));
  write(l[3],width);write(l[4],rows);signed(l[5],0);signed(l[6],bottom);signed(l[7],advance);
  check(pixels.length===width*rows);
  let i=0,prev=-1;
  while(i<pixels.length){
    let a=0,b=0;
    while(a<7&&pixels[i]===0){a++;i++;}
    while(b<3&&pixels[i]===1){b++;i++;}
    check(a+b>0);
    const pair=a|(b<<3);
    if(pair===prev)write(1,1);
    else {
      if(prev>=0)write(1,0);
      write(5,pair);
      prev=pair;
    }
  }
  if(prev>=0)write(1,0);
  return new Uint8Array(data);
}

// Keep unselected or absent letters byte-for-byte, including the original
// spacing. No binary font data supplied by the file picker goes into flash.
export function readBitmap(bytes,height){
  check(layouts[height].every((v,i)=>bytes[i+1]===v));
  const glyphs=new Map(),dir=23+word(bytes,21);
  let at=23,last=0;
  function record(code,n){
    const length=bytes[at+n],end=at+length;
    check(code>last&&length>n+1&&end<=bytes.length);
    const data=bytes.subarray(at+n+1,end);
    const {width,rows}=decodeGlyph(height,data);
    check((width*rows===0)===(code===32||code===160));
    glyphs.set(code,data);
    at=end;last=code;
  }
  for(let code=32;code<256;code++){
    if(code>126&&code<160)continue;
    check(bytes[at]===code);
    if(code===65||code===97)check(23+word(bytes,code===65?17:19)===at);
    record(code,1);
  }
  check(at+2===dir&&word(bytes,at)===0);
  const size=word(bytes,dir);
  check(size>=4&&size%4===0&&dir+size<bytes.length);
  at=dir+size;
  let start=dir;
  for(let i=dir;i<dir+size;i+=4){
    check(start+word(bytes,i)===at);
    start=at;
    const end=word(bytes,i+2);
    while(word(bytes,at)>0&&word(bytes,at)<=end)record(word(bytes,at),2);
    check(i+4===dir+size?end===65535:last===end);
  }
  check(word(bytes,at)===0&&bytes.subarray(at+2).every(x=>!x)&&bytes[0]===(glyphs.size&255));
  return {height,glyphs,used:at+2,capacity:bytes.length};
}

export function writeBitmap({height,capacity},glyphs){
  const out=[glyphs.size&255,...layouts[height],0,0,0,0,0,0];
  function put(at,v){out[at]=v>>8;out[at+1]=v&255;}
  const codes=[...glyphs.keys()].sort((a,b)=>a-b);
  for(const code of codes){
    if(code>=256)break;
    if(code===65||code===97)put(code===65?17:19,out.length-23);
    const data=glyphs.get(code);
    out.push(code,2+data.length,...data);
  }
  out.push(0,0);
  const dir=out.length,unicode=codes.filter(x=>x>=256),stride=64;
  put(21,dir-23);
  const groups=Math.max(1,Math.ceil(unicode.length/stride));
  out.push(...new Array(4*groups).fill(0));
  let previous=dir;
  for(let i=0;i<groups;i++){
    put(dir+i*4,out.length-previous);
    previous=out.length;
    const chunk=unicode.slice(i*stride,(i+1)*stride);
    put(dir+i*4+2,i+1===groups?65535:chunk.at(-1));
    for(const code of chunk){
      const data=glyphs.get(code);
      out.push(code>>8,code&255,3+data.length,...data);
    }
  }
  out.push(0,0);
  if(out.length>capacity){
    const error=new Error('The '+height+' px font needs '+(out.length-capacity)+' more bytes. Choose fewer characters or a narrower font.');
    error.fontOverflow=height;
    throw error;
  }
  const result=new Uint8Array(capacity);
  result.set(out);
  readBitmap(result,height);
  return result;
}
