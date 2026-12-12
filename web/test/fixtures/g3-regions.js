// Public settings from the G3 report. No device identity or credentials.
export function g3Regions(){
  const data={
    schema:'org.meshfirmware.regions/v1',
    entries:[['bvs','w-wa'],['mediamesh','*'],['pnw','west'],['w-wa','wa'],['wa','pnw'],['west','*']]
      .map(([name,parent])=>({name,parent,floodAllowed:name!=='mediamesh'})),
    wildcardFloodAllowed:true,home:'*',default:null,
  };
  const raw='region\r\n  -> *^ F\n west F\n  pnw F\n   wa F\n    w-wa F\n     bvs F\n mediamesh\n\r\n';
  const layout='get storage.layout\r\n  -> > int:esp32=16384K ext:none; nvs@0x9000+20K,otadata@0xE000+8K,app0*@0x10000+6400K,app1@0x650000+6400K,spiffs@0xC90000+3456K,coredump@0xFF0000+64K\r\n';
  return {data,raw,layout};
}
