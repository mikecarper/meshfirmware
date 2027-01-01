import {BOOTLOADER_REPOSITORY} from '../../src/bootloader-catalog.js';
import {dfuProfile,recoveryInfo} from '../../src/dfu-recovery.js';

// Normal 2.4.16 D4 reports. Both Heltec variants advertise USB 239a:0071.
export function heltecReport(model='t096'){
  const hardware = model==='t096'?[171,104,182,200]:[184,233,163,239];
  return {profile:Uint8Array.of(1,129,182,0,...hardware,0,0,0,0),
    info:Uint8Array.of(1,120,1,0,0,0,12,0,255,16,4,2)};
}

export function decodedReport({profile,info}=heltecReport()){
  const status=recoveryInfo(new DataView(info.buffer),0);
  status.profile=dfuProfile(new DataView(profile.buffer),0);
  return {info:status};
}

// Synthetic release assets let the tests exercise an available update even
// while 2.4.16 is the first release that supports the profile query.
export function loaderSnapshot(version='2.4.16'){
  const tag='v0.11.0-OTAFIX'+version, root='https://github.com/'+BOOTLOADER_REPOSITORY;
  const releaseUrl=root+'/releases/tag/'+tag, download=root+'/releases/download/'+tag+'/';
  const profiles=['t096','t114'].map((model,index)=>{
    const id='heltec_'+model,name=id+'_bootloader-'+tag+'_s140_6.1.1.zip';
    return {id,label:'Heltec '+model.toUpperCase(),meshcoreHardware:[id],storage:'internal',
      deviceName:model.toUpperCase()+'_DFU',files:{zip:{name,url:download+name,size:128,sha256:String(index+1).repeat(64)}}};
  });
  if(['2.4.23','2.4.24','2.4.25','2.4.26'].includes(version)){
    for(const [i,profile] of profiles.entries()){
      if(i && ['2.4.23','2.4.24'].includes(version))continue;
      const name=profile.id+'_bootloader-'+tag+'-bl.zip';
      profile.files.bootloaderZip={name,url:download+name,size:42000,sha256:String(i+3).repeat(64)};
    }
  }
  const manifest={schemaVersion:1,repository:BOOTLOADER_REPOSITORY,tag,version,releaseUrl,prerelease:false,profiles,unavailableProfiles:[]};
  const assets=[{name:'bootloader-manifest.json',browser_download_url:download+'bootloader-manifest.json',size:12345,digest:'sha256:'+'a'.repeat(64)},
    ...profiles.flatMap(({files})=>Object.values(files)).map(zip=>({name:zip.name,browser_download_url:zip.url,size:zip.size,digest:'sha256:'+zip.sha256}))];
  return {schemaVersion:1,checkedAt:'2026-12-15T00:00:00Z',manifest,release:{tag_name:tag,html_url:releaseUrl,draft:false,prerelease:false,assets}};
}
