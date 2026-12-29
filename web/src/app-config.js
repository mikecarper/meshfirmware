import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { fail } from './firmware.js';

const encoder=new TextEncoder();
const decoder=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
const object=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
const integer=(value,min,max,label)=>{
  if(!Number.isInteger(value)||value<min||value>max)fail(`Invalid ${label} in app config.`);
  return value;
};
const hex=(value,size,label)=>{
  if(typeof value!=='string'||value.length!==size*2||!/^[0-9a-f]+$/i.test(value))fail(`Invalid ${label} in app config. Expected ${size*2} hexadecimal characters.`);
  return value.toLowerCase();
};
const boundedText=(value,max,label)=>{
  if(typeof value!=='string'||/[\x00-\x1f\x7f\uD800-\uDFFF]/u.test(value)||encoder.encode(value).length>max)
    fail(`Invalid ${label} in app config. Maximum ${max} UTF-8 bytes.`);
  return value;
};
const coordinate=(value,max,label)=>{
  if((typeof value!=='number'&&(typeof value!=='string'||!/^[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[-+]?\d+)?$/i.test(value.trim())))||
      !Number.isFinite(Number(value))||Math.abs(Number(value))>max)fail(`Invalid ${label} in app config.`);
  return String(value).trim();
};
const view=bytes=>new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
const nameBytes=bytes=>bytes.subarray(0,bytes.includes(0)?bytes.indexOf(0):bytes.length);
const wireName=bytes=>decoder.decode(nameBytes(bytes));
const byteEqual=(a,b)=>a.length===b.length&&a.every((value,index)=>value===b[index]);
const settingRanges={manual_add_contacts:1,advert_location_policy:3,telemetry_mode_base:3,
  telemetry_mode_location:3,telemetry_mode_environment:3,multi_acks:3};
const keys=['name','public_key','private_key','radio_settings','position_settings','other_settings','channels','contacts'];

export function isAppConfig(value){
  return object(value)&&!Object.hasOwn(value,'schema')&&keys.some(key=>Object.hasOwn(value,key));
}

function parseContacts(rows){
  if(!Array.isArray(rows)||rows.length>2000)fail('Invalid app contact inventory.');
  const contacts=new Map();
  for(const row of rows){
    if(!object(row))fail('Invalid app contact record.');
    const label='contact',key=hex(row.public_key,32,'contact public key');
    const contact={public_key:key,name:boundedText(row.name,31,'contact name'),
      type:integer(row.type,0,255,'contact type'),flags:integer(row.flags,0,255,'contact flags'),
      latitude:coordinate(row.latitude,90,'contact latitude'),longitude:coordinate(row.longitude,180,'contact longitude'),
      last_advert:integer(row.last_advert??0,0,0xffffffff,'contact last advert'),
      path_hash_mode:integer(row.path_hash_mode??0,0,2,'contact path hash mode'),out_path:row.out_path??null};
    if(row.last_modified!=null)contact.last_modified=integer(row.last_modified,0,0xffffffff,'contact last modified');
    if(contact.out_path!==null){
      const path=contact.out_path;
      const width=contact.path_hash_mode+1;
      if(typeof path!=='string'||path.length>128||!/^([0-9a-f]{2})*$/i.test(path)||path.length%(2*width)||
        path.length/(2*width)>63)fail('Invalid contact route in app config.');
      contact.out_path=path.toLowerCase();
    }
    if(row.custom_name!=null)contact.custom_name=boundedText(row.custom_name,1024,`${label} nickname`);
    if(!contacts.has(key)||(contacts.get(key).last_modified??0)<=(contact.last_modified??0))contacts.set(key,contact);
  }
  return [...contacts.values()];
}

export function parseAppConfig(value){
  if(!isAppConfig(value))fail('Choose a MeshCore Export Config JSON or a Mesh Firmware backup.');
  const config={};
  if(value.name!=null){
    if(value.name==='')fail('Invalid empty node name in app config.');
    config.name=boundedText(value.name,31,'node name');
  }
  if(value.public_key!=null)config.public_key=hex(value.public_key,32,'public key');
  if(value.private_key!=null)config.private_key=hex(value.private_key,64,'private key');
  if(value.radio_settings!=null){
    const r=value.radio_settings;
    if(!object(r))fail('Invalid app radio settings.');
    config.radio_settings={frequency:integer(r.frequency,150000,2500000,'frequency in kHz'),
      bandwidth:integer(r.bandwidth,7000,500000,'bandwidth in Hz'),
      spreading_factor:integer(r.spreading_factor,5,12,'spreading factor'),
      coding_rate:integer(r.coding_rate,5,8,'coding rate'),tx_power:integer(r.tx_power,-9,127,'TX power')};
  }
  if(value.position_settings!=null){
    const p=value.position_settings;
    if(!object(p))fail('Invalid app position settings.');
    config.position_settings={latitude:coordinate(p.latitude,90,'latitude'),longitude:coordinate(p.longitude,180,'longitude')};
  }
  if(value.other_settings!=null){
    const other=value.other_settings;
    if(!object(other))fail('Invalid other app settings.');
    config.other_settings={};
    for(const [key,max]of Object.entries(settingRanges))if(other[key]!=null)
      config.other_settings[key]=integer(other[key],0,max,key);
  }
  if(value.channels!=null){
    if(!Array.isArray(value.channels)||value.channels.length>255)fail('Invalid app channel inventory.');
    config.channels=value.channels.map((row,index)=>{
      if(!object(row)||!row.name)fail(`Invalid name for channel ${index+1} in app config.`);
      return {name:boundedText(row.name,31,`channel ${index+1} name`),secret:hex(row.secret,16,`channel ${index+1} secret`),
        region_scope_name:row.region_scope_name==null?null:boundedText(row.region_scope_name,128,'channel region name'),
        region_scope_key:row.region_scope_key==null?null:boundedText(row.region_scope_key,128,'channel region key'),
        message_retention_duration_seconds:row.message_retention_duration_seconds==null?null:
          integer(row.message_retention_duration_seconds,-1,Number.MAX_SAFE_INTEGER,'channel retention')};
    });
  }
  if(value.contacts!=null)config.contacts=parseContacts(value.contacts);
  return config;
}

export function companionOtherSettings(self){
  return {manual_add_contacts:self[47],advert_location_policy:self[45],
    telemetry_mode_base:self[46]&3,telemetry_mode_location:(self[46]>>2)&3,
    telemetry_mode_environment:(self[46]>>4)&3,multi_acks:self[44]};
}

export function appConfigFromCompanion(payload,appChannels=[]){
  const bytes=hexToBytes(payload.self),self=view(bytes);
  const config={name:wireName(bytes.subarray(58)),public_key:payload.publicKey};
  if(payload.privateKey)config.private_key=payload.privateKey.slice(2);
  config.radio_settings={frequency:self.getUint32(48,true),bandwidth:self.getUint32(52,true),
    spreading_factor:bytes[56],coding_rate:bytes[57],tx_power:self.getInt8(2)};
  config.position_settings={latitude:String(self.getInt32(36,true)/1e6),longitude:String(self.getInt32(40,true)/1e6)};
  config.other_settings=companionOtherSettings(bytes);
  const channelId=(name,secret)=>JSON.stringify([name,secret]);
  const preferences=new Map(appChannels.map(channel=>[channelId(channel.name,channel.secret),channel]));
  config.channels=payload.channels.map(hexToBytes).filter(row=>row[2]!==0).map(row=>{
    const name=wireName(row.subarray(2,34)),secret=bytesToHex(row.subarray(34,50));
    const channel=preferences.get(channelId(name,secret));
    return {name,secret,region_scope_name:channel?.region_scope_name??null,
      region_scope_key:channel?.region_scope_key??null,
      message_retention_duration_seconds:channel?.message_retention_duration_seconds??null};
  });
  config.contacts=payload.contacts.map(hexToBytes).map(row=>{
    const fields=view(row),packed=row[35],width=(packed>>6)+1;
    return {type:row[33],name:wireName(row.subarray(100,132)),custom_name:null,public_key:bytesToHex(row.subarray(1,33)),
      flags:row[34],latitude:String(fields.getInt32(136,true)/1e6),longitude:String(fields.getInt32(140,true)/1e6),
      last_advert:fields.getUint32(132,true),last_modified:fields.getUint32(144,true),
      out_path:packed===255?null:bytesToHex(row.subarray(36,36+(packed&63)*width)),
      path_hash_mode:packed===255?null:packed>>6};
  });
  return config;
}

export function planAppChannels(channels,existing){
  const original=existing.map(row=>({name:wireName(row.subarray(2,34)),secret:bytesToHex(row.subarray(34,50))}));
  const slots=original.slice();
  for(const channel of channels){
    let index=slots.findIndex(row=>row.name&&row.secret===channel.secret);
    if(index<0&&channel.name.startsWith('#'))index=slots.findIndex(row=>row.name===channel.name);
    if(index<0)index=slots.findIndex(row=>!row.name);
    if(index<0)fail('Target channel inventory is full. No settings were written.');
    slots[index]=channel;
  }
  return slots.flatMap((row,index)=>{
    if(row.name===original[index].name&&row.secret===original[index].secret)return [];
    const bytes=new Uint8Array(50);
    bytes.set([18,index]);
    bytes.set(encoder.encode(row.name),2);
    bytes.set(hexToBytes(row.secret),34);
    return [bytes];
  });
}

export function appContactRecord(contact){
  // A missing timestamp requests the device clock. An explicit zero is a saved value.
  const row=new Uint8Array(contact.last_modified==null?144:148),fields=view(row);
  row[0]=3;
  row.set(hexToBytes(contact.public_key),1);
  row.set([contact.type,contact.flags],33);
  if(contact.out_path===null)row[35]=255;
  else{
    const path=hexToBytes(contact.out_path);
    row[35]=path.length?((contact.path_hash_mode<<6)|(path.length/(contact.path_hash_mode+1))):0;
    row.set(path,36);
  }
  row.set(encoder.encode(contact.name),100);
  fields.setUint32(132,contact.last_advert,true);
  fields.setInt32(136,Math.round(Number(contact.latitude)*1e6),true);
  fields.setInt32(140,Math.round(Number(contact.longitude)*1e6),true);
  if(contact.last_modified!=null)fields.setUint32(144,contact.last_modified,true);
  return row;
}

export function appChannelMatches(actual,expected){
  return actual.length===50&&actual[0]===18&&actual[1]===expected[1]&&
    byteEqual(nameBytes(actual.subarray(2,34)),nameBytes(expected.subarray(2,34)))&&
    byteEqual(actual.subarray(34),expected.subarray(34));
}

export function appContactMatches(actual,expected){
  const pathLength=row=>row[35]===255?0:(row[35]&63)*((row[35]>>6)+1);
  return actual.length===148&&byteEqual(actual.subarray(1,36),expected.subarray(1,36))&&
    byteEqual(actual.subarray(36,36+pathLength(actual)),expected.subarray(36,36+pathLength(expected)))&&
    byteEqual(nameBytes(actual.subarray(100,132)),nameBytes(expected.subarray(100,132)))&&
    byteEqual(actual.subarray(132,expected.length),expected.subarray(132));
}
