// Selection suggestions only. This module never fetches firmware, opens USB,
// resets a device, or authorizes a write. Byte/chip/partition checks still run.
import {catalogProvider,catalogItemKey,compareVersions,isPreviewVersion} from './catalog.js';
import {recommendedBuild} from './catalog-choices.js';
import {canonicalHardware} from './hardware-aliases.js';
import {isWadamesh,wadameshDisplayAssessment} from './wadamesh.js';

const applicationRoles=new Set(['companionFull','companionBle','companionUsb','repeater','roomServer','sensor','kissRadio','gui','guiSD']);
const companionRoles=new Set(['companionFull','companionBle','companionUsb']);
const commonRoles=new Set(['repeater','roomServer','sensor']);
// Config.DeviceConfig.Role from the local DeviceMetadata, not a friendly name:
// https://github.com/meshtastic/protobufs/blob/master/meshtastic/config.proto
const meshtasticRepeaterRoles=new Set([2,11,12]); // ROUTER, ROUTER_LATE, CLIENT_BASE
const text=value=>typeof value==='string'?value.trim():'';
const distinct=values=>[...new Set(values)];
const numericVersion=value=>/\bv?(\d+(?:\.\d+){1,3})/i.exec(text(value))?.[1].split('.').map(Number)||null;
function olderThanRunning(candidate,running){
  const a=numericVersion(candidate),b=numericVersion(running);if(!a||!b)return false;
  for(let i=0;i<Math.max(a.length,b.length);i++){const delta=(a[i]||0)-(b[i]||0);if(delta)return delta<0;}
  return false;
}
// Advisory only: version age must not bypass hardware, partition, security,
// backup or write-confirmation checks, and unknown versions are not guessed.
export function firmwareVersionWarning(runningVersion,selectedVersion){
  if(!olderThanRunning(selectedVersion,runningVersion))return '';
  return `Downgrade warning: selected firmware ${text(selectedVersion)} is older than the running ${text(runningVersion)}. Older firmware may not understand current settings or partition layouts. Keep a backup and review compatibility before flashing. Downgrading is allowed after the normal checks and confirmation.`;
}
function inferredRole(device){
  // This is a migration default only, not a configuration/identity conversion.
  // Missing, future or invalid role evidence uses the requested Full default.
  if(device?.firmwareFamily==='meshtastic'||device?.role==='meshtastic')return meshtasticRepeaterRoles.has(device.meshtasticRole)?'repeater':'companionFull';
  if(device?.firmwareFamily==='bootloader'||device?.role==='bootloader')return '';
  if(applicationRoles.has(device?.catalogRole))return device.catalogRole;
  const version=text(device?.version);
  const patterns=[['roomServer',/\broom[\s_-]*server\b/i],['repeater',/\brepeater\b/i],['sensor',/\bsensor\b/i],['companionFull',/\b(?:full[\s_-]*companion|companion[\s_-]*(?:radio[\s_-]*)?full)\b/i],['companionBle',/\bcompanion[\s_-]*(?:radio[\s_-]*)?ble\b/i],['companionUsb',/\bcompanion[\s_-]*(?:radio[\s_-]*)?usb\b/i]];
  const roles=patterns.filter(([,pattern])=>pattern.test(version)).map(([role])=>role);
  return roles.length===1?roles[0]:'';
}
function nrfBundledComponents(item){
  if(item.architecture!=='nrf52')return false;
  // Contents must be explicit. Every ordinary nRF52 application can carry
  // bootloaderInfo/utility links and compatibility advice for a separate update.
  // Those recommendations are not evidence that this application embeds one.
  if(['includesBootloader','containsBootloader','embeddedBootloader','includesSoftdevice','containsSoftdevice','embeddedSoftdevice'].some(key=>item[key]===true))return true;
  if(Array.isArray(item.components)&&item.components.some(component=>typeof component==='string'&&/^(?:bootloader|softdevice)$/i.test(component.trim())))return true;
  const names=[item.name];
  try{names.push(decodeURIComponent(new URL(item.url).pathname.split('/').pop()));}catch{/* The catalog validates URLs separately. */}
  if(names.some(name=>/(?:^|[_.\s-])(?:bootloader|softdevice)(?:[_.\s-]|$)/i.test(name)))return true;
  const description=[item.title,item.subtitle,item.artifactTitle].filter(value=>typeof value==='string').join('\n');
  const component='(?:bootloader|softdevice)',version='(?:(?:OTAFIX|Adafruit)\\s+)?(?:v?\\d+(?:\\.\\d+){1,3}\\s+)?';
  return new RegExp(`(?:\\b(?:includes?|bundles?|carries|embeds?)\\s+(?:the\\s+)?(?:exact[- ]board\\s+)?|\\+\\s*)${version}${component}\\b(?!\\s+(?:support|compatibility|requirements?))`,'i').test(description);
}
// DEVICE_INFO's 20-byte version field can truncate an installed TAK release,
// e.g. "wadamesh-tak beta_1". This is only a provider suggestion from an
// identified application, never evidence of an exact board or radio variant.
export function isRunningWadameshTak(device){
  if(device?.firmwareFamily!=='meshcore'||device?.role!=='companion')return false;
  return [device.version,device.shortVersion].some(value=>/^wadamesh-tak beta_\d+(?:\.\d+){0,3}(?:\s+\(Build: [^\r\n]{1,64}\))?$/i.test(text(value)));
}
export function matchesInstallMode(item,installMode='update'){
  if(!['update','install'].includes(installMode))return false;
  if(!item||item.project!=='MeshCore'||!applicationRoles.has(item.role)||typeof item.name!=='string'||typeof item.version!=='string'||typeof item.url!=='string')return false;
  if(nrfBundledComponents(item))return false;
  if(/(?:^|[_.\s-])(?:bootloader|softdevice|erase|formatter|format)(?:[_.\s-]|$)|^R_/i.test(item.name))return false;
  const merged=/(?:^|[_.\s-])merged(?:[_.\s-]|$)/i.test(item.name);
  if(item.architecture==='esp32')return installMode==='install'
    ?item.action==='flash-wipe'&&/(?:^|[_.\s-])merged\.bin$/i.test(item.name)
    :item.action==='flash-update'&&/\.bin$/i.test(item.name)&&!merged;
  // nRF52 reinstalls use the same application ZIP, with a separately validated
  // erase package and explicit erase/reconnect consent in the flashing flow.
  return item.architecture==='nrf52'&&item.action==='flash'&&/\.zip$/i.test(item.name)&&!merged;
}
// A provider preference is only a catalog suggestion. Require a usable merged
// installation for this exact board; it does not authorize erasing or writing.
// V4 TFT images are not a general V4 default: only a positive R8 TFT runtime
// configuration qualifies, never an OLED/headless report or bootloader file.
export function defaultFirmwareProvider({items=[],device={},hardware='',role='',version='',architecture=''}={}){
  const board=canonicalHardware(text(hardware)),selectedRole=text(role),selectedVersion=text(version);
  // A running TAK application can identify its provider even when its model
  // is shared by multiple physical boards/radio chips. Do not infer the board,
  // role override, or exact installed release from that report.
  if(isRunningWadameshTak(device)&&(!architecture||architecture==='esp32')&&(!selectedRole||selectedRole==='gui')&&items.some(item=>
    isWadamesh(item)&&item.architecture==='esp32'&&item.role==='gui'
    &&(!selectedVersion||item.version===selectedVersion)
    &&(matchesInstallMode(item,'update')||matchesInstallMode(item,'install'))))return 'Wadamesh TAK';
  if(!board||board==='Heltec v4')return 'Keymind Cascade';
  if(board==='Heltec v4 R8'&&(device?.firmwareFamily==='bootloader'||device?.role==='bootloader'
    ||!/^Heltec[ _-]+V4(?:\.[23])?[ _-]+R8[ _-]+TFT$/i.test(text(device?.model))))return 'Keymind Cascade';
  const available=items.some(item=>isWadamesh(item)&&canonicalHardware(item.hardware)===board
    &&item.architecture==='esp32'&&(!architecture||item.architecture===architecture)&&matchesInstallMode(item,'install')
    &&text(item.version)&&text(item.url)
    &&(!selectedRole||item.role===selectedRole)&&(!selectedVersion||item.version===selectedVersion)
    &&wadameshDisplayAssessment({item,device}).status!=='mismatch');
  return available?'Wadamesh TAK':'Keymind Cascade';
}
// Catalog visibility is broader only for historical application wrappers.
// nRF52 embedded-bootloader variants stay out of the normal firmware list;
// bootloader updates have their own exact-board, separately confirmed workflow.
export function matchesCatalogInstallMode(item,installMode='update'){
  if(matchesInstallMode(item,installMode))return true;
  if(!['update','install'].includes(installMode)||!item||item.project!=='MeshCore')return false;
  if(!applicationRoles.has(item.role)&&!(item.architecture==='noflash'&&item.role==='companionWifi'))return false;
  if(![item.name,item.version,item.url].every(value=>typeof value==='string'&&value.trim()))return false;
  if(installMode!=='update'||/(?:^|[_.\s-])(?:merged|bootloader|softdevice|erase|formatter|format)(?:[_.\s-]|$)|^R_/i.test(item.name))return false;
  if(item.architecture==='noflash')return item.action==='download'&&/\.(?:bin|zip|uf2)$/i.test(item.name);
  return item.architecture==='esp32'&&['flash','download'].includes(item.action)&&/\.(?:zip|uf2)$/i.test(item.name);
}
function exactTargets(item){
  const targets=new Set();
  for(const match of text(item.releaseNotes).matchAll(/(?:^|\n)\s*EXACT TARGET\s*-\s*([A-Za-z0-9_-]+)(?:[.\s]|$)/g))targets.add(match[1]);
  if(targets.size)return targets.size===1?targets:new Set();
  // Build names can supply an exact full environment target, never a prefix.
  const name=/^(.+?)(?:-(?:full|reduced-ota)(?:-[A-Za-z0-9_]+)*|-v\d)/.exec(item.name)?.[1];
  if(name&&/^[A-Za-z0-9_]+$/.test(name))targets.add(name);
  return targets;
}
function setupHardware(item){
  const targets=new Set();
  for(const match of text(item.releaseNotes).matchAll(/\bSETUP\s*-\s*(https:\/\/[^\s<>"']+)/g)){
    try{const url=new URL(match[1]);if(url.origin==='https://mikecarper.github.io'&&['/MeshCore/firmware_picker/','/MeshCore/firmware_picker'].includes(url.pathname)&&url.searchParams.getAll('hardware').length===1)targets.add(url.searchParams.get('hardware'));}catch{}
  }
  return targets.size===1?targets:new Set();
}
function reviewedModelHardware(device,selections){
  // HeltecV4Board::getManufacturerName() reports exact OLED/TFT/headless
  // status. Reviewed Keymind manifests map base OLED/headless profiles,
  // including canonical Full Companion (heltec_v4_2_v4_3_...),
  // to hardware=heltec_v4.
  // This is exact model evidence only, never a friendly-name/filename guess.
  if(selections.hardware!=='Heltec v4'||selections.provider!=='Keymind Cascade'||!['repeater','roomServer','sensor','companionFull'].includes(selections.role))return '';
  return /^(?:Heltec V4(?:\.[23])? OLED|Heltec V4\.[23] none detected)$/i.test(text(device?.model))?'heltec_v4':'';
}
function universalRakDefault(candidates,selections,exactTarget){
  const target=selections.hardware==='RAK WisMesh 1W Booster (3401 + 13302)'?'RAK_3401_repeater_unified_lora_ota':selections.hardware==='RAK WisBlock / WisMesh (RAK 4631)'?'RAK_4631_repeater_unified_lora_ota':null;
  if(exactTarget||!target||selections.provider!=='Keymind Cascade'||selections.role!=='repeater')return null;
  // Unified RAK targets select their supported storage automatically.
  // Prefer the standard Full OTA feature set, not an
  // arbitrary legacy, reduced-sensor or RS232 bridge build from catalog order.
  // This is an application default, never a bootloader or storage-proof bypass.
  const preferred=candidates.filter(({item})=>item.architecture==='nrf52'
    &&item.name.startsWith(target+'-full-ota-v')&&/^\d[\w.+-]*\.zip$/.test(item.name.slice((target+'-full-ota-v').length))
    &&exactTargets(item).has(target));
  return preferred.length===1?preferred:null;
}
function migrationFullProfileDefault(candidates,selections,exactTarget,migrating){
  if(!migrating||exactTarget||selections.provider!=='Keymind Cascade')return null;
  const base=selections.hardware==='Seeed Studio SenseCAP Solar'?'SenseCap_Solar':selections.hardware==='Seeed SenseCAP MeshTracker X1'?'MeshTracker_X1':null;
  if(!base||!['repeater','roomServer'].includes(selections.role))return null;
  const suffix=selections.role==='repeater'?'repeater':'room_server',target=base==='SenseCap_Solar'?(suffix==='repeater'?base+'_repeater':base+'_room_server_lora_ota'):base+'_'+suffix+'_lora_ota_no_external_sensors';
  // These reviewed Full/Reduced pairs share one exact board/environment.
  // This chooses a feature default for a new installation, not a different
  // radio, storage or memory variant, nor a change to a known running target.
  if(candidates.some(({item})=>{const targets=exactTargets(item);return targets.size!==1||!targets.has(target);}))return null;
  const preferred=candidates.filter(({item})=>item.architecture==='nrf52'&&item.name.startsWith(target+'-full-ota-v')&&/^\d[\w.+-]*\.zip$/.test(item.name.slice((target+'-full-ota-v').length)));
  return preferred.length===1?preferred:null;
}

export function chooseFirmware({items=[],device={},hardware='',provider='',role='',version='',installMode='update',architecture=''}={}){
  const meshtastic=device?.firmwareFamily==='meshtastic'||device?.role==='meshtastic';
  const bootloader=device?.firmwareFamily==='bootloader'||device?.role==='bootloader';
  const migrating=meshtastic||bootloader;
  const selectedProvider=catalogProvider(text(provider))||defaultFirmwareProvider({items,device,hardware,role,version,architecture}),standalone=isWadamesh(selectedProvider);
  const selections={provider:selectedProvider,hardware:canonicalHardware(text(hardware)),role:text(role)||(standalone?'gui':inferredRole(device)),version:text(version)};
  const result=(reason,candidates=[],artifactIndex=null)=>{
    const warning=standalone||migrating||artifactIndex===null?'':firmwareVersionWarning(device?.version,items[artifactIndex]?.version);
    return {selections,artifactIndex,candidates,reason,warning,downgrade:!!warning};
  };
  if(!['update','install'].includes(installMode))return result('Choose Update or Erase / new install explicitly. An unsupported install mode cannot select firmware.');
  if(!selections.hardware)return result(installMode==='install'?'Detect or choose exact hardware before selecting an erase/new install.':'Detect or choose exact hardware before selecting an application update.');
  // Keep catalog indices stable while excluding other connected-device
  // architectures from both the preferred provider and stock fallback.
  const available=items.map((item,index)=>({item,index})).filter(({item})=>(architecture===''||item.architecture===architecture)&&matchesInstallMode(item,installMode)&&canonicalHardware(item.hardware)===selections.hardware&&(!isPreviewVersion(item.version)||item.version===selections.version));
  let candidates=available.filter(({item})=>catalogProvider(item.provider)===selections.provider);
  if(migrating&&!standalone&&!text(provider)&&!candidates.length){
    const stock=available.filter(({item})=>catalogProvider(item.provider)==='MeshCore');
    if(stock.length){selections.provider='MeshCore';candidates=stock;}
  }
  if(!candidates.length)return result(installMode==='install'?'No erase/new install matches this exact hardware/provider. Choose a matching merged ESP32 install or nRF52 application ZIP; no update, component or other board was substituted.':'No write-only application update matches this exact hardware/provider. Choose another provider or an explicit firmware file; no wipe or bootloader was substituted.');
  if(standalone){
    const compatible=candidates.filter(({item})=>wadameshDisplayAssessment({item,device}).status!=='mismatch');
    if(!compatible.length)return result('Wadamesh TAK supports the Heltec V4 TFT display, not the reported OLED configuration. No TFT image was selected automatically. Choose compatible firmware, or review a manual selection with its display-mismatch warning.');
    candidates=compatible;
  }
  // The reviewed T096 Full Companion supports the same BLE and USB interfaces
  // as the two stock Companion variants. It is an application-only update.
  let t096FullCompanion=false;
  const sourceTarget=text(device?.firmwareTarget||device?.exactTarget);
  if(installMode==='update'&&!text(role)&&selections.provider==='Keymind Cascade'
    &&selections.hardware==='Heltec Mesh Node T096'&&/^Heltec (?:Mesh Node )?T096$/i.test(text(device?.model))
    &&(device?.firmwareFamily==='meshcore'||device?.role==='companion')
    &&(!selections.role&&device?.role==='companion'||['companionBle','companionUsb'].includes(selections.role))
    &&(!sourceTarget||/^Heltec_t096_companion_radio_(?:ble|usb)$/.test(sourceTarget))){
    const full=candidates.filter(({item})=>item.architecture==='nrf52'&&item.role==='companionFull'
      &&/^Heltec_t096_companion_radio_full_femon-v[\w.+-]+\.zip$/.test(item.name)
      &&(!selections.version||item.version===selections.version));
    if(full.length){
      t096FullCompanion=true;
      selections.role='companionFull';
      candidates=full;
    }
  }
  if(!selections.role){
    if(migrating)selections.role=['companionFull','companionBle','companionUsb'].find(role=>candidates.some(({item})=>item.role===role))||'';
  }
  if(!selections.role){
    if(migrating)return result(`${meshtastic?'Meshtastic hardware':'Bootloader identity'} detected, but no compatible Companion build is available from this provider. Choose a MeshCore role explicitly; no previous application role was assumed.`,candidates.map(({index})=>index));
    const allowed=device?.role==='companion'?companionRoles:device?.role==='common-cli'?commonRoles:null;
    const roles=distinct(candidates.filter(({item})=>!allowed||allowed.has(item.role)).map(({item})=>item.role));
    if(roles.length===1)selections.role=roles[0];
    else return result('The running role/companion transport is not uniquely known. Choose the role to preserve; no role or BLE/USB transport was guessed.',candidates.map(({index})=>index));
  }
  candidates=candidates.filter(({item})=>item.role===selections.role);
  if(!candidates.length){
    if(meshtastic&&!text(role))return result(`No ${installMode==='install'?'erase/new install':'write-only application update'} matches the Meshtastic-based ${selections.role==='repeater'?'Repeater':'Full Companion'} default for this exact hardware/provider. Choose another role or provider explicitly; no alternative role was substituted.`);
    return result(installMode==='install'?'No erase/new install matches the selected role. An unsupported explicit role is never replaced automatically.':'No write-only application update matches the selected role. An unsupported explicit role is never replaced automatically.');
  }
  // Selecting the standalone provider chooses a different UI
  // target. Keep its exact board/display/radio variants, not the old role's
  // Keymind build environment. Physical chip checks still run before writes.
  const exactTarget=standalone||t096FullCompanion?'':sourceTarget,hardwareId=standalone?'':text(device?.hardwareId)||(!exactTarget?reviewedModelHardware(device,selections):'');
  if(exactTarget||hardwareId){
    candidates=candidates.filter(({item})=>{
      const setup=setupHardware(item),declared=item.bootloaderInfo?.hardwareId;
      const hardwareMatches=!hardwareId||((!setup.size||setup.has(hardwareId))&&(!declared||declared===hardwareId)&&(setup.has(hardwareId)||declared===hardwareId));
      return (!exactTarget||exactTargets(item).has(exactTarget))&&hardwareMatches;
    });
    if(!candidates.length)return result(installMode==='install'?'No erase/new install matches the reported exact build target/hardware ID. Similar screen, storage or radio variants were not substituted.':'No write-only application matches the reported exact build target/hardware ID. Similar screen, storage or radio variants were not substituted.');
  }
  if(selections.version)candidates=candidates.filter(({item})=>item.version===selections.version);
  else{
    if(candidates.length)selections.version=distinct(candidates.map(({item})=>item.version)).sort(compareVersions)[0];
    candidates=candidates.filter(({item})=>item.version===selections.version);
  }
  if(!candidates.length)return result('No matching version is available for this exact selection. Choose another version or an explicit firmware file.');
  const equivalents=new Map();
  for(const candidate of candidates){const key=catalogItemKey(candidate.item);if(!equivalents.has(key))equivalents.set(key,candidate);}
  candidates=[...equivalents.values()];
  const universalDefault=candidates.length>1?universalRakDefault(candidates,selections,exactTarget):null;
  if(universalDefault)candidates=universalDefault;
  const fullDefault=candidates.length>1?migrationFullProfileDefault(candidates,selections,exactTarget,migrating):null;
  if(fullDefault)candidates=fullDefault;
  const preferred=candidates.length>1?recommendedBuild(candidates.map(({item})=>item)):null;
  if(preferred)candidates=candidates.filter(({item})=>item===preferred);
  if(candidates.length!==1)return result('Multiple exact-board builds remain (for example a different display, storage or Full profile). Choose the exact artifact or supply its exact running build target; no first-match guess was made.',candidates.map(({index})=>index));
  const migrationNote=meshtastic?'Meshtastic detected. The selected MeshCore role is a new installation choice, not a conversion of Meshtastic settings or identity. ':bootloader?'Bootloader-file identity matched. The selected Companion is a new application choice; the file does not prove physical hardware, the previous role or a configuration backup. ':t096FullCompanion?'Keymind Full Companion is the T096 update for both Bluetooth and USB Companion. ':'';
  return result(migrationNote+(universalDefault?`Universal ${selections.hardware.includes('3401')?'RAK3401':'RAK4631'} Full OTA profile selected. `:fullDefault?'Standard Full OTA profile selected for this exact hardware. ':'')+(installMode==='install'?'Newest matching erase/new install selected. Erasing removes application settings and identity; nRF52 requires a separately validated erase ZIP. Firmware bytes, chip identity and partition compatibility still require inspection; nothing has been loaded or written.':'Newest matching write-only application selected. Firmware bytes, chip identity and partition compatibility still require inspection; nothing has been loaded or written.'),[candidates[0].index],candidates[0].index);
}
