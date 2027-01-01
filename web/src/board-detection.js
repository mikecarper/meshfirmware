// Selection convenience only, never proof for a write/board-safety override.
// Compare complete model strings. Do not strip vendors, suffixes, or revisions:
// V4 and V4 R8 (or an internal/SD bootloader) are not interchangeable.
import {canonicalHardware} from './hardware-aliases.js';
import {rakUsbProduct,rakUsbTargets} from './nrf-usb-ids.js';
const normalize=value=>typeof value==='string'&&value.length<=256?value.trim().toLowerCase().replace(/[\s_-]+/g,' '):'';
const unique=values=>[...new Set(values)].sort();
const pagerModel='LilyGo T-LoRa Pager';
const pagerTargets=new Map([
  ['SX1262','LilyGo T-Lora Pager (SX1262)'],
  ['LR1121','LilyGo T-Lora Pager (LR1121)'],
]);
export function isSharedPagerModel(model){return normalize(model)===normalize(pagerModel);}
export function pagerHardwareForChip(model,chip){return isSharedPagerModel(model)?pagerTargets.get(chip)||null:null;}

// Exact getManufacturerName() strings reviewed in MeshCore variants. Values
// are catalog hardware display names, NOT a fuzzy name-search vocabulary.
const modelAliases=[
  ['Heltec T096',['Heltec Mesh Node T096']],
  ['Heltec V4 OLED',['Heltec v4']],
  ['Heltec V4.2 OLED',['Heltec v4']],
  ['Heltec V4.3 OLED',['Heltec v4']],
  ['Heltec V4 R8 TFT',['Heltec v4 R8']],
  ['Heltec V4.2 R8 TFT',['Heltec v4 R8']],
  ['Heltec V4.3 R8 TFT',['Heltec v4 R8']],
  ['Heltec V4 R8 OLED',['Heltec v4 R8']],
  ['Heltec V4.2 R8 OLED',['Heltec v4 R8']],
  ['Heltec V4.3 R8 OLED',['Heltec v4 R8']],
  // Exact unified-display status from HeltecV4Board::getManufacturerName().
  // No attached display is still the base V4, not an unknown board or R8.
  ['Heltec V4.2 none detected',['Heltec v4']],
  ['Heltec V4.3 none detected',['Heltec v4']],
  ['Station G3 ESP32',['UnitEng/BQ Voyage Station G3']],
  ['Station G2',['UnitEng Station G2']],
  ['Seeed Tracker T1000-E',['Seeed Studio SenseCAP T1000-E']],
  ['Heltec Wireless Paper',['Heltec Wireless Paper']],
  ['Nano G2 Ultra',['UnitEng Nano G2 Ultra']],
  ['Muzi Base Uno',['Muzi Works Base Uno']],
  ['Muzi Base Duo',['Muzi Works Base Duo']],
  ['Muzi Base',['Muzi Works Base Uno','Muzi Works Base Duo']],
  ['Muzi Base (radio not detected)',['Muzi Works Base Uno','Muzi Works Base Duo']],
  ...rakUsbTargets.map(([model,,hardware])=>[model,[hardware]]),
  [rakUsbProduct,rakUsbTargets.map(([,,hardware])=>hardware)],
  ['RAK 3401',['RAK WisMesh 1W Booster (3401 + 13302)']],
  ['RAK 3112',['RAK WisBlock 3112']],
  ['Seeed Xiao-nrf52',['Seeed Studio Xiao nRF52 WIO']],
  ['Xiao S3',['Seeed Studio Xiao S3']],
  ['Xiao S3 WIO',['Seeed Studio Xiao S3 WIO']],
  ['Xiao C3',['Seeed Studio Xiao C3']],
  ['Xiao C6',['Seeed Studio Xiao C6']],
  ['Xiao RP2040',['Seeed Studio Xiao RP2040']],
  ['Seeed Wio WM1110',['Seeed Studio Wio WM1110']],
  ['Seeed Wio Tracker L2 Pro',['Seeed Wio Tracker L2']],
  // Older L1/1W/E-Ink firmware shared one manufacturer string.
  ['Seeed Wio Tracker L1',['Seeed Studio Wio Tracker L1 Pro','Seeed WioTracker L1 1W','Seeed Studio Wio Tracker L1 E-Ink']],
  ['Seeed Wio Tracker L1 Pro',['Seeed Studio Wio Tracker L1 Pro']],
  ['Seeed Wio Tracker L1 E-Ink',['Seeed Studio Wio Tracker L1 E-Ink']],
  ['Seeed Wio Tracker L1 1W',['Seeed WioTracker L1 1W']],
  ['Seeed SenseCap Solar',['Seeed Studio SenseCAP Solar']],
  ['Seeed SenseCAP Indicator',['Seeed Studio SenseCAP Indicator LoRa','Seeed Studio SenseCAP Indicator ESP-NOW']],
  ['Seeed SenseCAP Indicator LoRa',['Seeed Studio SenseCAP Indicator LoRa']],
  ['Seeed SenseCAP Indicator ESP-NOW',['Seeed Studio SenseCAP Indicator ESP-NOW']],
  ['ProMicro DIY',['ProMicro nrf52 (faketec)']],
  ['Minewsemi',['Minewsemi ME25LS01']],
  ['Heltec Mesh Solar',['Heltec MeshSolar / MeshTower']],
  ['LILYGO T-LoRa V2.1-1.6',['LilyGo LoRa32 V2.1_1.6']],
  ['LilyGo T-Impulse-Plus',['LilyGo T-Impulse Plus nRF52840']],
  ['LilyGO T-ETH Elite',['LilyGo T-ETH Elite (SX1262)']],
  [pagerModel,[...pagerTargets.values()]],
  ['Unit C6L',['M5Stack Unit C6L']],
  ['Ikoka Handheld E22 30dBm (Xiao_nrf52)',['Ikoka Handheld nRF E22 30 dBm']],
  ['Waveshare RP2040-LoRa',['Waveshare RP2040-LoRa-HF/LF']],
];
const aliases=new Map(modelAliases.map(([model,hardware])=>[normalize(model),hardware.map(name=>normalize(canonicalHardware(name)))]));
// Older firmware used these same names for genuinely different targets.
// A provider/catalog filter cannot turn missing runtime evidence into proof.
const sharedModels=new Set(['Seeed Wio Tracker L1','Seeed SenseCAP Indicator',pagerModel].map(normalize));

// These exact PIDs are useful hints only. Firmware/bootloaders can have been
// installed on the wrong board and several boards deliberately share IDs.
const usbHints=new Map([
  ['2886:8044',['Seeed Studio Xiao nRF52 WIO','Ikoka Handheld nRF E22 30 dBm','Ikoka Nano','Ikoka Stick','SolarXiao']],
  ['2886:0059',['Seeed Studio Xiao S3','Seeed Studio Xiao S3 WIO']],
]);
function usbIdentity(info){
  return [info?.usbVendorId,info?.usbProductId].every(n=>Number.isInteger(n)&&n>=0&&n<=65535)?[info.usbVendorId,info.usbProductId].map(n=>n.toString(16).padStart(4,'0')).join(':'):'';
}

export function detectBoard({items=[],deviceModel='',radioChip='',usbInfo={}}={}) {
  const available=items.filter(item=>item?.project==='MeshCore'&&typeof item.hardware==='string'),model=normalize(canonicalHardware(deviceModel));
  const pagerHardware=pagerHardwareForChip(deviceModel,radioChip);
  if(pagerHardware){
    const listed=available.some(item=>canonicalHardware(item.hardware)===pagerHardware);
    return {hardware:listed?pagerHardware:null,candidates:[pagerHardware],source:'application-radio',reason:listed?`The running firmware reports ${radioChip}.`:`The running firmware reports ${radioChip}. Its variant has no catalog build.`};
  }
  if(model){
    const names=new Set([model,...(aliases.get(model)||[])]);
    // An exact running model/explicit manufacturer alias outranks a catalog
    // bootloader utility hint. A copied utility hardwareId is not a second
    // physical-board identity (notably GAT562 Tracker versus 30S).
    const exact=available.filter(item=>names.has(normalize(canonicalHardware(item.hardware))));
    const matches=exact.length||aliases.has(model)?exact:available.filter(item=>item.bootloaderInfo?.hardwareId&&model===normalize(item.bootloaderInfo.hardwareId));
    const candidates=unique(matches.map(item=>canonicalHardware(item.hardware)));
    if(model===normalize(rakUsbProduct))return {hardware:null,candidates,architecture:'nrf52',source:'shared-usb-product',reason:'Several nRF52 boards use the WisCore USB name. Select the physical board. Its DFU port can have a different name and product ID.'};
    if(sharedModels.has(model))return {hardware:null,candidates,source:'application-model',reason:'The older running model is shared by different hardware or firmware targets. Choose the exact target manually; filtering the catalog does not establish it.'};
    if(candidates.length===1)return {hardware:candidates[0],candidates,source:'application-model',reason:'Exact running-firmware model matched the catalog. This selects hardware only; it is not independent physical-board proof.'};
    return {hardware:null,candidates,source:'application-model',reason:candidates.length?'The reported model matches multiple catalog boards; choose the exact hardware manually.':'No complete exact catalog match for the reported model; choose hardware manually. Truncated or similar names are not guessed.'};
  }
  const id=usbIdentity(usbInfo),hints=new Set((usbHints.get(id)||[]).map(normalize)),candidates=unique(available.filter(item=>{
    const bootloader=item.bootloaderInfo;
    return hints.has(normalize(canonicalHardware(item.hardware)))||recoveryUsb.get(bootloader?.tag)?.get(id)?.includes(bootloader.profile);
  }).map(item=>canonicalHardware(item.hardware)));
  return {hardware:null,candidates,source:candidates.length?'usb-hint':'unknown',reason:candidates.length?`USB ${id} provides candidate hints only, not physical-board proof. Read the running node or choose hardware manually.`:'USB IDs do not identify this physical board. Read the running node or choose hardware manually.'};
}

// Reviewed against the exact release's src/boards/**/board.h, including inherited
// headers. Scope to that release and its FULL recovery inventory: filtering the
// catalog must never make a shared PID appear unique. UF2 and CDC-only PIDs are
// included; this reads USB metadata only and never opens a mounted drive.
const rakRecovery=['wiscore_rak3401','wiscore_rak3401_auto','wiscore_rak3401_rak13302_w25q16','wiscore_rak4631_auto','wiscore_rak4631_board','wiscore_rak4631_board_rak15001_slot_c','wiscore_rak4631_w25q16','wismesh_tag'];
const recoveryUsb2412=new Map([
  ['2886:0044',['sensecap_solar_p1','xiao_nrf52840_ble']],
  ['2886:0045',['xiao_nrf52840_ble_sense']],
  ['2886:0057',['t1000_e']],
  ['2886:1667',['wio_tracker_l1']],
  ['239a:0029',['gat562','minewsemi_mx25le01','lilygo_techo',...rakRecovery]],
  ['239a:002a',['gat562','minewsemi_mx25le01',...rakRecovery]],
  ['239a:0071',['heltec_mesh_pocket','heltec_mesh_tower_v2_sdcard','heltec_t096','heltec_t1','heltec_t114']],
  ['239a:00b3',['keepteen_lt1','promicro_nrf52840']],
  ['239a:00da',['lilygo_techo_lite','pca10056','thinknode_m1','thinknode_m3','thinknode_m6']],
]);
const recoveryUsbWithX1=new Map([...recoveryUsb2412,['2886:0057',['t1000_e','meshtracker_x1']]]);
// The 2.4.20 through 2.4.26 archives have one shared XIAO profile and no separate Sense bridge.
const recoveryUsb2420=new Map(recoveryUsbWithX1);
recoveryUsb2420.delete('2886:0045');
// The OTAFIX manifest stores the board's UF2 VID/PID as one word.
// This is an additional check, since several boards share a USB ID.
export function matchesOtafixBoardId(profile,boardId){
  const hex=boardId.toString(16).padStart(8,'0');
  return recoveryUsbWithX1.get(hex.slice(0,4)+':'+hex.slice(4))?.includes(profile)===true;
}
const recoveryUsb=new Map([
  ['v0.11.0-OTAFIX2.4.12',recoveryUsb2412],
  ['v0.11.0-OTAFIX2.4.13',recoveryUsbWithX1],
  ['v0.11.0-OTAFIX2.4.14',recoveryUsbWithX1],
  ['v0.11.0-OTAFIX2.4.20',recoveryUsb2420],
  ['v0.11.0-OTAFIX2.4.21',recoveryUsb2420],
  ['v0.11.0-OTAFIX2.4.22',recoveryUsb2420],
  ['v0.11.0-OTAFIX2.4.23',recoveryUsb2420],
  ['v0.11.0-OTAFIX2.4.24',recoveryUsb2420],
  ['v0.11.0-OTAFIX2.4.25',recoveryUsb2420],
  ['v0.11.0-OTAFIX2.4.26',recoveryUsb2420],
]);
const recoveryVolumes=new Map([
  ['GAT562BOOT',['gat562']],['MESHPOCKET',['heltec_mesh_pocket']],['HT-n5262G',['heltec_t096']],
  ['HELTEC-T1',['heltec_t1']],['HT-n5262',['heltec_mesh_tower_v2_sdcard','heltec_t114']],['KEEPTEENLT1',['keepteen_lt1']],
  ['TECHOBOOT',['lilygo_techo']],['TECHOLITE',['lilygo_techo_lite']],['MX25LE01',['minewsemi_mx25le01']],['X1',['meshtracker_x1']],
  ['PCA10056',['pca10056']],['PROMICRO',['promicro_nrf52840']],['SENSECAP',['sensecap_solar_p1']],
  ['T1000-E',['t1000_e']],['ThinkNodeM1',['thinknode_m1']],['ThinkNodeM3',['thinknode_m3']],['ThinkNodeM6',['thinknode_m6']],
  ['TRACKER L1',['wio_tracker_l1']],['RAK3401',['wiscore_rak3401']],['3401A',['wiscore_rak3401_auto']],
  ['3401W25Q16',['wiscore_rak3401_rak13302_w25q16']],['4631A',['wiscore_rak4631_auto']],
  ['RAK4631',['wiscore_rak4631_board','wismesh_tag']],['RAK15001C',['wiscore_rak4631_board_rak15001_slot_c']],
  ['4631W25Q16',['wiscore_rak4631_w25q16']],['XIAO-BOOT',['xiao_nrf52840_ble']],['XIAO-SENSE',['xiao_nrf52840_ble_sense']],
].map(([label,ids])=>[normalize(label),ids]));
const knownSharedIdentity=new Map([
  [normalize('XIAO_DFU'),['xiao_nrf52840_ble','xiao_nrf52840_ble_sense']],
  ...[...recoveryVolumes].filter(([,ids])=>ids.length>1),
]);

export function detectRecoveryProfile({profiles=[],installedIdentity='',usbInfo={},tag=''}={}) {
  const profileUsb=recoveryUsb.get(tag),inventory=new Set(profileUsb?[...profileUsb.values()].flat():[]);
  const valid=profiles.filter(p=>typeof p?.id==='string'),identity=normalize(installedIdentity),ids=valid.map(p=>p.id),reviewed=profileUsb&&ids.length===inventory.size&&new Set(ids).size===ids.length&&ids.every(id=>inventory.has(id));
  // An explicit ID remains usable in new releases; version-specific labels/PIDs
  // require a complete reviewed inventory. New release profiles are not guessed.
  const aliases=reviewed?recoveryVolumes.get(identity)||[]:[];
  const textCandidates=identity?unique(valid.filter(p=>identity===normalize(p.id)||identity===normalize(`R_${p.id}`)||identity===normalize(p.installedIdentity)||aliases.includes(p.id)).map(p=>p.id)):[];
  const usbCandidates=reviewed?profileUsb.get(usbIdentity(usbInfo))||[]:[];
  if(!reviewed&&knownSharedIdentity.has(identity))return {profile:null,candidates:knownSharedIdentity.get(identity).filter(id=>ids.includes(id)),source:'identity',reason:'This known installed identity is shared. An incomplete or unreviewed inventory cannot make it unique; enter the full exact installed profile ID or select it manually.'};
  if(identity&&!textCandidates.length)return {profile:null,candidates:[],source:'identity',reason:'No exact installed-bootloader identity/profile matched. The USB hint cannot override an unknown or truncated supplied identity.'};
  let candidates=textCandidates.length?textCandidates:usbCandidates,source=textCandidates.length?'identity':usbCandidates.length?'usb':'unknown';
  if(textCandidates.length&&usbCandidates.length){candidates=textCandidates.filter(id=>usbCandidates.includes(id));if(!candidates.length)return {profile:null,candidates:[],source,reason:'Installed-identity text conflicts with the selected USB bootloader ID. Choose the correct installed profile manually; no automatic selection was made.'};}
  candidates=unique(candidates);
  return {profile:candidates.length===1?candidates[0]:null,candidates,source,reason:candidates.length===1?'Exact installed-bootloader evidence matched a single recovery profile. Confirm it is the currently installed bootloader, not the intended physical target.':candidates.length?'This USB/installed identity is shared by multiple recovery profiles; choose the exact installed profile manually.':!reviewed?'USB recovery matching is unavailable for this release or incomplete profile inventory. Enter the exact installed identity/profile or select it manually.':'No unique exact installed-bootloader evidence was available. Recovery is never inferred from the physical board.'};
}
