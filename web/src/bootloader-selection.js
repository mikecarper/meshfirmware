import {profileDownload, validateBootloaderSnapshot} from './bootloader-catalog.js';
import {validateInfo} from './bootloader-info.js';
import {assessBootloaderVersion} from './bootloader-version.js';
import {profileId, resolveDfuProfile} from './secure-ble-package.js';
import {dfuProfileVersion} from './dfu-recovery.js';

// Reviewed normal-release INFO_UF2 identities (2.4.15 through 2.4.26) and the
// storage byte reported by 2.4.16 D4. An ID here identifies a loader only.
// Never promote it to an application board or use carrier count to break ties.
const identities = [
  ['gat562', '239a:0029', 'MTools Tec GAT562', 'GAT562-Family', 0x81],
  ['heltec_mesh_pocket', '239a:0071', 'Heltec Mesh Pocket', 'Heltec-Mesh-Pocket', 0x81],
  ['heltec_mesh_tower_v2_sdcard', '239a:0071', 'Heltec MeshTower V2', 'HT-n5262', 0xa5],
  ['heltec_t096', '239a:0071', 'HT-n5262G', 'HT-n5262G', 0x81],
  ['heltec_t1', '239a:0071', 'Heltec Mesh Node T1', 'Heltec-Mesh-Node-T1', 0x81],
  ['heltec_t114', '239a:0071', 'HT-n5262', 'HT-n5262', 0x81],
  ['keepteen_lt1', '239a:00b3', 'Keepteen LT1', 'Keepteen-LT1', 0x81],
  ['lilygo_techo', '239a:0029', 'LilyGo T-Echo', 'nRF52840-TEcho-v1', 0x22],
  ['lilygo_techo_lite', '239a:00da', 'LilyGo T-Echo Lite', 'T-Echo-Lite-nRF52840', 0x22],
  ['meshtracker_x1', '2886:0057', 'Seeed MeshTracker-X1', 'nRF52840-MeshTracker-X1-v1', 0xb1],
  ['minewsemi_mx25le01', '239a:0029', 'MinewSemi MX25LE01', 'MinewSemi-MX25LE01', 0x81],
  ['pca10056', '239a:00da', 'Nordic nRF52840 DK', 'nRF52840-pca10056-v1', 0x22],
  ['promicro_nrf52840', '239a:00b3', 'ProMicro NRF52840', 'nRF52840-promicro', 0x81],
  ['sensecap_solar_p1', '2886:0044', 'Seeed Solar Node P1', 'nRF52840-SeeedSenseCAPSolarP1-v1', 0x22],
  ['t1000_e', '2886:0057', 'Seeed T1000-E for Meshtastic', 'nRF52840-T1000-E-v1', 0xb1],
  ['thinknode_m1', '239a:00da', 'ELECROW ThinkNodeM1', 'nRF52840-ThinkNodeM1-v1', 0x22],
  ['thinknode_m3', '239a:00da', 'ELECROW ThinkNode-M3', 'nRF52840-ThinkNode-M3-v1', 0x81],
  ['thinknode_m6', '239a:00da', 'ELECROW ThinkNodeM6', 'nRF52840-ThinkNodeM6-v1', 0x22],
  ['wio_tracker_l1', '2886:1667', 'Seeed TRACKER L1', 'TRACKER L1', 0x22],
  ['wiscore_rak3401_auto', '239a:0029', 'RAK3401', '3401A', 0xab],
  ['wiscore_rak4631_auto', '239a:0029', 'RAK4631', '4631A', 0xaf],
  ['wismesh_tag', '239a:0029', 'WisMesh Tag', 'WisMesh-Tag', 0x81],
  ['xiao_nrf52840_ble', '2886:0044', 'Seeed XIAO nRF52840', 'nRF52840-SeeedXiao-v1', 0x22],
  ['xiao_nrf52840_ble_sense', '2886:0045', 'Seeed XIAO nRF52840', 'nRF52840-SeeedXiaoSense-v1', null],
].map(([id,usb,model,boardId,flags]) => ({id,usb,model,boardId,flags,hardware:profileId(id)}));

// USB serial-only DFU uses PID 002a on the 0029 RAK, WisMesh and GAT562
// profiles. It has no UF2 drive. Still require a unique live profile reply.
const profileUsb = usb => usb === '239a:002a' ? '239a:0029' : usb;
export const supportsProfileQuery = usb => identities.some(row => row.flags !== null && row.usb === profileUsb(usb));
const unique = rows => rows.length === 1 ? rows[0] : null;
const versionText = packed => [packed >>> 24, packed >>> 16 & 255, packed >>> 8 & 255].join('.');

export function reportedLoader(report, usb = null) {
  // D2/D4 (or their USB equivalents). Do not treat recovery, pending DFU,
  // low power, signed-only, unknown schemas or preview versions as normal.
  const info=report?.info,profile=info?.profile;
  if (!profile || !info.idle || info.signed || info.low || info.bootLoop || profile.recovery || profile.cancel ||
      !(usb===null ? info.secureBle : info.serial) || info.version < dfuProfileVersion || (info.version & 255) !== 255) return null;
  const row = unique(identities.filter(r => r.hardware === profile.hardwareVersion));
  if (!row || row.flags !== profile.flags || (usb !== null && profileUsb(usb) !== row.usb)) return null;
  return {id:row.id, version:versionText(info.version), fwid:profile.fwid};
}

// Both INFO_UF2 formats must refer to the same reviewed stable releases.
const fileVersions = new Map([15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26].flatMap(patch => {
  const version = '2.4.' + patch;
  const hex = patch.toString(16).toUpperCase().padStart(2, '0');
  return [['v0.11.0-OTAFIX' + version, version], ['BL_0x0204' + hex + 'FF', version]];
}));

export function fileLoader(info, usb) {
  try { validateInfo(info); } catch { return null; }
  const version = fileVersions.get(info.version);
  const stack = /^S140 0x([0-9a-fA-F]{4})$/.exec(info.softDevice);
  const row = unique(identities.filter(r => r.usb === usb && r.model === info.model && r.boardId === info.boardId));
  if (!version || !row || !stack || (!row.flags && version !== '2.4.15')) return null;
  return {id:row.id, version, fwid:parseInt(stack[1],16)};
}

export function selectLoader(snapshot, installed, recovery) {
  if (!installed) return null;
  let verified;
  try { verified = validateBootloaderSnapshot(snapshot); } catch { return null; }
  const {profiles,version} = verified.manifest;
  // Resolve against the complete verified release, including unavailable
  // profiles, before considering any user-selected application or filters.
  const sense = installed.id === 'xiao_nrf52840_ble_sense';
  const id = sense ? 'xiao_nrf52840_ble' : installed.id;
  const row = identities.find(row => row.id === id);
  if (!row?.flags) return null;
  const match = resolveDfuProfile({hardwareVersion:row.hardware,flags:row.flags,fwid:installed.fwid},verified.manifest,recovery);
  if (!match?.compatible || match.id !== id) return null;
  const profile = profiles.find(p => p.id === id);
  if (!profile) return null;
  if (sense && !['Xiao_nrf52','Xiao_nrf52_Sense'].every(alias => profile.meshcoreHardware.includes(alias))) return null;
  const item = {architecture:'nrf52',...profileDownload(verified,profile,null)};
  const assessment = assessBootloaderVersion('OTAFIX'+installed.version,version);
  if (!['older','current','newer'].includes(assessment.status)) return null;
  return {item, assessment};
}
