import test from 'node:test';
import assert from 'node:assert/strict';
import {dfuProfile} from '../src/dfu-recovery.js';
import {resolveDfuProfile} from '../src/secure-ble-package.js';

// OTAFIX 2.4.16 build definitions, independent of the browser's ID calculation.
// The last field is catalog eligibility, not evidence of physical qualification.
const builds = [
  ['gat562', 0x875710f9, 0xb6, 0x1, 'normal'],
  ['gat562_mesh_watch13', 0xf493bbcb, 0xb6, 0x2, 'unavailable'],
  ['heltec_mesh_pocket', 0x76a11347, 0xb6, 0x1, 'normal'],
  ['heltec_mesh_solar', 0x47f8f7b2, 0xb6, 0x1, 'unavailable'],
  ['heltec_mesh_tower_v2', 0x91064583, 0xb6, 0x1, 'unavailable'],
  ['heltec_mesh_tower_v2_sdcard', 0xf272b7dc, 0xb6, 0x5, 'normal'],
  ['heltec_rc52', 0x28ff2c8b, 0xb6, 0x1, 'unavailable'],
  ['heltec_t096', 0xc8b668ab, 0xb6, 0x1, 'normal'],
  ['heltec_t1', 0x4030851e, 0xb6, 0x1, 'normal'],
  ['heltec_t114', 0xefa3e9b8, 0xb6, 0x1, 'normal'],
  ['keepteen_lt1', 0x837a0267, 0xb6, 0x1, 'normal'],
  ['lilygo_t_impulse_plus', 0xf08a8bcd, 0xb6, 0x2, 'unavailable'],
  ['lilygo_techo', 0x8ad55886, 0xb6, 0x2, 'normal'],
  ['lilygo_techo_card', 0x31000dad, 0xb6, 0x2, 'unavailable'],
  ['lilygo_techo_lite', 0x462ddb53, 0xb6, 0x2, 'normal'],
  ['meshtiny', 0xa24a0277, 0xb6, 0x2, 'unavailable'],
  ['meshtracker_x1', 0xe4640697, 0x123, 0x1, 'normal'],
  ['minewsemi_mx25le01', 0x2f083e5b, 0x123, 0x1, 'normal'],
  ['muzi_base', 0x93c54539, 0xb6, 0x2, 'unavailable'],
  ['nano_g2_ultra', 0xebbfd6a6, 0xb6, 0x2, 'unavailable'],
  ['pca10056', 0x950e1f56, 0xb6, 0x2, 'normal'],
  ['promicro_nrf52840', 0xc1bc6bfd, 0xb6, 0x1, 'normal'],
  ['sensecap_solar_p1', 0x5e002954, 0x123, 0x2, 'normal'],
  ['t1000_e', 0x3ff78eb5, 0x123, 0x1, 'normal'],
  ['thinknode_m1', 0x2650e22e, 0xb6, 0x2, 'normal'],
  ['thinknode_m3', 0xc85e8302, 0xb6, 0x1, 'normal'],
  ['thinknode_m4', 0x563a16a1, 0xb6, 0x1, 'unavailable'],
  ['thinknode_m6', 0xb834778d, 0xb6, 0x2, 'normal'],
  ['thinknode_m8', 0x5f8c5a8a, 0xb6, 0x2, 'unavailable'],
  ['wio_tracker_l1', 0xecb6702c, 0x123, 0x2, 'normal'],
  ['wiscore_rak3401', 0x00003401, 0xb6, 0x1, 'recovery'],
  ['wiscore_rak3401_auto', 0x54177dc5, 0xb6, 0xb, 'normal'],
  ['wiscore_rak3401_rak13302_w25q16', 0x95d00624, 0xb6, 0x2, 'recovery'],
  ['wiscore_rak4631_auto', 0x43bb0dec, 0xb6, 0xf, 'normal'],
  ['wiscore_rak4631_board', 0xaca79f3e, 0xb6, 0x1, 'recovery'],
  ['wiscore_rak4631_board_rak15001_slot_c', 0xd561d7b7, 0xb6, 0x2, 'recovery'],
  ['wiscore_rak4631_w25q16', 0xce08d7cf, 0xb6, 0x2, 'recovery'],
  ['wismesh_tag', 0x8170c298, 0xb6, 0x1, 'normal'],
  ['xiao_nrf52840_ble', 0x3176e2d9, 0x123, 0x2, 'normal'],
  ['xiao_nrf52840_ble_sense', 0x89cb76d8, 0x123, 0x2, 'normal'],
];

test('USB and BLE distinguish every built DFU profile and match only compatible recovery images', () => {
  const manifest = {profiles:[], unavailableProfiles:[]}, catalog = {profiles:[]};
  for (const [id,,fwid,flags,kind] of builds) {
    const name = id + '_bootloader-test_s140_' + (fwid === 0xb6 ? '6.1.1' : '7.3.0') + '.zip';
    if (kind === 'unavailable') manifest.unavailableProfiles.push({id});
    else catalog.profiles.push({id, name:'R_' + name});
    if (kind === 'normal') {
      const storage = {1:'internal', 2:'qspi', 5:'sd', 11:'adaptive', 15:'adaptive'}[flags];
      manifest.profiles.push({id,storage,files:{zip:{name}}});
    }
  }
  assert.equal(new Set(builds.map(row => row[1])).size, builds.length);
  for (const [id,hw,fwid,flags,kind] of builds) {
    for (const bluetooth of [true,false]) {
      const offset = bluetooth ? 3 : 4;
      const view = new DataView(new ArrayBuffer(offset + 12));
      view.setUint8(offset,1);
      view.setUint8(offset+1,flags | 0xf0);
      view.setUint16(offset+2,fwid,true);
      view.setUint32(offset+4,hw,true);
      const report = dfuProfile(view,offset,{bluetooth});
      const result = resolveDfuProfile(report,manifest,catalog);
      assert.equal(result?.id,id);
      assert.equal(result?.recovery,kind === 'unavailable' ? undefined : id,id);
      assert.equal(result?.compatible,kind !== 'unavailable',id);
      for (const mismatch of [{fwid:0xffff},{flags:0}]) {
        assert.equal(resolveDfuProfile({...report,...mismatch},manifest,catalog)?.compatible,false,id);
      }
    }
  }
});

test('a shared bootloader selects its recovery profile without guessing the application hardware', () => {
  const id = 'wiscore_rak4631_auto', name = id + '_bootloader-test_s140_6.1.1.zip';
  const manifest = {profiles:[{id,storage:'adaptive',files:{zip:{name}}}]};
  const report = {hardwareVersion:0x43bb0dec,fwid:0xb6,flags:15};
  const resolve = (...boards) => resolveDfuProfile(report, manifest, {profiles:[{id,name:'R_' + name}]},
    boards.map(hardware => ({hardware,project:'MeshCore',architecture:'nrf52',action:'flash',
      bootloaderInfo:{profile:id,url:name}})));
  assert.equal(resolve('RAK','RAK').hardware,null);
  const shared = resolve('RAK','R1 Neo');
  assert.equal(shared.recovery,id);
  assert.equal(shared.hardware,null);
});
