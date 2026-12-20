import { zipSync } from 'fflate';
import { checkedZip, crc16, fail, hash, nrfEraseIntent, nrfPackage } from './firmware.js';
import { assessFirmwareBoard } from './firmware-board.js';
import { canonicalHardware } from './hardware-aliases.js';
import { nordicReleaseZip, secureBleTarget } from './secure-ble-package.js';

export const maxZipBytes = 4 << 20;
const appOnly = 'Choose an unsigned nRF52 application ZIP. Signed, erase, bootloader and SoftDevice packages cannot be converted.';
const sameBytes = (a, b) => a.length === b.length && a.every((value, i) => value === b[i]);
const readZip = bytes => checkedZip(bytes, {maxEntries:4, maxExpanded:2 << 20});

function targets(catalog) {
  const result = [];
  for (const profile of catalog.bootloaderCatalog?.manifest?.profiles || []) {
    const info = {profile:profile.id, deviceName:profile.deviceName, url:profile.files.zip.url};
    const target = secureBleTarget(info);
    if (target) result.push({id:profile.id, label:profile.label, info, target});
  }
  return result;
}

// Read only the two leading unsigned fields as hints. Before allowing a
// download, regenerate the entire canonical OTAFIX command and compare it,
// including the hardware ID, stack, application size, type and SHA-256.
function secureHeader(dat) {
  const invalid = 'Expected an unsigned OTAFIX Secure DFU application command.';
  if (dat.length > 128 || dat[1] !== dat.length - 2 || dat[2] !== 8 || dat[3] !== 1 ||
      dat[4] !== 18 || dat[5] !== dat.length - 6) fail(invalid);
  let pos = 6;
  function uint32(tag) {
    if (dat[pos++] !== tag) fail(invalid);
    let result = 0;
    for (let shift = 0; shift <= 28 && pos < dat.length; shift += 7) {
      const byte = dat[pos++];
      if (shift === 28 && byte > 15) fail(invalid);
      result += (byte & 127) * 2 ** shift;
      if (byte < 128) return result;
    }
    fail(invalid);
  }
  return {version:uint32(8), hardware:uint32(16)};
}

function legacyZip(image, version, fwid, notice) {
  const init = new Uint8Array(14), view = new DataView(init.buffer);
  const crc = crc16(image);
  view.setUint16(0, 0x52, true);
  view.setUint16(2, 0xffff, true);
  view.setUint32(4, version, true);
  view.setUint16(8, 1, true);
  view.setUint16(10, fwid, true);
  view.setUint16(12, crc, true);
  const application = {bin_file:'firmware.bin', dat_file:'firmware.dat', init_packet_data:{
    application_version:version, device_revision:65535, device_type:82, firmware_crc16:crc, softdevice_req:[fwid],
  }};
  return zipSync({
    'manifest.json':new TextEncoder().encode(JSON.stringify({manifest:{dfu_version:0.5, application}})),
    'firmware.bin':image, 'firmware.dat':init, ...(notice ? {'FONT-LICENSE.txt':notice} : {}),
  }, {level:0, mtime:new Date(1980, 0, 1)});
}

function boardChoices(pkg, catalog, options, name) {
  const items = catalog.items.filter(i => i.project === 'MeshCore' && i.architecture === 'nrf52' && i.action === 'flash');
  const check = assessFirmwareBoard({pkg, items});
  if (check.status === 'mismatch') fail(check.reason);
  const embedded = check.payloadCandidates || [];
  const exact = items.filter(i => i.sha256 === pkg.sha256);
  const ids = rows => new Set(rows.map(i => i.bootloaderInfo?.profile).filter(Boolean));
  if (embedded.length) {
    const allowed = ids(items.filter(i => embedded.includes(canonicalHardware(i.hardware))));
    options = options.filter(p => allowed.has(p.id));
  }
  if (exact.length) {
    const allowed = ids(exact);
    options = options.filter(p => allowed.has(p.id));
  }
  const view = new DataView(pkg.init.buffer, pkg.init.byteOffset, pkg.init.length);
  const stacks = Array.from({length:view.getUint16(8,true)}, (_,i) => view.getUint16(10+i*2,true));
  options = options.filter(p => stacks.includes(p.target.fwid) || stacks.includes(0xfffe));
  if (!options.length) fail('The application board or SoftDevice conflicts with the supported OTAFIX profiles.');
  // A filename can suggest a choice for older builds without an EndF
  // identity, but renaming a file must never silently select its target.
  const hints = ids(items.filter(i => i.name === name.replace(/^legacy_/i,'')));
  const suggested = hints.size === 1 ? options.find(p => hints.has(p.id)) : null;
  return {options, suggested, hardware:embedded.length === 1 ? embedded[0] : null,
    detected:options.length === 1 && (embedded.length || exact.length) ? options[0] : null};
}

export function inspectDfuZip(name, bytes, catalog) {
  if (!/\.zip$/i.test(name) || !bytes.length || bytes.length > maxZipBytes) fail('Choose a DFU ZIP up to 4 MiB.');
  const files = readZip(bytes);
  if (!files['manifest.json'] || files['manifest.json'].length > 65536) fail('DFU manifest missing or too large.');
  const root = JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(files['manifest.json']));
  const manifest = root?.manifest, app = manifest?.application;
  if (!app || Object.keys(root).length !== 1 || Object.keys(manifest).some(k => !['application','dfu_version'].includes(k)) ||
      (Object.hasOwn(manifest,'dfu_version') && manifest.dfu_version !== 0.5) ||
      Object.keys(app).some(k => !['bin_file','dat_file','init_packet_data'].includes(k))) fail(appOnly);
  const entries = [app.bin_file, app.dat_file];
  if (!entries.every(k => typeof k === 'string' && Object.hasOwn(files,k)) ||
      new Set([...entries,'manifest.json','FONT-LICENSE.txt']).size !== 4 ||
      Object.keys(files).length !== (files['FONT-LICENSE.txt'] ? 4 : 3)) fail('Invalid DFU file inventory.');
  const dat = files[app.dat_file], image = files[app.bin_file];
  if (dat[0] === 0x12 || nrfEraseIntent(name, hash(image), entries) ||
      [name,...entries].some(n => /with[-_]bootloader/i.test(n))) fail(appOnly);
  const secure = dat[0] === 0x0a;
  const base = name.replace(/\.zip$/i,'').replace(/^legacy_/i,'').replace(/-secure-dfu$/i,'') || 'firmware';
  const outputName = secure ? 'legacy_' + base + '.zip' : base + '-secure-dfu.zip';
  let options = targets(catalog), legacy = bytes;
  if (secure) {
    if (Object.hasOwn(manifest,'dfu_version') || Object.hasOwn(app,'init_packet_data')) fail(appOnly);
    const {version,hardware} = secureHeader(dat);
    options = options.filter(p => p.target.hardwareVersion === hardware);
    if (options.length !== 1) fail('Unrecognized OTAFIX Secure DFU hardware ID.');
    legacy = legacyZip(image, version, options[0].target.fwid, files['FONT-LICENSE.txt']);
  }
  const pkg = nrfPackage(secure ? outputName : name, legacy);
  const choices = boardChoices(pkg, catalog, options, name);
  if (secure) choices.detected = options[0];
  const toSecure = profile => nordicReleaseZip(pkg, profile.info, {fullLayout:true});
  if (secure && !sameBytes(readZip(toSecure(choices.detected))['firmware.dat'], dat))
    fail('Secure DFU metadata or firmware checksum does not match this OTAFIX application.');
  return {
    ...choices, secure, outputName, size:image.length, version:pkg.firmwareIdentity?.versionText,
    convert(id) {
      const profile = choices.options.find(p => p.id === id);
      if (!profile) fail('Choose the exact OTAFIX profile for this application.');
      return secure ? legacy : toSecure(profile);
    },
  };
}
