import { zipSync } from 'fflate';
import { checkedZip, crc16, fail, hash, nrfEraseIntent, nrfPackage } from './firmware.js';
import { assessFirmwareBoard } from './firmware-board.js';
import { canonicalHardware } from './hardware-aliases.js';
import { matchesOtafixBoardId } from './board-detection.js';
import { checkS140, nordicPacketZip, nordicReleaseZip, secureBleTarget, standardBootloaderImage } from './secure-ble-package.js';
import { fetchFirmwareBytes } from './downloads.js';
import { bootloaderRegion } from './bootloader-uf2.js';
import { preservesS140 } from './bootloader-catalog.js';
import legacy from './legacy-bootloaders.json' with {type:'json'};

export const maxZipBytes = 4 << 20;
const unsupported = 'Choose an unsigned nRF52 application or supported bootloader. Signed, recovery, erase and standalone SoftDevice packages are unsupported.';
const sameBytes = (a, b) => a.length === b.length && a.every((value, i) => value === b[i]);
const readZip = bytes => checkedZip(bytes, {maxEntries:4, maxExpanded:2 << 20});

function targets(catalog) {
  const result = [];
  for (const profile of catalog.bootloaderCatalog?.manifest?.profiles || []) {
    const info = {profile:profile.id, deviceName:profile.deviceName, url:profile.files.zip.url};
    const target = secureBleTarget(info);
    if (target) result.push({id:profile.id, label:profile.label, info, target, zip:profile.files.zip, storage:profile.storage});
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

function legacyZip(image, version, fwid, {notice, stack, bootloaderOnly} = {}) {
  const kind = stack ? 'softdevice_bootloader' : bootloaderOnly ? 'bootloader' : 'application';
  const revision = stack || bootloaderOnly ? 52840 : 0xffff;
  const payload = stack ? new Uint8Array(stack.length + image.length) : image;
  if (stack) {
    payload.set(stack);
    payload.set(image, stack.length);
  }
  const init = new Uint8Array(14), view = new DataView(init.buffer);
  const crc = crc16(payload);
  view.setUint16(0, 0x52, true);
  view.setUint16(2, revision, true);
  view.setUint32(4, version, true);
  view.setUint16(8, 1, true);
  view.setUint16(10, fwid, true);
  view.setUint16(12, crc, true);
  const entry = {
    bin_file:stack ? 'sd_bl.bin' : 'firmware.bin',
    dat_file:stack ? 'sd_bl.dat' : 'firmware.dat',
    ...(stack ? {sd_size:stack.length, bl_size:image.length} : {}),
    init_packet_data:{
      application_version:version, device_revision:revision, device_type:82, firmware_crc16:crc, softdevice_req:[fwid],
    },
  };
  return zipSync({
    'manifest.json':new TextEncoder().encode(JSON.stringify({manifest:{dfu_version:0.5, [kind]:entry}})),
    [entry.bin_file]:payload, [entry.dat_file]:init, ...(notice ? {'FONT-LICENSE.txt':notice} : {}),
  }, {level:0, mtime:new Date(1980, 0, 1)});
}

function requiredStacks(pkg) {
  const view = new DataView(pkg.init.buffer, pkg.init.byteOffset, pkg.init.length);
  return Array.from({length:view.getUint16(8,true)}, (_,i) => view.getUint16(10+i*2,true));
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
  const stacks = requiredStacks(pkg);
  options = options.filter(p => stacks.includes(p.target.fwid) || stacks.includes(0xfffe));
  if (!options.length) fail('The application board or SoftDevice conflicts with the supported OTAFIX profiles.');
  // A filename can suggest a choice for older builds without an EndF
  // identity, but renaming a file must never silently select its target.
  const hints = ids(items.filter(i => i.name === name.replace(/^legacy_/i,'')));
  const suggested = hints.size === 1 ? options.find(p => hints.has(p.id)) : null;
  return {options, suggested, hardware:embedded.length === 1 ? embedded[0] : null,
    detected:options.length === 1 && (embedded.length || exact.length) ? options[0] : null};
}

// Only borrow the stock S140 prefix. The catalog may offer a newer
// bootloader than the one in the user's file.
export async function loadS140(profile, download = fetchFirmwareBytes) {
  const {zip, target} = profile;
  const bytes = await download(zip.url, {expectedSha256:zip.sha256, mirrorOnly:true});
  const pkg = nrfPackage(zip.name, bytes);
  if (pkg.sha256 !== zip.sha256 || bytes.length !== zip.size || pkg.kind !== 'softdevice_bootloader' ||
      pkg.dfuVersion !== 0.5 || pkg.erase || pkg.blSize !== 0xa000)
    fail('Could not verify the release ZIP for this board.');
  const stack = pkg.payload.slice(0, pkg.sdSize);
  checkS140(stack, target);
  return stack;
}

function uf2Image(bytes) {
  const image = bootloaderRegion(bytes);
  const padding = legacy.padding[hash(bytes)];
  if (padding) {
    const [start, end, size] = padding;
    image.fill(0xff, start, end);
    return image.subarray(0, size);
  }
  // Erased space beyond CF2 is omitted from the original Legacy ZIP.
  const legacySize = 0xfd800 - 0xf4000 + 88;
  return image.subarray(legacySize).every(v => v === 0xff) ? image.subarray(0, legacySize) : image;
}

function identifyBootloader(image, options) {
  // These releases predate the OTAFIX envelope. Identify the complete
  // image, even for renamed files. The donor supplies ONLY the stock stack.
  const release = legacy.images[hash(image)];
  if (release) {
    const [id, version, stackVersion] = release;
    const donor = options.find(p => p.target.stackVersion === stackVersion);
    if (!donor) fail('No verified S140 ' + stackVersion + ' source is available.');
    const detected = {id, label:id, zip:donor.zip, target:{stackVersion, fwid:donor.target.fwid}};
    return {detected, version};
  }
  if (image.length !== 0xa000) fail('Unrecognized Legacy bootloader. Choose an original supported nRF52840 release.');
  // BLMF name and USB identity together distinguish e.g. XIAO BLE/Sense.
  // The full envelope, including S140 and layout, is checked below.
  const view = new DataView(image.buffer, image.byteOffset, image.length);
  const boardId = view.getUint32(image.length - 56, true);
  const deviceName = new TextDecoder().decode(image.subarray(-52, -36)).replace(/\0+$/, '');
  const matches = options.filter(p => p.target.deviceName === deviceName && matchesOtafixBoardId(p.id, boardId));
  if (matches.length !== 1) fail('No unique standard OTAFIX board matches this bootloader.');
  const detected = matches[0];
  const {version, packet} = standardBootloaderImage(image, detected.info);
  // Retired internal RAK and Tower profiles share the current DFU name
  // and USB IDs. Never assign them an adaptive or SD hardware ID.
  const flags = new TextDecoder('latin1').decode(image);
  if ((detected.storage === 'adaptive' && !flags.includes('MOTASTOR\x01\x00\x10\x00\x14\x00\x00\x00')) ||
      (detected.storage === 'sd' && !flags.includes('MOTABLDR\x03\x00\x05\x00\x09\x00\x00\x00')))
    fail('This bootloader uses a different storage profile.');
  return {detected, version, packet};
}

function inspectBootloader(name, options, image, {pkg, dat, uf2 = false} = {}) {
  if (/^(?:legacy_)?[RS]_/i.test(name)) fail(unsupported);
  const {detected, version, packet} = identifyBootloader(image, options);
  const {target, id} = detected;
  const secure = !!dat, legacyOnly = !packet;
  if (secure && (!packet || !sameBytes(packet.command, dat)))
    fail('Secure DFU metadata or checksum does not match the bootloader.');
  if (pkg) {
    const init = new DataView(pkg.init.buffer, pkg.init.byteOffset, pkg.init.length);
    const stacks = requiredStacks(pkg);
    if (init.getUint16(0,true) !== 0x52 || init.getUint16(2,true) !== 52840 ||
        !(stacks.includes(target.fwid) || stacks.includes(0xfffe)))
      fail('Expected an unsigned nRF52840 bootloader ZIP for this SoftDevice.');
    if (pkg.sdSize) checkS140(pkg.payload.subarray(0, pkg.sdSize), target);
  }
  const base = id + '_bootloader-' + (legacyOnly ? '' : 'OTAFIX') + version;
  const bootloaderOnly = !legacyOnly && preservesS140(id, version);
  const combinedName = 'legacy_' + base + (bootloaderOnly ? '-bl.zip' : '_s140_' + target.stackVersion + '.zip');
  const includedStack = pkg?.sdSize ? pkg.payload.slice(0, pkg.sdSize) : null;
  function combinedZip(stack = includedStack) {
    if (bootloaderOnly) return legacyZip(image, 0xffffffff, 0xfffe, {bootloaderOnly});
    checkS140(stack, target);
    // Match the nRF52840 release init packet. The version is embedded in
    // the bootloader, and the package supplies its own SoftDevice.
    return legacyZip(image, 0xffffffff, 0xfffe, {stack});
  }
  return {
    bootloader:true, secure, legacyOnly, uf2, version, detected, options:[detected], size:image.length,
    stack:includedStack, bootloaderOnly,
    outputName:secure || legacyOnly ? combinedName : base + '-secure-dfu.zip', combinedName, combinedZip,
    convert(profile, stack) {
      if (profile !== id) fail('Use the exact board profile for this bootloader.');
      return secure || legacyOnly ? combinedZip(stack) : nordicPacketZip(packet);
    },
  };
}

export function inspectDfuZip(name, bytes, catalog) {
  if (!/\.(zip|uf2)$/i.test(name) || !bytes.length || bytes.length > maxZipBytes)
    fail('Choose a DFU ZIP or bootloader UF2 up to 4 MiB.');
  if (/\.uf2$/i.test(name)) return inspectBootloader(name, targets(catalog), uf2Image(bytes), {uf2:true});
  const files = readZip(bytes);
  if (!files['manifest.json'] || files['manifest.json'].length > 65536) fail('DFU manifest missing or too large.');
  const root = JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(files['manifest.json']));
  const manifest = root?.manifest;
  const kinds = Object.keys(manifest || {}).filter(k => k !== 'dfu_version');
  const kind = kinds[0], entry = manifest?.[kind];
  const fields = ['bin_file','dat_file','init_packet_data'];
  if (kind === 'softdevice_bootloader') fields.push('sd_size','bl_size');
  if (!entry || Object.keys(root).length !== 1 || kinds.length !== 1 ||
      !['application','bootloader','softdevice_bootloader'].includes(kind) ||
      (Object.hasOwn(manifest,'dfu_version') && manifest.dfu_version !== 0.5) ||
      Object.keys(entry).some(k => !fields.includes(k))) fail(unsupported);
  const entries = [entry.bin_file, entry.dat_file];
  if (!entries.every(k => typeof k === 'string' && Object.hasOwn(files,k)) ||
      new Set([...entries,'manifest.json','FONT-LICENSE.txt']).size !== 4 ||
      Object.keys(files).length !== (files['FONT-LICENSE.txt'] ? 4 : 3)) fail('Invalid DFU file inventory.');
  const dat = files[entry.dat_file], image = files[entry.bin_file];
  if (dat[0] === 0x12 || nrfEraseIntent(name, hash(image), entries) ||
      [name,...entries].some(n => /with[-_]bootloader/i.test(n))) fail(unsupported);
  const secure = dat[0] === 0x0a;
  if (secure && (Object.hasOwn(manifest,'dfu_version') || Object.hasOwn(entry,'init_packet_data') ||
      kind === 'softdevice_bootloader')) fail(unsupported);
  let options = targets(catalog);
  if (kind !== 'application') {
    if (files['FONT-LICENSE.txt']) fail('Invalid DFU file inventory.');
    const pkg = secure ? null : nrfPackage(name, bytes);
    return inspectBootloader(name, options, image.subarray(pkg?.sdSize || 0), {pkg, dat:secure ? dat : null});
  }
  const base = name.replace(/\.zip$/i,'').replace(/^legacy_/i,'').replace(/-secure-dfu$/i,'') || 'firmware';
  const outputName = secure ? 'legacy_' + base + '.zip' : base + '-secure-dfu.zip';
  let legacy = bytes;
  if (secure) {
    const {version,hardware} = secureHeader(dat);
    options = options.filter(p => p.target.hardwareVersion === hardware);
    if (options.length !== 1) fail('Unrecognized OTAFIX Secure DFU hardware ID.');
    legacy = legacyZip(image, version, options[0].target.fwid, {notice:files['FONT-LICENSE.txt']});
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
