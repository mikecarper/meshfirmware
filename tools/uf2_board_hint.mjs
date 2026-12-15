// Print one exact device name from the active CLI catalog, using the web
// flasher's reviewed bootloader identities and shared-board restrictions.
import {readFileSync, statSync} from 'node:fs';
import {parseBootloaderInfo, detectBootloaderBoard} from '../web/src/bootloader-info.js';
import {canonicalHardware} from '../web/src/hardware-aliases.js';

function boardHint(infoPath, configPath, vid, pid) {
  const stat = statSync(infoPath);
  if (!stat.isFile() || !stat.size || stat.size > 4096) return;
  const info = parseBootloaderInfo(readFileSync(infoPath, 'latin1'));
  const devices = JSON.parse(readFileSync(configPath, 'utf8').replace(/^\uFEFF/, '')).device;
  const items = devices.map(({name, type}) => ({project: 'MeshCore', hardware: name, architecture: type}));
  const usbInfo = {};
  if (vid || pid) {
    if (![vid, pid].every(id => /^[0-9a-f]{4}$/i.test(id))) return;
    usbInfo.usbVendorId = Number.parseInt(vid, 16);
    usbInfo.usbProductId = Number.parseInt(pid, 16);
  }
  const {hardware} = detectBootloaderBoard({info, items, usbInfo});
  if (!hardware) return;
  // The CLI selects the rest of the configuration by label alone.
  const matches = items.filter(item => canonicalHardware(item.hardware) === hardware);
  if (matches.length === 1 && matches[0].architecture === 'nrf52') return matches[0].hardware;
}

try {
  const name = boardHint(...process.argv.slice(2));
  if (name) console.log(name);
  else process.exitCode = 1;
} catch {
  process.exitCode = 1;
}
