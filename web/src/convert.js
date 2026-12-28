import {getCatalog} from './catalog.js';
import {inspectDfuZip, loadS140, maxZipBytes} from './dfu-zip-converter.js';

const $ = id => document.getElementById(id);
let catalog, current, revision = 0;
const stacks = new Map();
const offline = 'Connect to the internet and reload the converter.';
function status(message, error = false) {
  $('status').classList.toggle('error', error);
  $('status').textContent = message;
}
function reset(message, error = false) {
  revision++;
  current = null;
  $('result').hidden = true;
  $('save').disabled = true;
  $('rebuild').disabled = true;
  status(message, error);
}
function selectBoard() {
  const profile = current?.options.find(p => p.id === $('board').value);
  $('save').disabled = !profile;
  $('rebuild').disabled = !profile || $('rebuild').hidden;
  $('size-warning').hidden = !profile || current.bootloader || current.size <= 0xea000 - profile.target.base;
}

async function inspect(file) {
  reset('Checking file...');
  const request = revision;
  if (!navigator.onLine || !catalog) return reset(offline, true);
  if (!file || file.size > maxZipBytes) return reset('Choose one DFU ZIP or bootloader UF2 up to 4 MiB.', true);
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (request !== revision) return;
    current = inspectDfuZip(file.name, bytes, catalog);
    const {secure, detected, suggested, options, hardware, size, version, outputName, bootloader, stack, legacyOnly, uf2} = current;
    $('input-format').textContent = uf2 ? 'Bootloader UF2' : secure ? 'Nordic Secure DFU' : 'Legacy DFU';
    $('component').textContent = bootloader ? 'Bootloader' : 'Application';
    $('app-info').textContent = [bootloader && !legacyOnly ? 'OTAFIX ' + version : version, size.toLocaleString() + ' bytes'].filter(Boolean).join(' / ');
    $('output-name').textContent = outputName;
    $('board-info').textContent = detected ? hardware || detected.label :
      suggested ? suggested.label + ' (filename only)' : 'Unknown';
    $('manual').hidden = !!detected;
    $('board').replaceChildren(new Option('Choose your board', ''), ...options.map(p => new Option(p.label, p.id)));
    $('board').value = detected?.id || '';
    $('save').textContent = secure ? 'Download Legacy DFU ZIP' : 'Download Nordic Secure DFU ZIP';
    $('bootloader-info').hidden = !bootloader;
    $('rebuild').hidden = !bootloader || secure || legacyOnly || (!!stack && !current.bootloaderOnly);
    if (bootloader) {
      const {fwid, stackVersion} = detected.target;
      if (stack) stacks.set(fwid, stack);
      const legacyLabel = current.bootloaderOnly ? 'Download Legacy bootloader-only ZIP' : 'Download Legacy ZIP with S140 ' + stackVersion;
      if (secure || legacyOnly) $('save').textContent = legacyLabel;
      $('rebuild').textContent = legacyLabel;
      const details = current.bootloaderOnly ? 'Both formats keep the installed S140 ' + stackVersion + ' in place.' : legacyOnly
        ? 'Legacy DFU only. ' + (stack ? 'Your ZIP already includes S140 ' + stackVersion + '.' : 'The ZIP will include S140 ' + stackVersion + '.')
        : secure ? 'The Legacy ZIP includes your bootloader and S140 ' + stackVersion + '.'
        : 'Secure DFU sends only the bootloader. The radio needs S140 ' + stackVersion + ' and an older standard OTAFIX version (2.4.16 or later).';
      $('bootloader-info').textContent = details + ' Check the exact board and back up settings. You may need to reinstall the application.';
    }
    $('result').hidden = false;
    status(detected ? '' : 'This ZIP does not identify a unique board. Check the model before converting.');
    selectBoard();
  } catch (error) {
    if (request === revision) reset(error.message, true);
  }
}

$('board').onchange = selectBoard;
$('zip').onchange = () => inspect($('zip').files[0]);
$('drop').ondragover = event => { event.preventDefault(); $('drop').classList.add('over'); };
$('drop').ondragleave = () => $('drop').classList.remove('over');
$('drop').ondrop = event => {
  event.preventDefault();
  $('drop').classList.remove('over');
  $('zip').value = '';
  const files = event.dataTransfer.files;
  if (files.length === 1) $('zip').files = files;
  inspect(files.length === 1 && files[0]);
};
async function save(rebuild = false) {
  if (!navigator.onLine) return reset(offline, true);
  if (!current) return;
  const source = current, id = $('board').value;
  try {
    let stack;
    if (source.bootloader && !source.bootloaderOnly && (source.secure || source.legacyOnly || rebuild)) {
      const {target} = source.detected;
      stack = stacks.get(target.fwid);
      if (!stack) {
        $('save').disabled = $('rebuild').disabled = true;
        status('Loading and verifying S140 ' + target.stackVersion + '...');
        stack = await loadS140(source.detected);
        if (source !== current) return;
        stacks.set(target.fwid, stack);
      }
    }
    const bytes = rebuild ? source.combinedZip(stack) : source.convert(id, stack);
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([bytes], {type:'application/zip'}));
    link.download = rebuild ? source.combinedName : source.outputName;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 30000);
    status(source.bootloader ? 'Bootloader ZIP ready.' : 'Converted ZIP ready. The application bytes are unchanged.');
  } catch (error) {
    if (source === current) status(error.message, true);
  } finally {
    if (source === current) selectBoard();
  }
}
$('save').onclick = () => save();
$('rebuild').onclick = () => save(true);
window.addEventListener('offline', () => reset(offline, true));
getCatalog({storage:null}).then(value => {
  if (!navigator.onLine || !value.bootloaderCatalog) throw new Error(offline);
  catalog = value;
  $('zip').disabled = false;
  status('');
}).catch(() => reset('Could not load the OTAFIX board list. ' + offline, true));
