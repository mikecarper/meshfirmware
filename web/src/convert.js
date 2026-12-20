import {getCatalog} from './catalog.js';
import {inspectDfuZip, maxZipBytes} from './dfu-zip-converter.js';

const $ = id => document.getElementById(id);
let catalog, current, revision = 0;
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
  status(message, error);
}
function selectBoard() {
  const profile = current?.options.find(p => p.id === $('board').value);
  $('save').disabled = !profile;
  $('size-warning').hidden = !profile || current.size <= 0xea000 - profile.target.base;
}

async function inspect(file) {
  reset('Checking ZIP...');
  const request = revision;
  if (!navigator.onLine || !catalog) return reset(offline, true);
  if (!file || file.size > maxZipBytes) return reset('Choose one DFU ZIP up to 4 MiB.', true);
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (request !== revision) return;
    current = inspectDfuZip(file.name, bytes, catalog);
    const {secure, detected, suggested, options, hardware, size, version, outputName} = current;
    $('input-format').textContent = secure ? 'Nordic Secure DFU' : 'Legacy DFU';
    $('app-info').textContent = [version, size.toLocaleString() + ' bytes'].filter(Boolean).join(' / ');
    $('output-name').textContent = outputName;
    $('board-info').textContent = detected ? hardware || detected.label :
      suggested ? suggested.label + ' (filename only)' : 'Unknown';
    $('manual').hidden = !!detected;
    $('board').replaceChildren(new Option('Choose your board', ''), ...options.map(p => new Option(p.label, p.id)));
    $('board').value = detected?.id || '';
    $('save').textContent = secure ? 'Download Legacy DFU ZIP' : 'Download Nordic Secure DFU ZIP';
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
$('save').onclick = () => {
  if (!navigator.onLine) return reset(offline, true);
  if (!current) return;
  try {
    const bytes = current.convert($('board').value);
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([bytes], {type:'application/zip'}));
    link.download = current.outputName;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 30000);
    status('Converted ZIP ready. The application bytes are unchanged.');
  } catch (error) { status(error.message, true); }
};
window.addEventListener('offline', () => reset(offline, true));
getCatalog({storage:null}).then(value => {
  if (!navigator.onLine || !value.bootloaderCatalog) throw new Error(offline);
  catalog = value;
  $('zip').disabled = false;
  status('');
}).catch(() => reset('Could not load the OTAFIX board list. ' + offline, true));
