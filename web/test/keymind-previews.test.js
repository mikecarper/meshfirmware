import assert from 'node:assert/strict';
import test from 'node:test';
import { keymindPreviews, KEYMIND_RELEASES_URL } from '../scripts/keymind-previews.mjs';
import { selectMirrorSources } from '../scripts/mirror.mjs';
import { chooseFirmware, matchesCatalogInstallMode } from '../src/automatic.js';
import { latestStableFirmwareVersion } from '../src/catalog.js';

const tag = 'keymind-cascade-v1.19.0.2-preview2';
const url = 'https://github.com/mikecarper/MeshCore/releases/download/';
const target = 't1000e_companion_radio_full';
const sourceCommit = 'a'.repeat(40), digest = 'b'.repeat(64);
const name = target + '-v1.19.0.2-halo-keymind-cascade-dev-aaaaaaaa.zip';
const version = 'v1.19.0.2-preview.2';
const asset = name => ({ name, state: 'uploaded', browser_download_url: url + tag + '/' + name,
  digest: 'sha256:' + digest, size: 300 });
const manifestAsset = asset('meshfirmware-preview.json');
const release = { tag_name: tag, prerelease: true, draft: false, assets: [manifestAsset, asset(name)] };
const manifest = { schemaVersion: 1, sourceCommit, builds: [
  { hardware: 'Seeed Studio SenseCAP T1000-E', architecture: 'nrf52', role: 'companionFull', target, name },
] };
const fetchPreview = async (releases, readManifest = () => manifest) => keymindPreviews(async (source, opts) =>
  source === KEYMIND_RELEASES_URL ? releases : readManifest(source, opts));

test('preview entries come from an exact prerelease and digest-verified application asset', async () => {
  let reads = 0;
  const result = await fetchPreview([{ ...release, draft: true }, { ...release, prerelease: false }, release], (source, opts) => {
    assert.equal(source, manifestAsset.browser_download_url);
    assert.deepEqual(opts, { sha256: digest, size: 300, maxSize: 65536 });
    reads++;
    return manifest;
  });
  assert.equal(reads, 1);
  assert.deepEqual(result.warnings, []);
  const [item] = result.items;
  assert.deepEqual([item.version, item.name, item.sha256, item.action], [version, name, digest, 'flash']);
  assert.match(item.releaseNotes, new RegExp(`EXACT TARGET - ${target}`));
});

test('preview discovery rejects a mismatched source commit or an asset from another release', async () => {
  const wrongCommit = await fetchPreview([release], () => ({ ...manifest, sourceCommit: 'e'.repeat(40) }));
  assert.deepEqual(wrongCommit.items, []);
  assert.match(wrongCommit.warnings[0], /exact-board/);
  const wrongAsset = { ...asset(name), browser_download_url: url + 'other-tag/' + name };
  const wrongRelease = await fetchPreview([{ ...release, assets: [manifestAsset, wrongAsset] }]);
  assert.deepEqual(wrongRelease.items, []);
  assert.match(wrongRelease.warnings[0], /verified release asset/);
});

test('hyphenated Wio-E5 build targets keep their exact name and download action', async () => {
  const target = 'wio-e5-mini_companion_radio_usb';
  const name = target + '-v1.19.0.2-halo-keymind-cascade-dev-aaaaaaaa.bin';
  const input = { ...manifest, builds: [{ hardware: 'Seeed Studio Wio-E5', architecture: 'noflash',
    role: 'companionUsb', target, name, hardwareId: 'wio-e5-mini' }] };
  const { items, warnings } = await fetchPreview([{ ...release, assets: [manifestAsset, asset(name)] }], () => input);
  assert.deepEqual(warnings, []);
  assert.deepEqual(items.map(item => [item.name,item.action]), [[name,'download']]);
});

test('previews are opt-in, with stable and preview downloads both mirrored', async () => {
  const { items: [preview] } = await fetchPreview([release]);
  const stable = { ...preview, version: 'v1.19.0.1-halo-keymind-cascade-dev-01234567',
    name: target + '-v1.19.0.1-halo-keymind-cascade-dev-01234567.zip',
    url: url + 'v1.19.0.1/' + target + '-v1.19.0.1-halo-keymind-cascade-dev-01234567.zip' };
  const input = { items: [preview, stable], hardware: preview.hardware, role: preview.role };
  assert.equal(latestStableFirmwareVersion([preview.version, stable.version]), stable.version);
  assert.equal(chooseFirmware(input).artifactIndex, 1);
  assert.equal(chooseFirmware({ ...input, items: [preview] }).artifactIndex, null);
  assert.equal(chooseFirmware({ ...input, version }).artifactIndex, 0);
  const { sources } = selectMirrorSources({ items: input.items });
  assert.equal(sources.find(asset => asset.url === stable.url).priority, 1);
  assert.equal(sources.find(asset => asset.url === preview.url).priority, 2);
});

test('a Wi-Fi-only Pico preview is a manual firmware download', () => {
  const item={project:'MeshCore',hardware:'Pico W',architecture:'noflash',role:'companionWifi',
    action:'download',version,name:'PicoW_companion_radio_wifi.uf2',url:'https://example.test/pico.uf2'};
  assert.equal(matchesCatalogInstallMode(item,'update'),true);
  assert.equal(matchesCatalogInstallMode(item,'install'),false);
  assert.equal(chooseFirmware({items:[item],hardware:item.hardware,version}).artifactIndex,null);
});
