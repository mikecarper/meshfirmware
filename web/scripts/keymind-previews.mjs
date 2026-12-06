import { canonicalHardware } from '../src/hardware-aliases.js';
import { compareVersions } from '../src/catalog.js';

export const KEYMIND_RELEASES_URL = 'https://api.github.com/repos/mikecarper/MeshCore/releases?per_page=30';
const base = 'https://github.com/mikecarper/MeshCore/releases/download/';
const previewTag = /^keymind-cascade-(v\d+(?:\.\d+){2,3})-preview([1-9]\d*)$/;
const roles = new Set(['companionFull', 'companionBle', 'companionUsb', 'companionWifi', 'repeater', 'roomServer']);
const manifestName = 'meshfirmware-preview.json';

function releaseAsset(release, name) {
  const matches = release.assets.filter(asset => asset.name === name && asset.state === 'uploaded');
  const [asset] = matches;
  if (matches.length !== 1 || asset.browser_download_url !== base + release.tag_name + '/' + name ||
      !/^sha256:[a-f0-9]{64}$/.test(asset.digest || '') || !Number.isSafeInteger(asset.size) ||
      asset.size < 1 || asset.size > 32 * 1024 * 1024) {
    throw new Error(`Missing verified release asset ${name}`);
  }
  return { url: asset.browser_download_url, sha256: asset.digest.slice(7), size: asset.size };
}

function previewItems(release, version, manifest) {
  if (manifest?.schemaVersion !== 1 || !/^[a-f0-9]{40}$/.test(manifest.sourceCommit || '') ||
      !Array.isArray(manifest.builds) || !manifest.builds.length || manifest.builds.length > 100) {
    throw new Error('Invalid preview firmware manifest');
  }
  const names = new Set();
  return manifest.builds.map(({ hardware, architecture, role, target, name, hardwareId }) => {
    if (typeof hardware !== 'string' || !/^[ -~]{1,120}$/.test(hardware) || !roles.has(role) ||
        !/^[A-Za-z0-9_-]+$/.test(target || '') || !/^[A-Za-z0-9_.+-]+$/.test(name || '') ||
        !name.startsWith(target + '-') || !name.includes('-' + manifest.sourceCommit.slice(0, 8)) ||
        names.has(name) || (hardwareId !== undefined && !/^[A-Za-z0-9_.-]+$/.test(hardwareId))) {
      throw new Error('Invalid exact-board preview build');
    }
    let action;
    if (architecture === 'nrf52' && /\.zip$/.test(name) && !/-with-bootloader-/.test(name)) action = 'flash';
    if (architecture === 'esp32' && /\.bin$/.test(name)) action = /-merged\.bin$/.test(name) ? 'flash-wipe' : 'flash-update';
    if (architecture === 'noflash' && /\.(?:bin|uf2|zip)$/.test(name)) action = 'download';
    if (!action) throw new Error('Unsupported preview firmware file');
    names.add(name);
    const { url, sha256 } = releaseAsset(release, name);
    const setup = hardwareId ? `\nSETUP - https://mikecarper.github.io/MeshCore/firmware_picker/?hardware=${hardwareId}` : '';
    return {
      project: 'MeshCore', provider: 'Keymind Cascade', hardware: canonicalHardware(hardware),
      architecture, role, version, action, name, url, sha256, title: target,
      subtitle: 'Preview', notice: '', bootloader: [], erase: [],
      releaseNotes: `EXACT TARGET - ${target}\nGitHub prerelease: https://github.com/mikecarper/MeshCore/releases/tag/${release.tag_name}${setup}`,
    };
  });
}

export async function keymindPreviews(readJson) {
  const releases = await readJson(KEYMIND_RELEASES_URL);
  if (!Array.isArray(releases)) throw new Error('Invalid GitHub release list');
  const candidates = releases.flatMap(release => {
    const match = previewTag.exec(release?.tag_name || '');
    return match && release.prerelease === true && release.draft === false &&
      Array.isArray(release.assets) && release.assets.some(asset => asset.name === manifestName)
      ? [{ release, version: `${match[1]}-preview.${match[2]}` }] : [];
  }).sort((a, b) => compareVersions(a.version, b.version)).slice(0, 3);
  const items = [], warnings = [];
  for (const { release, version } of candidates) {
    try {
      const { url, sha256, size } = releaseAsset(release, manifestName);
      const manifest = await readJson(url, { sha256, size, maxSize: 64 * 1024 });
      items.push(...previewItems(release, version, manifest));
    } catch (error) {
      warnings.push(`${release.tag_name}: ${error.message}`);
    }
  }
  return { items, warnings };
}
