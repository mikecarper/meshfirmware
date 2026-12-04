import assert from 'node:assert/strict';
import {createPrivateKey, createPublicKey, verify} from 'node:crypto';
import {readFile, readdir} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {after, before, test} from 'node:test';
import {chromium} from 'playwright';
import {nrfPackage} from '../../src/firmware.js';
import {publicFromPrivate} from '../../src/meshcore.js';
import {legacyZip} from '../fixtures/legacy-dfu.js';

const dist = new URL('../../dist/', import.meta.url);
const site = new URL('http://127.0.0.1:4173/meshfirmware/');
const ipLookup = 'https://get.geojs.io/v1/ip/geo.json';
let browser;
let siteFiles;

before(async () => {
  const assets = await readdir(new URL('assets/', dist));
  siteFiles = new Set(['index.html', 'catalog.json', 'reader/field-guides.json', ...assets.map(name => 'assets/' + name)]);
  browser = await chromium.launch();
});
after(async () => { await browser?.close(); });

async function openSite(t, address = site) {
  const context = await browser.newContext({serviceWorkers: 'block'});
  t.after(() => context.close());
  const unexpected = [];
  const requests = [];
  await context.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    const relative = url.pathname.slice(address.pathname.length) || 'index.html';
    const headers = await request.allHeaders();
    const body = request.postData();
    requests.push([request.url(), body, JSON.stringify(headers)]);
    const get = request.method() === 'GET' && body === null;
    if (get && url.href === ipLookup) {
      // Nearby scopes can request approximate location independently of signing.
      await route.fulfill({status: 503, headers: {'access-control-allow-origin': '*'}});
    } else if (get && url.href === 'https://api.meshcore.nz/api/v1/config') {
      await route.fulfill({status: 503, headers: {'access-control-allow-origin': '*'}});
    } else if (get && url.origin === 'https://tile.openstreetmap.org' && /^\/\d+\/\d+\/\d+\.png$/.test(url.pathname)) {
      const clearTile = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jT1sAAAAASUVORK5CYII=', 'base64');
      await route.fulfill({contentType:'image/png',body:clearTile});
    } else if (get && url.origin === address.origin && url.pathname.startsWith(address.pathname) &&
      (!url.search || (relative === 'index.html' && url.search === address.search)) && siteFiles.has(relative)) {
      await route.fulfill({path: fileURLToPath(new URL(relative, dist))});
    } else {
      unexpected.push(`${request.resourceType()} from ${url.origin}`);
      await route.abort();
    }
  });
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', error => errors.push(error.name));
  return {page, context, verifyTraffic(secrets = []) {
    assert.deepEqual(errors, [], 'The built app reported an uncaught browser error');
    assert.deepEqual(unexpected, [], 'Unexpected request outside static resources and the unrelated IP lookup');
    assert.ok(requests.length > 1, 'The built site made no observable resource requests');
    assert.ok(!requests.flat().some(value => value && secrets.some(secret => value.includes(secret))),
      'A request contained signing material');
  }};
}

async function visit(page, address = site) {
  await page.goto(address.href);
  await page.waitForFunction(() => /artifacts.*snapshot/.test(document.getElementById('catalog-status').textContent));
}

async function loadApplicationZip(page, payload) {
  await page.locator('#provider').selectOption('Custom');
  await page.locator('#firmware-file').setInputFiles({
    name: 'fixture-app.zip', mimeType: 'application/zip', buffer: Buffer.from(legacyZip(payload, 'application'))
  });
  await page.locator('#advanced-options > summary').click();
  await page.locator('#dfu-key-options:visible > summary').click();
}

async function downloadFrom(page, selector) {
  const [file] = await Promise.all([page.waitForEvent('download'), page.locator(selector).click()]);
  return {name: file.suggestedFilename(), bytes: await readFile(await file.path())};
}

test('the flasher generates and exports a MeshCore identity locally', async t => {
  const {page, verifyTraffic} = await openSite(t);
  await visit(page);
  await page.locator('#meshcore-keygen > summary').click();
  await page.locator('#meshcore-key-prefix').fill('F8');
  await page.locator('#meshcore-key-generate').click();
  await page.locator('#meshcore-key-output').waitFor({state:'visible'});
  const {bytes} = await downloadFrom(page, '#meshcore-key-download');
  const identity = JSON.parse(bytes);
  assert.match(identity.public_key, /^f8[a-f0-9]{62}$/);
  assert.match(identity.private_key, /^[a-f0-9]{128}$/);
  assert.equal(publicFromPrivate(Buffer.from(identity.private_key, 'hex')), identity.public_key);
  assert.equal(await page.locator('#meshcore-key-private').getAttribute('type'), 'password');
  await page.locator('#meshcore-key-reveal').click();
  assert.equal(await page.locator('#meshcore-key-private').getAttribute('type'), 'text');
  await page.locator('#meshcore-key-clear').click();
  assert.equal(await page.locator('#meshcore-key-private').inputValue(), '');
  await page.locator('#meshcore-key-prefix').fill('AAAAFFFF');
  await page.locator('#meshcore-key-generate').click();
  await page.locator('#meshcore-key-clear').click();
  assert.equal(await page.locator('#meshcore-key-status').textContent(), 'Key search canceled.');
  verifyTraffic([identity.private_key]);
});

test('the map fills the advertised location without connecting to a radio', async t => {
  const {page, verifyTraffic} = await openSite(t);
  await visit(page);
  await page.locator('#quick-node-map-toggle').click();
  await page.locator('#quick-node-map .leaflet-tile').first().waitFor({state:'attached'});
  await page.locator('#quick-node-map-center').click();
  const latitude = await page.locator('#quick-node-latitude').inputValue();
  const longitude = await page.locator('#quick-node-longitude').inputValue();
  assert.ok(latitude && Math.abs(Number(latitude) - 20) < 0.4);
  assert.ok(longitude && Math.abs(Number(longitude)) < 0.4);
  assert.ok(await page.locator('#quick-node-location-save').isDisabled());
  assert.ok(await page.locator('#quick-radio-settings').evaluate(element => element === element.parentElement.lastElementChild));
  verifyTraffic();
});

async function verifySignature(page, publicKey, payload) {
  const {name, bytes} = await downloadFrom(page, '#dfu-key-sign');
  assert.equal(name, 'fixture-app-signed.zip');
  const signed = nrfPackage(name, bytes);
  assert.equal(signed.dfuVersion, 0.8);
  assert.deepEqual(signed.payload, payload);
  assert.ok(verify('sha256', signed.init.subarray(0, -64), {key: publicKey, dsaEncoding: 'ieee-p1363'}, signed.init.subarray(-64)));
}

test('built flasher keeps advanced controls out of the default desktop and phone layout', {timeout: 30000}, async t => {
  for (const width of [1200, 390]) {
    const {page, verifyTraffic} = await openSite(t);
    await page.setViewportSize({width, height: 850});
    await visit(page);
    assert.equal(await page.getByRole('button', {name: 'Review & flash', exact: true}).count(), 1);
    assert.equal(await page.getByRole('button', {name: 'Review & flash', exact: true}).isDisabled(), true);
    assert.equal(await page.locator('#advanced-options').evaluate(details => details.open), false);
    for (const id of ['version', 'skip-backup', 'install-mode-switch', 'prepare', 'verify-app']) {
      assert.equal(await page.locator('#' + id).isVisible(), false, id);
    }
    await page.locator('#advanced-options > summary').click();
    assert.equal(await page.locator('#version').isVisible(), true);
    for (const summary of await page.locator('#advanced-options details > summary').all()) {
      assert.equal(await summary.isVisible(), true, await summary.textContent());
    }
    for (const id of ['load-bootloader', 'dfu-key-install', 'dfu-key-sign', 'dfu-key-recover', 'read-bootloader-info', 'download-bluetooth-update', 'erase-file']) {
      assert.equal(await page.locator('#' + id).isDisabled(), true, id);
    }
    assert.equal(await page.locator('#install-mode-update').isChecked(), true);
    assert.equal(await page.locator('#install-mode-install').isChecked(), false);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    verifyTraffic();
  }
});

test('Apple mobile browsers offer collapsed Bluetooth help and show Bluefy links when needed', {timeout: 30000}, async t => {
  const address = new URL('https://mikecarper.github.io/meshfirmware/?hardware=LilyGo+T-Echo#flasher');
  for (const [platform, maxTouchPoints, bluetooth] of [['iPhone', 5, false], ['MacIntel', 5, false], ['iPhone', 5, true], ['MacIntel', 0, false]]) {
    const {page, verifyTraffic} = await openSite(t, address);
    if (maxTouchPoints) await page.setViewportSize({width: 390, height: 844});
    await page.addInitScript(({platform, maxTouchPoints, bluetooth}) => {
      delete Navigator.prototype.serial;
      delete Navigator.prototype.bluetooth;
      Object.defineProperties(navigator, {
        platform: {value: platform},
        maxTouchPoints: {value: maxTouchPoints}
      });
      if (bluetooth) Object.defineProperty(navigator, 'bluetooth', {value: {requestDevice() {}}});
    }, {platform, maxTouchPoints, bluetooth});
    await visit(page, address);
    const appleMobile = maxTouchPoints > 0;
    const showLinks = appleMobile && !bluetooth;
    const open = page.locator('#open-bluefy');
    const get = page.locator('#get-bluefy');
    assert.equal(await open.isVisible(), showLinks);
    assert.equal(await get.isVisible(), showLinks);
    assert.equal(await page.locator('#select-port').isVisible(), !appleMobile);
    assert.equal(await page.locator('#connect-bluetooth').isVisible(), bluetooth);
    const help = page.locator('#iphone-bluetooth-help');
    const directions = help.locator('fieldset');
    assert.equal(await help.isVisible(), appleMobile);
    assert.equal(await directions.isVisible(), false);
    if (appleMobile) {
      await help.locator('summary').click();
      assert.equal(await directions.isVisible(), true);
      assert.match(await directions.textContent(), /OTAFIX 2\.4\.13 or later/);
      assert.match(await directions.locator('li').first().textContent(), /Disconnect the radio in the MeshCore app/);
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
      await help.locator('summary').click();
      assert.equal(await directions.isVisible(), false);
    }
    if (showLinks) {
      const target = new URL(await open.getAttribute('href'));
      assert.equal(target.protocol, 'bluefy:');
      assert.equal(target.host, 'open');
      assert.equal(target.searchParams.get('url'), address.href);
      assert.equal(await get.getAttribute('href'), 'https://apps.apple.com/app/bluefy-web-ble-browser/id1492822055');
    }
    verifyTraffic();
  }
});

test('Windows USB help opens after an empty selection and highlights the driver for the chosen radio', {timeout: 30000}, async t => {
  const {page, verifyTraffic} = await openSite(t);
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'userAgentData', {value: {platform: 'Windows'}});
    Object.defineProperty(navigator, 'serial', {value: Object.assign(new EventTarget(), {
      async requestPort() { throw new DOMException('No port selected by the user.', 'NotFoundError'); }
    })});
  });
  await visit(page);
  const help = page.locator('#usb-driver-help');
  const cp210x = help.getByRole('link', {name: 'Silicon Labs CP210x Universal Windows Driver'});
  const selected = help.locator('.driver-match');
  assert.equal(await help.isVisible(), true);
  assert.equal(await help.evaluate(details => details.open), false);
  await page.locator('#select-port').click();
  await cp210x.waitFor({state:'visible'});
  const troubleshooting = help.locator('#usb-driver-troubleshooting');
  const instructions = troubleshooting.locator('fieldset[data-driver-os="windows"]');
  assert.equal(await instructions.isVisible(), false);
  await troubleshooting.locator('summary').click();
  assert.equal(await instructions.isVisible(), true);
  assert.equal(await troubleshooting.getByRole('link', {name: 'Code 28'}).isVisible(), true);
  await troubleshooting.locator('summary').click();
  assert.equal(await instructions.isVisible(), false);
  assert.match(await page.locator('#notice').textContent(), /If your radio was missing from the list/);
  const driverLinks = help.locator('.usb-driver-list a:visible');
  const driverUrls = [
    'https://www.silabs.com/software-and-tools/usb-to-uart-bridge-vcp-drivers',
    'https://www.wch-ic.com/downloads/CH343SER_ZIP.html',
    'https://docs.espressif.com/projects/esp-techpedia/en/latest/esp-friends/get-started/try-firmware/try-firmware-usb-driver.html',
    'https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/usb-driver-installation-based-on-compatible-ids',
    'https://www.wch-ic.com/downloads/CH341SER_EXE.html',
    'https://ftdichip.com/drivers/vcp-drivers/'
  ];
  assert.deepEqual(await driverLinks.evaluateAll(links => links.map(link => link.href)), driverUrls);
  assert.equal(await selected.count(), 0);
  for (const [hardware, driver] of [['Heltec v2', 0], ['Heltec v3', 0], ['LilyGo T-Beam 1.2 (SX1276)', 1], ['Heltec v4', 2], ['Seeed Studio SenseCAP T1000-E', 3]]) {
    await page.locator('#hardware').selectOption(hardware);
    assert.equal(await selected.count(), 1, hardware);
    assert.equal(await selected.locator('a:visible').getAttribute('href'), driverUrls[driver], hardware);
    assert.equal(await driverLinks.count(), driverUrls.length);
  }
  await page.locator('#hardware').selectOption('');
  assert.equal(await selected.count(), 0);
  await page.setViewportSize({width: 390, height: 844});
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  verifyTraffic();
});

test('USB drivers default to the desktop OS and keep the selected troubleshooting fieldset collapsed', {timeout: 30000}, async t => {
  for (const [platform, initialOs] of [['macOS', 'macos'], ['Linux', 'linux']]) {
    const {page, verifyTraffic} = await openSite(t);
    await page.addInitScript(platform => {
      Object.defineProperty(navigator, 'userAgentData', {value: {platform}});
      delete Navigator.prototype.serial;
    }, platform);
    await visit(page);
    const help = page.locator('#usb-driver-help');
    await help.locator(':scope > summary').click();
    const select = help.getByLabel('Operating system');
    assert.equal(await select.inputValue(), initialOs);
    const troubleshooting = help.locator('#usb-driver-troubleshooting');
    for (const [os, link, label] of [
      ['macos', 'https://www.wch-ic.com/downloads/CH341SER_MAC_ZIP.html', 'macOS USB troubleshooting'],
      ['linux', null, 'Linux USB troubleshooting'],
      ['windows', 'https://www.wch-ic.com/downloads/CH341SER_EXE.html', 'Windows USB troubleshooting']
    ]) {
      await select.selectOption(os);
      assert.equal(await troubleshooting.locator('fieldset:visible').count(), 0);
      const driverLinks = help.locator('.usb-driver-list a:visible');
      if (link) assert.ok(await driverLinks.evaluateAll((links, url) => links.some(a => a.href === url), link));
      else assert.equal(await driverLinks.count(), 0);
      await troubleshooting.locator('summary').click();
      assert.deepEqual(await troubleshooting.locator('legend:visible').allTextContents(), [label]);
      await troubleshooting.locator('summary').click();
    }
    verifyTraffic();
  }
});

test('built Chromium flasher derives, reopens, and restores a signing key locally', {timeout: 60000}, async t => {
  const phrase = 'Controlled interoperability fixture';
  const fingerprint = 'BD41EE0E3709FDEA';
  const payload = new Uint8Array(16).fill(42);
  const first = await openSite(t);
  const {page} = first;
  await visit(page);
  await loadApplicationZip(page, payload);
  assert.equal(await page.evaluate(() => isSecureContext), true);
  const blockedDirective = await page.evaluate(() => new Promise(resolve => {
    const timer = setTimeout(() => resolve(null), 1000);
    document.addEventListener('securitypolicyviolation', event => {
      clearTimeout(timer);
      resolve(event.effectiveDirective);
    }, {once: true});
    const inline = document.createElement('script');
    inline.textContent = 'document.body.dataset.inlineScriptRan = "yes"';
    document.head.append(inline);
  }));
  assert.match(blockedDirective || '', /^script-src/);
  assert.equal(await page.locator('body').getAttribute('data-inline-script-ran'), null);

  assert.equal(await page.locator('#dfu-key-phrase').isVisible(), true);
  await page.locator('#dfu-key-phrase').fill(phrase);
  const backup = await downloadFrom(page, '#dfu-key-derive');
  assert.equal(backup.name, `otafix-dfu-${fingerprint}.pem`);
  assert.equal(await page.locator('#dfu-key-phrase').inputValue(), '');
  const privateKey = createPrivateKey(backup.bytes);
  const publicKey = createPublicKey(privateKey);
  const der = privateKey.export({type: 'pkcs8', format: 'der'});
  const scalar = privateKey.export({format: 'jwk'}).d;
  const secrets = [phrase, encodeURIComponent(phrase), der.toString('base64'), scalar, Buffer.from(scalar, 'base64url').toString('hex')];

  await page.reload();
  await page.waitForFunction(value => document.getElementById('dfu-key-status').textContent.includes(value), fingerprint);
  await loadApplicationZip(page, payload);
  await verifySignature(page, publicKey, payload);
  first.verifyTraffic(secrets);

  const restored = await openSite(t);
  await visit(restored.page);
  await loadApplicationZip(restored.page, payload);
  await restored.page.locator('#dfu-key-import').setInputFiles({name: backup.name, mimeType: 'application/x-pem-file', buffer: backup.bytes});
  await restored.page.waitForFunction(value => document.getElementById('dfu-key-status').textContent.includes(value), fingerprint);
  await verifySignature(restored.page, publicKey, payload);
  restored.verifyTraffic(secrets);
});

test('built radio check uses read-only serial commands and shares only support fields', {timeout: 30000}, async t => {
  const {page, context, verifyTraffic} = await openSite(t);
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await page.addInitScript(() => {
    const replies = {
      'get public.key': 'ab'.repeat(32), 'get name': 'Private test node',
      ver: 'MeshCore v1.18.0.2 (Build: Secret build note)', board: 'Heltec T096',
      'get role': 'repeater', 'get bootloader.ver': '0.11.0-OTAFIX2.4.13'
    };
    const commands = [];
    const signals = [];
    let selection = 'application';
    const serial = new EventTarget();
    function port(info, failOpen = false) {
      return {
        getInfo: () => info,
        async open({baudRate}) {
          signals.push(baudRate);
          if (failOpen) throw new DOMException('Private USB driver detail', 'NetworkError');
          let receive;
          this.readable = new ReadableStream({start(controller) { receive = controller; }});
          this.writable = new WritableStream({write(bytes) {
            const command = new TextDecoder().decode(bytes).trim();
            commands.push(command);
            if (!Object.hasOwn(replies, command)) throw new Error('Unexpected serial write');
            receive.enqueue(new TextEncoder().encode(`> ${replies[command]}\r\n`));
          }});
        },
        async setSignals(value) { signals.push(value); },
        async close() {}
      };
    }
    const ports = {
      application: port({usbVendorId: 0x239a, usbProductId: 0x8029}),
      broken: port({usbVendorId: 0x239a, usbProductId: 0x802a}, true),
      dfu: port({usbVendorId: 0x239a, usbProductId: 0x0071}, true)
    };
    serial.requestPort = async () => ports[selection];
    Object.defineProperty(navigator, 'serial', {value: serial});
    window.testRadio = {commands, signals, select: value => { selection = value; }};
  });
  await visit(page);
  await page.locator('#advanced-options > summary').click();
  await page.locator('#connection-options > summary').click();
  await page.locator('#auto-detect-board').uncheck();
  await page.locator('#radio-check > summary').click();
  await page.locator('#select-port').click();
  await page.locator('#check-radio').click();
  await page.locator('#copy-radio-report').click();
  const report = await page.evaluate(() => navigator.clipboard.readText());
  assert.match(report, /^Connection: USB serial \(239a:8029\)$/m);
  assert.match(report, /^Board: Heltec Mesh Node T096$/m);
  assert.match(report, /^Firmware: MeshCore v1\.18\.0\.2$/m);
  assert.match(report, /^Bootloader: 0\.11\.0-OTAFIX2\.4\.13$/m);
  assert.doesNotMatch(report, /Private test node|Secret build note|(?:ab){32}/);
  assert.equal(await page.locator('#device-meta').textContent(), 'Port permission granted. Firmware and board identity are not yet verified.');
  assert.deepEqual(await page.evaluate(() => window.testRadio.commands), [
    'get public.key', 'get name', 'ver', 'board', 'get role', 'get bootloader.ver'
  ]);
  assert.deepEqual(await page.evaluate(() => window.testRadio.signals), [115200, {dataTerminalReady: true, requestToSend: false}]);

  await page.evaluate(() => window.testRadio.select('broken'));
  await page.locator('#select-port').click();
  assert.equal(await page.locator('#radio-report-result').isHidden(), true);
  await page.locator('#check-radio').click();
  await page.waitForFunction(() => /Last failed step: USB connection/.test(document.getElementById('radio-report-text').value));
  assert.doesNotMatch(await page.locator('#radio-report-text').inputValue(), /Private USB driver detail|Heltec Mesh Node T096/);
  await page.locator('#probe').click();
  await page.waitForFunction(() => /Retrying the selected port/.test(document.getElementById('notice').textContent));
  assert.equal(await page.locator('#notice').evaluate(el=>el.classList.contains('error')),false);
  await page.locator('#check-radio').click();
  await page.waitForFunction(() => /Last failed step: Application identification/.test(document.getElementById('radio-report-text').value));
  assert.doesNotMatch(await page.locator('#radio-report-text').inputValue(), /Private USB driver detail/);

  await page.evaluate(() => window.testRadio.select('dfu'));
  await page.locator('#select-port').click();
  await page.locator('#check-radio').click();
  await page.waitForFunction(() => /Radio state: DFU port/.test(document.getElementById('radio-report-text').value));
  assert.deepEqual(await page.evaluate(() => window.testRadio.signals.filter(value => typeof value === 'number')), Array(14).fill(115200));
  verifyTraffic();
});
