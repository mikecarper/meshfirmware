import { crc32 } from './firmware.js';
import { claimGatt, releaseGatt } from './radio-bluetooth.js';
import { diagnosticText, lastFailure, recoveryInfo, dfuProfile, dfuProfileVersion, dfuImage, sameDfuProfile } from './dfu-recovery.js';

const serviceUuid = '0000fe59-0000-1000-8000-00805f9b34fb';
const legacyServiceUuid = '00001530-1212-efde-1523-785feabcd123';
const legacyControlUuid = '00001531-1212-efde-1523-785feabcd123';
const otafixMode = 0xd7;
const controlUuid = '8ec90001-f315-4f60-9fb8-838830daea50';
const packetUuid = '8ec90002-f315-4f60-9fb8-838830daea50';
const create = 1, setPrn = 2, checksum = 3, execute = 4, select = 6;
const commandObject = 1, dataObject = 2;
const otafixStatus = 0xd0, otafixDetail = 0xd1, otafixInfo = 0xd2, otafixBoot = 0xd3, otafixProfile = 0xd4, otafixCancel = 0xd5, otafixImage = 0xd6;
const standardPacketSize = 20, fastPacketSize = 180, receiptInterval = 8, timeoutMs = 30000;
const disconnectGraceMs = 300;
const disconnectCode = 'BLE_DFU_DISCONNECTED', packetRejectedCode = 'BLE_DFU_PACKET_REJECTED';
const timeoutCode = 'BLE_DFU_TIMEOUT', fastPacketCode = 'BLE_DFU_FAST_PACKET_UNAVAILABLE';
const receiptMismatch = 'The offset or checksum on the radio does not match the selected firmware.';
const fastPacketError = cause => Object.assign(
  new Error('This Bluetooth connection needs smaller firmware packets.', { cause }), { code: fastPacketCode },
);

export function chooseSecureDfuDevice(bluetooth = globalThis.navigator?.bluetooth, expectedName) {
  // Some scan responses supply the expected board name before the service list.
  // open() always verifies the live Secure DFU service before sending commands.
  const filters = [{ services: [serviceUuid] }];
  if (expectedName) filters.push({ name: expectedName });
  return chooseDfuDevice(bluetooth, { filters });
}

export function chooseDfuModeDevice(bluetooth = globalThis.navigator?.bluetooth) {
  // Both OTAFIX modes advertise Legacy. Ask for FE59 access to check the live mode.
  return chooseDfuDevice(bluetooth, { filters: [{ services: [legacyServiceUuid] }], optionalServices: [serviceUuid] });
}

async function chooseDfuDevice(bluetooth, options) {
  if (!bluetooth?.requestDevice) throw new Error('Open the flasher in Chrome or Edge on Windows or macOS, or in Bluefy on iPhone.');
  // Bluefy can dismiss a picker with numeric code 2 or no device. Normalize
  // only chooser outcomes here so later GATT errors still reach the caller.
  try {
    const selected = await bluetooth.requestDevice(options);
    if (selected) return selected;
  } catch (error) {
    if (!['NotFoundError','AbortError'].includes(error?.name) && String(error?.message ?? error).trim() !== '2') throw error;
  }
  throw Object.assign(new Error('No Bluetooth bootloader selected.'), {name:'NotFoundError'});
}

function checkReceipt(offset, crc, expectedOffset, expectedCrc) {
  if (offset !== expectedOffset || crc !== expectedCrc) {
    throw new Error(receiptMismatch);
  }
}

class SecureDfuLink {
  constructor(device) {
    this.device = device;
    this.packetSize = standardPacketSize;
    this.onDisconnect = () => {
      const disconnected = () => this.fail(Object.assign(new Error('Bluetooth disconnected before the transfer was confirmed.'), { code: disconnectCode }));
      // On iOS a queued final notification can reach JavaScript just after the
      // disconnect event. Only that notification can confirm the transfer.
      if (this.pending?.final) this.disconnectTimer ??= setTimeout(disconnected, disconnectGraceMs);
      else disconnected();
    };
    this.onNotify = event => {
      const value = event.target.value;
      if (this.pending?.op === otafixMode) {
        if (value?.byteLength !== 3 || value.getUint8(0) !== 0x10 || value.getUint8(1) !== otafixMode) {
          return this.fail(new Error('Unexpected Bluetooth DFU mode response.'));
        }
        return this.pending.resolve(value.getUint8(2));
      }
      if (!value || value.byteLength < 3 || value.getUint8(0) !== 0x60) return this.fail(new Error('Malformed Bluetooth DFU response.'));
      const op = value.getUint8(1), status = value.getUint8(2);
      // Older OTAFIX versions respond with Nordic's OP_CODE_NOT_SUPPORTED.
      if ((op === otafixStatus || op === otafixDetail || op === otafixInfo || op === otafixProfile || op === otafixImage) && this.pending?.op === op && status === 2 && value.byteLength === 3) {
        return this.pending.resolve(null);
      }
      // OTAFIX uses 0x60/0x08/0x08 for a rejected packet write, which has
      // no request opcode. A control-point rejection is handled separately.
      if (op === 8 && status === 8 && value.byteLength === 3) {
        return this.fail(Object.assign(new Error('The Bluetooth bootloader rejected a firmware packet (8/8).'), { code: packetRejectedCode }));
      }
      const alreadyExecuted = status === 8 && this.pending?.allowCommittedBoundary;
      if (status !== 1 && !alreadyExecuted) {
        // A malformed final reply must leave the installed-version check available.
        // Nordic extended errors carry one extra byte. Reserved codes prove nothing.
        const rejection = status === 0x0b
          ? value.byteLength === 4 && value.getUint8(3) !== 0
          : value.byteLength === 3 && [2, 3, 4, 5, 7, 8, 10].includes(status);
        if (this.pending?.final && op === execute && rejection) this.finalExecuteRejected = true;
        return this.fail(new Error(`The bootloader rejected DFU operation ${op} (status ${status}).`));
      }
      if (this.pending?.op !== op || value.byteLength !== this.pending.length) {
        return this.fail(new Error('Unexpected Bluetooth DFU receipt. Reconnect to check transfer progress.'));
      }
      // Some implementations reuse the notification buffer after this event.
      this.pending.resolve(new DataView(value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength)));
    };
  }

  fail(error) {
    this.error ??= error;
    this.interrupt?.(this.error);
  }

  async lostConnection(error) {
    if (!this.opened) return false;
    if (error.code === disconnectCode) return true;
    if (error.name !== 'NetworkError') return false;
    // A write can reject before the browser posts gattserverdisconnected.
    // Observe the original link before close() could cause a disconnect itself.
    if (this.device.gatt.connected && !this.error) {
      await new Promise(resolve => setTimeout(resolve, disconnectGraceMs));
    }
    return this.error ? this.error.code === disconnectCode : !this.device.gatt.connected;
  }

  async bounded(action, waitMs = timeoutMs) {
    if (this.error) throw this.error;
    let timer;
    try {
      const interrupted = new Promise((_, reject) => {
        this.interrupt = reject;
        timer = setTimeout(() => this.fail(Object.assign(
          new Error('Timed out waiting for Bluetooth DFU. Reconnect to resume.'), { code: timeoutCode },
        )), waitMs);
      });
      return await Promise.race([interrupted, action()]);
    } finally {
      clearTimeout(timer);
      this.interrupt = null;
    }
  }

  async connect(alreadyConnected = false) {
    claimGatt(this);
    this.device.addEventListener('gattserverdisconnected', this.onDisconnect);
    if (alreadyConnected) return;
    return this.bounded(async () => {
      const connected = await this.device.gatt.connect();
      if (this.closed) {
        releaseGatt(this, connected);
        throw new Error('Bluetooth connection timed out.');
      }
      return connected;
    });
  }

  async secureService(server) {
    try {
      return await this.bounded(() => server.getPrimaryService(serviceUuid));
    } catch (error) {
      if (error?.name !== 'NotFoundError') throw error;
      return null;
    }
  }

  async open({ diagnosticsOnly = false, discoveredService } = {}) {
    const existing = diagnosticsOnly && discoveredService;
    const server = await this.connect(!!existing);
    const service = existing || await this.secureService(server);
    if (!service) throw new Error('Secure DFU service not found. Use Request Secure DFU under Switch Bluetooth DFU mode. For Legacy DFU, use the Nordic DFU app.');
    return this.openControl(service,diagnosticsOnly);
  }

  async openControl(service,diagnosticsOnly,uuid = controlUuid) {
    this.control = await this.bounded(() => service.getCharacteristic(uuid));
    this.writeControl = (this.control.writeValueWithResponse || this.control.writeValue)?.bind(this.control);
    if (!diagnosticsOnly) {
      this.packet = await this.bounded(() => service.getCharacteristic(packetUuid));
      this.writePacket = (this.packet.writeValueWithoutResponse || this.packet.writeValue)?.bind(this.packet);
    }
    if (!this.writeControl || (!diagnosticsOnly && !this.writePacket)) throw new Error('The browser cannot write to this Bluetooth DFU service.');
    this.control.addEventListener('characteristicvaluechanged', this.onNotify);
    await this.bounded(() => this.control.startNotifications());
    // Retry only after the full DFU channel was established.
    this.opened = true;
  }

  // Register the listener before the write. Bluefy can deliver the notification
  // before the GATT write promise resolves. A disconnect alone never confirms DFU.
  async exchange(op, length, write, { final = false, allowCommittedBoundary = false, waitMs } = {}) {
    try {
      return await this.bounded(() => {
        const receipt = new Promise(resolve => {
          this.pending = { op, length, final, allowCommittedBoundary, resolve: value => {
            if (final) this.interrupt = null; // The final protocol receipt is authoritative.
            resolve(value);
          } };
        });
        if (final) {
          // Some bridges reject the write without emitting a disconnect.
          // Allow a queued final notification the same grace period in both cases.
          const lost = () => {
            if (!this.closed && this.pending?.final) this.onDisconnect();
          };
          try { Promise.resolve(write()).catch(lost); }
          catch { lost(); }
          return receipt;
        }
        return Promise.all([write(), receipt]).then(([, response]) => response);
      }, waitMs);
    } finally { this.pending = null; }
  }

  request(values, length = 3, options) {
    return this.exchange(values[0], length, () => {
      if (options?.final) this.finalExecuteSent = true;
      return this.writeControl(Uint8Array.from(values));
    }, options);
  }

  async select(kind, bytes) {
    const response = await this.request([select, kind], 15);
    const maximum = response.getUint32(3, true), offset = response.getUint32(7, true), crc = response.getUint32(11, true);
    if (!maximum || offset > bytes.length) throw new Error('The radio reported an incompatible DFU object size or offset.');
    checkReceipt(offset, crc, offset, crc32(bytes.subarray(0, offset)));
    return { maximum, offset, crc };
  }

  create(kind, length) {
    return this.request([create, kind, length, length >>> 8, length >>> 16, length >>> 24]);
  }

  async probeFastPacket(bytes, offset, crc) {
    const end = offset + fastPacketSize;
    const chunk = bytes.slice(offset, end);
    // Web Bluetooth does not report the negotiated write size. Check one
    // packet using the bootloader's receipt before sending a larger batch.
    await this.request([setPrn, 1, 0]);
    let response;
    try {
      response = await this.exchange(checksum, 11, async () => {
        try { await this.writePacket(chunk); }
        catch (error) {
          if (error.name === 'SecurityError' || error.name === 'NotAllowedError') throw error;
          throw fastPacketError(error);
        }
      }, { waitMs: 2500 });
    } catch (error) {
      if ([timeoutCode, disconnectCode, packetRejectedCode].includes(error.code)) throw fastPacketError(error);
      throw error;
    }
    const confirmed = response.getUint32(3, true);
    if (confirmed < offset || confirmed > end) throw new Error(receiptMismatch);
    const confirmedCrc = crc32(bytes.subarray(offset, confirmed), crc);
    checkReceipt(confirmed, response.getUint32(7, true), confirmed, confirmedCrc);
    if (confirmed !== end) throw fastPacketError();
    this.packetSize = fastPacketSize;
    return confirmedCrc;
  }

  async transferObject(bytes, start, end, crc, prn, onReceipt = () => {}) {
    let count = 0;
    for (let offset = start; offset < end;) {
      // Give mobile GATT bridges a buffer containing just this packet.
      const chunk = bytes.slice(offset, Math.min(end, offset + this.packetSize));
      offset += chunk.length;
      crc = crc32(chunk, crc);
      if (prn && ++count === prn) {
        const response = await this.exchange(checksum, 11, () => this.writePacket(chunk));
        checkReceipt(response.getUint32(3, true), response.getUint32(7, true), offset, crc);
        count = 0;
        onReceipt(offset);
      } else {
        await this.bounded(() => this.writePacket(chunk));
      }
    }
    const response = await this.request([checksum], 11);
    checkReceipt(response.getUint32(3, true), response.getUint32(7, true), end, crc);
    onReceipt(end);
    return crc;
  }

  close() {
    this.closed = true;
    clearTimeout(this.disconnectTimer);
    this.device.removeEventListener('gattserverdisconnected', this.onDisconnect);
    this.control?.removeEventListener('characteristicvaluechanged', this.onNotify);
    releaseGatt(this);
  }
}

// Only the Legacy control point is common to both modes. No DFU object or
// packet is sent. The bootloader consumes the request when close() disconnects.
export async function requestDfuMode(device, mode) {
  if (mode !== 'secure' && mode !== 'legacy') throw new Error('Unknown Bluetooth DFU mode.');
  const link = new SecureDfuLink(device);
  try {
    const server = await link.connect();
    const legacy = await link.bounded(() => server.getPrimaryService(legacyServiceUuid));
    const secure = await link.secureService(server);
    if (!!secure === (mode === 'secure')) return false;
    await link.openControl(legacy, true, legacyControlUuid);
    const status = await link.request([otafixMode, mode === 'secure' ? 0xab : 0x72], 3, {waitMs: 6000});
    if (status === 3) throw new Error(`This bootloader cannot switch modes over Bluetooth. Update OTAFIX or run "start ota ${mode}" from a supported MeshCore radio.`);
    if (status !== 1) throw new Error('The bootloader declined the mode change. Finish any active transfer first.');
    return true;
  } finally {
    link.close();
  }
}

async function readStatus(link) {
  const reply = await link.request([otafixStatus], 7);
  if (!reply) return null;
  if (reply.getUint8(3) !== 1) throw new Error('Unrecognized OTAFIX status version.');
  return { reason: reply.getUint8(4), capacity: reply.getUint16(5, true) };
}

// Standalone diagnostics only subscribe to the control point. Never select,
// create or execute an object on a radio that may have a resumable update.
async function readRecoveryInfo(link, checks) {
  const reply = await link.request([otafixInfo], 15);
  if (!reply) return null;
  const info = recoveryInfo(reply, 3);
  // Older receivers can treat an unknown control as a transfer attempt.
  if (info.version >= dfuProfileVersion) {
    if (checks) checks.requireProfile = true;
    const profile = await link.request([otafixProfile], 15);
    if (profile) info.profile = dfuProfile(profile, 3, {bluetooth:true, idle:info.idle});
  }
  return info;
}

export async function readDfuRecovery(device, discoveredService) {
  const link = new SecureDfuLink(device);
  try {
    await link.open({ diagnosticsOnly: true, discoveredService });
    const status = await readStatus(link);
    if (!status) return {diagnostics: 'This bootloader does not support Bluetooth diagnostics.'};
    let diagnostics = 'No DFU failure recorded.';
    if (status.reason) {
      const detail = await link.request([otafixDetail], 15);
      diagnostics = detail ? diagnosticText(detail, 3, status.reason)
        : (lastFailure[status.reason] || 'DFU error ' + status.reason) + '.';
      if (!detail) return {diagnostics};
    }
    const info = await readRecoveryInfo(link);
    // A failed OEM handoff can leave D0 clear while D4 records the rejection.
    // Keep the original failure byte separate from the last update result.
    if (!status.reason && info?.profile?.lastUpdateIssue) diagnostics = info.profile.lastUpdateIssue;
    // Only probe a newer idle loader at the end of standalone diagnostics.
    // A missing image report must not invalidate the existing DFU report.
    if (info?.profile && info.idle && info.version > dfuProfileVersion) {
      try {
        const reply = await link.request([otafixImage], 15, {waitMs:2000});
        if (reply) info.image = dfuImage(reply, 3);
      } catch { /* Optional report unsupported, malformed or disconnected. */ }
    }
    return {diagnostics, failure: status.reason, info};
  } finally {
    link.close();
  }
}

export async function bootBluetoothApplication(device, slot, expected) {
  const target = ['current', 'A', 'B'].indexOf(slot);
  if (target < 0 && slot !== 'cancel') throw new Error('Choose current firmware or a saved slot.');
  const link = new SecureDfuLink(device);
  try {
    await link.open({ diagnosticsOnly: true });
    const info = await readRecoveryInfo(link);
    if (expected && !sameDfuProfile(expected, info)) {
      throw new Error('The bootloader changed or could not be confirmed. Check the radio again.');
    }
    if (slot === 'cancel') {
      if (!info?.profile?.cancel) throw new Error('This transfer can no longer be cancelled. Read diagnostics again.');
      await link.request([otafixCancel, 1, 0, 0xa5], 3, {final:true, waitMs:5000});
      return;
    }
    if (!info?.available.includes(slot)) throw new Error('Firmware unavailable or DFU busy. Read diagnostics again.');
    await link.request([otafixBoot, 1, target, 0xa5], 3, {final: true, waitMs: 5000});
  } finally {
    link.close();
  }
}

async function readBootloaderStatus(link, component, size, target, log, checks) {
  const status = await readStatus(link);
  if (!status) {
    if (component === 'bootloader') throw new Error('This radio did not confirm Bluetooth bootloader updates. Use USB to update the bootloader.');
    // Only an explicit unsupported reply from an unknown receiver permits
    // legacy application DFU. Never downgrade the checks on reconnect.
    if (target && checks.requireStatus) throw new Error('This bootloader did not report the expected OTAFIX profile. Check the selected radio or use USB.');
    return;
  }
  checks.requireStatus = true;
  const { reason, capacity } = status;
  if (reason) log(`Previous DFU issue: ${lastFailure[reason] || 'code ' + reason}.`);
  if (component === 'bootloader') {
    log(`Bootloader staging space: ${capacity} bytes available, ${size} required.`);
  }
  // Recheck the actual DFU connection, including on resume. The original
  // Companion and the bootloader come from separate Bluetooth choosers.
  if (target || component === 'bootloader') {
    const info = await readRecoveryInfo(link, checks);
    const profile = info?.profile;
    if (!info?.secureBle || !info.version || !target || (checks.requireProfile && !profile) ||
        (profile && (profile.hardwareVersion !== target.hardwareVersion || profile.fwid !== target.fwid || profile.recovery))) {
      throw new Error('Could not match the bootloader and Bluetooth stack to this update. Check the selected radio or use USB.');
    }
    if (!reason && profile?.lastUpdateIssue) log(profile.lastUpdateIssue);
    if (info.signed) throw new Error('This radio requires signed updates. Choose a signed package for its installed key.');
    if (info.low) throw new Error('The radio reports low voltage. Connect power before continuing.');
    if (component === 'bootloader' && capacity < size) {
      // D0 reports spare staging space. Since 2.4.18 the receiver can
      // instead use the application area for the same bootloader object.
      log(info.version < 0x020412ff
        ? 'No separate staging space. This older receiver may reject the transfer. Use USB if it does.'
        : 'No separate staging space. The radio may overwrite the application. Reinstall it if the radio stays in DFU.');
    }
    // A retained transfer already owns its space and reports zero free bytes.
    if (component === 'application' && info.idle && size > info.capacity) {
      throw new Error('The application needs '+size+' bytes. The bootloader allows '+info.capacity+' bytes. Choose a smaller build.');
    }
  }
}

async function transferImage(link, command, image, { interval, tryFast }, onReceipt, onProgress, beforeActivate) {
  const commitObject = (end, resumed = false) => {
    const final = end === image.length;
    // The browser can be suspended as soon as the radio starts rebooting.
    // Record the pending check before the last EXECUTE, including on resume.
    if (final) beforeActivate();
    return link.request([execute], 3, {final, allowCommittedBoundary:resumed && !final});
  };
  // Read both objects before CREATE or EXECUTE. Never erase another transfer
  // on reconnect. The command includes the expected image SHA-256.
  const staged = await link.select(commandObject, command);
  const previous = await link.select(dataObject, image);
  if (command.length > staged.maximum || (previous.offset && staged.offset !== command.length)) {
    throw new Error('The pending DFU transfer does not match this package.');
  }
  const commandInterval = interval === 1 ? 1 : 0;
  onProgress('Checking firmware metadata…');
  await link.request([setPrn, commandInterval, 0]);
  const selectedCommand = await link.select(commandObject, command);
  checkReceipt(selectedCommand.offset, selectedCommand.crc, staged.offset, staged.crc);
  if (!staged.offset) await link.create(commandObject, command.length);
  await link.transferObject(command, staged.offset, command.length, staged.crc, commandInterval);
  await link.request([execute]);
  const { maximum, offset: resumedFrom, crc: startingCrc } = await link.select(dataObject, image);
  checkReceipt(resumedFrom, startingCrc, previous.offset, previous.crc);
  let offset = resumedFrom, crc = startingCrc;
  if (offset && (offset % maximum === 0 || offset === image.length)) {
    // At an object boundary the last EXECUTE receipt may have been lost.
    // OTAFIX accepts a repeated EXECUTE. Nordic SDK 15–17 can return status
    // 8 for an already committed boundary. Never use that as final success.
    await commitObject(offset, true);
  }
  onReceipt(offset);
  while (offset < image.length) {
    const start = offset - offset % maximum;
    const end = Math.min(start + maximum, image.length);
    if (offset === start) await link.create(dataObject, end - start);
    if (tryFast && link.packetSize === standardPacketSize && end - offset >= fastPacketSize) {
      onProgress('Checking Bluetooth transfer speed…');
      crc = await link.probeFastPacket(image, offset, crc);
      offset += fastPacketSize;
      onReceipt(offset);
    }
    // Reset the receipt counter, including when resuming a partial object.
    await link.request([setPrn, interval, 0]);
    crc = await link.transferObject(image, offset, end, crc, interval, onReceipt);
    await commitObject(end);
    offset = end;
  }
  return resumedFrom;
}

export async function uploadSecureDfu(device, { command, image, target, component = 'application', diagnostics = false,
  onDiagnostic = () => {}, onProgress = () => {}, onBytesConfirmed = () => {}, beforeActivate = () => {} }) {
  if (!(command instanceof Uint8Array) || !command.length || command.length > 256 ||
      !(image instanceof Uint8Array) || image.length < 8 || image.length > 1024 * 1024 || image.length % 4) {
    throw new Error('Choose a valid nRF52840 DFU package.');
  }
  if (!device?.gatt) throw new Error('Choose a radio advertising Nordic Secure DFU.');
  command = Uint8Array.from(command);
  image = Uint8Array.from(image);
  let received = 0;
  const report = stage => onProgress(Math.min(received / image.length, .99), stage);
  const onReceipt = offset => {
    received = offset;
    onBytesConfirmed(offset, image.length);
    report(`Sending ${component} over Bluetooth`);
  };
  let profile = { interval: receiptInterval, tryFast: true };
  // Direct DFU may have no Companion version. Probe the selected receiver
  // before any object operation and remember its capabilities across retries.
  const strict = diagnostics || component === 'bootloader';
  const checks = { requireStatus: strict, requireProfile: strict };
  while (true) {
    const link = new SecureDfuLink(device);
    try {
      await link.open();
      if (target || strict) {
        await readBootloaderStatus(link, component, image.length, target, onDiagnostic, checks);
      }
      const resumedFrom = await transferImage(link, command, image, profile, onReceipt, report, beforeActivate);
      onProgress(1, 'Bluetooth transfer confirmed by the bootloader');
      return { bytes: image.length, resumedFrom };
    } catch (error) {
      if (link.finalExecuteSent) {
        // An unrelated or malformed notification cannot prove that the radio
        // rejected activation. Keep the check available in that case, too.
        if (!link.finalExecuteRejected) {
          throw Object.assign(new Error(
            'Bluetooth lost the final reply before the transfer was confirmed. Reconnect to check the installed version before retrying.',
            { cause: error },
          ), { code: error.code, dfuUnconfirmed: true });
        }
        throw error;
      }
      const dropped = await link.lostConnection(error);
      const stalled = link.opened && error.code === timeoutCode;
      if (profile.tryFast && error.code === fastPacketCode) {
        profile = { interval: receiptInterval, tryFast: false };
      } else if (profile.interval !== 1 && (stalled || dropped || error.code === packetRejectedCode)) {
        profile = { interval: 1, tryFast: false };
      } else throw error;
      const reason = stalled ? 'No Bluetooth response for 30 seconds.' : error.message;
      report(`${reason} Reconnecting to the same bootloader and checking the received bytes…`);
    } finally { link.close(); }
    // Allow the browser's native disconnect to settle before reopening GATT.
    await new Promise(resolve => setTimeout(resolve, 400));
  }
}
