// OTAFIX 2.4.16 introduces profile reads and pre-erase cancellation.
export const dfuProfileVersion = 0x020410ff;

// Read-only USB 2E / Secure BLE D6. Checksums help identify what was
// written. They never authorize a write, an automatic start or a restore.
export function dfuImage(view, offset) {
  const flags = view.getUint8(offset + 1), reset = view.getUint8(offset + 2), entry = view.getUint8(offset + 3);
  const size = view.getUint32(offset + 4, true), crc = view.getUint32(offset + 8, true);
  const valid = Boolean(flags & 1), utility = Boolean(flags & 2), staged = Boolean(flags & 4);
  if (view.byteLength !== offset + 12 || view.getUint8(offset) !== 1 || (flags & ~15) ||
      ((reset || entry) && !(reset & 128)) || (staged && (valid || utility)) ||
      ((flags & 8) ? !size || size > 1048576 : size || crc)) throw Error('Invalid DFU image report.');
  const kind = utility ? 'erase' : staged ? 'staged' : valid ? 'application' : 'unknown';
  let label = utility ? 'Factory erase utility' : staged ? 'Pending SoftDevice update' :
    valid ? 'Application passed bootloader checks. Startup unverified' :
    size ? 'Application failed bootloader checks' : 'No validated application';
  if (valid && !utility) {
    if (size === 696884 && crc === 0x9bfb8d76) label = 'Checksum matches RAK3401 Full repeater d63a64a0. Startup unverified';
    if (size === 440068 && crc === 0x2c4915f3) label = 'Checksum matches RAK3401 MeshCore repeater a292187. Startup unverified';
  }
  const describe = (mask, names) => names.filter((_, i) => mask & (1 << i)).join(', ');
  const resets = describe(reset, ['pin', 'watchdog', 'software', 'CPU lockup', 'wake from off']);
  const conditions = describe(entry, ['double reset', 'DFU button', 'Bluetooth request', 'serial request',
    'USB drive request', 'copy recovery', 'application unavailable', 'single tap']);
  const failures = (reset >> 5) & 3;
  const text = [label, size && size + ' bytes', size && 'CRC32 ' + crc.toString(16).toUpperCase().padStart(8,'0'),
    reset && 'Reset flags: ' + (resets || 'none recorded'), failures && 'Consecutive startup faults: ' + failures,
    conditions && 'DFU entry: ' + conditions].filter(Boolean).join(' · ');
  return {kind, valid, size, crc, text};
}

export const lastFailure = {
  2: 'DFU timed out', 3: 'image rejected', 4: 'Bluetooth connection lost',
  5: 'Bluetooth failed to start', 6: 'insufficient space', 7: 'checksum failed',
  8: 'no Bluetooth update progress for 60 seconds',
};

// USB and Bluetooth carry the same little-endian, versioned 12-byte reports.
export function recoveryInfo(view, offset) {
  const flags = view.getUint8(offset + 1), state = view.getUint8(offset + 2);
  const capacity = view.getUint32(offset + 4, true), version = view.getUint32(offset + 8, true);
  if (view.getUint8(offset) !== 1 || view.getUint8(offset + 3) || state & ~7 || capacity > 1048576) {
    throw new Error('Invalid DFU capabilities. Reconnect and try again.');
  }
  const idle = Boolean(state & 1), low = Boolean(state & 4);
  const available = ['current', 'A', 'B'].filter((_, i) => idle && (flags & (1 << i)) && (!i || !low));
  const methods = ['Legacy BLE', 'Secure BLE', 'USB serial', 'UF2'].filter((_, i) => flags & (8 << i));
  const text = [
    version && 'OTAFIX ' + [version >>> 24, (version >>> 16) & 255, (version >>> 8) & 255].join('.'),
    state & 2 && 'Repeated startup failures', low && 'Low supply voltage. Connect power and restart',
    !idle ? 'Update in progress' : flags & 1 ? 'Image present, application startup unverified' : 'No bootable application',
    methods.join(', '), flags & 128 && 'Signed updates only',
    idle && capacity + ' bytes maximum application size',
  ].filter(Boolean).join(' · ');
  return {available, text, version, idle, low, capacity, serial:Boolean(flags & 32), secureBle:Boolean(flags & 16), bootLoop:Boolean(state & 2), signed:Boolean(flags & 128)};
}

// Compare the installed build, never use a profile as proof of physical identity.
export function sameDfuProfile(previous, current) {
  return !!previous && !!current && previous.version === current.version && previous.signed === current.signed &&
    ['hardwareVersion','fwid','flags','recovery'].every(key => previous.profile?.[key] === current.profile?.[key]);
}

export function diagnosticText(view, offset, reason) {
  const transport = ['', 'Bluetooth', 'Secure BLE', 'Legacy BLE', 'USB'][view.getUint8(offset + 2)];
  const phase = { 0: '', 1: 'connected', 9: 'preparing flash', 10: 'receiving firmware',
    11: 'verifying firmware', 12: 'restarting', 13: 'saved' }[view.getUint8(offset + 3)];
  const received = view.getUint32(offset + 4, true), total = view.getUint32(offset + 8, true);
  if (view.getUint8(offset) !== 1 || view.getUint8(offset + 1) !== reason ||
      transport === undefined || phase === undefined || received > total || total > 1048576) {
    throw new Error('Invalid DFU diagnostic record. Reconnect and try again.');
  }
  if (!reason) return 'No DFU failure recorded.';
  return [lastFailure[reason] || 'DFU error ' + reason, transport, phase,
    total && (received + ' of ' + total + ' bytes received')].filter(Boolean).join(' · ') + '.';
}

const outcomes = ['', 'transfer saved', 'interrupted', 'failed', 'rolled back',
  'cancelled before erase', 'bootloader copy requested', 'trial installed',
  'startup confirmed', 'bootloader installed'];
const rollbackReasons = {1:'startup was not confirmed', 2:'installation was interrupted', 3:'trial could not start'};
const otaReasons = {
  0xac: 'previous image restored', 0xad: 'rollback or slot copy failed',
  0xb1: 'applying staged image', 0xb3: 'invalid package', 0xb4: 'unknown application size',
  0xb5: 'base firmware mismatch', 0xb7: 'checksum failed', 0xb9: 'invalid update layout',
  0xbc: 'approval write failed', 0xbd: 'SD handoff rejected', 0xbe: 'RAM handoff rejected',
  0xbf: 'settings write failed', 0xc2: 'invalid bootloader package', 0xc3: 'incompatible bootloader',
  0xc4: 'bootloader checksum failed', 0xc5: 'invalid manifest', 0xc6: 'approval failed',
  0xc7: 'bootloader copy failed', 0xc9: 'bootloader handoff failed',
};

export function dfuProfile(view, offset, {bluetooth = false, idle} = {}) {
  const flags = view.getUint8(offset + 1), fwid = view.getUint16(offset + 2, true);
  const hardwareVersion = view.getUint32(offset + 4, true);
  const result = view.getUint8(offset + 8), reason = view.getUint8(offset + 9);
  const method = view.getUint8(offset + 10), options = view.getUint8(offset + 11);
  const cancel = Boolean(options & 1), recovery = Boolean(options & 2);
  const transport = ['', 'Bluetooth', 'Secure BLE', 'Legacy BLE', 'USB', 'mOTA'][method];
  if (view.getUint8(offset) !== 1 || (options & ~3) || (cancel && (!bluetooth || idle !== false)) ||
      !hardwareVersion || outcomes[result] === undefined || transport === undefined || (!result && (reason || method))) {
    throw new Error('Invalid DFU profile. Read diagnostics again.');
  }
  const storage = ['internal', 'QSPI', 'SD', 'adaptive', 'tracker slots', 'dual boot', 'dual bank', 'RAM staging']
    .filter((_, i) => flags & (1 << i)).join(', ') || 'internal';
  const hex = n => '0x' + n.toString(16).toUpperCase();
  const detail = method !== 5 ? lastFailure[reason]
    : (result === 4 && rollbackReasons[reason]) || otaReasons[reason];
  const reasonText = reason && !(method === 5 && [0xb8, 0xc8].includes(reason))
    ? detail || 'code ' + hex(reason) : '';
  const lastUpdate = result && ['Last update ' + outcomes[result], transport, reasonText].filter(Boolean).join(' · ');
  return {hardwareVersion, fwid, flags, cancel, recovery, interrupted:result === 2,
    lastUpdateIssue:result === 2 || result === 3 ? lastUpdate : '',
    imageRejected:result === 3 && method !== 5 && reason === 3,
    insufficientSpace:result === 3 && method !== 5 && reason === 6,
    text:['Profile ' + hex(hardwareVersion), 'SoftDevice ' + hex(fwid), storage, recovery && 'Temporary recovery loader', lastUpdate].filter(Boolean).join(' · '),
    lastUpdate: lastUpdate || ''};
}
