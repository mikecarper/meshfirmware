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
    !idle ? 'Update in progress' : flags & 1 ? 'Current firmware bootable' : 'No bootable application',
    methods.join(', '), flags & 128 && 'Signed updates only',
    idle && capacity + ' bytes maximum application size',
  ].filter(Boolean).join(' · ');
  return {available, text};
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
