import { cleanCliReply } from './meshcore.js';

const statusCommand = 'ota slots';
const slots = /^DUALBOOT1 active=([AB-]) a=([a-f\d]{8}|-) b=([a-f\d]{8}|-)$/i;

export function completeBootSlotReply(reply, command) {
  const line = cleanCliReply(reply, command);
  return slots.test(line) || /^(?:DUALBOOT1 unavailable(?: layout)?|unknown command|unsupported|(?:ERR(?:OR)?|OK)\b[^\n]*)$/i.test(line);
}

export function canReadBootSlots(device, architecture) {
  return architecture === 'nrf52' && /^[a-f\d]{64}$/i.test(device?.publicKey || '') &&
    !/^0+$/.test(device.publicKey) &&
    (device.role === 'common-cli' || (device.role === 'companion' && device.protocol >= 14));
}

export async function readBootSlots(send) {
  const reply = cleanCliReply(await send(statusCommand), statusCommand);
  if (reply === 'DUALBOOT1 unavailable layout') return {unavailable:'layout'};
  const match = slots.exec(reply);
  if (!match) return null;
  const active = match[1].toUpperCase();
  const result = { active, A: match[2].toLowerCase(), B: match[3].toLowerCase() };
  return active !== '-' && result[active] === '-' ? null : result;
}

export function canChangeBootSlot(slots, action, slot) {
  if (!slots || slots.unavailable || !['A', 'B'].includes(slot)) return false;
  if (action === 'save') return slots.active === '-';
  return action === 'boot' && slots.active !== '-' && slots.active !== slot && slots[slot] !== '-';
}

export async function changeBootSlot({ send, expected, slot, action, current, observed, confirmReplace }) {
  if (!canChangeBootSlot(expected, action, slot)) {
    throw new Error('Choose an available firmware slot.');
  }
  if (action === 'save' && expected[slot] !== '-' && !await confirmReplace()) return 'cancelled';
  current();
  const actual = await readBootSlots(send);
  current();
  observed(actual);
  if (!actual || actual.active !== expected.active || actual.A !== expected.A || actual.B !== expected.B) {
    throw new Error('The saved firmware changed. Review the slots and choose again.');
  }
  const command = action === 'boot' ? `ota boot ${slot} ${actual[slot]}` : `ota slot save ${slot}`;
  let reply;
  try {
    reply = cleanCliReply(await send(command), command);
  } catch (error) {
    if (action === 'boot') throw new Error('The radio did not acknowledge the restart. Reconnect to check which firmware started.');
    throw error;
  }
  if (action === 'boot' && /^ERR (?:save the running firmware to the other slot first|could not verify or select saved firmware|slot changed or empty)$/i.test(reply)) {
    current();
    const updated = await readBootSlots(send);
    current();
    observed(updated);
    throw new Error('The radio could not use the saved firmware. Review the updated slots before switching versions.');
  }
  if (!/^OK\b/i.test(reply)) throw new Error(reply || 'The radio did not acknowledge the command. Reconnect to check its firmware slots.');
  if (action === 'boot') return 'rebooting';
  current();
  const updated = await readBootSlots(send);
  current();
  observed(updated);
  if (!updated || updated.active !== slot || updated[slot] === '-') {
    throw new Error('Could not verify the saved image. Reconnect and check the slot before restarting.');
  }
  return 'saved';
}
