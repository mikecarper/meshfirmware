import { commonCliReplyState } from './common-cli.js';

function cliClockMinute(reply) {
  const match = /^(\d{2}):(\d{2}) - (\d{1,2})\/(\d{1,2})\/(\d{4}) UTC$/.exec(reply);
  if (!match) throw Error('Unrecognized radio clock.');
  const [hour, minute, day, month, year] = match.slice(1).map(Number);
  const time = new Date(Date.UTC(year, month - 1, day, hour, minute));
  if (year < 1970 || hour > 23 || minute > 59 || time.getUTCDate() !== day || time.getUTCMonth() !== month - 1) {
    throw Error('Invalid radio clock.');
  }
  return time.getTime() / 1000;
}

export async function syncVerifiedRadioClock({ companion, command, assertCurrent, now = Date.now }) {
  const read = async () => {
    assertCurrent();
    if (!companion) return cliClockMinute(commonCliReplyState(await command('clock'), 'clock').text);
    const reply = await companion.request([5], 9);
    if (reply.length !== 5) throw Error('Invalid radio clock response.');
    return new DataView(reply.buffer, reply.byteOffset, reply.byteLength).getUint32(1, true);
  };
  const current = await read();
  assertCurrent();
  const target = Math.floor(now() / 1000);
  if (!Number.isInteger(target) || target <= 0 || target > 0xffffffff) throw Error('Invalid browser clock.');
  // CommonCLI exposes only hours and minutes. Wait for them to differ before
  // setting the time so the browser cannot send a value earlier in that minute.
  if (companion ? target <= current + 1 : target < current + 60) return false;
  if (companion) {
    const payload = Uint8Array.of(6, 0, 0, 0, 0);
    new DataView(payload.buffer).setUint32(1, target, true);
    if ((await companion.request(payload, 0)).length !== 1) throw Error('Invalid clock write acknowledgement.');
  } else {
    const setClock = `time ${target}`;
    const { text } = commonCliReplyState(await command(setClock), setClock);
    if (!/^OK - clock(?: set)?: /.test(text)) throw Error('The radio rejected the clock update.');
  }
  const updated = await read();
  assertCurrent();
  const earliest = companion ? target : target - target % 60;
  if (updated < earliest || updated > Math.floor(now() / 1000) + 2) throw Error('Radio clock readback did not match.');
  return true;
}
