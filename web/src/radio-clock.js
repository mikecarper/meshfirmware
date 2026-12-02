import { commonCliReplyState } from './common-cli.js';

const clockToleranceMs = 2000;
const networkTimeUrl = 'https://www.cloudflare.com/cdn-cgi/trace';
const latestRadioTime = 0xffffffff;
const monotonicNow = () => performance.now();

export async function getNetworkClock({ fetcher = globalThis.fetch, now = monotonicNow } = {}) {
  try {
    const url = new URL(networkTimeUrl);
    url.searchParams.set('sample', crypto.randomUUID());
    const sent = now();
    const response = await fetcher(url.href, {
      cache:'no-store', credentials:'omit', redirect:'error', referrerPolicy:'no-referrer',
      signal:AbortSignal.timeout(3500),
    });
    if (!response.ok || response.redirected) throw Error();
    const body = await response.text();
    const received = now();
    const timestamp = /^ts=(\d{10}(?:\.\d{1,9})?)\r?$/m.exec(body);
    const epoch = Number(timestamp?.[1]);
    if (!(epoch >= 1577836800 && epoch < latestRadioTime) || received - sent > 3000) throw Error();
    // The server sampled between request and response. Allow one second for
    // edge implementations whose timestamps have only whole-second precision.
    return (sampledAt = now()) => {
      const elapsed = sampledAt - received;
      if (elapsed > 15000) throw Error('Network time sample expired. Try syncing again.');
      return { earliest:epoch * 1000 + elapsed, latest:epoch * 1000 + sampledAt - sent + 1000 };
    };
  } catch {
    throw Error('Network time is unavailable. Check your internet connection and try again.');
  }
}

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

export async function checkRadioClock({ companion, command, assertCurrent, networkClock, now = monotonicNow }) {
  assertCurrent();
  const started = now();
  let epoch, precision;
  if (companion) {
    const reply = await companion.request([5], 9);
    if (reply.length !== 5) throw Error('Invalid radio clock response.');
    epoch = new DataView(reply.buffer, reply.byteOffset, reply.byteLength).getUint32(1, true);
    precision = 'second';
  } else {
    epoch = cliClockMinute(commonCliReplyState(await command('clock'), 'clock').text);
    precision = 'minute';
  }
  assertCurrent();
  const finished = now();
  const { earliest, latest } = networkClock(finished);
  // The node truncates its reading and can sample at any time during its
  // reply. Compare possible ranges so a minute boundary cannot cause a reset.
  const nodeEarliest = epoch * 1000;
  const nodeLatest = nodeEarliest + (precision === 'minute' ? 60000 : 1000) + finished - started;
  const status = nodeEarliest > latest + clockToleranceMs ? 'ahead'
    : nodeLatest < earliest - clockToleranceMs ? 'behind' : 'in-sync';
  return { status, precision };
}

export async function syncRadioClock(options, checked = null) {
  const { companion, command, assertCurrent, networkClock } = options;
  const check = checked ?? await checkRadioClock(options);
  if (check.status !== 'behind') return check;
  assertCurrent();
  const { earliest, latest } = networkClock();
  const target = Math.floor((earliest + latest) / 2000);
  if (!Number.isInteger(target) || target <= 0 || target > latestRadioTime) throw Error('Invalid network time.');
  if (companion) {
    const payload = Uint8Array.of(6, 0, 0, 0, 0);
    new DataView(payload.buffer).setUint32(1, target, true);
    if ((await companion.request(payload, 0)).length !== 1) throw Error('Invalid clock write acknowledgement.');
  } else {
    const setClock = `time ${target}`;
    const { text } = commonCliReplyState(await command(setClock), setClock);
    if (!/^OK - clock(?: set)?: /.test(text)) throw Error('The radio rejected the clock update.');
  }
  const updated = await checkRadioClock(options);
  if (updated.status !== 'in-sync') throw Error('The updated clock could not be verified against network time.');
  return { ...updated, status:'synced' };
}
