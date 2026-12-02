import assert from 'node:assert/strict';
import test from 'node:test';
import { getNetworkClock, checkRadioClock, syncRadioClock } from '../src/radio-clock.js';

const epoch = Date.UTC(2026, 11, 2, 16, 32, 27);
const epochSeconds = epoch / 1000;
const networkAt = (time, uncertainty = 0) => () => ({earliest:time,latest:time + uncertainty});
const options = { now:() => 150, assertCurrent:() => {}, networkClock:networkAt(epoch) };

test('sets a behind CommonCLI clock and reads it back', async () => {
  const calls = [];
  const replies = ['> 16:31 - 2/12/2026 UTC', 'OK - clock set: 16:32 - 2/12/2026 UTC', '16:32 - 2/12/2026 UTC'];
  const command = async name => { calls.push(name); return replies.shift(); };
  assert.deepEqual(await syncRadioClock({ ...options, command }), {status:'synced',precision:'minute'});
  assert.deepEqual(calls, ['clock', `time ${epochSeconds}`, 'clock']);
});

test('only a minute confidently ahead of network time needs a reboot', async () => {
  for (const [time,status] of [['16:32','in-sync'], ['16:33','ahead']]) {
    const command = async name => { assert.equal(name, 'clock'); return `${time} - 2/12/2026 UTC`; };
    assert.deepEqual(await syncRadioClock({ ...options, command }), {status,precision:'minute'});
  }
});

test('node and network sampling windows overlap safely across a minute boundary', async () => {
  const boundary = Date.UTC(2026, 11, 2, 16, 33);
  const command = async () => '16:32 - 2/12/2026 UTC';
  const result = await checkRadioClock({...options,command,networkClock:networkAt(boundary + 1300, 300)});
  assert.equal(result.status, 'in-sync');
});

test('UTC is sampled from the network and advanced with elapsed time alone', async () => {
  let tick = 20;
  const clock = await getNetworkClock({
    now:() => tick,
    fetcher:async (url, request) => {
      assert.match(url, /^https:\/\/www\.cloudflare\.com\/cdn-cgi\/trace\?sample=/);
      assert.equal(request.cache,'no-store');
      assert.equal(request.credentials,'omit');
      tick += 400;
      return new Response(`ts=${epochSeconds}.000\n`);
    }
  });
  tick += 250;
  assert.deepEqual(clock(),{earliest:epoch+250,latest:epoch+1650});
  tick += 15000;
  assert.throws(clock, /expired/);
  await assert.rejects(getNetworkClock({fetcher:async()=>new Response('missing time')}), /Network time is unavailable/);
});

test('Companion clock uses the binary get and set protocol with exact readback', async () => {
  const calls = [];
  let clock = epochSeconds - 5;
  const companion = {
    async request(payload, code) {
      calls.push(payload[0]);
      if (payload[0] === 6) {
        assert.equal(code, 0);
        clock = new DataView(payload.buffer).getUint32(1, true);
        return Uint8Array.of(0);
      }
      assert.equal(code, 9);
      const frame = Uint8Array.of(9, 0, 0, 0, 0);
      new DataView(frame.buffer).setUint32(1, clock, true);
      return frame;
    }
  };
  assert.deepEqual(await syncRadioClock({ ...options, companion }), {status:'synced',precision:'second'});
  assert.equal(clock, epochSeconds);
  assert.deepEqual(calls, [5, 6, 5]);
});
