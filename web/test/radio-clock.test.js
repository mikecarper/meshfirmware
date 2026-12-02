import assert from 'node:assert/strict';
import test from 'node:test';
import { syncVerifiedRadioClock } from '../src/radio-clock.js';

const browserTime = Date.UTC(2026, 11, 2, 16, 32, 27);
const epochSeconds = browserTime / 1000;
const options = { now:() => browserTime, assertCurrent:() => {} };

test('sets a behind CommonCLI clock and reads it back', async () => {
  const calls = [];
  const replies = ['> 16:31 - 2/12/2026 UTC', 'OK - clock set: 16:32 - 2/12/2026 UTC', '16:32 - 2/12/2026 UTC'];
  const command = async name => { calls.push(name); return replies.shift(); };
  assert.equal(await syncVerifiedRadioClock({ ...options, command }), true);
  assert.deepEqual(calls, ['clock', `time ${epochSeconds}`, 'clock']);
});

test('minute-only readings in the current or a future minute never trigger a write', async () => {
  for (const time of ['16:32', '16:33']) {
    const command = async name => { assert.equal(name, 'clock'); return `${time} - 2/12/2026 UTC`; };
    assert.equal(await syncVerifiedRadioClock({ ...options, command }), false);
  }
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
  assert.equal(await syncVerifiedRadioClock({ ...options, companion }), true);
  assert.equal(clock, epochSeconds);
  assert.deepEqual(calls, [5, 6, 5]);
});
