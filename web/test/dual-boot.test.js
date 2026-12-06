import assert from 'node:assert/strict';
import test from 'node:test';
import { canReadBootSlots, changeBootSlot, checkSlotStorage, completeBootSlotReply, readBootSlots } from '../src/dual-boot.js';

const empty = {active:'-', A:'-', B:'-'};
const two = {active:'A', A:'edcb1234', B:'78787878'};
test('storage checks are read-only and setup requires a successful capacity report', async () => {
  const reply = state => `SLOTSPACE1 state=${state} capacity=8388608 free=7300000 slot=704512 loader=0`;
  const commands = [];
  const options = {expected:{storage:'unchecked'},current(){},observed(){},send:cmd=>{
    commands.push(cmd);
    return reply(cmd === 'ota slots setup' ? 'owned' : 'ready');
  }};
  await assert.rejects(checkSlotStorage({...options,action:'setup'}), /Check the available space/);
  const ready = await checkSlotStorage({...options,action:'check'});
  assert.equal(ready.free,7300000);
  const owned = await checkSlotStorage({...options,action:'setup',expected:ready});
  assert.equal(owned.loader,false);
  assert.deepEqual(commands,['ota slots check','ota slots setup']);
  for (const state of ['occupied','unavailable','full']) {
    const report = await readBootSlots(()=>reply(state));
    assert.equal(report.storage,state);
    await assert.rejects(checkSlotStorage({...options,action:'setup',expected:report}));
  }
  // A previous setup attempt may already have allocated one of the files.
  assert.equal((await readBootSlots(()=>reply('ready').replace('free=7300000','free=900000'))).storage,'ready');
  assert.equal(await readBootSlots(()=>reply('ready').replace('free=7300000','free=9000000')),null);
});
function radio(initial) {
  let state = {...initial};
  let observed = null;
  const calls = [];
  const send = async command => {
    calls.push(command);
    if (command === 'ota slots') return `> DUALBOOT1 active=${state.active} a=${state.A} b=${state.B}\r\n`;
    if (command.startsWith('ota slot save ')) {
      const target = command.at(-1);
      state[target] = state[state.active] || 'abbadada';
      state.active = target;
      return 'OK saved';
    }
    return 'OK rebooting';
  };
  const run = (action, slot, options = {}) => changeBootSlot({
    action, slot, expected:initial, current() {}, observed(value) { observed = value; },
    confirmReplace:()=>assert.fail('unexpected overwrite prompt'), send, ...options,
  });
  return { run, calls, set: value => { state = value; }, readback: () => observed };
}

test('accepts only explicit slot reports from identified nRF52 applications', async () => {
  const device = {publicKey:'a1'.repeat(32), role:'companion', protocol:14};
  assert.equal(canReadBootSlots(device,'nrf52'),true);
  for (const [candidate, architecture] of [[device,'esp32'],[{...device,publicKey:null},'nrf52'],
    [{...device,publicKey:'0'.repeat(64)},'nrf52'],[{...device,role:'bootloader'},'nrf52'],
    [{...device,protocol:13},'nrf52']]) assert.equal(canReadBootSlots(candidate,architecture),false);
  for (const reply of ['DUALBOOT1 unavailable','Unknown command','storage 8 MiB','MOTARBK1',
    'DUALBOOT1 active=A a=- b=-','DUALBOOT1 active=B a=1234 b=00000000',
    'DUALBOOT1 active=- a=- b=-\r\nUnexpected extra line']) assert.equal(await readBootSlots(()=>reply),null);
  assert.deepEqual(await readBootSlots(()=>'ota slots\r\n  -> DUALBOOT1 active=- a=- b=-\r\n'),empty);
  assert.deepEqual(await readBootSlots(()=>'DUALBOOT1 unavailable layout'),{unavailable:'layout'});
  await assert.rejects(radio({unavailable:'layout'}).run('boot','A'),/available firmware slot/);
  assert.equal(completeBootSlotReply('ota slots\r\n', 'ota slots'),false);
  assert.equal(completeBootSlotReply('> OK saved\r\n', 'ota slot save A'),true);
  assert.equal(completeBootSlotReply('> ERR OTA busy or staged\r\n', 'ota slot save A'),true);
});

test('first snapshot saves to an empty slot and reads back the result', async () => {
  const fixture = radio(empty);
  assert.equal(await fixture.run('save','A'),'saved');
  assert.deepEqual(fixture.calls,['ota slots','ota slot save A','ota slots']);
  assert.deepEqual(fixture.readback(),{active:'A',A:'abbadada',B:'-'});
  await assert.rejects(fixture.run('boot','B'),/available firmware slot/);
  await assert.rejects(radio({...two,active:'-'}).run('boot','B'),/available firmware slot/);
  await assert.rejects(radio(two).run('save','B'),/available firmware slot/);
});

test('switch uses the selected image fingerprint and sends a single reboot command', async () => {
  const fixture = radio(two);
  assert.equal(await fixture.run('boot','B'),'rebooting');
  assert.deepEqual(fixture.calls,['ota slots','ota boot B 78787878']);
  await assert.rejects(fixture.run('boot','A'),/available firmware slot/);
  await assert.rejects(fixture.run('boot','anything'),/available firmware slot/);
});

test('replacing a saved slot requires confirmation and matching readback', async () => {
  const fixture = radio({...two,active:'-'});
  assert.equal(await fixture.run('save','B',{confirmReplace:()=>false}),'cancelled');
  assert.deepEqual(fixture.calls,[]);
  assert.equal(await fixture.run('save','B',{confirmReplace:()=>true}),'saved');
  assert.deepEqual(fixture.readback(),{active:'B',A:'edcb1234',B:'abbadada'});
});

test('rejects swapped images, device changes and incomplete writes', async () => {
  const fixture = radio(two);
  fixture.set({...two, B:'bbbbbbbb'});
  await assert.rejects(fixture.run('boot','B'),/saved firmware changed/);
  assert.deepEqual(fixture.calls,['ota slots']);
  let reads = 0;
  await assert.rejects(radio({...two,active:'-'}).run('save','B',{confirmReplace:()=>true,
    current(){ if (++reads === 2) throw Error('disconnected'); }}),/disconnected/);
  const corrupt = radio({...two,active:'-'});
  await assert.rejects(corrupt.run('save','B',{confirmReplace:()=>true, send:command=>
    command==='ota slots'?'DUALBOOT1 active=- a=edcb1234 b=78787878':'OK saved'}),/verify the saved image/);
});

test('a missing reboot acknowledgment remains unconfirmed', async () => {
  let sends = 0;
  await assert.rejects(radio(two).run('boot','B',{send:command=>{
    if (command==='ota slots') return 'DUALBOOT1 active=A a=edcb1234 b=78787878';
    sends++;throw Error('disconnected');
  }}),/Reconnect to check which firmware started/);
  assert.equal(sends,1);
});

test('a damaged or replaced snapshot refreshes slot availability without a second reboot request',async()=>{
  const fixture = radio(two), commands = [];
  await assert.rejects(fixture.run('boot','B',{send:command=>{
    commands.push(command);
    if (commands.length === 1) return 'DUALBOOT1 active=A a=edcb1234 b=78787878';
    if (command === 'ota slots') return 'DUALBOOT1 active=- a=- b=78787878';
    return 'ERR save the running firmware to the other slot first';
  }}),/Review the updated slots/);
  assert.deepEqual(commands,['ota slots','ota boot B 78787878','ota slots']);
  assert.deepEqual(fixture.readback(),{active:'-',A:'-',B:'78787878'});
});
