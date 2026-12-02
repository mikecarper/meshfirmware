import { commonCliReplyState } from './common-cli.js';

const coordinates = new Map([['lat',90],['lon',180]]);
const integerLimits = new Map([['path.hash.mode',2],['advert.interval',240],['flood.advert.interval',168]]);
const encoder = new TextEncoder();
const plainText = value => !/[\p{Cc}\p{Cf}\p{Cs}\u2028\u2029]/u.test(value);

function coordinate(text, limit) {
  if (!/^-?(?:\d+(?:\.\d+)?|\.\d+)$/.test(text)) return null;
  const value = Number(text);
  return Number.isFinite(value) && Math.abs(value) <= limit ? value : null;
}

export function advertisedPoint(lat, lon) {
  const latitude = coordinate(String(lat).trim(), 90);
  const longitude = coordinate(String(lon).trim(), 180);
  return latitude === null || longitude === null ? null : { lat:latitude, lon:longitude };
}

export function nodeSetupSteps(action, { lat, lon, owner } = {}) {
  if (action === 'location') {
    const point = advertisedPoint(lat, lon);
    if (!point) throw Error('Enter a valid latitude and longitude or choose a point on the map.');
    return [
      { key:'lat', label:'Latitude', value:point.lat.toFixed(6) },
      { key:'lon', label:'Longitude', value:point.lon.toFixed(6) },
    ];
  }
  if (action === 'owner') {
    const value = owner?.trim();
    if (!value || !plainText(value) || value.includes('|') || encoder.encode(value).length > 119) {
      throw Error('Enter owner info as one line of 1–119 UTF-8 bytes without a vertical bar.');
    }
    return [{ key:'owner.info', label:'Owner info', value }];
  }
  if (action === 'cascadia') {
    return [
      { key:'path.hash.mode', label:'Path hash size', value:'2' },
      { key:'advert.interval', label:'Zero-hop advert interval', value:'0' },
      { key:'flood.advert.interval', label:'Flood advert interval', value:'83' },
    ];
  }
  throw Error('Unknown node setting.');
}

export function nodeSetupReadback(step, raw) {
  const reply = commonCliReplyState(raw, `get ${step.key}`);
  if (reply.state === 'unsupported') throw Error(`${step.label} is unsupported by this firmware.`);
  if (step.key === 'owner.info' && /^(?:get owner\.info\r?\n)?[ \t]*(?:->|>)[ \t]*[\r\n]*$/.test(raw)) return '';
  if (reply.state !== 'complete' || !plainText(reply.text)) throw Error(`Could not read ${step.label} from the radio.`);
  if (step.key === 'owner.info' && encoder.encode(reply.text).length <= 119) return reply.text;
  const limit = coordinates.get(step.key);
  if (limit && coordinate(reply.text, limit) !== null) return reply.text;
  if (integerLimits.has(step.key) && /^\d{1,3}$/.test(reply.text) && Number(reply.text) <= integerLimits.get(step.key)) return reply.text;
  throw Error(`The firmware returned an invalid ${step.label} value.`);
}

export function nodeSetupMatches(step, actual) {
  // MeshCore saves the coordinates as floats and different releases print
  // different precision. Compare the value the radio can represent.
  if (coordinates.has(step.key)) {
    const places = actual.split('.')[1]?.length ?? 0;
    return Math.abs(Number(actual) - Math.fround(Number(step.value))) <= Math.min(.0005, .5 * 10 ** -places) + 1e-8;
  }
  return actual === step.value;
}

export function nodeSetupValue(step, value) {
  if (step.key === 'path.hash.mode') return `${Number(value)+1}-byte`;
  if (step.key === 'advert.interval') return value === '0' ? 'Off' : `${value} min`;
  if (step.key === 'flood.advert.interval') return value === '0' ? 'Off' : `${value} h`;
  return value || 'Empty';
}

export async function saveCompanionLocation({ steps, companion, publicKey, assertCurrent, review, beforeWrite }) {
  const read = async () => {
    assertCurrent();
    const self = await companion.self();
    assertCurrent();
    const identity = Array.from(self.subarray(4, 36), byte => byte.toString(16).padStart(2, '0')).join('');
    if (identity !== publicKey.toLowerCase()) throw Error('The connected Companion identity changed.');
    const view = new DataView(self.buffer, self.byteOffset, self.byteLength);
    const point = [view.getInt32(36, true), view.getInt32(40, true)];
    if (Math.abs(point[0]) > 90e6 || Math.abs(point[1]) > 180e6) throw Error('Invalid advertised location from the Companion.');
    return point;
  };
  const target = steps.map(step => Math.round(Number(step.value) * 1e6));
  const before = await read();
  if (before.every((value, index) => value === target[index])) return 'unchanged';
  const changes = steps.map((step, index) => ({ step, before:(before[index] / 1e6).toFixed(6) }));
  if (!await review(changes)) return 'cancelled';
  if (!(await read()).every((value, index) => value === before[index])) throw Error('The location changed during review. Review it again.');
  beforeWrite();
  const payload = Uint8Array.of(14, 0, 0, 0, 0, 0, 0, 0, 0);
  const payloadView = new DataView(payload.buffer);
  payloadView.setInt32(1, target[0], true);
  payloadView.setInt32(5, target[1], true);
  assertCurrent();
  const reply = await companion.request(payload, 0);
  if (reply.length !== 1 || !(await read()).every((value, index) => Math.abs(value - target[index]) <= 1)) {
    throw Error('The saved Companion location could not be verified.');
  }
  return 'saved';
}
