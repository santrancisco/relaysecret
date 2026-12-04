// shareUrl.js — pull an object key, region, and (optionally) the fragment
// temp key out of a RelaySecret share URL.
//
// Browser share URLs look like:
//   https://{pages}/?obj={n}day/{hex}&region={us|eu|apac}#{tempKey}
// Room files keep the temp key on the room URL and the object key separate:
//   https://{pages}/tunnel/?tunnelid={16hex}#{sha256(room)}
//   key = 1day/{16hex}/{64hex}
// The README also describes a path form https://{host}/{n}day/{hex}#{tempKey}.
//
// The fragment is the decryption key. Callers that do not need it must pass
// keepFragment: false so this function drops it before returning.

import { KEY_REGEX } from '../util/keys.js';

function safeDecode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

function extractKeyAndRegion(withoutHash) {
  if (!withoutHash) return { key: '', region: '' };
  const bare = withoutHash.trim();
  if (KEY_REGEX.test(bare.toLowerCase())) {
    return { key: bare.toLowerCase(), region: '' };
  }
  let u;
  try {
    u = new URL(bare);
  } catch {
    return { key: '', region: '' };
  }
  const region = (u.searchParams.get('region') || '').toLowerCase();
  const obj = u.searchParams.get('obj') || '';
  if (KEY_REGEX.test(obj.toLowerCase())) {
    return { key: obj.toLowerCase(), region };
  }
  const path = safeDecode(u.pathname.replace(/^\/+/, ''));
  if (KEY_REGEX.test(path.toLowerCase())) {
    return { key: path.toLowerCase(), region };
  }
  return { key: '', region };
}

/**
 * @param {object} args tool arguments
 * @param {{ keepFragment: boolean }} opts
 * When keepFragment is false the fragment and any tempKey argument are not
 * returned. sentTempKeyArg / sentPassword still report that the caller
 * tried to send key material, so the encrypted tool can refuse it.
 */
export function parseShareInput(args, opts) {
  const src = args && typeof args === 'object' ? args : {};
  const urlRaw = typeof src.url === 'string' ? src.url : '';
  const keyArg = typeof src.key === 'string' ? src.key.trim() : '';
  const regionArg = typeof src.region === 'string' ? src.region.trim().toLowerCase() : '';
  const tempKeyArg = typeof src.tempKey === 'string' ? src.tempKey.trim() : '';
  const password = typeof src.password === 'string' ? src.password.trim() : '';

  let fragment = '';
  let fragmentPresent = false;
  let keyFromUrl = '';
  let regionFromUrl = '';

  if (urlRaw) {
    const hash = urlRaw.indexOf('#');
    fragmentPresent = hash >= 0;
    const without = hash >= 0 ? urlRaw.slice(0, hash) : urlRaw;
    if (hash >= 0) fragment = safeDecode(urlRaw.slice(hash + 1)).trim();
    const extracted = extractKeyAndRegion(without);
    keyFromUrl = extracted.key;
    regionFromUrl = extracted.region;
  }

  const key = (keyArg || keyFromUrl).toLowerCase();
  const region = regionArg || regionFromUrl || 'us';
  const keep = !!(opts && opts.keepFragment);

  return {
    key,
    region,
    password,
    tempKey: keep ? (tempKeyArg || fragment) : '',
    fragmentPresent,
    sentTempKeyArg: tempKeyArg.length > 0,
    sentPassword: typeof src.password === 'string' && src.password.length > 0,
  };
}
