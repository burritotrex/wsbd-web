// Shared by the page that asks for the password, the worker, and scripts/publish.ts.

/** Fixed, so that visitors stay logged in when the site is published anew with the same password. */
const SALT = new TextEncoder().encode('wsbd-v3 / dimistcool');
const ROUNDS = 1_000_000;
const NONCE = 12;

/** The bytes of the key. `load` makes them usable. */
export async function derive(password) {
  const word = await crypto.subtle.importKey('raw', new TextEncoder().encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  return crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: SALT, iterations: ROUNDS }, word, 256);
}
export const load = (bits, usages = ['decrypt']) => crypto.subtle.importKey('raw', bits, 'AES-GCM', false, usages);

/** Every file starts with its own random nonce. */
export async function encrypt(key, bytes) {
  const iv = crypto.getRandomValues(new Uint8Array(NONCE));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes));
  const out = new Uint8Array(NONCE + sealed.length);
  out.set(iv);
  out.set(sealed, NONCE);
  return out;
}

export const decrypt = (key, buffer) =>
  crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(buffer, 0, NONCE) }, key, new Uint8Array(buffer, NONCE));

// Kept as plain bytes: on the iPhone, a worker that reads a finished CryptoKey from here gets null.
const store = (mode, act) => new Promise((resolve, reject) => {
  const open = indexedDB.open('wsbd-lock', 1);
  open.onupgradeneeded = () => open.result.createObjectStore('keys');
  open.onerror = () => reject(open.error);
  open.onsuccess = () => {
    const work = open.result.transaction('keys', mode);
    const request = act(work.objectStore('keys'));
    work.oncomplete = () => { open.result.close(); resolve(request.result); };
    work.onerror = () => reject(work.error);
  };
});
export const remember = (bits) => store('readwrite', (keys) => keys.put(bits, 'site'));
export async function recall() {
  const kept = await store('readonly', (keys) => keys.get('site'));
  if (!kept) return null;
  return kept instanceof CryptoKey ? kept : load(kept); // a CryptoKey is from a visit before the change to bytes
}
export const forget = () => store('readwrite', (keys) => keys.delete('site'));
