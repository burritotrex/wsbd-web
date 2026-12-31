// Shared by the page that asks for the password, the worker, and scripts/publish.ts.

/** Fixed, so that visitors stay logged in when the site is published anew with the same password. */
const SALT = new TextEncoder().encode('wsbd-v3 / dimistcool');
const ROUNDS = 1_000_000;
const NONCE = 12;

/** The bytes of the key. `load` makes them usable. */
async function derive(password) {
  const word = await crypto.subtle.importKey('raw', new TextEncoder().encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  return crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: SALT, iterations: ROUNDS }, word, 256);
}
const load = (bits, usages = ['decrypt']) => crypto.subtle.importKey('raw', bits, 'AES-GCM', false, usages);

/** Every file starts with its own random nonce. */
async function encrypt(key, bytes) {
  const iv = crypto.getRandomValues(new Uint8Array(NONCE));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes));
  const out = new Uint8Array(NONCE + sealed.length);
  out.set(iv);
  out.set(sealed, NONCE);
  return out;
}

const decrypt = (key, buffer) =>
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
const remember = (bits) => store('readwrite', (keys) => keys.put(bits, 'site'));
async function recall() {
  const kept = await store('readonly', (keys) => keys.get('site'));
  if (!kept) return null;
  return kept instanceof CryptoKey ? kept : load(kept); // a CryptoKey is from a visit before the change to bytes
}
const forget = () => store('readwrite', (keys) => keys.delete('site'));
// Answers every request for the site with the decrypted file.
// scripts/publish.ts puts crypt.js in place of the import: not every browser knows modules in a worker.


const HOME = new URL('./', self.location).href;
/** The key and the list of files: path → { name, type }. */
let site = null;
/** Songs are asked for piece by piece; keep the last few files open. */
const recent = new Map();

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));

async function open() {
  const key = await recall();
  if (!key) return null;
  const response = await fetch(`${HOME}files.bin`, { cache: 'no-cache' });
  if (!response.ok) return null;
  try {
    const list = await decrypt(key, await response.arrayBuffer());
    recent.clear();
    return { key, files: JSON.parse(new TextDecoder().decode(list)) };
  } catch {
    await forget(); // the password has been changed
    return null;
  }
}

async function read(path) {
  const file = site.files[path];
  const known = recent.get(file.name);
  if (known) return known;
  const response = await fetch(HOME + file.name);
  if (!response.ok) throw new Error(`${path}: ${response.status}`);
  const bytes = await decrypt(site.key, await response.arrayBuffer());
  recent.set(file.name, bytes);
  if (recent.size > 4) recent.delete(recent.keys().next().value);
  return bytes;
}

async function answer(request, path) {
  // A new visit looks for a new edition of the site.
  if (request.mode === 'navigate' || !site) site = await open();
  if (!site || !(path in site.files)) return fetch(request);
  let bytes;
  try {
    bytes = await read(path);
  } catch {
    // The site has been published anew in the meantime. If that does not help either, ask for the password.
    site = await open();
    if (!site || !(path in site.files)) return fetch(request);
    try { bytes = await read(path); } catch { return fetch(request); }
  }
  const headers = { 'Content-Type': site.files[path].type, 'Accept-Ranges': 'bytes', 'Cache-Control': 'no-store' };
  const range = /^bytes=(\d*)-(\d*)$/.exec(request.headers.get('range') ?? '');
  if (!range || (!range[1] && !range[2])) return new Response(bytes, { headers });
  const size = bytes.byteLength;
  const from = range[1] ? Number(range[1]) : Math.max(0, size - Number(range[2]));
  const to = range[1] && range[2] ? Math.min(Number(range[2]), size - 1) : size - 1;
  if (from > to) return new Response(null, { status: 416, headers: { 'Content-Range': `bytes */${size}` } });
  return new Response(bytes.slice(from, to + 1), { status: 206, headers: { ...headers, 'Content-Range': `bytes ${from}-${to}/${size}` } });
}

self.addEventListener('fetch', (event) => {
  const { request } = event;
  const url = new URL(request.url);
  const here = url.origin + url.pathname;
  if (request.method !== 'GET' || !here.startsWith(HOME)) return;
  event.respondWith(answer(request, decodeURIComponent(here.slice(HOME.length)) || 'index.html'));
});
