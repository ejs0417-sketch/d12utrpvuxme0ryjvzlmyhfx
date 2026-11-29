'use strict';
let KEY = null, MAN = null;
const BASE = new URL('./', self.registration.scope).href;
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('message', async (e) => {
  if (e.data && e.data.type === 'key') {
    KEY = await crypto.subtle.importKey('raw', e.data.raw, 'AES-GCM', false, ['decrypt']);
    MAN = e.data.manifest || null;
    if (!MAN) MAN = await loadManifest();
    e.ports[0] && e.ports[0].postMessage('ok');
  }
});
async function dec(buf) {
  const u = new Uint8Array(buf);
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.slice(0, 12) }, KEY, u.slice(12));
}
async function loadManifest() {
  const r = await fetch(BASE + 'm.bin', { cache: 'no-cache' });
  return JSON.parse(new TextDecoder().decode(await dec(await r.arrayBuffer())));
}
async function keyFromClient(clientId) {
  const c = clientId && await self.clients.get(clientId);
  const list = c ? [c] : await self.clients.matchAll({ type: 'window' });
  for (const cl of list) {
    const raw = await new Promise((res) => {
      const ch = new MessageChannel(); const t = setTimeout(() => res(null), 3000);
      ch.port1.onmessage = (ev) => { clearTimeout(t); res(ev.data); };
      cl.postMessage({ type: 'need-key' }, [ch.port2]);
    });
    if (raw) { KEY = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']); return true; }
  }
  return false;
}
self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (!url.href.startsWith(BASE + 'v/')) return;            // 게이트·벤더·암호문은 그대로
  e.respondWith(serve(e, url));
});
async function serve(e, url) {
  let sub = decodeURIComponent(url.pathname.slice(new URL(BASE).pathname.length + 2));
  if (sub === '' || sub.endsWith('/')) sub += 'index.html';
  if (sub.startsWith('vendor/')) return fetch(BASE + sub);
  if (!KEY && !(await keyFromClient(e.clientId))) {
    if (e.request.mode === 'navigate') return Response.redirect(BASE + url.search + url.hash, 302);
    return new Response('locked', { status: 403 });
  }
  if (!MAN) MAN = await loadManifest();
  const m = MAN[sub];
  if (!m) return new Response('not found', { status: 404 });
  const r = await fetch(BASE + 'x/' + m.b);
  if (!r.ok) return new Response('blob error', { status: 502 });
  const body = await dec(await r.arrayBuffer());
  const h = { 'Content-Type': m.t, 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow' };
  const range = e.request.headers.get('range');
  if (range) {   // 오디오 등 Range 요청
    const mm = /bytes=(\d*)-(\d*)/.exec(range); const size = body.byteLength;
    let start = mm && mm[1] ? +mm[1] : 0, end = mm && mm[2] ? +mm[2] : size - 1;
    if (mm && !mm[1] && mm[2]) { start = size - +mm[2]; end = size - 1; }
    end = Math.min(end, size - 1);
    return new Response(body.slice(start, end + 1), { status: 206, headers: Object.assign(h, {
      'Content-Range': `bytes ${start}-${end}/${size}`, 'Accept-Ranges': 'bytes', 'Content-Length': String(end - start + 1) }) });
  }
  return new Response(body, { status: 200, headers: Object.assign(h, { 'Accept-Ranges': 'bytes' }) });
}
