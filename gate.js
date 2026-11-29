(() => {
'use strict';
const $ = (s) => document.querySelector(s);
const msg = (t, err) => { const m = $('#msg'); m.textContent = t; m.className = err ? 'err' : ''; };
const hex = (h) => new Uint8Array(h.match(/../g).map(x => parseInt(x, 16)));
const b64 = (u8) => btoa(String.fromCharCode(...u8));
const unb64 = (s) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const SK = 'lk1';

async function decryptManifest(key) {
  const buf = new Uint8Array(await (await fetch('m.bin', { cache: 'no-cache' })).arrayBuffer());
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, key, buf.slice(12));
  return JSON.parse(new TextDecoder().decode(plain));
}
async function derive(code) {
  const cfg = await (await fetch('k.json', { cache: 'no-cache' })).json();
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(code), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: hex(cfg.salt), iterations: cfg.iter, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, true, ['decrypt']);
}
async function handoff(key, manifest) {
  if (!('serviceWorker' in navigator)) throw new Error('이 브라우저는 지원하지 않아요 (Service Worker 필요)');
  const reg = await navigator.serviceWorker.register('sw.js', { scope: './' });
  await navigator.serviceWorker.ready;
  const sw = reg.active || navigator.serviceWorker.controller;
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', key));
  await new Promise((res, rej) => {
    const ch = new MessageChannel(); const t = setTimeout(() => rej(new Error('연결 시간 초과')), 8000);
    ch.port1.onmessage = () => { clearTimeout(t); res(); };
    sw.postMessage({ type: 'key', raw, manifest }, [ch.port2]);
  });
  try { sessionStorage.setItem(SK, b64(raw)); } catch {}
  location.replace('v/' + location.search + location.hash);  // ?tv=1 같은 보기 설정도 그대로 전달
}
async function unlockWith(key) {
  const manifest = await decryptManifest(key);   // 코드가 틀리면 여기서 실패 (GCM 인증)
  await handoff(key, manifest);
}
$('#f').addEventListener('submit', async (e) => {
  e.preventDefault();
  const code = $('#c').value.trim(); if (!code) return;
  $('#b').disabled = true; msg('여는 중…');
  const t0 = performance.now();
  let key;
  try { key = await derive(code); await decryptManifest(key); }
  catch { $('#b').disabled = false; msg('비밀코드가 맞지 않아요. 다시 입력해 주세요.', true); $('#c').select(); return; }
  try { window.__unlockMs = Math.round(performance.now() - t0); await handoff(key, await decryptManifest(key)); }
  catch (err) { $('#b').disabled = false; msg('열기에 실패했어요: ' + (err.message || err), true); }
});
// 같은 탭에서 다시 열 때 (sessionStorage 에만 보관, 탭 닫으면 사라짐)
const saved = sessionStorage.getItem(SK);
if (saved) {
  msg('여는 중…');
  crypto.subtle.importKey('raw', unb64(saved), 'AES-GCM', true, ['decrypt']).then(unlockWith)
    .catch(() => { sessionStorage.removeItem(SK); msg(''); });
}
})();
