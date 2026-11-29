// 복호화된 앱 페이지 ↔ 서비스워커 키 브리지 (서비스워커가 재시작돼 키를 잃었을 때)
navigator.serviceWorker && navigator.serviceWorker.addEventListener('message', (e) => {
  if (e.data && e.data.type === 'need-key' && e.ports[0]) {
    const s = sessionStorage.getItem('lk1');
    e.ports[0].postMessage(s ? Uint8Array.from(atob(s), c => c.charCodeAt(0)) : null);
  }
});
