const CACHE_NAME = 'tnsyr-v8';
const ASSETS = [
  '/',
  '/index.html',
  '/tnsyr-engine.js',
  '/win32-gui.js',
  '/win32-gui-html5.js',
  '/virtual-fs.js',
  '/veriduct-lib.js',
  '/fzstd.js',
  '/sql-wasm.js',
  '/sql-wasm.wasm'
];

self.addEventListener('install', e => {
  self.skipWaiting();
  e.waitUntil(caches.open(CACHE_NAME).then(c => c.addAll(ASSETS)));
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys().then(keys =>
      Promise.all(keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', e => {
  e.respondWith(
    fetch(e.request).then(r => {
      const clone = r.clone();
      caches.open(CACHE_NAME).then(c => c.put(e.request, clone));
      return r;
    }).catch(() => caches.match(e.request))
  );
});
