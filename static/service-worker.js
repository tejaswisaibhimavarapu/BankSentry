const CACHE_NAME = 'banksentry-static-v9';
const STATIC = ['/static/style.css', '/static/app.js', '/static/message-actions.js', '/static/composer-picker.js', '/static/emoji/en.json',
  '/static/gifs/happy.gif', '/static/gifs/thanks.gif', '/static/gifs/sad.gif',
  '/static/gifs/wave.gif', '/static/gifs/celebrate.gif', '/static/gifs/heart.gif', '/static/gifs/laugh.gif', '/static/manifest.json', '/static/icon.svg'];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.addAll(STATIC)));
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    await Promise.all([caches.delete('banksentry-shell-v1'), caches.delete('banksentry-static-v2'), caches.delete('banksentry-static-v3'), caches.delete('banksentry-static-v4'), caches.delete('banksentry-static-v5'), caches.delete('banksentry-static-v6'), caches.delete('banksentry-static-v7'), caches.delete('banksentry-static-v8')]);
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.origin !== self.location.origin || !STATIC.includes(url.pathname)) return;
  event.respondWith(fetch(event.request).catch(async () => (await caches.match(url.pathname)) || Response.error()));
});
