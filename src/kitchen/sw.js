self.addEventListener('install', (event) => {
    self.skipWaiting();
});

self.addEventListener('activate', (event) => {
    event.waitUntil(self.clients.claim());
});

// Live order o PIN API sobsomoy server theke fresh anbe
self.addEventListener('fetch', (event) => {
    event.respondWith(fetch(event.request));
});