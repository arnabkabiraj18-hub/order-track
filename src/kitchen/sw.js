// Kitchen SW v2
self.addEventListener('install', () => {
    self.skipWaiting();
});

self.addEventListener('activate', (event) => {
    event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', (event) => {
    const req = event.request;
    if (req.method !== 'GET') return;

    let url;
    try {
        url = new URL(req.url);
    } catch {
        return;
    }

    // API, Socket.IO polling ar external CDN/fonts bypass koro
    if (
        url.origin !== self.location.origin ||
        url.pathname.includes('/api/') ||
        url.pathname.includes('/socket.io/')
    ) {
        return;
    }

    event.respondWith(
        fetch(req).catch(() => {
            if (req.mode === 'navigate') {
                return new Response(
                    '<h2 style="font-family:sans-serif;text-align:center;margin-top:40px;">Internet connection nei. Online hole refresh korun.</h2>',
                    { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8' } }
                );
            }
            return new Response('', { status: 503, statusText: 'Service Unavailable' });
        })
    );
});