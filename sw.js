// Keeps the page working offline. It only stores the page's own files; it never sees what you type.
const CACHE='sid-v12';
const FILES=['./','index.html','app.js','manifest.webmanifest','sid-32.png','sid-64.png','sid-180.png','sid-192.png','sid-512.png'];
self.addEventListener('install',e=>{e.waitUntil(caches.open(CACHE).then(c=>c.addAll(FILES)).then(()=>self.skipWaiting()))});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim()))});
self.addEventListener('fetch',e=>{if(e.request.method!=='GET')return;if(new URL(e.request.url).origin!==location.origin)return;const u=new URL(e.request.url);const net=u.origin===location.origin?fetch(u.href,{cache:'no-cache'}):fetch(e.request);e.respondWith(net.then(r=>{const copy=r.clone();caches.open(CACHE).then(c=>c.put(e.request,copy));return r}).catch(()=>caches.match(e.request,{ignoreSearch:true})))});
