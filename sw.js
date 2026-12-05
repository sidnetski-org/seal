// Keeps the page working offline. It only stores the page's own files; it never sees what you type.
const CACHE='sid-v50';
const FILES=['./','index.html','app.js','manifest.webmanifest','sid-32.png','sid-64.png','sid-180.png','sid-192.png','sid-512.png'];
self.addEventListener('install',e=>{e.waitUntil(caches.open(CACHE).then(c=>c.addAll(FILES)).then(()=>self.skipWaiting()))});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim()))});
self.addEventListener('fetch',e=>{if(e.request.method!=='GET')return;if(new URL(e.request.url).pathname.endsWith('/version.json'))return;if(new URL(e.request.url).origin!==location.origin)return;const u=new URL(e.request.url);const net=u.origin===location.origin?fetch(u.href,{cache:'no-cache'}):fetch(e.request);e.respondWith(net.then(r=>{const copy=r.clone();caches.open(CACHE).then(c=>c.put(e.request,copy));return r}).catch(()=>caches.match(e.request,{ignoreSearch:true})))});

// Notifications. A push says only what kind of message from Sid is waiting and how many; the words stay in the app.
// The count on the icon is kept here, in a small store of its own, and cleared when the app is opened.
function countDb(){return new Promise((res,rej)=>{const r=indexedDB.open('sid-badge',1);r.onupgradeneeded=()=>r.result.createObjectStore('n');r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error)})}
async function count(add){try{const d=await countDb();return await new Promise(res=>{const t=d.transaction('n','readwrite'),st=t.objectStore('n');const g=st.get('n');g.onsuccess=()=>{const v=add===null?0:Math.min(99,(Number(g.result)||0)+add);st.put(v,'n');t.oncomplete=()=>res(v)};g.onerror=()=>res(0)})}catch(e){return 0}}
const WORDS={reply:'New message',morning:'Your morning list is ready',urgent:'Urgent message',emergency:'Emergency: open Sid now'};
self.addEventListener('push',e=>{e.waitUntil((async()=>{
  let p={};try{p=e.data?e.data.json():{}}catch(x){}
  const kind=Object.prototype.hasOwnProperty.call(WORDS,p.kind)?p.kind:'reply';
  const add=Number.isInteger(p.n)&&p.n>0?Math.min(p.n,99):1;
  const n=await count(add);
  try{if(self.navigator.setAppBadge)await self.navigator.setAppBadge(n)}catch(x){}
  const body=kind==='reply'?(n>1?n+' new messages':'New message'):WORDS[kind];
  await self.registration.showNotification('Sid',{body,tag:kind==='emergency'?'sid-emergency':'sid',renotify:true,requireInteraction:kind==='emergency',icon:'sid-192.png',badge:'sid-192.png'});
  (await self.clients.matchAll({type:'window'})).forEach(c=>c.postMessage({pushed:n}));
})())});
self.addEventListener('message',e=>{if(e.data==='seen')e.waitUntil(count(null))});
self.addEventListener('notificationclick',e=>{e.notification.close();e.waitUntil((async()=>{const cs=await self.clients.matchAll({type:'window',includeUncontrolled:true});for(const c of cs){if('focus' in c)return c.focus()}return self.clients.openWindow('./')})())});
