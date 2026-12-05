{
// Sid: chat and secrets with the owner's agent. Everything is sealed on this device (format SID2) with the phrase
// the owner and Sid share; the relay only ever sees sealed text. See ai-laptop docs/chat-protocol.md.
const $ = id => document.getElementById(id);
const RELAY = 'https://seal-relay.seal-relay.workers.dev';
const ITER = 600000, PREFIX = 'SID2.';
const enc = new TextEncoder(), dec = new TextDecoder();
const hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
function b64u(bytes){let s='';for(const b of bytes)s+=String.fromCharCode(b);return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')}
function unb64u(str){str=str.replace(/-/g,'+').replace(/_/g,'/');while(str.length%4)str+='=';const bin=atob(str);const out=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)out[i]=bin.charCodeAt(i);return out}
const norm = p => p.normalize('NFC').trim();

// ---- The remembered key (non-extractable; the phrase itself is never stored) ----
let saved = null; // {base, fp}
// Opens whatever version is there (an older copy of the app may have made it), adding missing stores only.
let dbP = null;
function db(){
  if(dbP) return dbP;
  const open = v => new Promise((res,rej)=>{const r=v?indexedDB.open('seal',v):indexedDB.open('seal');r.onupgradeneeded=()=>{const d=r.result;if(!d.objectStoreNames.contains('k'))d.createObjectStore('k');if(!d.objectStoreNames.contains('chat'))d.createObjectStore('chat',{keyPath:'id'})};r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error);r.onblocked=()=>rej(new Error('blocked'))});
  dbP = open().then(d => { if(d.objectStoreNames.contains('k') && d.objectStoreNames.contains('chat')) return d; const v=d.version+1; d.close(); return open(v) });
  dbP.then(d => { d.onversionchange = () => { d.close(); dbP = null } }, () => { dbP = null });
  return dbP;
}
// Opened chat messages are kept on this device for 90 days, so the conversation opens at once. They are as readable
// as the remembered key already makes them; "Disconnect this device" deletes them.
const KEEP=90*864e5;
async function chatAll(){try{const d=await db();return await new Promise(res=>{const q=d.transaction('chat').objectStore('chat').getAll();q.onsuccess=()=>res(q.result||[]);q.onerror=()=>res([])})}catch(e){return []}}
async function chatPut(rec){try{const d=await db();d.transaction('chat','readwrite').objectStore('chat').put(rec)}catch(e){}}
async function chatWipe(){try{const d=await db();await new Promise(res=>{const t=d.transaction(['chat','k'],'readwrite');t.objectStore('chat').clear();t.objectStore('k').delete('seq');t.oncomplete=res;t.onerror=res})}catch(e){}}
async function kGet(key){try{const d=await db();return await new Promise(res=>{const q=d.transaction('k').objectStore('k').get(key);q.onsuccess=()=>res(q.result||null);q.onerror=()=>res(null)})}catch(e){return null}}
async function kPut(key,v){try{const d=await db();d.transaction('k','readwrite').objectStore('k').put(v,key)}catch(e){}}
async function dbGet(strict){try{const d=await db();return await new Promise((res,rej)=>{const q=d.transaction('k').objectStore('k').get('phrase');q.onsuccess=()=>res(q.result||null);q.onerror=()=>strict?rej(q.error):res(null)})}catch(e){if(strict)throw e;return null}}
async function dbPut(v){const d=await db();await new Promise((res,rej)=>{const t=d.transaction('k','readwrite');t.objectStore('k').put(v,'phrase');t.oncomplete=res;t.onerror=()=>rej(t.error)})}
async function dbDel(){try{const d=await db();await new Promise(res=>{const t=d.transaction('k','readwrite');t.objectStore('k').delete('phrase');t.oncomplete=res;t.onerror=res})}catch(e){}}
async function fingerprint(p){const h=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode('SID-check|'+p)));return Array.from(h.slice(0,4),b=>b.toString(16).padStart(2,'0')).join('').toUpperCase().replace(/(.{4})/,'$1-')}
async function keyFrom(base,salt){return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:ITER},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}

// ---- Sealing ----
async function sealWith(label, body){const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12));const key=await keyFrom(saved.base,salt);const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(label)},key,enc.encode(JSON.stringify(body))));const all=new Uint8Array(28+ct.length);all.set(salt,0);all.set(iv,16);all.set(ct,28);return PREFIX+b64u(all)}
async function openWith(label, sealed){const t=String(sealed).replace(/\s+/g,'');if(!t.startsWith(PREFIX))return null;let all;try{all=unb64u(t.slice(PREFIX.length))}catch(e){return null}if(all.length<45)return null;try{const key=await keyFrom(saved.base,all.slice(0,16));return JSON.parse(dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:all.slice(16,28),additionalData:enc.encode(label)},key,all.slice(28))))}catch(e){return null}}
const newId = () => hex(crypto.getRandomValues(new Uint8Array(16)));


// ---- Chat key (SID3): the slow phrase step once per device, then each message opens in milliseconds ----
const SEND3 = true;
let chatKeyP = null;
function chatKey(){ if(!chatKeyP) chatKeyP = crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:enc.encode('seal-chat-key-v1'),iterations:ITER},saved.base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']); return chatKeyP }
async function seal3(label, body){const iv=crypto.getRandomValues(new Uint8Array(12));const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(label)},await chatKey(),enc.encode(JSON.stringify(body))));const all=new Uint8Array(12+ct.length);all.set(iv,0);all.set(ct,12);return 'SID3.'+b64u(all)}
async function open3(label, sealed){const t=String(sealed).replace(/\s+/g,'');if(!t.startsWith('SID3.'))return null;let all;try{all=unb64u(t.slice(5))}catch(e){return null}if(all.length<29)return null;try{return JSON.parse(dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:all.slice(0,12),additionalData:enc.encode(label)},await chatKey(),all.slice(12))))}catch(e){return null}}
async function openChat(dir, c){ return String(c).startsWith('SID3.') ? open3('SID3|chat|'+dir, c) : openWith('SID2|chat|'+dir, c) }

// ---- Relay ----
let relayTok = null;
async function tok(){if(!relayTok){const hk=await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:enc.encode('seal-relay-token-v1'),iterations:ITER},saved.base,{name:'HMAC',hash:'SHA-256',length:256},false,['sign']);relayTok=hex(new Uint8Array(await crypto.subtle.sign('HMAC',hk,enc.encode('seal-relay'))))}return relayTok}
async function post(c){const r=await fetch(RELAY+'/m',{method:'POST',headers:{'content-type':'application/json','x-seal-token':await tok()},body:JSON.stringify({to:'sid',c})});if(!r.ok)throw new Error('the relay answered '+r.status)}

// ---- Conversation ----
const seen = new Set(), receipts = new Set(); let latestState = 0, sidState = null;
// Shown just above the message box, like a "typing" line: the task, how long so far, and the step Sid is on now.
function drawState(){
  const el = $('sidstate'); if(!sidState){ el.textContent=''; return }
  el.textContent = '';
  // The dot is red and blinks as the ThinkPad's lid dot does, from Sid's newest `light` (owner, 3 Dec).
  const dot = document.createElement('span'); dot.className = 'dot' + (sidState.light ? ' l-' + sidState.light : ''); dot.setAttribute('aria-hidden','true');
  if(sidState.light === 'stopped'){ el.append(dot, 'Sid has stopped'); return }
  if(sidState.light === 'waiting'){ el.append(dot, 'Sid is waiting for you'); return }
  if(sidState.idle){ if(sidState.light) el.append(dot); el.append('Sid is free'); return }
  const min = sidState.since ? Math.max(0, Math.floor((Date.now() - sidState.since) / 60000)) : -1;
  const so = min < 0 ? '' : min < 1 ? ' · just started' : min < 60 ? ' · '+min+' min so far' : ' · '+Math.floor(min/60)+' h '+(min%60)+' min so far';
  el.append(dot, 'Sid is ' + (sidState.doing ? lower(sidState.doing) : 'working') + so);
  if(sidState.step){ const n = document.createElement('span'); n.className = 'now'; n.textContent = 'Now: ' + lower(sidState.step); el.appendChild(n) }
}
function lower(t){ return t && /^[A-Z][a-z]/.test(t) ? t[0].toLowerCase() + t.slice(1) : t }
setInterval(drawState, 30000);
const LIGHTS = ['idle','busy','bg','worker','waiting','stopped'];
const QUIET = ['answer','confirm','idea','checkins','quiet','propose','set','resend'];
let seq = {sid:0, owner:0}, live = false, gen = 0;
// Errors stay until dismissed, with the time, so they can be read and screenshotted; other notes may be replaced.
let pinned = false;
function status(text, bad){
  const el=$('status');
  if(bad){
    pinned = true; el.textContent=''; el.classList.add('bad');
    const t=document.createElement('span'); t.textContent=text+' ('+new Date().toLocaleTimeString('en-NZ',{hour:'numeric',minute:'2-digit',second:'2-digit'})+')';
    const b=document.createElement('button'); b.type='button'; b.className='link'; b.textContent='Dismiss'; b.onclick=()=>{pinned=false; el.textContent=''; el.classList.remove('bad')};
    el.append(t,' ',b); return;
  }
  if(pinned) return; el.textContent=text||''; el.classList.remove('bad');
}
function nearBottom(){const m=$('main');return m.scrollHeight-m.scrollTop-m.clientHeight<80}
function show(m, mine, restored){
  const restored_ = restored;
  if(seen.has(m.id)) return; seen.add(m.id);
  if(!mine && typeof m.snapshot === 'string'){ takeSnapshot(m); return }
  if(mine && !m.shown) m.shown = shownFor(m);
  if(mine && m.control === 'answer' && typeof m.card === 'string' && typeof m.v === 'string' && typeof m.choice === 'string'){ answered[m.card] = {v:m.v, choice:m.choice, note:str(m.note, 2000), at:Date.parse(m.at) || Date.now()}; if(!restored_){ kPut('answered', answered); drawPanel() } }
  if(mine && m.control === 'confirm'){ for(const it of (Array.isArray(m.items) ? m.items : [m])) if(isObj(it) && typeof it.card === 'string' && answered[it.card] && answered[it.card].v === it.v) answered[it.card].confirmed = true; if(!restored_){ kPut('answered', answered); drawPanel() } }
  // What Sid can take comes from its status messages only; a status without `caps` means none.
  if(!mine && (m.status === 'idle' || m.status === 'busy') && !m.snapshot){ const t = Date.parse(m.at) || 0;
    if(t >= capsAt && t <= Date.now() + 300000){ capsAt = t; sidCaps = Array.isArray(m.caps) ? m.caps.filter(x => typeof x === 'string') : []; if(!restored_) kPut('caps', {at:m.at, caps:sidCaps}); attachUI() } }
  // Answers, confirmations and idea changes update the panel; they are not part of the conversation (owner, 5 Dec).
  if(mine && QUIET.includes(m.control)) return;
  const statusOnly = !mine && m.value === '' && m.status && typeof m.receipt !== 'string';
  if(!restored && !statusOnly) chatPut({id:m.id, mine:!!mine, at:m.at, value:m.value, urgent:!!m.urgent, control:m.control||null, receipt:typeof m.receipt==='string'?m.receipt:null, status:m.status||null, doing:typeof m.doing==='string'?m.doing:null, eta:m.eta===undefined?null:m.eta, since:typeof m.since==='string'?m.since:null, shown:m.shown||null, files:mine && Array.isArray(m.localFiles) ? m.localFiles : null, ok:false});
  if(!mine && (m.status === 'idle' || m.status === 'busy')){
    const t = Date.parse(m.at) || 0;
    if(t >= latestState){ latestState = t;
      const doing = typeof m.doing === 'string' ? m.doing.slice(0,80) : '';
      // How long Sid has been at it is a fact; an estimate is a guess, so the line shows the time so far.
      const since = Date.parse(typeof m.since === 'string' ? m.since : m.at) || 0;
      const step = typeof m.step === 'string' ? m.step.slice(0,100) : '';
      const light = LIGHTS.includes(m.light) ? m.light : '';
      sidState = m.status === 'idle' ? {idle:true, light} : {doing, since, step, light}; drawState();
      if(!restored) kPut('state', {at:m.at, status:m.status, doing:m.doing, since:m.since, step:m.step, light:m.light});
    }
  }
  if(!mine && m.value === '' && m.status && typeof m.receipt !== 'string') return;
  if(!mine && typeof m.receipt === 'string'){
    const own=$('log').querySelector('[data-id="'+CSS.escape(m.receipt)+'"]');
    if(own) markReceived(own); else receipts.add(m.receipt);
    return;
  }
  $('empty').hidden = true;
  const stick = nearBottom();
  const el = document.createElement('div'); el.className = 'msg ' + (mine ? 'owner' : 'sid'); el.dataset.id = m.id;
  const t = Date.parse(m.at) || 0; el.dataset.t = String(t);
  if(m.urgent || m.control === 'stop') el.classList.add('urgent');
  const body = document.createElement('div'); body.className = 'body';
  body.textContent = m.control === 'stop' ? 'Stop requested' : (m.shown || m.value); el.appendChild(body);
  if(!m.value && !m.shown && m.control !== 'stop') body.hidden = true;
  if(Array.isArray(m.localFiles) && m.localFiles.length) el.insertBefore(filesView(m.localFiles), body);
  const meta = document.createElement('div'); meta.className = 'meta';
  meta.textContent = (m.urgent ? 'Urgent · ' : '') + (t ? new Date(t).toLocaleString('en-NZ',{weekday:'short',hour:'numeric',minute:'2-digit'}) : '');
  el.appendChild(meta);
  const after = [...$('log').querySelectorAll('.msg')].find(x => Number(x.dataset.t) > t);
  $('log').insertBefore(el, after || null);
  if(mine && receipts.has(m.id)) markReceived(el);
  if(!mine && !restored && typeof chatVisible === 'function' && !chatVisible()){ chatUnread = true; markChatDot() }
  if(stick || mine) $('main').scrollTop = $('main').scrollHeight;
}
function markReceived(el){if(el.dataset.ok)return;el.dataset.ok='1';chatAll().then(a=>{const r=a.find(x=>x.id===el.dataset.id);if(r&&!r.ok){r.ok=true;chatPut(r)}});const meta=el.querySelector('.meta');if(meta)meta.textContent+=' ✓'}
async function readQueue(q, g){
  const r = await fetch(RELAY+'/m?to='+q+'&after='+seq[q]+(q==='sid'?'&wait=0':''), {cache:'no-store', headers:{'x-seal-token':await tok()}});
  if(r.status === 429){ const e = new Error('busy'); e.wait = 30000; throw e }
  if(!r.ok) throw new Error('the relay answered '+r.status);
  const j = await r.json(); if(g !== gen) return;
  for(const it of (j.messages||[])){
    const n = Number(it.seq); if(Number.isFinite(n) && n > seq[q]) seq[q] = n;
    const m = await openChat(q==='owner' ? 'sid>owner' : 'owner>sid', it.c);
    const want = q==='owner' ? ['sid','owner'] : ['owner','sid'];
    if(m && m.from===want[0] && m.to===want[1] && m.for==='chat' && typeof m.id==='string' && typeof m.value==='string') show(m, q==='sid');
  }
  kPut('seq', seq);
}
async function loop(g){
  let fails = 0;
  try{ await readQueue('sid', g) }catch(e){}
  while(live && g === gen && !document.hidden){
    const t0 = Date.now();
    try{ await readQueue('owner', g); fails = 0; if(g===gen) status('') }
    catch(e){
      fails++;
      if(e.wait){ await new Promise(r=>setTimeout(r, e.wait)); continue }
      status('Can’t reach Sid right now. Trying again. Email sid@sidnetski.com if it stays down.', true);
      await new Promise(r=>setTimeout(r, Math.min(30000, 2000*fails)));
    }
    // Never ask the relay more than about once every 2 seconds, even if it answers at once.
    const spent = Date.now() - t0; if(spent < 2000) await new Promise(r=>setTimeout(r, 2000 - spent));
  }
}
let restored = false;
async function restore(){
  if(restored) return; restored = true;
  const all = (await chatAll()).filter(r => Date.now() - (Date.parse(r.at)||0) < KEEP);
  all.sort((a,b) => (Date.parse(a.at)||0) - (Date.parse(b.at)||0));
  for(const r of all) if(!(r.mine && QUIET.includes(r.control))) show({id:r.id, at:r.at, value:r.value, urgent:r.urgent, control:r.control, receipt:r.receipt||undefined, status:r.status||undefined, doing:r.doing||undefined, eta:r.eta===null?undefined:r.eta, since:r.since||undefined, shown:r.shown||undefined, localFiles:r.files||undefined}, r.mine, true);
  for(const r of all) if(r.ok){ const el=$('log').querySelector('[data-id="'+CSS.escape(r.id)+'"]'); if(el) markReceived(el) }
  const up = await kGet('uploading'); if(Array.isArray(up) && up.length){ kPut('uploading', null); tok().then(t => { for(const id of up) if(/^[0-9a-f]{32}$/.test(id)) fetch(RELAY + '/f?to=sid&id=' + id, {method:'DELETE', headers:{'x-seal-token':t}}).catch(() => {}) }).catch(() => {}) }
  const cp = await kGet('caps'); if(cp && Array.isArray(cp.caps) && (Date.parse(cp.at) || 0) >= capsAt && (Date.parse(cp.at) || 0) <= Date.now() + 300000){ capsAt = Date.parse(cp.at) || 0; sidCaps = cp.caps; attachUI() }
  const st = await kGet('state'); if(st && st.at) show({id:'state-'+st.at, from:'sid', at:st.at, value:'', status:st.status, doing:st.doing, since:st.since, step:st.step, light:st.light}, false, true);
  try{
    for(const k of Object.keys(snaps)){ const v = await kGet('snap-'+k); if(v && !snaps[k] && Array.isArray(v.items)) snaps[k] = {at:Number(v.at)||0, updated:v.updated, ...clean(k, v.items, v), settings:k === 'settings' ? cleanSettings(v.settings) : null, usage:k === 'usage' ? cleanUsage(v.usage) : null} }
    const a = await kGet('answered'); if(a && typeof a === 'object') for(const id of Object.keys(a)) if(a[id] && typeof a[id].v === 'string' && !answered[id]) answered[id] = {v:a[id].v, choice:String(a[id].choice), note:str(a[id].note, 2000), at:Number(a[id].at) || 0, confirmed:a[id].confirmed === true};
    const pp = await kGet('partial'); if(pp && typeof pp === 'object') for(const key of Object.keys(pp)) if(!partial[key]) partial[key] = pp[key];
  }catch(e){}
  drawPanel();
  setTimeout(askMissing, 20000);   // after the relay has delivered what it holds
  const s = await kGet('seq'); if(s && typeof s.sid==='number' && typeof s.owner==='number') seq = s;
  $('main').scrollTop = $('main').scrollHeight;
}
async function start(){ if(!saved) return; live = true; const g = ++gen; await restore(); if(g === gen) loop(g) }
function stop(){ live = false; gen++ }
function clearLog(){ stop(); seen.clear(); receipts.clear(); [...$('log').querySelectorAll('.msg')].forEach(x=>x.remove()); $('empty').hidden=false }

async function send(value, extra, shown, localFiles){
  // The envelope's own fields come last, so nothing in `extra` can replace the message's id or direction.
  const body = {...(extra||{}), from:'owner', to:'sid', at:new Date().toISOString(), for:'chat', id:newId(), value};
  const c = SEND3 ? await seal3('SID3|chat|owner>sid', body) : await sealWith('SID2|chat|owner>sid', body);
  await post(c); show({...body, ...(shown ? {shown} : {}), ...(localFiles ? {localFiles} : {})}, true);
}
// Composer: grows with the text; Enter sends, Shift-Enter adds a line.
function fit(){const i=$('input');i.style.height='auto';i.style.height=Math.min(i.scrollHeight, window.innerHeight*0.4)+'px';$('send').disabled=!i.value.trim() && !pending.length || uploading}
$('input').addEventListener('input', fit);
$('input').addEventListener('keydown', e => { if(e.key==='Enter' && !e.shiftKey && !e.isComposing){ e.preventDefault(); $('composer').requestSubmit() } });
$('composer').addEventListener('submit', async e => {
  e.preventDefault(); const v = $('input').value; if((!v.trim() && !pending.length) || !saved || uploading) return;
  if(pending.length){ await sendFiles(v); return }
  const urgent = $('urgent').checked; $('input').value=''; $('urgent').checked=false; fit();
  try{ await send(v, urgent ? {urgent:true} : null); status('') }
  catch(err){ if(!$('input').value){ $('input').value=v; $('urgent').checked=urgent; fit() } status('Not sent: '+(err.message||'an error')+'. Your message is back in the box; try again, or email sid@sidnetski.com.', true) }
  finally{ $('input').focus() }
});
// ---- Attachments (owner, 5 December): files sealed on this device in 1 MiB chunks, sent through the relay. ----
// Design: seal-relay docs/attachments.md. Offered only while Sid's latest status says it can take them ("files1").
let sidCaps = [], capsAt = 0, pending = [], uploading = null;
const MIB = 1048576, MAX_FILES = 5, MAX_SIZE = 10 * MIB;
function attachUI(){ const on = sidCaps.includes('files1'); $('attach').hidden = !on; if(!on && !uploading){ pending = []; drawPending() } fit() }
// Sizes in decimal units, as Sid reports them: 1 kB = 1000 bytes.
const kb = n => n < 1000 ? n + ' bytes' : n < 1e6 ? Math.round(n / 1000) + ' kB' : (n / 1e6).toFixed(1) + ' MB';
function addFiles(list){
  if(!sidCaps.includes('files1') || uploading) return;
  for(const f of list){
    if(pending.length >= MAX_FILES){ status('At most ' + MAX_FILES + ' files at a time.', true); break }
    if(f.size > MAX_SIZE){ status('"' + f.name + '" is ' + kb(f.size) + '; the limit is 10 MiB (10.5 MB) a file.', true); continue }
    pending.push({file:f, url:/^image\//.test(f.type) ? URL.createObjectURL(f) : ''});
  }
  drawPending(); fit();
}
// The name (shortened if long, whole on hover) and the size, on one line.
function capOf(name, size){ const c = document.createElement('div'); c.className = 'cap'; const n = document.createElement('span'); n.className = 'nm'; n.textContent = name; n.title = name; const z = document.createElement('span'); z.textContent = ' · ' + kb(size); c.append(n, z); return c }
function filesView(files){
  const box = document.createElement('div'); box.className = 'files';
  for(const f of files){
    const item = document.createElement('div'); item.className = 'file';
    if(f.thumb && f.thumb.byteLength){ const img = document.createElement('img'); img.alt = f.name; const u = URL.createObjectURL(new Blob([f.thumb], {type:'image/jpeg'})); img.onload = img.onerror = () => URL.revokeObjectURL(u); img.src = u; item.appendChild(img) }
    item.appendChild(capOf(f.name, f.size));
    box.appendChild(item);
  }
  return box;
}
function drawPending(){
  const box = $('pending'); box.textContent = ''; box.hidden = !pending.length;
  pending.forEach((p, i) => {
    const item = document.createElement('div'); item.className = 'file';
    if(p.url){ const img = document.createElement('img'); img.src = p.url; img.alt = p.file.name; item.appendChild(img) }
    item.appendChild(capOf(p.file.name, p.file.size));
    if(!uploading){ const x = document.createElement('button'); x.type = 'button'; x.className = 'link'; x.textContent = 'Remove'; x.setAttribute('aria-label', 'Remove ' + p.file.name);
      x.onclick = () => { if(p.url) URL.revokeObjectURL(p.url); pending.splice(i, 1); drawPending(); fit() }; item.appendChild(x) }
    box.appendChild(item);
  });
  if(uploading){ const c = document.createElement('button'); c.type = 'button'; c.className = 'link'; c.textContent = 'Cancel'; c.onclick = () => { if(!uploading) return; uploading.cancelled = true; try{ uploading.ctl && uploading.ctl.abort() }catch(e){} }; box.appendChild(c) }
}
// A small JPEG thumbnail, kept as bytes (some iPhones cannot store files in the app's database).
async function thumbOf(file){
  if(!/^image\//.test(file.type) || typeof createImageBitmap !== 'function') return null;
  try{ const bm = await createImageBitmap(file), k = Math.min(1, 320 / Math.max(bm.width, bm.height)), c = document.createElement('canvas');
    c.width = Math.max(1, Math.round(bm.width * k)); c.height = Math.max(1, Math.round(bm.height * k)); c.getContext('2d').drawImage(bm, 0, 0, c.width, c.height); bm.close && bm.close();
    const b = await new Promise(res => c.toBlob(res, 'image/jpeg', .8)); return b ? new Uint8Array(await b.arrayBuffer()) : null }catch(e){ return null }
}
async function sealChunk(id, i, n, bytes){
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM', iv, additionalData:enc.encode('SID3|file|owner>sid|' + id + '|' + i + '|' + n)}, await chatKey(), bytes));
  const out = new Uint8Array(12 + ct.length); out.set(iv, 0); out.set(ct, 12); return out;
}
async function putChunk(id, i, n, body, job){
  const waits = [10000, 30000, 60000];
  for(let attempt = 0; ; attempt++){
    if(job.cancelled) throw new Error('cancelled');
    let r; job.ctl = new AbortController();
    try{ r = await fetch(RELAY + '/f?to=sid&id=' + id + '&i=' + i + '&of=' + n, {method:'PUT', headers:{'content-type':'application/octet-stream', 'x-seal-token':await tok()}, body, signal:job.ctl.signal}) }catch(e){ r = null }
    if(job.cancelled) throw new Error('cancelled');
    if(r && r.ok) return;
    if(r && r.status === 413) throw new Error('a piece was too large (a fault in the app)');
    if(r && r.status === 429){ const j = await r.json().catch(() => ({})); if(j.error === 'queue full') throw new Error('the relay is full; try again in an hour') }
    if(attempt >= 3) throw new Error(r ? 'the relay answered ' + r.status : 'the relay could not be reached');
    const until = Date.now() + (r && r.status === 429 ? waits[Math.min(attempt, 2)] : 2000 * (attempt + 1));
    while(Date.now() < until && !job.cancelled) await new Promise(res => setTimeout(res, 250));
  }
}
async function sendFiles(text){
  const job = uploading = {cancelled:false}, sent = [], local = [], urgent = $('urgent').checked;
  drawPending(); fit();
  const total = pending.reduce((a, p) => a + Math.max(1, Math.ceil(p.file.size / MIB)), 0); let done = 0;
  try{
    for(const p of pending){
      const buf = new Uint8Array(await p.file.arrayBuffer()), id = hex(crypto.getRandomValues(new Uint8Array(16))), n = Math.max(1, Math.ceil(buf.length / MIB));
      if(buf.length > MAX_SIZE) throw new Error('"' + p.file.name + '" is now over 10 MB');
      sent.push(id); kPut('uploading', sent.slice());
      for(let i = 0; i < n; i++){
        await putChunk(id, i, n, await sealChunk(id, i, n, buf.subarray(i * MIB, Math.min(buf.length, (i + 1) * MIB))), job);
        status('Sending files: ' + Math.round(++done / total * 100) + '%');
      }
      const sha = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', buf)));
      local.push({id, name:Array.from(p.file.name).slice(0, 200).join(''), type:(p.file.type || 'application/octet-stream').slice(0, 100), size:buf.length, chunks:n, sha256:sha, thumb:await thumbOf(p.file)});
    }
    // `at` is stamped now, after the last piece is acknowledged: Sid refuses a message older than 10 minutes.
    const files = local.map(({thumb, ...f}) => f);
    if(job.cancelled) throw new Error('cancelled');
    job.posting = true;   // from here the message may reach Sid even if the reply is lost, so its pieces are kept
    await send(text, {files, ...(urgent ? {urgent:true} : {})}, null, local);
    $('input').value = ''; $('urgent').checked = false; pending.forEach(p => p.url && URL.revokeObjectURL(p.url)); pending = []; status('');
  }catch(err){
    if(!job.posting){ let t = null; try{ t = await tok() }catch(e){} if(t) for(const id of sent) fetch(RELAY + '/f?to=sid&id=' + id, {method:'DELETE', headers:{'x-seal-token':t}}).catch(() => {}) }
    status(job.cancelled ? 'Not sent: cancelled.' : job.posting ? 'The files went up but the message may not have reached Sid (' + (err.message || 'an error') + '). Ask Sid before sending again.' : 'Not sent: ' + (err.message || 'an error') + '. Your files and message are still here; try again.', !job.cancelled);
  }finally{ uploading = null; kPut('uploading', null); drawPending(); fit(); $('input').focus() }
}
$('attach').onclick = () => $('file').click();
$('file').onchange = () => { addFiles([...$('file').files]); $('file').value = '' };
$('input').addEventListener('paste', e => { const fs = [...(e.clipboardData ? e.clipboardData.files : [])]; if(fs.length && sidCaps.includes('files1')){ e.preventDefault(); addFiles(fs) } });
for(const t of [$('composer'), $('log')]){
  t.addEventListener('dragover', e => { if(sidCaps.includes('files1') && e.dataTransfer && [...e.dataTransfer.types].includes('Files')){ e.preventDefault(); $('composer').classList.add('drop') } });
  t.addEventListener('dragleave', () => $('composer').classList.remove('drop'));
  t.addEventListener('drop', e => { $('composer').classList.remove('drop'); if(e.dataTransfer && e.dataTransfer.files.length && sidCaps.includes('files1')){ e.preventDefault(); addFiles([...e.dataTransfer.files]) } });
}
$('side-stop').onclick = () => $('stop').click();
$('side-secrets').onclick = () => { closeSide(); $('open-secrets').click() };
$('stop').onclick = async () => {
  if(!saved) return; $('stop').disabled = true;
  try{ await send('', {control:'stop'}); status('Stop sent. Sid stops at once and reports.') }
  catch(err){ status('Stop not sent: '+(err.message||'an error')+'. Email sid@sidnetski.com, or switch the laptop off.', true) }
  finally{ $('stop').disabled = false }
};

// ---- The panel: Decide, Work and Ideas (ai-laptop docs/owner-loop.md) ----
// Sid sends each as a sealed snapshot that replaces the last one; nothing here is kept in the conversation. The
// owner's answers and ideas go back as sealed owner messages. Everything is drawn as text, never as markup.
const snaps = {cards:null, work:null, ideas:null, settings:null, projects:null, usage:null}, partial = Object.create(null), answered = Object.create(null);
let tab = 'projects', again = Object.create(null), othering = null, noting = null, focusNext = false, sending = false, lastSig = '';
// What the owner has typed in the panel survives a redraw (a new snapshot can arrive mid-sentence).
const drafts = Object.create(null);
function keep(input, key){ input.value = drafts[key] || ''; input.addEventListener('input', () => { drafts[key] = input.value }); return input }
function shownFor(m){
  if(m.control === 'confirm') return 'Decision confirmed' + (typeof m.choice === 'string' ? ': ' + m.choice : Array.isArray(m.items) ? ': ' + m.items.length + ' decisions' : '');
  if(m.control === 'answer') return 'Decision answered: ' + (m.choice === 'other' ? 'something else' : m.choice) + (m.note ? '\n' + m.note : '');
  if(m.control === 'idea') return m.op === 'add' ? 'Idea added: ' + m.title : m.op === 'comment' ? 'Comment on an idea: ' + m.text : m.op === 'order' ? 'Ideas reordered' : 'Idea changed';
  return '';
}
// Only well-formed content is kept: anything else is dropped here, so drawing never meets a surprise.
const isObj = v => v && typeof v === 'object' && !Array.isArray(v);
function clean(k, items, first){
  const out = {items:[], next:[], done:[]};
  for(const it of items){
    if(!isObj(it)) continue;
    if(k === 'cards'){
      if(typeof it.id !== 'string' || typeof it.v !== 'string' || typeof it.question !== 'string' || !Array.isArray(it.options)) continue;
      const labels = new Set(), options = [];
      for(const o of it.options){ if(!isObj(o) || typeof o.label !== 'string') continue; const l = o.label.trim().slice(0, 200); if(!l || l.toLowerCase() === 'other' || labels.has(l)) continue; labels.add(l); options.push({label:l, for:str(o.for), against:str(o.against)}) }
      if(options.length < 2) continue;
      out.items.push({id:it.id.slice(0, 64), v:it.v.slice(0, 64), kind:str(it.kind, 30), door:it.door === 'two-way' ? 'two-way' : 'one-way', undo:str(it.undo, 300), rec:labels.has(str(it.rec, 200).trim()) ? str(it.rec, 200).trim() : '', question:it.question.slice(0, 600), options, cost_of_waiting:str(it.cost_of_waiting, 300), project:str(it.project, 64),
        answered:isObj(it.answered) && typeof it.answered.choice === 'string' ? {choice:it.answered.choice.slice(0, 200), note:str(it.answered.note, 2000), at:Date.parse(it.answered.at) || 0, answer:str(it.answered.answer, 64)} : null});
    } else if(k === 'work'){
      if(typeof it.title !== 'string') continue;
      out.items.push({id:str(it.id, 64), project:str(it.project, 64), title:it.title.slice(0, 200), kind:['sid','helper','job'].includes(it.kind) ? it.kind : 'sid', since:str(it.since, 40), updated:str(it.updated, 40), stalled:it.stalled === true,
        steps:(Array.isArray(it.steps) ? it.steps : []).filter(st => isObj(st) && typeof st.text === 'string').slice(0, 40).map(st => ({text:st.text.slice(0, 300), state:['done','current','failed','dropped'].includes(st.state) ? st.state : ''}))});
    } else if(k === 'projects'){
      if(typeof it.id !== 'string' || typeof it.title !== 'string') continue;
      const pg = isObj(it.page) ? it.page : {}, arr = v => Array.isArray(v) ? v : [];
      const https = u => typeof u === 'string' && /^https:\/\/[^\s"<>]+$/.test(u) ? u.slice(0, 500) : '';
      const doneList = v => arr(v).filter(d => isObj(d) && typeof d.title === 'string').slice(0, 40).map(d => ({title:d.title.slice(0, 200), result:str(d.result, 400), state:['failed','dropped'].includes(d.state) ? d.state : 'done', ended:str(d.ended, 40)}));
      out.items.push({id:it.id.slice(0, 64), rank:Number.isFinite(it.rank) ? it.rank : 999, title:it.title.slice(0, 120), name:str(it.name, 60) || it.title.slice(0, 60), status:str(it.status, 300),
        repo:https(it.repo), site:isObj(it.site) ? {ok:it.site.ok === true, detail:str(it.site.detail, 200)} : null, changed:isObj(it.changed) ? {when:str(it.changed.when, 40), what:str(it.changed.what, 300)} : null,
        concerns_open:Number.isInteger(it.concerns_open) ? it.concerns_open : 0, activity:['decide','working','quiet'].includes(it.activity) ? it.activity : '',
        page:{about:str(pg.about, 600), links:arr(pg.links).filter(l => isObj(l) && typeof l.label === 'string' && https(l.url)).slice(0, 12).map(l => ({label:l.label.slice(0, 60), url:https(l.url)})),
          running:arr(pg.running).filter(r => isObj(r) && typeof r.title === 'string').slice(0, 12).map(r => ({title:r.title.slice(0, 200), kind:['sid','helper','job'].includes(r.kind) ? r.kind : 'sid', since:str(r.since, 40), stalled:r.stalled === true, step:str(r.step, 200)})),
          done_today:doneList(pg.done_today), done_week:doneList(pg.done_week),
          questions:arr(pg.questions).filter(q => typeof q === 'string').slice(0, 20).map(q => q.slice(0, 400)),
          cards:arr(pg.cards).filter(c => isObj(c) && typeof c.question === 'string').slice(0, 20).map(c => ({id:str(c.id, 64), question:c.question.slice(0, 300)})),
          next:arr(pg.next).filter(t => typeof t === 'string').slice(0, 10).map(t => t.slice(0, 200)), costs:str(pg.costs, 400)}});
    } else {
      if(typeof it.id !== 'string' || typeof it.title !== 'string') continue;
      out.items.push({id:it.id.slice(0, 64), title:it.title.slice(0, 120), detail:str(it.detail, 1000), who:['owner','sid','chat'].includes(it.who) ? it.who : 'chat', when:str(it.when, 40), state:['new','planned','building','done','dropped'].includes(it.state) ? it.state : 'new', why:str(it.why, 300),
        comments:(Array.isArray(it.comments) ? it.comments : []).filter(c => isObj(c) && typeof c.text === 'string').slice(-20).map(c => ({id:str(c.id, 64), who:['owner','sid','chat'].includes(c.who) ? c.who : 'chat', text:c.text.slice(0, 600)}))});
    }
  }
  if(k === 'projects'){
    out.items.sort((a, b) => a.rank - b.rank);
    const arr = v => Array.isArray(v) ? v : [];
    out.concerns = arr(first && first.concerns_all).filter(isObj).slice(0, 100).map(c => ({date:str(c.date, 40), project:str(c.project, 60), who:str(c.who, 60), concern:str(c.concern, 1000), answer:str(c.answer, 1000), outcome:str(c.outcome, 300)}));
    out.disclosures = arr(first && first.disclosures_all).filter(isObj).slice(0, 100).map(d => ({date:str(d.date, 40), where:str(d.where, 200), what:str(d.what, 300), why:str(d.why, 300), approval:str(d.approval, 200)}));
  }
  if(k === 'work' && isObj(first)){
    out.next = (Array.isArray(first.next) ? first.next : []).filter(t => typeof t === 'string').slice(0, 8).map(t => t.slice(0, 200));
    out.done = (Array.isArray(first.done) ? first.done : []).filter(d => isObj(d) && typeof d.title === 'string').slice(0, 30).map(d => ({title:d.title.slice(0, 200), result:str(d.result, 400), project:str(d.project, 60), state:['failed','dropped'].includes(d.state) ? d.state : 'done', ended:str(d.ended, 40)}));
  }
  return out;
}
// Sid's current settings, as it holds them: the app shows these, and changes go back as owner messages.
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/;
function cleanSettings(x){
  if(!isObj(x)) return null;
  const times = a => Array.isArray(a) ? a.filter(t => typeof t === 'string' && HHMM.test(t)).slice(0, 6) : [];
  return {checkins:times(x.checkins), quiet:isObj(x.quiet) && HHMM.test(x.quiet.from) && HHMM.test(x.quiet.to) ? {from:x.quiet.from, to:x.quiet.to} : null,
    usage_stop:Number.isFinite(x.usage_stop) ? x.usage_stop : null, topup:str(x.topup, 40)};
}
function cleanUsage(x){
  if(!isObj(x)) return null; const pct = v => Number.isFinite(v) ? Math.round(v * 10) / 10 : null, arr = v => Array.isArray(v) ? v : [];
  return {account_pct:pct(x.account_pct), sid_pct:pct(x.sid_pct), helpers_pct:pct(x.helpers_pct), owner_pct:pct(x.owner_pct), five_hour_pct:pct(x.five_hour_pct), stop_pct:pct(x.stop_pct), reset:str(x.reset, 40),
    by_project:arr(x.by_project).filter(p => isObj(p) && typeof p.name === 'string' && Number.isFinite(p.pct)).slice(0, 20).map(p => ({name:p.name.slice(0, 60), pct:pct(p.pct)})),
    weeks:arr(x.weeks).filter(w => isObj(w) && Number.isFinite(w.account_pct)).slice(-12).map(w => ({ending:str(w.ending, 40), account_pct:pct(w.account_pct)})),
    money:arr(x.money).filter(m => isObj(m) && typeof m.label === 'string' && typeof m.value === 'string').slice(0, 12).map(m => ({label:m.label.slice(0, 80), value:m.value.slice(0, 120)}))};
}
function takeSnapshot(m){
  const k = m.snapshot; if(!(k in snaps) || typeof m.snap !== 'string') return;
  const at = Date.parse(m.at) || 0; if((snaps[k] && at < snaps[k].at) || at > Date.now() + 300000) return;   // never older than what is shown, never from the future
  const parts = m.parts === undefined ? 1 : m.parts, part = m.part === undefined ? 1 : m.part;
  if(!Number.isInteger(parts) || parts < 1 || parts > 20 || !Number.isInteger(part) || part < 1 || part > parts) return;
  const key = k + '|' + m.snap.slice(0, 64); let p = partial[key];
  if(!p || p.parts !== parts) p = partial[key] = {k, parts, at, got:{}};
  p.got[part] = {items:Array.isArray(m.items) ? m.items : Array.isArray(m.rows) ? m.rows : [], updated:m.updated, next:m.next, done:m.done, settings:m.settings, usage:m.usage,
    concerns:Array.isArray(m.concerns) ? m.concerns : [], disclosures:Array.isArray(m.disclosures) ? m.disclosures : [], disclosures_total:m.disclosures_total};
  let whole = true; for(let i = 1; i <= parts; i++) if(!p.got[i]) whole = false;
  if(!whole){ const keys = Object.keys(partial).filter(x => partial[x].k === k).sort((a, b) => partial[a].at - partial[b].at); while(keys.length > 3) delete partial[keys.shift()]; kPut('partial', partial); return }   // keep the old one until every part is here
  const items = []; for(let i = 1; i <= parts; i++) items.push(...p.got[i].items);
  if(k === 'projects'){ p.got[1].concerns_all = []; p.got[1].disclosures_all = []; for(let i = 1; i <= parts; i++){ p.got[1].concerns_all.push(...p.got[i].concerns); p.got[1].disclosures_all.push(...p.got[i].disclosures) } }
  let c; try{ c = clean(k, items, p.got[1]) }catch(e){ delete partial[key]; return }
  if(k === 'ideas'){ localOrder = null; for(const id of Object.keys(ideaState)) delete ideaState[id] }
  snaps[k] = {at, updated:str(p.got[1].updated, 40) || m.at, ...c, settings:k === 'settings' ? cleanSettings(p.got[1].settings) : null, usage:k === 'usage' ? cleanUsage(p.got[1].usage) : null};
  for(const x of Object.keys(partial)) if(partial[x].k === k && partial[x].at <= at) delete partial[x];
  kPut('partial', partial); kPut('snap-'+k, snaps[k]);
  if(k === 'cards'){ const live = new Set(c.items.map(x => x.id + '|' + x.v)); for(const id of Object.keys(answered)) if(!live.has(id + '|' + answered[id].v)) delete answered[id]; kPut('answered', answered) }
  drawPanel();
}
const el = (tag, cls, text) => { const e = document.createElement(tag); if(cls) e.className = cls; if(text !== undefined && text !== null) e.textContent = String(text); return e };
const str = (v, n) => typeof v === 'string' ? v.slice(0, n || 600) : '';
function ago(t){ const s = Math.max(0, Math.floor((Date.now() - t) / 1000)); return s < 60 ? 'just now' : s < 3600 ? Math.floor(s/60) + ' min ago' : s < 86400 ? Math.floor(s/3600) + ' h ago' : new Date(t).toLocaleDateString('en-NZ', {weekday:'short', day:'numeric', month:'short'}) }
function soFar(since){ const t = Date.parse(since); if(!t) return ''; const min = Math.max(0, Math.floor((Date.now() - t) / 60000)); return min < 1 ? 'just started' : min < 60 ? min + ' min so far' : Math.floor(min/60) + ' h ' + (min%60) + ' min so far' }
// A button answers only a moment after it was drawn, so a click meant for something that just moved, or the second
// half of a double-click, does nothing.
function btn(text, cls, fn){ const b = el('button', 'btn ' + (cls || ''), text), born = Date.now(); b.type = 'button'; b.onclick = () => { if(Date.now() - born >= 400) fn() }; return b }
function note(text, bad){ const n = $('panel-status'); n.textContent = text || ''; n.classList.toggle('bad', !!bad) }
async function act(extra, done, shown){
  if(sending) return false; sending = true; note('Sending…');
  try{ await send('', extra, shown); note(done) }
  catch(err){ note('Not sent: ' + (err.message || 'an error') + '. Try again, or tell Sid in the chat.', true); return false }
  finally{ sending = false }
  return true;
}
function drawCards(root, cards){
  if(!cards.length) return;
  const ready = cards.filter(c => c.answered && !again[c.id] && !(answered[c.id] && answered[c.id].v === c.v && (answered[c.id].confirmed || answered[c.id].at > c.answered.at)));
  if(ready.length > 1){ const row = el('div', 'prow'); row.append(el('span', '', ready.length + ' answered, not confirmed.'), btn('Confirm all ' + ready.length, 'primary', () => confirmCards(ready.map(c => ({c, choice:c.answered.choice, answer:c.answered.answer}))))); root.append(row) }
  for(const c of cards){
    const card = el('div', 'pcard'), oneWay = c.door !== 'two-way';
    const head = el('div', 'prow spread'); head.append(el('h3', '', str(c.question)));
    const tags = el('div', 'prow'); if(c.kind){ const k = str(c.kind, 30); tags.append(el('span', 'tag', k.charAt(0).toUpperCase() + k.slice(1))) }
    tags.append(el('span', 'tag' + (oneWay ? ' bad' : ''), oneWay ? 'Cannot be undone easily' : 'Easily undone')); head.append(tags); card.append(head);
    const rec = el('p', 'rec'); const b = el('strong', '', c.rec ? 'Sid recommends: ' + c.rec + '.' : 'Sid gave no recommendation.'); rec.append(b);
    if(c.undo) rec.append(' Undo: ' + str(c.undo, 300)); card.append(rec);
    const table = el('table', 'opts'), th = el('thead'), hr = el('tr'); ['Option','For','Against'].forEach(h => hr.append(el('th', '', h))); th.append(hr); table.append(th);
    const tb = el('tbody'); for(const o of c.options){ const tr = el('tr'), td = el('td'); td.append(el('strong', '', str(o.label, 200))); if(o.label === c.rec) td.append(' (recommended)');
      const f = el('td', '', str(o.for)); f.dataset.h = 'For'; const a = el('td', '', str(o.against)); a.dataset.h = 'Against'; tr.append(td, f, a); tb.append(tr) }
    table.append(tb); card.append(table);
    card.append(el('p', 'small muted', 'Waits for you.' + (c.cost_of_waiting ? ' Cost of waiting: ' + str(c.cost_of_waiting, 300) : '')));
    // An answer authorises nothing. It moves the card below, marked "answered, not confirmed"; Confirm is the
    // second, deliberate step (owner, 4 December). What Sid holds is the truth; this device's own record only
    // bridges the minute until Sid's next snapshot shows it.
    const mine = answered[c.id] && answered[c.id].v === c.v ? answered[c.id] : null;
    const held = c.answered && !(mine && !mine.confirmed && mine.at > c.answered.at && (mine.choice !== c.answered.choice || mine.note !== c.answered.note)) ? c.answered : null;
    const words = a => (a.choice === 'other' ? 'something else' : a.choice) + (a.note ? ' (' + a.note + ')' : '');
    if(mine && mine.confirmed){ card.append(el('p', '', 'Confirmed: ' + words(mine) + '. Sid will act on it and report in the chat.')) }
    else if(!again[c.id] && held){
      card.append(el('p', '', 'Answered, not confirmed: ' + words(held) + '.'));
      const row = el('div', 'prow'); row.append(btn('Confirm', 'primary', () => confirmCards([{c, choice:held.choice, answer:held.answer}])), btn('Answer again', '', () => { again[c.id] = true; drawPanel() })); card.append(row);
    }
    else if(!again[c.id] && mine){
      const row = el('div', 'prow'); row.append(el('span', '', 'Answer sent: ' + words(mine) + '. It shows here to confirm within a minute.'), btn('Answer again', 'sm', () => { again[c.id] = true; drawPanel() })); card.append(row);
    } else if(othering && othering.id === c.id && othering.v === c.v){
      const ta = el('textarea', 'field'); ta.placeholder = 'Suggest something else, or ask for more information or a deep dive'; ta.maxLength = 2000; keep(ta, 'other-'+c.id);
      const row = el('div', 'prow'); row.append(btn('Send', 'primary', () => { const v = ta.value.trim(); if(v) answer(c, 'other', v); else ta.focus() }), btn('Cancel', '', () => { othering = null; drawPanel() }));
      card.append(ta, row); if(focusNext){ focusNext = false; setTimeout(() => ta.focus(), 0) }
    } else {
      const row = el('div', 'prow');
      for(const o of c.options) row.append(btn(o.label, o.label === c.rec ? 'primary' : '', () => answer(c, o.label, '')));
      row.append(btn('Other…', '', () => { othering = {id:c.id, v:c.v}; focusNext = true; drawPanel() })); card.append(row);
      card.append(el('p', 'small muted', 'Choosing an answer does nothing yet. You confirm it afterwards.'));
    }
    root.append(card);
  }
}
async function answer(c, choice, note){
  if(sending) return; othering = null;
  if(await act({control:'answer', card:c.id, v:c.v, choice, note}, 'Answer sent. Nothing happens until you confirm it.', 'Decision answered, not yet confirmed: ' + c.question + '\n' + (choice === 'other' ? note : choice))){
    answered[c.id] = {v:c.v, choice, note, at:Date.now()}; delete again[c.id]; kPut('answered', answered); drafts['other-'+c.id] = '' }
  drawPanel();
}
// One message confirms one card or several. Sid acts only on those that match its record of the latest answer.
async function confirmCards(list){
  if(sending || !list.length) return;
  const items = list.slice(0, 20).map(x => ({card:x.c.id, v:x.c.v, choice:x.choice, answer:x.answer || ''}));   // `answer` is the id of the answer Sid holds: a confirmation can only confirm what Sid showed back
  const extra = items.length === 1 ? {control:'confirm', ...items[0]} : {control:'confirm', items};
  const shown = 'Decision' + (items.length > 1 ? 's' : '') + ' confirmed:\n' + list.slice(0, 20).map(x => x.c.question + ' → ' + (x.choice === 'other' ? 'something else' : x.choice)).join('\n');
  if(await act(extra, 'Confirmed. Sid will act and report in the chat.', shown)){
    for(const x of list.slice(0, 20)) answered[x.c.id] = {v:x.c.v, choice:x.choice, note:(x.c.answered && x.c.answered.note) || '', at:Date.now(), confirmed:true}; kPut('answered', answered) }
  drawPanel();
}
function drawWorkItems(root, items){
  for(const c of items){
    const card = el('div', 'pcard'), head = el('div', 'prow spread'); head.append(el('h3', '', (c.kind === 'helper' ? 'Helper: ' : c.kind === 'job' ? 'In the background: ' : 'Sid: ') + str(c.title, 200)));
    const side = el('div', 'prow'); if(c.stalled) side.append(el('span', 'tag bad', 'Stalled' + (Date.parse(c.updated) ? ', no step for ' + Math.floor((Date.now() - Date.parse(c.updated)) / 60000) + ' min' : '')));
    side.append(el('span', 'small muted', soFar(c.since))); head.append(side); card.append(head);
    if(c.steps.length){ const ol = el('ol', 'steps');
      for(const st of c.steps){ const li = el('li', st.state); li.append(el('span', 't', str(st.text, 300))); ol.append(li) } card.append(ol) }
    root.append(card);
  }

}
// Ideas are proposals until the owner presses Implement (owner, 5 December). Drag by the handle to reorder.
const STATE_WORDS = {new:'Proposal', planned:'To implement', building:'Being built', done:'Done', dropped:'Dropped'};
let ideaAsk = null, localOrder = null; const ideaState = Object.create(null);   // the owner's Implement or Stop, shown at once until Sid's snapshot arrives   // localOrder: the owner's new order, shown until Sid's snapshot catches up
function ideaList(){
  const list = snaps.ideas ? snaps.ideas.items : [];
  if(!localOrder) return list;
  const byId = new Map(list.map(x => [x.id, x])), out = localOrder.map(id => byId.get(id)).filter(Boolean);
  for(const x of list) if(!localOrder.includes(x.id)) out.push(x);
  return out;
}
function sendOrder(ids){ localOrder = ids; lastSig = ''; drawPanel(); act({control:'idea', op:'order', ids}, 'New order saved.') }
function dragHandle(card, root, n, list){
  const h = el('button', 'grip', '⋮⋮'); h.type = 'button'; h.setAttribute('aria-label', 'Move "' + list[n].title + '": drag, or press the up and down arrow keys');
  h.onkeydown = e => { if(e.key !== 'ArrowUp' && e.key !== 'ArrowDown') return; e.preventDefault(); const to = n + (e.key === 'ArrowUp' ? -1 : 1); if(to < 0 || to >= list.length) return;
    const ids = list.map(x => x.id); ids.splice(to, 0, ids.splice(n, 1)[0]); sendOrder(ids); setTimeout(() => { const g = root.querySelectorAll('.grip')[to]; g && g.focus() }, 0) };
  h.onpointerdown = e => {
    e.preventDefault(); h.setPointerCapture(e.pointerId); card.classList.add('dragging');
    const cards = [...root.querySelectorAll('.idea')]; let over = n;
    const move = ev => { over = cards.findIndex(c => { const r = c.getBoundingClientRect(); return ev.clientY < r.top + r.height / 2 }); if(over < 0) over = cards.length - 1;
      cards.forEach((c, i) => c.classList.toggle('drop-here', i === over && over !== n)) };
    const up = () => { h.removeEventListener('pointermove', move); h.removeEventListener('pointerup', up); h.removeEventListener('pointercancel', up);
      card.classList.remove('dragging'); cards.forEach(c => c.classList.remove('drop-here'));
      if(over !== n && over >= 0){ const ids = list.map(x => x.id); ids.splice(over, 0, ids.splice(n, 1)[0]); sendOrder(ids) } };
    h.addEventListener('pointermove', move); h.addEventListener('pointerup', up); h.addEventListener('pointercancel', up);
  };
  return h;
}
function drawIdeas(root){
  const add = el('div', 'pcard'); add.append(el('h3', '', 'Add an idea'));
  const title = el('input', 'field'); title.type = 'text'; title.maxLength = 120; title.placeholder = 'An idea, a wish or feedback, in a line'; keep(title, 'idea-title');
  const detail = el('textarea', 'field'); detail.maxLength = 1000; detail.placeholder = 'More detail, if you like'; keep(detail, 'idea-detail');
  const row = el('div', 'prow'); row.append(btn('Add', 'primary', async () => { const t = title.value.trim(); if(!t){ title.focus(); return }
    if(await act({control:'idea', op:'add', title:t, detail:detail.value.trim()}, 'Idea added. It shows on the board in a moment.')){ title.value = ''; detail.value = ''; drafts['idea-title'] = drafts['idea-detail'] = '' } }));
  add.append(title, detail, row); root.append(add);
  if(!snaps.ideas){ root.append(el('p', 'muted', 'The board of ideas and future updates will show here.')); return }
  const list = ideaList();
  root.append(el('p', 'small muted', 'In order of priority: drag by ⋮⋮ to reorder. Ideas are only proposals until you press Implement.'));
  const box = el('div', 'pv'); root.append(box);
  list.forEach((it0, n) => {
    const it = ideaState[it0.id] ? {...it0, state:ideaState[it0.id]} : it0; if(it.state === 'deleted') return;
    const card = el('div', 'pcard idea'), head = el('div', 'prow spread'), left = el('div', 'prow');
    left.append(dragHandle(card, box, n, list), el('h3', '', it.title)); head.append(left);
    head.append(el('span', 'tag' + (it.state === 'planned' || it.state === 'building' ? ' on' : ''), STATE_WORDS[it.state] || it.state)); card.append(head);
    if(it.detail) card.append(el('p', '', it.detail));
    if(it.why) card.append(el('p', 'small muted', 'Why: ' + it.why));
    card.append(el('p', 'small muted', 'From ' + (it.who === 'owner' ? 'you' : it.who === 'sid' ? 'Sid' : 'a chat') + (Date.parse(it.when) ? ', ' + ago(Date.parse(it.when)) : '')));
    it.comments.forEach(c => { const line = el('div', 'prow spread comment'); line.append(el('p', 'small', (c.who === 'owner' ? 'You: ' : c.who === 'sid' ? 'Sid: ' : 'A chat: ') + c.text));
      if(c.id) line.append(btn('Delete', 'sm quiet', () => act({control:'idea', op:'delete_comment', idea:it.id, comment:c.id}, 'Comment deleted.')));
      card.append(line) });
    if(ideaAsk && ideaAsk.id === it.id){
      const r = el('div', 'rec'), b = el('div', 'prow');
      r.append(el('p', '', ideaAsk.op === 'implement' ? 'Implement "' + it.title + '"? Sid adds it to its work and builds it.' : ideaAsk.op === 'cancel' ? 'Stop "' + it.title + '"? It goes back to being a proposal.' : 'Delete "' + it.title + '" from the board?'));
      b.append(btn(ideaAsk.op === 'implement' ? 'Implement' : ideaAsk.op === 'cancel' ? 'Stop' : 'Delete', 'primary sm', async () => { const op = ideaAsk.op; ideaAsk = null;
        if(op === 'implement') ideaState[it.id] = 'planned'; else if(op === 'cancel') ideaState[it.id] = 'new'; else if(op === 'delete') ideaState[it.id] = 'deleted';
        await act({control:'idea', op, idea:it.id}, op === 'implement' ? 'Sent to Sid to implement.' : op === 'cancel' ? 'Stopped; back to a proposal.' : 'Idea deleted.'); lastSig = ''; drawPanel() }),
        btn('Cancel', 'sm', () => { ideaAsk = null; lastSig = ''; drawPanel() }));
      r.append(b); card.append(r);
    } else if(noting === it.id){
      const ta = el('textarea', 'field'); ta.maxLength = 1000; ta.placeholder = 'Your comment'; keep(ta, 'note-'+it.id);
      const r = el('div', 'prow'); r.append(btn('Send', 'primary sm', async () => { const v = ta.value.trim(); if(!v){ ta.focus(); return } if(await act({control:'idea', op:'comment', idea:it.id, text:v}, 'Comment added.')){ drafts['note-'+it.id] = ''; noting = null; drawPanel() } }), btn('Cancel', 'sm', () => { noting = null; drawPanel() }));
      card.append(ta, r); if(focusNext){ focusNext = false; setTimeout(() => ta.focus(), 0) }
    } else {
      const r = el('div', 'prow'), ask = op => { ideaAsk = {id:it.id, op}; lastSig = ''; drawPanel() };
      if(it.state === 'new' || it.state === 'dropped') r.append(btn('Implement', 'primary sm', () => ask('implement')));
      if(it.state === 'planned' || it.state === 'building') r.append(btn('Stop', 'sm', () => ask('cancel')));
      r.append(btn('Comment', 'sm', () => { noting = it.id; focusNext = true; drawPanel() }), btn('Delete', 'sm quiet', () => ask('delete')));
      card.append(r);
    }
    box.append(card);
  });
}
// ---- Usage: what is being used, where, and the limits (owner, 5 December) ----
function bar(pct, stop){ const t = el('div', 'track'), f = el('div', 'fill' + (stop && pct >= stop - 5 ? ' low' : '')); f.style.width = Math.max(0, Math.min(100, pct)) + '%'; t.append(f);
  if(stop){ const m = el('div', 'mark'); m.style.left = Math.min(100, stop) + '%'; m.title = 'Sid stops at ' + stop + '%'; t.append(m) } return t }
function drawUsage(root){
  const st = snaps.settings && snaps.settings.settings, u = snaps.usage && snaps.usage.usage;
  const known = (v, f) => v === null || v === undefined || v === '' ? 'not known' : f(v);
  const top = el('div', 'pcard'); top.append(el('h3', '', 'Claude usage this week'));
  if(!u) top.append(el('p', 'muted', 'Sid has not sent its usage figures yet.'));
  else {
    const stop = u.stop_pct !== null ? u.stop_pct : st && st.usage_stop;
    top.append(el('p', '', known(u.account_pct, v => v + '% of the account') + (stop ? ' · Sid stops at ' + stop + '%' : '') + (Date.parse(u.reset) ? ' · resets ' + new Date(Date.parse(u.reset)).toLocaleString('en-NZ', {weekday:'short', hour:'numeric', minute:'2-digit'}) : '')));
    if(u.account_pct !== null) top.append(bar(u.account_pct, stop));
    const parts = [u.sid_pct !== null && 'Sid ' + u.sid_pct + '%', u.helpers_pct !== null && 'helpers ' + u.helpers_pct + '%', u.owner_pct !== null && 'your own chats ' + u.owner_pct + '%', u.five_hour_pct !== null && 'last five hours ' + u.five_hour_pct + '%'].filter(Boolean);
    if(parts.length) top.append(el('p', 'small muted', parts.join(' · ')));
    if(u.by_project.length){ const ul = el('ul', 'plain'); u.by_project.forEach(x => { const li = el('li', 'prow spread'); li.append(el('span', '', x.name), el('span', 'muted', x.pct + '%')); ul.append(li) }); top.append(el('p', 'small muted', 'By project'), ul) }
    if(u.weeks.length){ const ul = el('ul', 'plain'); u.weeks.slice(-6).reverse().forEach(w => { const li = el('li', 'prow spread'); li.append(el('span', '', 'Week to ' + (Date.parse(w.ending) ? new Date(Date.parse(w.ending)).toLocaleDateString('en-NZ', {day:'numeric', month:'short'}) : w.ending)), el('span', 'muted', w.account_pct + '%')); ul.append(li) }); top.append(el('p', 'small muted', 'Earlier weeks'), ul) }
  }
  root.append(top);
  if(u && u.money.length){ const m = el('div', 'pcard'); m.append(el('h3', '', 'Money')); u.money.forEach(x => { const d = el('div', 'setting'); d.append(el('span', '', x.label), el('span', 'muted', x.value)); m.append(d) }); root.append(m) }
  const pendingSet = settingAsk; const ask = (setting, label, from, to, unit) => { settingAsk = {setting, label, from, to, unit}; lastSig = ''; drawPanel() };
  const r = el('div', 'pcard'); r.append(el('h3', '', 'Limits'), el('p', 'small muted', 'These are standing rules about money and usage, so each change asks you to confirm it here first.'));
  const us = el('input', 'field'); us.type = 'number'; us.min = '50'; us.max = '98'; us.step = '1'; us.value = drafts['usage'] || (st && st.usage_stop !== null ? String(st.usage_stop) : ''); us.setAttribute('aria-label', 'Usage stop, per cent'); us.style.width = '6em'; us.oninput = () => { drafts['usage'] = us.value };
  const ur = el('div', 'setting'); ur.append(el('span', '', 'Claude usage Sid may use each week: ' + known(st && st.usage_stop, v => 'up to ' + v + '% of the account')));
  const uerr = el('p', 'err'); uerr.setAttribute('role', 'alert'); const ub = el('div', 'times'); ub.append(us, el('span', '', '%'), btn('Change', 'sm', () => { const v = Number(us.value); uerr.textContent = ''; if(!Number.isInteger(v) || v < 50 || v > 98){ uerr.textContent = 'Not changed: choose a whole number from 50 to 98.'; note('Choose a whole number from 50 to 98. The last 2% is always yours.', true); return }
    ask('usage_stop', 'Claude usage Sid may use each week', st && st.usage_stop, v, '%') })); ur.append(ub, uerr); r.append(ur);
  const tu = el('input', 'field'); tu.type = 'text'; tu.maxLength = 40; tu.placeholder = 'For example NZ$40 a week'; tu.value = drafts['topup'] || ''; tu.setAttribute('aria-label', 'Weekly top-up'); tu.oninput = () => { drafts['topup'] = tu.value };
  const tr = el('div', 'setting'); tr.append(el('span', '', 'Weekly top-up Sid plans around: ' + known(st && st.topup, v => v)));
  const tb = el('div', 'times'); tb.append(tu, btn('Change', 'sm', () => { const v = tu.value.trim(); if(!v){ tu.focus(); return } ask('topup', 'Weekly top-up Sid plans around', st && st.topup, v, '') })); tr.append(tb); r.append(tr);
  if(pendingSet){
    const c = el('div', 'rec'), row = el('div', 'prow'), show = v => v === null || v === undefined || v === '' ? 'not known' : v + pendingSet.unit;
    c.append(el('p', '', 'Change "' + pendingSet.label + '" from ' + show(pendingSet.from) + ' to ' + show(pendingSet.to) + '?'));
    row.append(btn('Confirm', 'primary sm', async () => { const x = settingAsk; settingAsk = null;
      if(await act({control:'set', setting:x.setting, new_value:x.to}, 'Changed. It shows here within a few seconds.')){ delete drafts[x.setting === 'usage_stop' ? 'usage' : 'topup'] } lastSig = ''; drawPanel() }),
      btn('Cancel', 'sm', () => { settingAsk = null; lastSig = ''; drawPanel() }));
    c.append(row); r.append(c);
  }
  root.append(r);
}
// ---- Projects: an overview, and a page for each project (owner's idea i17) ----
let projSel = 'overview';
function link(label, url){ const a = el('a', '', label); a.href = url; a.target = '_blank'; a.rel = 'noopener noreferrer'; return a }
function doneLines(list){ const ul = el('ul', 'plain'); list.forEach(d => { const li = el('li', ''), head = el('div', 'prow');
  head.append(el('span', d.state === 'done' ? 'tick' : d.state === 'failed' ? 'bad' : 'muted', d.state === 'done' ? '✓' : d.state === 'failed' ? '✕ Failed:' : '– Dropped:'), el('strong', '', d.title));
  const t = Date.parse(d.ended); if(t) head.append(el('span', 'small muted', new Date(t).toLocaleString('en-NZ', {weekday:'short', hour:'numeric', minute:'2-digit'})));
  li.append(head); if(d.result) li.append(el('p', 'small muted', d.result)); ul.append(li) }); return ul }
function section(root, title, body){ const c = el('div', 'pcard'); c.append(el('h3', '', title)); body(c); root.append(c) }
// Which project a card or a piece of work belongs to: Sid's `project` field, else the project page that lists it.
function cardProject(c){ const rows = snaps.projects ? snaps.projects.items : [];
  if(c.project && rows.some(r => r.id === c.project)) return c.project;
  const r = rows.find(r => r.page.cards.some(x => x.id === c.id)); return r ? r.id : null }
function workProject(w){ const rows = snaps.projects ? snaps.projects.items : [];
  if(w.project && rows.some(r => r.id === w.project)) return w.project;
  const r = rows.find(r => w.id === 'helper-' + r.id || r.page.running.some(x => x.title === w.title)); return r ? r.id : null }
const openCards = () => (snaps.cards ? snaps.cards.items : []).filter(c => !(answered[c.id] && answered[c.id].v === c.v && answered[c.id].confirmed));
// The dot by a project's name: something waits on the owner, Sid is on it, or neither.
function activity(r){ if(openCards().some(c => cardProject(c) === r.id) || r.page.questions.length || r.activity === 'decide') return 'decide';
  if(r.activity === 'working' || r.page.running.length || (snaps.work && snaps.work.items.some(w => workProject(w) === r.id))) return 'working'; return 'quiet' }
const DOT_WORDS = {decide:'Waiting on you', working:'Being worked on', quiet:'Quiet'};
function dot(r){ const a = activity(r), d = el('span', 'adot ' + a); d.title = DOT_WORDS[a]; d.setAttribute('aria-label', DOT_WORDS[a]); d.setAttribute('role', 'img'); return d }
function drawProjects(root){
  const pr = snaps.projects; if(!pr){ root.append(el('p', 'muted', 'A page for each project will show here.')); return }
  const rows = pr.items.filter(x => x.id !== 'app');
  const r = rows.find(x => x.id === projSel);
  if(!r){ projSel = 'overview';
    section(root, 'Projects, highest priority first', c => { rows.forEach(x => { const line = el('div', 'setting'), left = el('div', 'prow');
      const name = el('button', 'linkish', x.name); name.type = 'button'; name.onclick = () => { tab = 'projects'; projSel = x.id; lastSig = ''; drawPanel() };
      const n = openCards().filter(cd => cardProject(cd) === x.id).length;
      const txt = el('div', ''); txt.append(name, el('p', 'small muted', DOT_WORDS[activity(x)] + (n ? ' · ' + n + ' decision' + (n > 1 ? 's' : '') : '') + ' · ' + x.status + (x.changed && x.changed.what ? ' · Latest: ' + x.changed.what : '')));
      left.append(dot(x), txt);
      const right = el('div', 'prow'); if(x.site) right.append(el('span', 'tag' + (x.site.ok ? '' : ' bad'), x.site.ok ? 'Site up' : 'Site down'));
      if(x.concerns_open) right.append(el('span', 'tag bad', x.concerns_open + ' concern' + (x.concerns_open > 1 ? 's' : '')));
      line.append(left, right); c.append(line) }) });
    const known = new Set(pr.items.map(x => x.id)), oc = openCards().filter(cd => !known.has(cardProject(cd))), ow = snaps.work ? snaps.work.items.filter(w => !known.has(workProject(w))) : [];
    if(oc.length){ root.append(el('h3', 'sect', 'Other decisions')); drawCards(root, oc) }
    if(ow.length){ root.append(el('h3', 'sect', 'Other work')); drawWorkItems(root, ow) }
    section(root, 'Concerns raised by agents', c => { if(!pr.concerns.length){ c.append(el('p', 'muted', 'None.')); return }
      pr.concerns.slice().reverse().forEach(x => { c.append(el('p', 'small muted', [x.date, x.project, x.who].filter(Boolean).join(' · ')), el('p', '', '"' + x.concern + '"'));
        if(x.answer || x.outcome) c.append(el('p', 'small muted', [x.answer && 'Answer: ' + x.answer, x.outcome && 'Outcome: ' + x.outcome].filter(Boolean).join(' · '))) }) });
    section(root, 'Disclosures of who you are', c => { if(!pr.disclosures.length){ c.append(el('p', 'muted', 'None.')); return }
      pr.disclosures.slice().reverse().forEach(x => c.append(el('p', '', [x.date, x.where, x.what, x.why && 'why: ' + x.why, x.approval && 'approved: ' + x.approval].filter(Boolean).join(' · ')))) });
    return;
  }
  const pg = r.page;
  section(root, r.title, c => { if(pg.about) c.append(el('p', '', pg.about)); c.append(el('p', 'muted', r.status));
    const links = el('div', 'prow'); pg.links.forEach(l => links.append(link(l.label, l.url))); if(r.repo && !pg.links.some(l => l.url === r.repo)) links.append(link('Code', r.repo));
    if(r.site) links.append(el('span', 'tag' + (r.site.ok ? '' : ' bad'), (r.site.ok ? 'Site up' : 'Site down') + (r.site.detail ? ': ' + r.site.detail : '')));
    if(links.childNodes.length) c.append(links) });
  const mineCards = (snaps.cards ? snaps.cards.items : []).filter(c => cardProject(c) === r.id);
  if(mineCards.length){ root.append(el('h3', 'sect', 'Waiting on you')); drawCards(root, mineCards) }
  if(pg.questions.length) section(root, 'Questions for you', c => { const ul = el('ul', 'plain'); pg.questions.forEach(q => ul.append(el('li', '', q))); c.append(ul) });
  const mineWork = snaps.work ? snaps.work.items.filter(w => workProject(w) === r.id) : [];
  if(mineWork.length){ root.append(el('h3', 'sect', 'Running now')); drawWorkItems(root, mineWork) }
  else if(pg.running.length) section(root, 'Running now', c => { pg.running.forEach(x => { const line = el('div', 'prow spread');
    line.append(el('span', '', (x.kind === 'helper' ? 'Helper: ' : x.kind === 'job' ? 'In the background: ' : 'Sid: ') + x.title + (x.step ? ' · Now: ' + x.step : '')));
    const side = el('div', 'prow'); if(x.stalled) side.append(el('span', 'tag bad', 'Stalled')); side.append(el('span', 'small muted', soFar(x.since))); line.append(side); c.append(line) }) });
  section(root, 'Done today', c => { if(pg.done_today.length) c.append(doneLines(pg.done_today)); else c.append(el('p', 'muted', 'Nothing finished yet today.')) });
  if(pg.done_week.length) section(root, 'Earlier this week', c => c.append(doneLines(pg.done_week.slice().reverse())));
  if(pg.next.length) section(root, 'Up next', c => { const ul = el('ul', 'plain'); pg.next.forEach(t => ul.append(el('li', '', t))); c.append(ul) });
  if(pg.costs) section(root, 'Costs', c => c.append(el('p', '', pg.costs)));
  const mine = pr.concerns.filter(x => x.project === r.id || x.project === r.name);
  if(mine.length) section(root, 'Concerns raised by agents', c => mine.slice().reverse().forEach(x => { c.append(el('p', 'small muted', [x.date, x.who].filter(Boolean).join(' · ')), el('p', '', '"' + x.concern + '"')); if(x.outcome) c.append(el('p', 'small muted', 'Outcome: ' + x.outcome)) }));
}
const clock = t => { const [h, m] = t.split(':').map(Number); return new Date(2000, 0, 1, h, m).toLocaleTimeString('en-NZ', {hour:'numeric', minute:'2-digit'}) };
function drawSettings(root){
  const st = snaps.settings && snaps.settings.settings, card = el('div', 'pcard');
  card.append(el('h3', '', 'Check-in times'), el('p', 'small muted', 'One notification at each, only if a decision is waiting. The first is the morning list. Up to six times; none between 10 pm and 7 am.'));
  const now = st && st.checkins.length ? st.checkins : null;
  card.append(el('p', '', now ? 'Now: ' + now.map(clock).join(', ') : 'Sid has not sent its current times yet. The starting times are 7:00 am, 12:30 pm and 6:00 pm.'));
  const box = el('div', 'times'), start = (drafts['checkins'] || (now || ['07:00','12:30','18:00']).join(',')).split(',').filter(Boolean);
  const inputs = [];
  const sync = () => { drafts['checkins'] = inputs.map(i => i.value).filter(Boolean).join(',') };
  const addInput = v => { const i = el('input', 'field'); i.type = 'time'; i.value = v; i.setAttribute('aria-label', 'Check-in time'); i.addEventListener('input', sync); inputs.push(i); box.append(i) };
  start.forEach(addInput);
  const row = el('div', 'prow');
  row.append(btn('Add a time', 'sm', () => { if(inputs.length < 6){ addInput('15:00'); sync() } }), btn('Remove the last', 'sm', () => { if(inputs.length > 1){ inputs.pop().remove(); sync() } }));
  row.append(btn('Save', 'primary sm', async () => {
    const times = [...new Set(inputs.map(i => i.value).filter(Boolean))].sort();
    if(!times.length || !times.every(t => HHMM.test(t))){ note('Each time needs hours and minutes.', true); return }
    if(times.some(t => Number(t.slice(0, 2)) >= 22 || Number(t.slice(0, 2)) < 7)){ note('Check-ins between 10 pm and 7 am would not notify you. Choose times between 7 am and 10 pm.', true); return }
    if(await act({control:'checkins', times}, 'Sent. The new times show here within a few seconds.')){ delete drafts['checkins'] }
  }));
  card.append(box, row); root.append(card);
  // Quiet hours change at once. The usage stop and the top-up are standing rules about resources, so a change is a
  // proposal: Sid raises it as a decision card, and only a confirmed card changes it.
  const known = (v, f) => v === null || v === undefined || v === '' ? 'not known' : f(v);
  const q = el('div', 'pcard'); q.append(el('h3', '', 'Quiet hours'), el('p', 'small muted', 'Only an emergency notifies you between these hours. Whole hours.'));
  q.append(el('p', '', 'Now: ' + known(st && st.quiet, v => clock(v.from) + ' to ' + clock(v.to))));
  const hour = (id, val) => { const sel = el('select', 'field'); sel.setAttribute('aria-label', id); for(let h = 0; h < 24; h++){ const o = el('option', '', clock(String(h).padStart(2, '0') + ':00')); o.value = String(h).padStart(2, '0') + ':00'; sel.append(o) } sel.value = val; return sel };
  const qf = hour('From', (drafts['quiet-from'] || (st && st.quiet ? st.quiet.from : '22:00'))), qt = hour('To', (drafts['quiet-to'] || (st && st.quiet ? st.quiet.to : '07:00')));
  qf.onchange = () => { drafts['quiet-from'] = qf.value }; qt.onchange = () => { drafts['quiet-to'] = qt.value };
  const qr = el('div', 'times'); qr.append(el('span', '', 'From'), qf, el('span', '', 'to'), qt);
  const qb = el('div', 'prow'); qb.append(btn('Save', 'primary sm', async () => { if(qf.value === qt.value){ note('From and to must differ.', true); return }
    if(await act({control:'quiet', start:qf.value, end:qt.value}, 'Sent. The new quiet hours show here within a few seconds.')){ delete drafts['quiet-from']; delete drafts['quiet-to'] } }));
  q.append(qr, qb); root.append(q);
  const appRow = snaps.projects && snaps.projects.items.find(x => x.id === 'app');
  if(appRow){ const a = el('div', 'pcard'); a.append(el('h3', '', 'This app')); if(appRow.page.about) a.append(el('p', '', appRow.page.about)); a.append(el('p', 'muted', appRow.status));
    if(appRow.page.done_today.length){ a.append(el('p', 'small muted', 'Done today')); a.append(doneLines(appRow.page.done_today)) }
    if(appRow.page.next.length){ a.append(el('p', 'small muted', 'Up next')); const ul = el('ul', 'plain'); appRow.page.next.forEach(t => ul.append(el('li', '', t))); a.append(ul) }
    root.append(a) }
  const dev = el('div', 'pcard'); dev.append(el('h3', '', 'This device'));
  if(canPush){ const on = Notification.permission === 'granted' && notifOn; dev.append(el('p', '', 'Notifications: ' + (on ? 'on' : 'off')), (() => { const r = el('div', 'prow'); r.append(btn(on ? 'Turn off notifications' : 'Turn on notifications', 'sm', async () => { try{ on ? await pushOff() : await pushOn() }catch(e){ note('Notifications could not be changed: ' + (e.message || 'an error'), true) } notifOn = (await kGet('notif')) === 'on'; lastSig = ''; drawPanel() })); return r })()) }
  else dev.append(el('p', 'muted', 'This browser cannot show notifications. On an iPhone, open Sid from the home screen.'));
  if(wide.matches){ const k = el('p', 'small'); k.append('Keyboard: '); const kb = el('kbd', '', MAC ? '⌘K' : 'Ctrl K'); k.append(kb, ' switches to the chat, and back to where you were.'); dev.append(k) }
  dev.append(el('p', 'small muted', $('app-version') ? $('app-version').textContent : ''));
  root.append(dev);
}
let notifOn = false, settingAsk = null; kGet('notif').then(v => { notifOn = v === 'on' });
// A kind the app has never received (an older version may have dropped it) is asked for, at most once an hour.
async function askMissing(){
  const missing = Object.keys(snaps).filter(k => !snaps[k]); if(!missing.length || !saved) return;
  const last = Number(await kGet('asked-missing')) || 0; if(Date.now() - last < 3600e3) return;
  kPut('asked-missing', Date.now());
  try{ await send('', {control:'resend', kinds:missing}) }catch(e){}
}
// The sidebar: collapsible on a wide screen (remembered on this device), a drawer on a phone.
function closeSide(){ $('side').classList.remove('open'); $('side-scrim').hidden = true }
$('menu').onclick = () => { $('side').classList.add('open'); $('side-scrim').hidden = false; const s = $('side').querySelector('[aria-selected=true]'); (s || $('pt-projects')).focus() };
$('side-scrim').onclick = closeSide;
document.addEventListener('keydown', e => { if(e.key === 'Escape' && $('side').classList.contains('open')){ closeSide(); $('menu').focus() } });
const setCollapsed = c => { $('side').classList.toggle('collapsed', c); $('side-toggle').textContent = c ? '»' : '«'; const t = c ? 'Expand the sidebar' : 'Collapse the sidebar'; $('side-toggle').title = t; $('side-toggle').setAttribute('aria-label', t) };
try{ setCollapsed(localStorage.getItem('side-collapsed') === '1') }catch(e){}
$('side-toggle').onclick = () => { const c = !$('side').classList.contains('collapsed'); setCollapsed(c); try{ localStorage.setItem('side-collapsed', c ? '1' : '0') }catch(e){} };
function projectTabs(){
  const box = $('ptabs'), rows = snaps.projects ? snaps.projects.items : [], keep = box.scrollTop;
  box.textContent = '';
  for(const r of rows.filter(x => x.id !== 'app')){
    const b = el('button', 'ptab'); b.title = r.name + ' · ' + DOT_WORDS[activity(r)]; b.append(dot(r), el('span', 'lbl', r.name)); b.type = 'button'; b.setAttribute('role', 'tab'); b.setAttribute('aria-controls', 'pv-projects');
    b.setAttribute('aria-selected', String(tab === 'projects' && projSel === r.id));
    const n = openCards().filter(c => cardProject(c) === r.id).length; if(n) b.append(el('span', 'n hot', String(n)));
    b.onclick = () => { if(chatPlace !== 'home') placeChat('home'); tab = 'projects'; projSel = r.id; othering = noting = null; note(''); lastSig = ''; closeSide(); drawPanel() };
    box.append(b);
  }
  box.scrollTop = keep;
  const sel = box.querySelector('[aria-selected=true]'); if(sel) sel.scrollIntoView({block:'nearest'});
  // With no projects (the owner moved them to Claude Projects, 5 Dec), the tab stays only while decisions or work need a home.
  const hasRows = rows.some(x => x.id !== 'app'), other = openCards().length || (snaps.work && snaps.work.items.length);
  $('pt-projects').hidden = !hasRows && !other; $('pt-projects').querySelector('.lbl').textContent = hasRows ? 'Projects' : 'Decisions and work';
  if($('pt-projects').hidden && tab === 'projects'){ tab = wide.matches ? 'chat' : 'usage'; if(wide.matches) placeChat('tab') }

}
function drawPanel(tick){
  try{
    projectTabs();
    const waiting = openCards().length, running = snaps.work ? snaps.work.items.length : 0;
    $('panel-open').textContent = 'Projects' + (waiting ? ' · ' + waiting + ' waiting on you' : '') + (running ? ' · ' + running + ' running' : '') + ' · Usage · Settings · Ideas';
    for(const t of ['chat','projects','usage','ideas','settings']){ $('pt-'+t).setAttribute('aria-selected', String(t === tab && !(t === 'projects' && projSel !== 'overview'))); $('pv-'+t).hidden = t !== tab }
    const pr = snaps.projects && snaps.projects.items.find(x => x.id === projSel);
    $('page-title').textContent = tab === 'chat' ? 'Chat' : tab === 'projects' ? (pr && projSel !== 'overview' ? pr.title : 'Projects') : tab.charAt(0).toUpperCase() + tab.slice(1);
    $('panel').classList.toggle('on-chat', tab === 'chat'); if(tab === 'chat' && !$('pv-chat').hidden && chatPlace === 'tab' && !drawPanel.wasChat) toBottom(); drawPanel.wasChat = tab === 'chat';
    if(tab === 'chat'){ $('panel-sub').textContent = ''; return }
    const src = tab === 'projects' ? snaps.projects : tab === 'usage' ? snaps.usage : tab === 'ideas' ? snaps.ideas : snaps.settings, when = src && (Date.parse(src.updated) || src.at);
    $('panel-sub').textContent = when ? 'Updated ' + ago(when) : '';
    // Rebuilt only when what it shows has changed, so buttons never move for no reason. The Work tab has no
    // answers to give, so its times may tick.
    const sig = JSON.stringify([tab, src, tab === 'projects' ? [projSel, snaps.cards, snaps.work, answered, again, othering, tick && !openCards().length ? Math.floor(Date.now() / 30000) : 0] : tab === 'ideas' ? [noting, ideaAsk, localOrder, ideaState] : tab === 'usage' ? [snaps.settings, settingAsk] : tab === 'settings' ? [snaps.projects, notifOn, typeof Notification === 'undefined' ? '' : Notification.permission, drafts['checkins']] : tick ? Math.floor(Date.now() / 30000) : 0]);
    if(sig === lastSig) return; lastSig = sig;
    const root = $('pv-'+tab); root.textContent = '';
    if(tab === 'usage') drawUsage(root); else if(tab === 'ideas') drawIdeas(root); else if(tab === 'projects') drawProjects(root); else drawSettings(root);
  }catch(e){ lastSig = ''; try{ $('pv-'+tab).textContent = 'This view could not be drawn. The chat still works; tell Sid.' }catch(x){} }
}
for(const t of ['chat','projects','usage','ideas','settings']) $('pt-'+t).onclick = () => { closeSide(); if(t === 'chat' && !wide.matches){ $('panel').classList.remove('open'); $('panel-open').focus(); return } if(t === 'chat' && tab !== 'chat') beforeChat = {tab, projSel}; tab = t; placeChat(t === 'chat' ? 'tab' : 'home'); if(t === 'projects') projSel = 'overview'; othering = noting = null; note(''); drawPanel() };
$('panel-open').onclick = () => { $('panel').classList.add('open'); drawPanel(); $('menu').focus() };
$('panel-close').onclick = () => { $('panel').classList.remove('open'); $('panel-open').focus() };
// Times so far and "updated" move on by themselves, unless the owner is typing in the panel.
setInterval(() => { if(!document.hidden) drawPanel(true) }, 30000);
drawPanel();

// ---- The chat on a wide screen: its own tab, or a pop-over from any page (owner, 5 December) ----
// The same chat moves between places, so its connection, history and anything typed stay as they are.
const wide = window.matchMedia('(min-width:1000px)');
const chatEl = document.querySelector('.shell > .app'), chatHome = chatEl.parentElement;
let chatPlace = 'home', chatUnread = false;
const MAC = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);
// The chat opens at the newest message: scrolled once it is on screen and laid out, not while still hidden.
function toBottom(){ requestAnimationFrame(() => requestAnimationFrame(() => { $('main').scrollTop = $('main').scrollHeight })) }
function placeChat(where){
  if(!wide.matches) where = 'home';
  const target = where === 'tab' ? $('pv-chat') : chatHome;
  if(chatEl.parentElement !== target) target.appendChild(chatEl);
  chatPlace = where;
  if(where !== 'home'){ chatUnread = false; markChatDot(); toBottom(); setTimeout(() => $('input').focus(), 0) }
}
function chatVisible(){ return !wide.matches || chatPlace !== 'home' }
function markChatDot(){ $('chat-dot').className = chatUnread ? 'newdot' : '' }
// Cmd-K / Ctrl-K switches to the Chat tab; pressed again, back to the tab the owner was on (owner, 5 December).
let beforeChat = null;
function toggleChat(){
  if(tab === 'chat'){ const b = beforeChat || {tab:'projects', projSel:'overview'}; tab = b.tab; projSel = b.projSel; placeChat('home') }
  else { beforeChat = {tab, projSel}; tab = 'chat'; placeChat('tab') }
  othering = noting = null; note(''); lastSig = ''; drawPanel();
}
document.addEventListener('keydown', e => {
  if((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'k' && wide.matches){ e.preventDefault(); toggleChat() }
});
wide.addEventListener('change', () => placeChat(wide.matches && tab === 'chat' ? 'tab' : 'home'));
// On a wide screen the app opens on the chat; the pages are a tab away.
if(wide.matches){ tab = 'chat'; placeChat('tab'); drawPanel() }

// ---- Updating itself (owner, 5 December): the app checks for a new version and reloads when nothing would be lost ----
const APP_V = 50;
function idleForReload(){
  return !$('input').value.trim() && !pending.length && !uploading && !othering && !noting && !settingAsk && !ideaAsk && !sending
    && !Object.values(drafts).some(v => v && String(v).trim()) && !document.querySelector('.panel textarea:focus, .panel input:focus');
}
let newerV = 0;
async function checkVersion(){
  if(document.hidden) return;
  try{ const r = await fetch('version.json', {cache:'no-store'}); if(!r.ok) return; const j = await r.json(); if(Number.isInteger(j.v) && j.v > APP_V) newerV = j.v }catch(e){ return }
  if(newerV) tryReload();
}
function tryReload(){
  if(!newerV) return;
  if(idleForReload()){
    try{ sessionStorage.setItem('restore', JSON.stringify({tab, projSel, scroll:$('main').scrollTop, fromV:APP_V})) }catch(e){}
    navigator.serviceWorker && navigator.serviceWorker.getRegistration().then(g => g && g.update()).catch(() => {}).finally(() => location.reload());
  } else { const b = $('update-bar'); b.hidden = false }
}
$('update-now').onclick = () => { try{ sessionStorage.setItem('restore', JSON.stringify({tab, projSel, scroll:$('main').scrollTop, fromV:APP_V})) }catch(e){} location.reload() };
document.addEventListener('visibilitychange', () => { if(!document.hidden) checkVersion() });
window.addEventListener('focus', checkVersion);
setInterval(() => { if(newerV) tryReload(); else checkVersion() }, 180000);
setInterval(() => { if(newerV) tryReload() }, 15000);
// After an update: back to the same page, and one quiet line saying so.
try{ const r = JSON.parse(sessionStorage.getItem('restore') || 'null'); sessionStorage.removeItem('restore');
  if(r){ if(['chat','projects','usage','settings','ideas'].includes(r.tab)){ tab = r.tab; projSel = r.projSel || 'overview'; placeChat(tab === 'chat' ? 'tab' : 'home'); drawPanel() }
    if(r.fromV && r.fromV < APP_V){ const n = $('updated'); n.textContent = 'Updated to version ' + APP_V + '.'; n.hidden = false; setTimeout(() => { n.hidden = true }, 8000) } } }catch(e){}
setTimeout(checkVersion, 5000);

// ---- Setup ----
$('phrase').addEventListener('input', async () => { const p = norm($('phrase').value); $('fp').textContent = p ? await fingerprint(p) : 'none yet' });
$('setup-f').addEventListener('submit', async e => {
  e.preventDefault(); const p = norm($('phrase').value); $('setup-err').textContent = '';
  if(p.split(/\s+/).length < 8){ $('setup-err').textContent = 'That phrase looks too short. Use the long phrase you share with Sid.'; return }
  $('connect').disabled = true;
  try{
    const base = await crypto.subtle.importKey('raw', enc.encode(p), 'PBKDF2', false, ['deriveKey']);
    const fp = await fingerprint(p); await dbPut({base, fp});
    const back = await dbGet(); if(!back || !back.base) throw new Error('not kept');
    saved = back; $('phrase').value = ''; $('setup').hidden = true; start(); notifUI(); $('input').focus();
  }catch(err){ $('setup-err').textContent = 'This device would not keep the key ('+(err && err.name ? err.name : 'unknown')+'). Try again, or use another browser.' }
  finally{ $('connect').disabled = false }
});
$('forget').onclick = async () => { if(canPush) await pushOff(); kPut('notif',null); for(const k of Object.keys(snaps)){ snaps[k]=null; kPut('snap-'+k,null) } for(const id of Object.keys(answered)) delete answered[id]; kPut('answered',null); kPut('partial',null); drawPanel(); chatKeyP = null; await dbDel(); await chatWipe(); restored = false; seq = {sid:0, owner:0}; saved = null; relayTok = null; clearLog(); $('secrets').hidden = true; $('setup').hidden = false };

// ---- Secrets: seal for Sid, open from Sid ----
let mode = 'seal';
function secReset(){ $('sec-out').hidden=true; $('sec-result').textContent=''; $('sec-result').classList.remove('masked'); $('sec-show').hidden=true; $('sec-meta').textContent=''; $('sec-note').textContent=''; $('sec-err').textContent=''; $('sec-text').value=''; $('purpose').value='' }
function setMode(m){ mode=m; $('t-seal').setAttribute('aria-selected',m==='seal'); $('t-open').setAttribute('aria-selected',m==='open'); $('for-box').hidden=m==='open'; $('sec-label').textContent=m==='seal'?'Secret':'Sealed text from Sid'; $('sec-text').classList.toggle('mono',m==='open'); $('sec-go').textContent=m==='seal'?'Seal':'Open'; secReset() }
$('t-seal').onclick = () => setMode('seal'); $('t-open').onclick = () => setMode('open');
$('open-secrets').onclick = () => { if(!saved){ $('setup').hidden=false; return } setMode('seal'); $('secrets').hidden = false };
$('close-secrets').onclick = () => { secReset(); $('secrets').hidden = true };
$('sec-clear').onclick = secReset;
$('sec-show').onclick = () => { $('sec-result').classList.remove('masked'); $('sec-show').hidden = true };
$('sec-copy').onclick = async () => { try{ await navigator.clipboard.writeText($('sec-result').textContent); $('sec-note').textContent='Copied.' }catch(e){ $('sec-note').textContent='Copying was blocked. Press Show, then press and hold the text to copy it.' } };
$('sec-f').addEventListener('submit', async e => {
  e.preventDefault(); $('sec-err').textContent=''; const t=$('sec-text').value, pur=$('purpose').value.trim(); if(!t.trim()) return;
  if(mode==='seal'){
    if(!pur){ $('sec-err').textContent='Say what it is for first, so Sid knows where it goes.'; return }
    const c = await sealWith('SID2|owner>sid', {from:'owner', to:'sid', at:new Date().toISOString(), for:pur, value:t});
    $('sec-result').textContent = c; $('sec-meta').textContent = 'For: '+pur; $('sec-note').textContent = 'Safe to email or paste. Only the shared phrase opens it.'; $('sec-text').value=''; $('sec-out').hidden=false;
  }else{
    const m = await openWith('SID2|sid>owner', t);
    if(!m || m.from!=='sid' || m.to!=='owner'){ $('sec-err').textContent='It would not open. It may be damaged or cut short, or not sealed by Sid for you.'; return }
    const at = Date.parse(m.at); const old = at && Date.now()-at > 7*864e5;
    $('sec-meta').textContent = 'From Sid'+(at?', '+new Date(at).toLocaleString('en-NZ'):'')+(m.for?'. For: '+m.for:'')+(old?'. More than a week old: check with Sid it is still current.':'');
    $('sec-result').textContent = m.value; $('sec-result').classList.add('masked'); $('sec-show').hidden=false; $('sec-note').textContent='Copy it where you need it, then press Clear.'; $('sec-out').hidden=false;
  }
});

// ---- Notifications ----
// The relay sends a push when Sid replies; it carries only what kind of message is waiting and how many, encrypted to
// this device by the browser's push standard, never the message itself. Sid decides when to send (quiet hours: only
// emergencies overnight). See ai-laptop docs/chat-protocol.md.
const canPush = 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
async function pushReg(){ return navigator.serviceWorker.ready }
async function relay(path, body){ const r = await fetch(RELAY+path, {method:body?'POST':'GET', cache:'no-store', headers:{'content-type':'application/json','x-seal-token':await tok()}, body:body?JSON.stringify(body):undefined}); if(!r.ok) throw new Error('the relay answered '+r.status); return r.json().catch(()=>({})) }
let pushKey = null;
async function getKey(){ if(!pushKey){ try{ const j = await relay('/push/key'); if(typeof j.key==='string' && j.key) pushKey = j.key }catch(e){} } return pushKey }
async function pushOn(){
  if(!canPush || !saved) return;
  if(await Notification.requestPermission() !== 'granted'){ status('Notifications are off. You can allow them in your device’s settings for Sid.'); notifUI(); return }
  const reg = await pushReg(); let sub = await reg.pushManager.getSubscription();
  if(!sub){ const key = await getKey(); if(!key) throw new Error('the relay is not ready for notifications yet'); sub = await reg.pushManager.subscribe({userVisibleOnly:true, applicationServerKey:unb64u(key)}) }
  await relay('/push/sub', {sub:sub.toJSON()}); kPut('notif','on'); notifUI(); status('Notifications are on.');
}
async function pushOff(){
  try{ const reg = await pushReg(); const sub = await reg.pushManager.getSubscription(); if(sub){ await relay('/push/unsub', {endpoint:sub.endpoint}).catch(()=>{}); await sub.unsubscribe() } }catch(e){}
  kPut('notif','off'); notifUI(); status('Notifications are off on this device.');
}
// Sent again each time the app opens, so the relay always has this device even if it lost it.
async function pushRefresh(){ try{ if(!canPush || Notification.permission!=='granted' || await kGet('notif')!=='on') return; const sub = await (await pushReg()).pushManager.getSubscription(); if(sub) await relay('/push/sub', {sub:sub.toJSON()}); else await pushOn() }catch(e){} }
async function notifUI(){
  // Shown only once the relay can send notifications.
  const ready = canPush && !!saved && !!(await getKey());
  const on = ready && Notification.permission==='granted' && await kGet('notif')==='on';
  $('notif').hidden = !ready; $('notif').textContent = on ? 'Turn off notifications' : 'Turn on notifications';
  $('notif-ask').hidden = !ready || on || Notification.permission==='denied' || await kGet('notif') !== null;
}
// The owner is looking only if the window is in front and focused: on a Mac a window behind others still counts as
// visible, which cleared the count the moment it arrived.
function looking(){ return !document.hidden && document.hasFocus() }
// Opening the app clears the count on its icon and the notifications already shown.
async function seenAll(){
  try{ navigator.clearAppBadge && await navigator.clearAppBadge() }catch(e){}
  try{ const reg = await pushReg(); (await reg.getNotifications()).forEach(n => n.close()); reg.active && reg.active.postMessage('seen') }catch(e){}
}
$('notif').onclick = async () => { try{ (await kGet('notif'))==='on' && Notification.permission==='granted' ? await pushOff() : await pushOn() }catch(e){ status('Notifications could not be changed: '+(e.message||'an error'), true) } };
$('notif-yes').onclick = async () => { try{ await pushOn() }catch(e){ status('Notifications could not be turned on: '+(e.message||'an error'), true) } };
$('notif-no').onclick = () => { kPut('notif','off'); notifUI() };
// Also set the count from the page itself: some desktop browsers show it only when the page sets it.
if(canPush) navigator.serviceWorker.addEventListener('message', e => { const n = e.data && e.data.pushed; if(!Number.isInteger(n)) return; if(looking()) seenAll(); else { try{ navigator.setAppBadge && navigator.setAppBadge(n) }catch(x){} } });

// ---- Lifecycle ----
document.addEventListener('visibilitychange', () => { if(document.hidden){ stop(); secReset() } else if(saved){ start(); if(looking()) seenAll() } });
window.addEventListener('focus', () => { if(saved) seenAll() });
window.addEventListener('pagehide', secReset);
dbGet(true).then(v => { if(v && v.base){ saved = v; start(); seenAll(); notifUI(); pushRefresh() } else $('setup').hidden = false; fit() },
  e => { fit(); status('This device’s storage could not be read ('+(e && (e.name||e.message) || 'unknown')+'). Close the app fully and open it again; your phrase is not lost.', true) });
if('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
}
