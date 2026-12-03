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
  if(seen.has(m.id)) return; seen.add(m.id);
  const statusOnly = !mine && m.value === '' && m.status && typeof m.receipt !== 'string';
  if(!restored && !statusOnly) chatPut({id:m.id, mine:!!mine, at:m.at, value:m.value, urgent:!!m.urgent, control:m.control||null, receipt:typeof m.receipt==='string'?m.receipt:null, status:m.status||null, doing:typeof m.doing==='string'?m.doing:null, eta:m.eta===undefined?null:m.eta, since:typeof m.since==='string'?m.since:null, ok:false});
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
  body.textContent = m.control === 'stop' ? 'Stop requested' : m.value; el.appendChild(body);
  const meta = document.createElement('div'); meta.className = 'meta';
  meta.textContent = (m.urgent ? 'Urgent · ' : '') + (t ? new Date(t).toLocaleString('en-NZ',{weekday:'short',hour:'numeric',minute:'2-digit'}) : '');
  el.appendChild(meta);
  const after = [...$('log').querySelectorAll('.msg')].find(x => Number(x.dataset.t) > t);
  $('log').insertBefore(el, after || null);
  if(mine && receipts.has(m.id)) markReceived(el);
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
  for(const r of all) show({id:r.id, at:r.at, value:r.value, urgent:r.urgent, control:r.control, receipt:r.receipt||undefined, status:r.status||undefined, doing:r.doing||undefined, eta:r.eta===null?undefined:r.eta, since:r.since||undefined}, r.mine, true);
  for(const r of all) if(r.ok){ const el=$('log').querySelector('[data-id="'+CSS.escape(r.id)+'"]'); if(el) markReceived(el) }
  const st = await kGet('state'); if(st && st.at) show({id:'state-'+st.at, from:'sid', at:st.at, value:'', status:st.status, doing:st.doing, since:st.since, step:st.step, light:st.light}, false, true);
  const s = await kGet('seq'); if(s && typeof s.sid==='number' && typeof s.owner==='number') seq = s;
  $('main').scrollTop = $('main').scrollHeight;
}
async function start(){ if(!saved) return; live = true; const g = ++gen; await restore(); if(g === gen) loop(g) }
function stop(){ live = false; gen++ }
function clearLog(){ stop(); seen.clear(); receipts.clear(); [...$('log').querySelectorAll('.msg')].forEach(x=>x.remove()); $('empty').hidden=false }

async function send(value, extra){
  const body = {from:'owner', to:'sid', at:new Date().toISOString(), for:'chat', id:newId(), value, ...(extra||{})};
  const c = SEND3 ? await seal3('SID3|chat|owner>sid', body) : await sealWith('SID2|chat|owner>sid', body);
  await post(c); show(body, true);
}
// Composer: grows with the text; Enter sends, Shift-Enter adds a line.
function fit(){const i=$('input');i.style.height='auto';i.style.height=Math.min(i.scrollHeight, window.innerHeight*0.4)+'px';$('send').disabled=!i.value.trim()}
$('input').addEventListener('input', fit);
$('input').addEventListener('keydown', e => { if(e.key==='Enter' && !e.shiftKey && !e.isComposing){ e.preventDefault(); $('composer').requestSubmit() } });
$('composer').addEventListener('submit', async e => {
  e.preventDefault(); const v = $('input').value; if(!v.trim() || !saved) return;
  const urgent = $('urgent').checked; $('input').value=''; $('urgent').checked=false; fit();
  try{ await send(v, urgent ? {urgent:true} : null); status('') }
  catch(err){ if(!$('input').value){ $('input').value=v; $('urgent').checked=urgent; fit() } status('Not sent: '+(err.message||'an error')+'. Your message is back in the box; try again, or email sid@sidnetski.com.', true) }
  finally{ $('input').focus() }
});
$('stop').onclick = async () => {
  if(!saved) return; $('stop').disabled = true;
  try{ await send('', {control:'stop'}); status('Stop sent. Sid stops at once and reports.') }
  catch(err){ status('Stop not sent: '+(err.message||'an error')+'. Email sid@sidnetski.com, or switch the laptop off.', true) }
  finally{ $('stop').disabled = false }
};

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
$('forget').onclick = async () => { if(canPush) await pushOff(); kPut('notif',null); chatKeyP = null; await dbDel(); await chatWipe(); restored = false; seq = {sid:0, owner:0}; saved = null; relayTok = null; clearLog(); $('secrets').hidden = true; $('setup').hidden = false };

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
