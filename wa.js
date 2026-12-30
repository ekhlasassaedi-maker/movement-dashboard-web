/* Movement Dashboard web app layer (iPad and Windows, no Claude).
   Loaded before the Dashboard's own script. It provides:
   - clinicians with a 6-digit PIN each, a recovery key, and a lock screen (on open, after idle, by button);
   - an encrypted on-device store (IndexedDB) with the same interface as the Dashboard's Store;
   - encrypted backups (v2), a daily backup to a chosen folder (Windows: Edge or Chrome), the Share sheet (iPad);
   - a locked single-patient file for passing a patient to a colleague, merged on import;
   - the service worker and the "New version ready" bar, with a safety backup before an update.
   Nothing here sends data anywhere. */
(function () {
  'use strict';
  const WA = window.WA = {};
  WA.VERSION = '2026.12.30.6';
  WA.DATA_VERSION = 1;
  const ITER = 600000;
  const DB_NAME = 'movement-dashboard';
  const te = new TextEncoder(), td = new TextDecoder();
  const subtle = () => window.crypto.subtle;
  const $ = s => document.querySelector(s);
  const escH = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  const today = () => { const d = new Date(); return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0'); };
  const clone = o => JSON.parse(JSON.stringify(o));
  WA.hooks = {};
  WA.hook = h => Object.assign(WA.hooks, h);

  /* ---------- bytes and crypto ---------- */
  function b64(buf) { const u = new Uint8Array(buf); let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); }
  function unb64(s) { const b = atob(s), u = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; }
  const rand = n => window.crypto.getRandomValues(new Uint8Array(n));
  async function kek(secret, salt, iter) {
    const base = await subtle().importKey('raw', te.encode(secret), 'PBKDF2', false, ['deriveKey']);
    return subtle().deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: salt, iterations: iter }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function gcmEnc(key, bytes) { const iv = rand(12); const ct = await subtle().encrypt({ name: 'AES-GCM', iv: iv }, key, bytes); return { iv: b64(iv), ct: b64(ct) }; }
  async function gcmDec(key, box) { return new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv: unb64(box.iv) }, key, unb64(box.ct))); }
  async function wrapRaw(raw, secret) { const salt = rand(16); const k = await kek(secret, salt, ITER); return Object.assign({ salt: b64(salt), iter: ITER }, await gcmEnc(k, raw)); }
  async function unwrapRaw(w, secret) { const k = await kek(secret, unb64(w.salt), w.iter || ITER); return gcmDec(k, w); }
  const importData = raw => subtle().importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  async function sealObj(key, obj) { return gcmEnc(key, te.encode(JSON.stringify(obj))); }
  async function openObj(key, box) { return JSON.parse(td.decode(await gcmDec(key, box))); }
  WA._crypto = { wrapRaw, unwrapRaw, sealObj, openObj, importData, rand, b64, unb64 };

  /* recovery key: 24 letters and digits in 6 groups (no 0, O, 1, I, L) */
  const RK_ABC = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  function newRecoveryKey() { const r = rand(24); let s = ''; for (let i = 0; i < 24; i++) s += RK_ABC[r[i] % RK_ABC.length] + ((i % 4 === 3 && i < 23) ? '-' : ''); return s; }
  const normRK = s => String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  function newPassphrase() { const r = rand(16); let s = ''; for (let i = 0; i < 16; i++) s += RK_ABC[r[i] % RK_ABC.length] + ((i % 4 === 3 && i < 15) ? '-' : ''); return s; }
  WA._keys = { newRecoveryKey, newPassphrase, normRK };

  /* ---------- IndexedDB ---------- */
  let dbp = null;
  function idb() {
    if (dbp) return dbp;
    dbp = new Promise((res, rej) => {
      const rq = indexedDB.open(DB_NAME, 1);
      rq.onupgradeneeded = () => { const d = rq.result; ['vault', 'recs', 'kv'].forEach(n => { if (!d.objectStoreNames.contains(n)) d.createObjectStore(n); }); };
      rq.onsuccess = () => res(rq.result); rq.onerror = () => rej(rq.error);
    });
    return dbp;
  }
  function tx(store, mode, fn) {
    return idb().then(d => new Promise((res, rej) => {
      const t = d.transaction(store, mode), s = t.objectStore(store); let out;
      Promise.resolve(fn(s)).then(v => { out = v; });
      t.oncomplete = () => res(out); t.onerror = () => rej(t.error); t.onabort = () => rej(t.error);
    }));
  }
  const reqP = r => new Promise((res, rej) => { r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  const kvGet = k => tx('kv', 'readonly', s => reqP(s.get(k)));
  const kvSet = (k, v) => tx('kv', 'readwrite', s => { s.put(v, k); });
  const vaultGet = () => tx('vault', 'readonly', s => reqP(s.get('main')));
  const vaultSet = v => tx('vault', 'readwrite', s => { s.put(v, 'main'); });
  function recsAll() {
    return tx('recs', 'readonly', s => new Promise((res, rej) => {
      const out = []; const c = s.openCursor();
      c.onsuccess = () => { const cur = c.result; if (cur) { out.push([cur.key, cur.value]); cur.continue(); } else res(out); };
      c.onerror = () => rej(c.error);
    }));
  }
  WA._db = { kvGet, kvSet, vaultGet, vaultSet, recsAll };

  /* ---------- session ---------- */
  let dataKey = null, dataRaw = null, vault = null, me = null;
  WA.me = () => me;
  WA.clinicians = () => (vault ? vault.clinicians.map(c => ({ id: c.id, name: c.name, code: c.code, owner: !!c.owner })) : []);
  WA.unlocked = () => !!dataKey;

  /* ---------- encrypted store (same interface as the Dashboard's Store) ---------- */
  const mem = { p: [], e: [], m: {}, pcb: null, ecb: null, epid: null };
  let queue = Promise.resolve();
  /* record keys are a keyed hash of the record ID, so the device database shows no study IDs */
  let hk = null;
  async function recKey(kind, id) {
    if (!hk) hk = await subtle().importKey('raw', dataRaw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const sig = new Uint8Array(await subtle().sign('HMAC', hk, te.encode(kind + ':' + id)));
    return kind + ':' + Array.from(sig.slice(0, 16)).map(b => b.toString(16).padStart(2, '0')).join('');
  }
  function persist(key, obj) {
    queue = queue.then(async () => {
      const i = key.indexOf(':'); key = await recKey(key.slice(0, i), key.slice(i + 1));
      if (obj === null) { await tx('recs', 'readwrite', s => { s.delete(key); }); return; }
      const box = await sealObj(dataKey, obj);
      await tx('recs', 'readwrite', s => { s.put(box, key); });
    }).catch(e => { console.error('save failed', e); if (WA.hooks.toast) WA.hooks.toast('Could not save on this device'); });
    return queue;
  }
  WA.flush = () => queue;
  function notify() { if (mem.pcb) mem.pcb(mem.p.map(clone)); if (mem.ecb) mem.ecb(mem.e.filter(e => e.pid === mem.epid).map(clone)); }
  async function loadAll() {
    mem.p = []; mem.e = []; mem.m = {};
    for (const [k, box] of await recsAll()) {
      let o; try { o = await openObj(dataKey, box); } catch (x) { console.error('unreadable record', k); continue; }
      if (k.startsWith('p:')) mem.p.push(o); else if (k.startsWith('e:')) mem.e.push(o); else if (k.startsWith('m:') && o && o.k) mem.m[o.k] = o.v;
    }
    await upgradeData();
  }
  /* data-format upgrades: each step keeps every field it does not know about */
  const UPGRADES = { /* 2: async () => { ... } */ };
  async function upgradeData() {
    const cur = (mem.m.__data && mem.m.__data.v) || 1;
    for (let v = cur + 1; v <= WA.DATA_VERSION; v++) if (UPGRADES[v]) await UPGRADES[v]();
    if (cur > WA.DATA_VERSION) console.warn('records were saved by a newer release; they are kept as they are');
    if (!mem.m.__data || cur < WA.DATA_VERSION) { mem.m.__data = { v: WA.DATA_VERSION }; await persist('m:__data', { k: '__data', v: mem.m.__data }); }
  }
  WA._mem = mem;
  const tag = () => (me ? me.code : '');
  const stamp = () => new Date().toISOString();

  function sameRec(a, b) { const x = Object.assign({}, a), y = Object.assign({}, b); ['by', 'at', 'editedBy', 'editedAt', 'updated'].forEach(k => { delete x[k]; delete y[k]; }); return JSON.stringify(x) === JSON.stringify(y); }
  const recTime = r => String(r.editedAt || r.updated || r.at || '');
  let lastMerge = null;
  WA.lastMergeNote = () => lastMerge;

  WA.store = {
    get mode() { return 'local'; },
    async init() { return 'local'; },
    async lateInit() { return 'local'; },
    async probe() { return true; },
    subParticipants(cb) { mem.pcb = cb; cb(mem.p.map(clone)); return () => { mem.pcb = null; }; },
    subEntries(pid, cb) { mem.ecb = cb; mem.epid = pid; cb(mem.e.filter(e => e.pid === pid).map(clone)); return () => { mem.ecb = null; mem.epid = null; }; },
    async getMeta(k) { return mem.m[k] ? clone(mem.m[k]) : null; },
    async putMeta(k, v) { mem.m[k] = clone(v); await persist('m:' + k, { k: k, v: mem.m[k] }); },
    async hasParticipant(id) { return mem.p.some(x => x.id === id); },
    async putParticipant(p) {
      const q = clone(p); q.updatedBy = tag(); q.updatedAt = stamp();
      const i = mem.p.findIndex(x => x.id === q.id); if (i >= 0) mem.p[i] = q; else mem.p.push(q);
      notify(); await persist('p:' + q.id, q);
    },
    async allParticipants() { return mem.p.map(clone); },
    async allEntries() { return mem.e.map(clone); },
    async restoreAll(data, onProg) {
      const ps = data.participants || [], es = data.entries || [];
      const merge = !!data.merge, note = { added: 0, same: 0, kept: 0, took: 0, conflicts: [] };
      let n = 0; const tot = ps.length + es.length;
      for (const p of ps) {
        const i = mem.p.findIndex(x => x.id === p.id);
        if (i < 0 || !merge) { const q = clone(p); if (i >= 0) mem.p[i] = q; else mem.p.push(q); }
        else {
          const cur = mem.p[i], newer = String(p.updatedAt || '') > String(cur.updatedAt || '');
          const out = clone(cur);
          Object.keys(p).forEach(k => {
            if (!(k in cur)) out[k] = clone(p[k]);
            else if (JSON.stringify(cur[k]) !== JSON.stringify(p[k]) && !/^(updatedBy|updatedAt|lastDate)$/.test(k)) {
              note.conflicts.push('profile: ' + k + (newer ? ' (took the incoming version, it is newer)' : ' (kept yours, it is newer)'));
              if (newer) out[k] = clone(p[k]);
            }
          });
          if (String(p.lastDate || '') > String(out.lastDate || '')) out.lastDate = p.lastDate;
          out.xfer = (out.xfer || []).concat([{ at: stamp(), by: tag(), from: data.from || '', file: data.exported || '' }]);
          mem.p[i] = out;
        }
        await persist('p:' + p.id, mem.p[mem.p.findIndex(x => x.id === p.id)]);
        n++; if (onProg) onProg(n, tot);
      }
      for (const e of es) {
        const i = mem.e.findIndex(x => x.id === e.id);
        if (i < 0) { mem.e.push(clone(e)); note.added++; }
        else if (!merge) mem.e[i] = clone(e);
        else if (sameRec(mem.e[i], e)) note.same++;
        else if (recTime(e) > recTime(mem.e[i])) { note.conflicts.push(e.part + ' on ' + e.date + (e.time ? ' ' + e.time : '') + ': took the incoming version, it is newer'); mem.e[i] = clone(e); note.took++; }
        else { note.conflicts.push(e.part + ' on ' + e.date + (e.time ? ' ' + e.time : '') + ': kept yours, it is newer'); note.kept++; }
        await persist('e:' + e.id, mem.e[mem.e.findIndex(x => x.id === e.id)]);
        n++; if (onProg) onProg(n, tot);
      }
      lastMerge = merge ? note : null;
      notify();
    },
    async putEntry(e) {
      const q = clone(e), i = mem.e.findIndex(x => x.id === q.id), old = i >= 0 ? mem.e[i] : null;
      if (old && old.by) { q.by = old.by; q.at = old.at; q.editedBy = tag(); q.editedAt = stamp(); }
      else { q.by = q.by || tag(); q.at = q.at || stamp(); }
      if (i >= 0) mem.e[i] = q; else mem.e.push(q);
      notify(); await persist('e:' + q.id, q);
    },
    async delEntry(id) { mem.e = mem.e.filter(x => x.id !== id); notify(); await persist('e:' + id, null); }
  };

  /* ---------- clinicians and PINs ---------- */
  const okPin = p => /^\d{6}$/.test(p);
  async function createVault(name, code, pin) {
    dataRaw = rand(32); hk = null; dataKey = await importData(dataRaw);
    const rk = newRecoveryKey();
    const c = { id: b64(rand(9)), name: name, code: code, owner: true, wrap: await wrapRaw(dataRaw, pin) };
    vault = { v: 1, created: stamp(), clinicians: [c], recovery: await wrapRaw(dataRaw, normRK(rk)) };
    await vaultSet(vault); me = { id: c.id, name: c.name, code: c.code, owner: true };
    await migrateLocal();
    return rk;
  }
  async function tryPin(c, pin) { try { return await unwrapRaw(c.wrap, pin); } catch (x) { return null; } }
  async function throttle() {
    const t = (await kvGet('fails')) || { n: 0, until: 0 };
    return t.until > Date.now() ? Math.ceil((t.until - Date.now()) / 1000) : 0;
  }
  async function noteFail() {
    const t = (await kvGet('fails')) || { n: 0, until: 0 }; t.n++;
    if (t.n >= 5) t.until = Date.now() + 30000 * Math.pow(2, Math.min(t.n - 5, 6));
    await kvSet('fails', t); return t.n;
  }
  const clearFails = () => kvSet('fails', { n: 0, until: 0 });
  /* unlock with one clinician's PIN (or any clinician's when cid is null) */
  async function unlockWith(cid, pin) {
    const wait = await throttle(); if (wait) return { wait: wait };
    const list = vault.clinicians.filter(c => !cid || c.id === cid);
    for (const c of list) { const raw = await tryPin(c, pin); if (raw) { await clearFails(); return { raw: raw, c: c }; } }
    await noteFail(); const w2 = await throttle(); return w2 ? { wait: w2 } : { bad: true };
  }
  WA.verifyAnyPin = async pin => {
    const r = await unlockWith(null, pin);
    if (r.c) { me = { id: r.c.id, name: r.c.name, code: r.c.code, owner: !!r.c.owner }; renderBadge(); }
    return r;
  };
  WA.addClinician = async (name, code, pin) => {
    if (!dataRaw || !me || !me.owner) throw new Error('Only the device owner can add clinicians.');
    if (!okPin(pin)) throw new Error('Use exactly 6 digits.');
    if (vault.clinicians.some(c => c.code.toLowerCase() === code.toLowerCase())) throw new Error('That code is already used on this device.');
    vault.clinicians.push({ id: b64(rand(9)), name: name, code: code, owner: false, wrap: await wrapRaw(dataRaw, pin) });
    await vaultSet(vault);
  };
  WA.removeClinician = async id => {
    if (!me || !me.owner) throw new Error('Only the device owner can remove clinicians.');
    const c = vault.clinicians.find(x => x.id === id); if (!c || c.owner) throw new Error('The device owner cannot be removed.');
    vault.clinicians = vault.clinicians.filter(x => x.id !== id); await vaultSet(vault);
  };
  WA.changePin = async (id, pin) => {
    if (!dataRaw) throw new Error('Locked');
    if (!okPin(pin)) throw new Error('Use exactly 6 digits.');
    if (me.id !== id && !me.owner) throw new Error('Only the device owner can reset another clinician\'s PIN.');
    const c = vault.clinicians.find(x => x.id === id); c.wrap = await wrapRaw(dataRaw, pin); await vaultSet(vault);
  };
  async function recoverWith(rk, cid, pin) {
    let raw; try { raw = await unwrapRaw(vault.recovery, normRK(rk)); } catch (x) { return false; }
    const c = vault.clinicians.find(x => x.id === cid); c.wrap = await wrapRaw(raw, pin); await vaultSet(vault);
    return { raw: raw, c: c };
  }
  /* records kept in this browser's localStorage by an older copy outside Claude move across once */
  async function migrateLocal() {
    let p = [], e = [];
    try { p = JSON.parse(localStorage.getItem('ms:p') || '[]'); e = JSON.parse(localStorage.getItem('ms:e') || '[]'); } catch (x) {}
    if (p.length || e.length) {
      await WA.store.restoreAll({ participants: p, entries: e });
      await WA.flush();
      ['ms:p', 'ms:e'].forEach(k => localStorage.removeItem(k));
    }
    Object.keys(localStorage).filter(k => k.startsWith('ms:meta:') || k === 'ms:pin').forEach(k => localStorage.removeItem(k));
  }

  /* ---------- lock screen ---------- */
  const CSS = '#walock{position:fixed;inset:0;z-index:9000;background:var(--bg,#0b0912);color:var(--ink,#f6f3fb);display:flex;align-items:center;justify-content:center;padding:20px;overflow:auto}' +
    '#walock .wabox{width:100%;max-width:440px;background:var(--surface,#14111e);border:1px solid var(--line,#2e2744);border-radius:16px;padding:22px}' +
    '#walock h1{font-size:1.3rem;margin:0 0 6px}#walock p{margin:6px 0;color:var(--ink-2,#b3acc4);line-height:1.45}#walock label{display:block;margin:12px 0 4px;font-weight:600}' +
    '#walock input{width:100%;box-sizing:border-box;font:inherit;padding:10px 12px;border-radius:10px;border:1px solid var(--line,#2e2744);background:var(--surface-2,#1c182b);color:inherit}' +
    '#walock .row{display:flex;gap:8px;flex-wrap:wrap;margin-top:16px}#walock button{font:inherit;padding:10px 16px;border-radius:10px;border:1px solid var(--line,#2e2744);background:var(--surface-2,#1c182b);color:inherit;cursor:pointer}' +
    '#walock button.pri{background:var(--accent-2,#7358e6);border-color:transparent;color:#fff}#walock .err{color:var(--pink,#ff7db9);min-height:1.2em}#walock .rk{font-family:ui-monospace,monospace;font-size:1.15rem;letter-spacing:.04em;padding:12px;border-radius:10px;background:var(--surface-2,#1c182b);text-align:center;user-select:all}' +
    '#walock .who{display:flex;flex-direction:column;gap:6px;margin-top:10px}#walock .who button{text-align:left}#walock .who button[aria-pressed=true]{outline:2px solid var(--accent,#b9a6ff)}#walock .small{font-size:.9rem}' +
    '#wabadge{display:inline-flex;gap:6px;align-items:center;margin-left:8px}#wabadge button{font:inherit;font-size:.85rem;padding:4px 10px;border-radius:999px;border:1px solid var(--line,#2e2744);background:transparent;color:inherit;cursor:pointer}' +
    '#waupd{position:fixed;left:50%;transform:translateX(-50%);bottom:calc(16px + env(safe-area-inset-bottom));z-index:8000;background:var(--surface,#14111e);border:1px solid var(--accent-2,#7358e6);border-radius:14px;padding:12px 14px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;max-width:94vw;box-shadow:0 10px 30px rgba(0,0,0,.5)}' +
    '#waupd button{font:inherit;padding:8px 12px;border-radius:10px;border:1px solid var(--line,#2e2744);background:var(--surface-2,#1c182b);color:inherit;cursor:pointer}#waupd button.pri{background:var(--accent-2,#7358e6);color:#fff;border-color:transparent}' +
    '.wamodal{position:fixed;inset:0;z-index:9500;background:rgba(0,0,0,.6);display:flex;align-items:center;justify-content:center;padding:16px}.wamodal .wabox{width:100%;max-width:460px;background:var(--surface,#14111e);color:var(--ink,#f6f3fb);border:1px solid var(--line,#2e2744);border-radius:16px;padding:20px}' +
    '.wamodal input{width:100%;box-sizing:border-box;font:inherit;padding:10px 12px;border-radius:10px;border:1px solid var(--line,#2e2744);background:var(--surface-2,#1c182b);color:inherit}.wamodal .row{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px}.wamodal button{font:inherit;padding:9px 14px;border-radius:10px;border:1px solid var(--line,#2e2744);background:var(--surface-2,#1c182b);color:inherit;cursor:pointer}.wamodal button.pri{background:var(--accent-2,#7358e6);color:#fff;border-color:transparent}.wamodal .err{color:var(--pink,#ff7db9);min-height:1.2em}.wamodal p{line-height:1.45}.wamodal .rk{font-family:ui-monospace,monospace;font-size:1.1rem;padding:10px;border-radius:10px;background:var(--surface-2,#1c182b);text-align:center;user-select:all}';
  function addCSS() { if ($('#wacss')) return; const s = document.createElement('style'); s.id = 'wacss'; s.textContent = CSS; document.head.appendChild(s); }
  function screen(html) {
    let w = $('#walock'); if (!w) { w = document.createElement('div'); w.id = 'walock'; w.setAttribute('role', 'dialog'); w.setAttribute('aria-modal', 'true'); document.body.appendChild(w); }
    w.innerHTML = '<div class="wabox">' + html + '</div>'; return w;
  }
  const pinField = (id, label) => '<label for="' + id + '">' + label + '</label><input id="' + id + '" type="password" inputmode="numeric" pattern="[0-9]*" maxlength="6" autocomplete="off">';

  function setupScreen(done) {
    screen('<h1>Set up the Movement Dashboard on this device</h1><p>Records stay on this device, locked with your PIN. Nothing is sent anywhere.</p>' +
      '<label for="wa_n">Your name</label><input id="wa_n" maxlength="60" autocomplete="off">' +
      '<label for="wa_c">Short code shown on your entries (2 to 6 letters, for example EA)</label><input id="wa_c" maxlength="6" autocomplete="off">' +
      pinField('wa_p1', 'Choose a 6-digit PIN') + pinField('wa_p2', 'Repeat the PIN') +
      '<p class="small">A 6-digit PIN keeps out someone who picks up the device. Keep a passcode on the iPad or computer itself too, because that is the main protection if the device is lost.</p>' +
      '<p class="err" id="wa_err"></p><div class="row"><button class="pri" id="wa_go" type="button">Continue</button></div>');
    $('#wa_n').focus();
    $('#wa_go').onclick = async () => {
      const n = $('#wa_n').value.trim(), c = $('#wa_c').value.trim().toUpperCase(), a = $('#wa_p1').value, b = $('#wa_p2').value, er = $('#wa_err');
      if (!n) { er.textContent = 'Enter your name.'; return; }
      if (!/^[A-Z0-9]{2,6}$/.test(c)) { er.textContent = 'Use 2 to 6 letters or digits for the code.'; return; }
      if (!okPin(a)) { er.textContent = 'Use exactly 6 digits for the PIN.'; return; }
      if (a !== b) { er.textContent = 'The two PINs do not match.'; return; }
      $('#wa_go').disabled = true; er.textContent = 'Setting up…';
      const rk = await createVault(n, c, a);
      screen('<h1>Your recovery key</h1><p>Write this down or print it, and keep it somewhere safe away from the device. It opens these records and backups if every PIN is forgotten. It is shown only now.</p>' +
        '<p class="rk" id="wa_rk">' + escH(rk) + '</p><p class="small">Without a PIN or this key, the records cannot be opened by anyone, including the app\'s maker.</p>' +
        '<label><input type="checkbox" id="wa_ok" style="width:auto"> I have written down the recovery key</label><p class="err" id="wa_err"></p><div class="row"><button class="pri" id="wa_go2" type="button">Open the Dashboard</button></div>');
      $('#wa_go2').onclick = () => { if (!$('#wa_ok').checked) { $('#wa_err').textContent = 'Tick the box once the key is written down.'; return; } done(); };
    };
  }
  function unlockScreen(done) {
    const cs = vault.clinicians; let pick = cs.length === 1 ? cs[0].id : (localStorage.getItem('wa:last') || '');
    if (!cs.some(c => c.id === pick)) pick = '';
    const draw = msg => {
      screen('<h1>Movement Dashboard</h1><p>Locked. Enter your PIN to open the records on this device.</p>' +
        (cs.length > 1 ? '<div class="who" role="group" aria-label="Clinician">' + cs.map(c => '<button type="button" data-cid="' + c.id + '" aria-pressed="' + (c.id === pick) + '">' + escH(c.name) + ' · ' + escH(c.code) + '</button>').join('') + '</div>' : '<p><b>' + escH(cs[0].name) + '</b></p>') +
        pinField('wa_pin', 'PIN') + '<p class="err" id="wa_err">' + (msg || '') + '</p>' +
        '<div class="row"><button class="pri" id="wa_go" type="button">Unlock</button><button id="wa_forgot" type="button">Forgot PIN</button></div>');
      document.querySelectorAll('[data-cid]').forEach(b => b.onclick = () => { pick = b.dataset.cid; draw(); });
      const go = async () => {
        if (!pick) { $('#wa_err').textContent = 'Choose your name first.'; return; }
        const pin = $('#wa_pin').value; $('#wa_go').disabled = true; $('#wa_err').textContent = 'Checking…';
        const r = await unlockWith(pick, pin);
        if (r.raw) { localStorage.setItem('wa:last', pick); await openSession(r.raw, r.c); done(); }
        else draw(r.wait ? 'Too many tries. Wait ' + r.wait + ' seconds, then try again.' : 'That PIN is not right.');
      };
      $('#wa_go').onclick = go; $('#wa_pin').addEventListener('keydown', e => { if (e.key === 'Enter') go(); }); $('#wa_pin').focus();
      $('#wa_forgot').onclick = () => forgotScreen(done, pick);
    };
    draw();
  }
  function forgotScreen(done, pick) {
    const cs = vault.clinicians;
    screen('<h1>Forgot your PIN</h1><p>Another clinician on this device can set a new PIN for you after they unlock. Or enter the recovery key here.</p>' +
      '<label for="wa_rkin">Recovery key</label><input id="wa_rkin" autocomplete="off" autocapitalize="characters">' +
      (cs.length > 1 ? '<label for="wa_who">For</label><select id="wa_who" style="width:100%;padding:10px;border-radius:10px">' + cs.map(c => '<option value="' + c.id + '"' + (c.id === pick ? ' selected' : '') + '>' + escH(c.name) + '</option>').join('') + '</select>' : '') +
      pinField('wa_p1', 'New 6-digit PIN') + pinField('wa_p2', 'Repeat the new PIN') + '<p class="err" id="wa_err"></p>' +
      '<div class="row"><button class="pri" id="wa_go" type="button">Set new PIN</button><button id="wa_back" type="button">Back</button></div>');
    $('#wa_back').onclick = () => unlockScreen(done);
    $('#wa_go').onclick = async () => {
      const a = $('#wa_p1').value, b = $('#wa_p2').value, er = $('#wa_err'), cid = cs.length > 1 ? $('#wa_who').value : cs[0].id;
      if (!okPin(a)) { er.textContent = 'Use exactly 6 digits.'; return; } if (a !== b) { er.textContent = 'The two PINs do not match.'; return; }
      const wait = await throttle(); if (wait) { er.textContent = 'Too many tries. Wait ' + wait + ' seconds.'; return; }
      er.textContent = 'Checking…'; const r = await recoverWith($('#wa_rkin').value, cid, a);
      if (!r) { await noteFail(); er.textContent = 'That recovery key is not right.'; return; }
      await clearFails(); await openSession(r.raw, r.c); done();
    };
  }
  async function openSession(raw, c) {
    dataRaw = raw; hk = null; dataKey = await importData(raw); me = { id: c.id, name: c.name, code: c.code, owner: !!c.owner };
    await loadAll();
  }

  /* ---------- idle lock ---------- */
  let idleT = null, idleMin = 10;
  WA.lockNow = async () => {
    try { if (WA.hooks.save) await WA.hooks.save(); } catch (x) {}
    await WA.flush();
    location.reload();
  };
  function armIdle() {
    const reset = () => {
      clearTimeout(idleT);
      idleT = setTimeout(() => { const v = WA.hooks.view ? WA.hooks.view() : ''; if (v === 'patient') { armIdle(); return; } WA.lockNow(); }, idleMin * 60000);
    };
    ['pointerdown', 'keydown', 'touchstart', 'wheel'].forEach(ev => document.addEventListener(ev, reset, { passive: true }));
    reset();
  }
  function renderBadge() {
    const host = $('#status'); if (!host || !me) return;
    let b = $('#wabadge'); if (!b) { b = document.createElement('span'); b.id = 'wabadge'; host.insertAdjacentElement('afterend', b); }
    b.innerHTML = '<span>' + escH(me.code) + '</span><button type="button" id="walockbtn">Lock</button>';
    $('#walockbtn').onclick = () => WA.lockNow();
  }

  /* ---------- boot ---------- */
  WA.boot = async () => {
    addCSS();
    if (!window.indexedDB || !window.crypto || !window.crypto.subtle) {
      screen('<h1>This browser cannot keep records safely</h1><p>Open the Movement Dashboard in Safari on iPad, or in Edge or Chrome on Windows.</p>'); return new Promise(() => {});
    }
    vault = await vaultGet();
    idleMin = (await kvGet('idleMin')) || 10;
    await new Promise(res => { if (!vault) setupScreen(res); else unlockScreen(res); });
    const w = $('#walock'); if (w) w.remove();
    try { localStorage.removeItem('ms:pin'); } catch (x) {}
    renderBadge(); armIdle();
    try { if (navigator.storage && navigator.storage.persist) WA.persisted = await navigator.storage.persist(); } catch (x) { WA.persisted = false; }
    setTimeout(() => { WA.autoBackup().catch(() => {}); }, 1500);
    setTimeout(() => { afterUpdate().catch(() => {}); }, 2500);
    registerSW();
  };
  /* A home-screen app that is closed fully takes a downloaded update on its next open, without the
     "Back up and update" bar. So on the first open of a new version, save the copy then instead:
     by itself into the backup folder on Windows, or with one tap on iPad and iPhone. */
  async function afterUpdate() {
    const v = WA.VERSION; if (!v || v.indexOf('__') >= 0) return;
    const prev = await kvGet('appVersion'); if (prev === v) return;
    await kvSet('appVersion', v);
    if (!prev || !WA.hooks.backupAll || (!mem.p.length && !mem.e.length)) return;
    const before = await kvGet('backedBeforeUpdate'); if (before && Date.now() - before < 15 * 60000) return;
    if (await folder(false)) { await WA.autoBackup(true); return; }
    if ($('#waupd')) return;
    const bar = document.createElement('div'); bar.id = 'waupd'; bar.setAttribute('role', 'status');
    bar.innerHTML = '<span><b>Updated to version ' + v + '.</b> Save a backup now to keep a copy of your records.</span><button class="pri" id="waupgo" type="button">Back up now</button><button id="waupnot" type="button">Later</button>';
    document.body.appendChild(bar);
    $('#waupnot').onclick = () => bar.remove();
    $('#waupgo').onclick = async () => { try { if (await WA.hooks.backupAll({ afterUpdate: true })) bar.remove(); } catch (x) {} };
  }
  WA.setIdle = async m => { idleMin = m; await kvSet('idleMin', m); };
  WA.idle = () => idleMin;

  /* ---------- small dialogs ---------- */
  function modal(html) { const w = document.createElement('div'); w.className = 'wamodal'; w.setAttribute('role', 'dialog'); w.setAttribute('aria-modal', 'true'); w.innerHTML = '<div class="wabox">' + html + '</div>'; document.body.appendChild(w); return w; }
  WA.ask = (title, text, label, opts) => new Promise(res => {
    opts = opts || {};
    const w = modal('<h2 style="margin:0 0 6px;font-size:1.15rem">' + escH(title) + '</h2><p>' + text + '</p><label for="wa_q" style="display:block;margin:8px 0 4px;font-weight:600">' + escH(label) + '</label><input id="wa_q" autocomplete="off"' + (opts.pin ? ' type="password" inputmode="numeric" maxlength="6"' : '') + '><p class="err" id="wa_qe"></p><div class="row"><button class="pri" id="wa_qok" type="button">' + escH(opts.ok || 'Open') + '</button><button id="wa_qx" type="button">Cancel</button></div>');
    const inp = w.querySelector('#wa_q'); inp.focus();
    w.querySelector('#wa_qx').onclick = () => { w.remove(); res(null); };
    const ok = () => { const v = inp.value; w.remove(); res(v); };
    w.querySelector('#wa_qok').onclick = ok; inp.addEventListener('keydown', e => { if (e.key === 'Enter') ok(); });
  });
  WA.show = (title, html) => new Promise(res => {
    const w = modal('<h2 style="margin:0 0 6px;font-size:1.15rem">' + escH(title) + '</h2>' + html + '<div class="row"><button class="pri" id="wa_sok" type="button">Done</button></div>');
    w.querySelector('#wa_sok').onclick = () => { w.remove(); res(); };
  });

  /* ---------- encrypted files ---------- */
  WA.makeBackup = async (json) => {
    const box = await gcmEnc(dataKey, te.encode(json));
    return JSON.stringify({ format: 'movement-dashboard-backup', version: 2, app: WA.VERSION, dataVersion: WA.DATA_VERSION, made: stamp(), by: tag(),
      keys: { clinicians: vault.clinicians.map(c => ({ name: c.name, code: c.code, wrap: c.wrap })), recovery: vault.recovery }, iv: box.iv, ct: box.ct });
  };
  /* returns the plain backup object, or throws */
  WA.openFile = async (data) => {
    if (data && data.format === 'movement-dashboard-backup') {
      for (let tries = 0; tries < 5; tries++) {
        const s = await WA.ask('Locked backup', 'This backup was made ' + escH(String(data.made || '').slice(0, 10)) + ' by ' + escH(data.by || 'a clinician') + '. Enter a PIN of a clinician who was on that device then, or the recovery key.', 'PIN or recovery key');
        if (s == null) throw new Error('Restore cancelled.');
        const cands = /^\d{6}$/.test(s.trim()) ? data.keys.clinicians.map(c => [c.wrap, s.trim()]) : [[data.keys.recovery, normRK(s)]];
        for (const [w, sec] of cands) {
          let raw; try { raw = await unwrapRaw(w, sec); } catch (x) { continue; }
          const k = await importData(raw); return JSON.parse(td.decode(await gcmDec(k, data)));
        }
      }
      throw new Error('That PIN or recovery key does not open this backup.');
    }
    if (data && data.format === 'movement-dashboard-patient') {
      for (let tries = 0; tries < 5; tries++) {
        const s = await WA.ask('Patient file from a colleague', 'Patient file sent by ' + escH(data.from || 'a colleague') + ' on ' + escH(String(data.made || '').slice(0, 10)) + '. Enter the passphrase they told you.', 'Passphrase');
        if (s == null) throw new Error('Import cancelled.');
        try { const k = await kek(normRK(s), unb64(data.salt), data.iter); const o = JSON.parse(td.decode(await gcmDec(k, data))); o.merge = true; o.from = data.from || ''; return o; } catch (x) {}
      }
      throw new Error('That passphrase does not open this file.');
    }
    return data;
  };
  WA.makePatientFile = async (json) => {
    const pass = newPassphrase(), salt = rand(16), k = await kek(normRK(pass), salt, ITER);
    const box = await gcmEnc(k, te.encode(json));
    return { pass: pass, text: JSON.stringify({ format: 'movement-dashboard-patient', version: 1, app: WA.VERSION, made: stamp(), from: me ? me.name + ' (' + me.code + ')' : '', salt: b64(salt), iter: ITER, iv: box.iv, ct: box.ct }) };
  };

  /* ---------- delivering files: folder, Share sheet, download ---------- */
  WA.canFolder = () => typeof window.showDirectoryPicker === 'function';
  async function folder(ask) {
    const h = await kvGet('folder'); if (!h) return null;
    try {
      let p = await h.queryPermission({ mode: 'readwrite' });
      if (p !== 'granted' && ask) p = await h.requestPermission({ mode: 'readwrite' });
      return p === 'granted' ? h : null;
    } catch (x) { return null; }
  }
  WA.folderState = async () => { const h = await kvGet('folder'); if (!h) return { set: false }; let p = 'prompt'; try { p = await h.queryPermission({ mode: 'readwrite' }); } catch (x) {} return { set: true, name: h.name, ok: p === 'granted', last: await kvGet('lastAuto') }; };
  WA.pickFolder = async () => { const h = await window.showDirectoryPicker({ id: 'movement-backups', mode: 'readwrite', startIn: 'documents' }); await kvSet('folder', h); return h.name; };
  WA.allowFolder = async () => !!(await folder(true));
  async function writeToFolder(h, name, text) {
    const f = await h.getFileHandle(name, { create: true }); const w = await f.createWritable(); await w.write(text); await w.close();
    const names = []; for await (const [n] of h.entries()) if (/^movement-backup-\d{4}-\d\d-\d\d\.json$/.test(n)) names.push(n);
    names.sort().reverse().slice(14).forEach(n => { h.removeEntry(n).catch(() => {}); });
    await kvSet('lastAuto', today());
  }
  /* opts.auto: folder only, no prompts. Returns 'folder' | 'shared' | 'downloaded' | '' */
  WA.deliverBackup = async (name, text, opts) => {
    opts = opts || {};
    const h = await folder(!opts.auto);
    if (h) { try { await writeToFolder(h, name, text); return 'folder'; } catch (x) { if (opts.auto) return ''; } }
    if (opts.auto) return '';
    return WA.deliverFile(name, text, 'application/json');
  };
  WA.deliverFile = async (name, text, mime) => {
    const blob = new Blob([text], { type: mime || 'application/json' });
    try {
      const file = new File([blob], name, { type: mime || 'application/json' });
      if (navigator.canShare && navigator.share && navigator.canShare({ files: [file] }) && isIPad()) { await navigator.share({ files: [file], title: name }); return 'shared'; }
    } catch (e) { if (e && e.name === 'AbortError') return ''; }
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 30000);
    return 'downloaded';
  };
  const isIPad = () => /iPad|iPhone|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  WA.isIPad = isIPad;
  WA.autoBackup = async (force) => {
    if (!dataKey || !WA.hooks.backupAll) return '';
    if (!force && (await kvGet('lastAuto')) === today()) return '';
    if (!(await folder(false))) return '';
    if (!mem.p.length && !mem.e.length) return '';
    return WA.hooks.backupAll({ auto: true });
  };

  /* ---------- updates ---------- */
  let waiting = null, swReg = null, lastPoll = 0;
  function registerSW() {
    if (!('serviceWorker' in navigator) || location.protocol === 'file:') return;
    const watch = n => { if (n) n.addEventListener('statechange', () => { if (n.state === 'installed' && navigator.serviceWorker.controller) showUpdate(n); }); };
    navigator.serviceWorker.register('sw.js', { updateViaCache: 'none' }).then(reg => {
      swReg = reg;
      const check = () => { if (reg.waiting && navigator.serviceWorker.controller) showUpdate(reg.waiting); };
      check(); watch(reg.installing);
      reg.addEventListener('updatefound', () => watch(reg.installing));
      /* a home-screen app on iPhone or iPad often comes back from the background without reloading, so look again whenever it comes back to the screen (at most once a minute) */
      const poll = force => { const now = Date.now(); if (!force && now - lastPoll < 60000) return; lastPoll = now; reg.update().then(check).catch(() => {}); };
      poll(true);
      document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') poll(); });
      window.addEventListener('online', () => poll());
      setInterval(() => poll(), 3600 * 1000);
    }).catch(() => {});
    let reloading = false;
    navigator.serviceWorker.addEventListener('controllerchange', () => { if (reloading) return; reloading = true; location.reload(); });
  }
  /* "Check for updates" on the home page: 'ready', 'downloading', 'latest' or 'offline' */
  WA.checkForUpdate = async () => {
    if (!swReg) return navigator.onLine === false ? 'offline' : 'latest';
    try { lastPoll = Date.now(); await swReg.update(); } catch (x) { return 'offline'; }
    if (swReg.waiting && navigator.serviceWorker.controller) { showUpdate(swReg.waiting); return 'ready'; }
    if (swReg.installing) return 'downloading';
    return 'latest';
  };
  function showUpdate(w) {
    waiting = w; if ($('#waupd')) return;
    const bar = document.createElement('div'); bar.id = 'waupd'; bar.setAttribute('role', 'status');
    bar.innerHTML = '<span><b>New version ready.</b> A backup is saved first, then the app updates.</span><button class="pri" id="waupgo" type="button">Back up and update</button><button id="waupnot" type="button">Later</button>';
    document.body.appendChild(bar);
    $('#waupnot').onclick = () => bar.remove();
    $('#waupgo').onclick = () => WA.applyUpdate();
  }
  WA.applyUpdate = async () => {
    const msg = t => { const b = $('#waupd'); if (b) b.querySelector('span').innerHTML = t; };
    let how = '';
    try { if (WA.hooks.save) await WA.hooks.save(); await WA.flush(); how = (mem.p.length || mem.e.length) ? await WA.hooks.backupAll({ beforeUpdate: true }) : 'nothing'; } catch (x) { how = ''; }
    if (!how) {
      msg('<b>The update waits until a backup is saved.</b> Save the backup, or update without one.');
      const go = $('#waupgo'); go.textContent = 'Try the backup again';
      if (!$('#waupany')) { const b = document.createElement('button'); b.id = 'waupany'; b.type = 'button'; b.textContent = 'Update without a backup'; b.onclick = () => skip(); $('#waupd').appendChild(b); }
      return;
    }
    try { await kvSet('backedBeforeUpdate', Date.now()); } catch (x) {}
    skip();
  };
  function skip() { if (waiting) waiting.postMessage({ type: 'skip-waiting' }); else location.reload(); }
})();
