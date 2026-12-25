/* Calendario web con la piel de la app. Mismo sobre cifrado que el telefono. */
(() => {
  const AAD = 'calendario-cifrado-v1';
  const API = (window.CAL_CONFIG && window.CAL_CONFIG.api) ||
    (location.pathname.indexOf('/calendario') === 0 ? '/api/calendario' : '/api');
  const $ = (s) => document.querySelector(s);
  const te = new TextEncoder(), td = new TextDecoder();
  const b64 = (u8) => { let s = ''; for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]); return btoa(s); };
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const azar = (n) => { const u = new Uint8Array(n); crypto.getRandomValues(u); return u; };
  let KEY = null;
  const eventos = new Map();
  // Aviso del evento, en minutos antes. -1 = sin aviso (lo mismo que la app del telefono).
  const AVISOS = [
    { m: -1, t: 'Sin aviso' },
    { m: 1, t: '1 minuto antes' },
    { m: 5, t: '5 minutos antes' },
    { m: 10, t: '10 minutos antes' },
    { m: 15, t: '15 minutos antes' },
    { m: 30, t: '30 minutos antes' },
    { m: 60, t: '1 hora antes' },
    { m: 1440, t: '1 día antes' }
  ];
  const minutosDe = (ev) => (ev && typeof ev.reminderMinutes === 'number' ? ev.reminderMinutes : 15);

  let vista = 'mes';
  let cursor = new Date();
  let listaImg = null;

  async function derivar(pw, sal) {
    return window.hashwasm.argon2id({ password: pw, salt: sal, parallelism: 2, iterations: 3,
      memorySize: 65536, hashLength: 32, outputType: 'binary' });
  }
  const llaveDe = (bytes, ex) => crypto.subtle.importKey('raw', bytes, 'AES-GCM', !!ex, ['encrypt', 'decrypt']);
  // La app del telefono puede derivar con PBKDF2 si Argon2 no le va. El sobre dice cual uso.
  async function derivarConKdf(pw, sal, kdf) {
    if (kdf === 'pbkdf2-sha256') {
      const base = await crypto.subtle.importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveBits']);
      const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: sal, iterations: 1000000, hash: 'SHA-256' }, base, 256);
      return new Uint8Array(bits);
    }
    return derivar(pw, sal);
  }
  // Dentro del sobre va la llave maestra en crudo (32 bytes), como la escribe la app.
  async function abrirSobre(bytes, sobre) {
    const k = await llaveDe(bytes, false);
    const raw = unb64(sobre.sobreA);
    const claro = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(0, 12), additionalData: te.encode(AAD) }, k, raw.subarray(12)));
    if (claro.length === 32) return claro;
    try { return unb64(JSON.parse(td.decode(claro)).k); } catch (e) { throw new Error('sobre-raro'); }
  }
  async function cifrarCrudo(k, datos) {
    const iv = azar(12);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode(AAD) }, k, datos));
    const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12); return b64(out);
  }
  async function cifrar(k, obj) {
    const iv = azar(12);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode(AAD) }, k, te.encode(JSON.stringify(obj))));
    const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12); return b64(out);
  }
  async function descifrar(k, blob) {
    const raw = unb64(blob);
    const claro = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(0, 12), additionalData: te.encode(AAD) }, k, raw.subarray(12));
    return JSON.parse(td.decode(claro));
  }
  async function pedir(ruta, opciones) {
    const r = await fetch(API + ruta, Object.assign({ cache: 'no-store' }, opciones || {}));
    if (!r.ok) throw new Error('http-' + r.status);
    return r.json();
  }
  async function leerSobre() {
    const j = await pedir('/clave');
    if (!j || !j.datos) return null;
    try { return typeof j.datos === 'string' ? JSON.parse(j.datos) : j.datos; } catch (e) { return null; }
  }
  const guardarSobre = (s) => pedir('/clave', { method: 'PUT', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ datos: JSON.stringify(s) }) });
  async function traerEventos() {
    const j = await pedir('/events?since=0');
    eventos.clear();
    let fallos = 0;
    for (const it of ((j && j.events) || [])) {
      if (it.deleted) continue;
      let claro = null;
      if (it.enc) { try { claro = await descifrar(KEY, it.enc); } catch (e) { fallos++; continue; } }
      else if (it.title || it.startTS) claro = { startTS: it.startTS, endTS: it.endTS, title: it.title, location: it.location,
        description: it.description, category: it.category, reminderMinutes: it.reminderMinutes, flags: it.flags, scene: it.scene };
      if (claro) eventos.set(it.id, Object.assign({ id: it.id }, claro));
    }
    if (fallos) aviso(fallos === 1 ? 'Un evento no se pudo leer.' : fallos + ' eventos no se pudieron leer.');
  }
  async function subirEvento(ev) {
    const claro = { startTS: ev.startTS, endTS: ev.endTS, title: ev.title || '', location: ev.location || '',
      description: ev.description || '', category: ev.category || '', reminderMinutes: minutosDe(ev),
      flags: ev.flags || 0, scene: ev.scene || '' };
    const enc = await cifrar(KEY, claro);
    await pedir('/events', { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ events: [{ id: ev.id, deleted: false, updatedAt: Date.now(), enc }] }) });
  }
  const borrarEnServidor = (id) => pedir('/events/delete', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ids: [id] }) });

  const CATS = [
    { k: 'futbol', n: 'Fútbol', e: '🏟️⚽', c: 'var(--futbol)', t: 'var(--futbol-t)' },
    { k: 'eventos', n: 'Eventos', e: '🎉🥳', c: 'var(--eventos)', t: 'var(--eventos-t)' },
    { k: 'festivos', n: 'Festivos', e: '🎊🍾', c: 'var(--festivos)', t: 'var(--festivos-t)' },
    { k: 'salud', n: 'Salud', e: '🚑🩺', c: 'var(--salud)', t: 'var(--salud-t)' },
    { k: 'personal', n: 'Personal', e: '😎💪', c: 'var(--personal)', t: 'var(--personal-t)' },
    { k: 'finanzas', n: 'Finanzas', e: '💳💰', c: 'var(--finanzas)', t: 'var(--finanzas-t)' }
  ];
  function limpiar(s) {
    return String(s || '').replace(/[\u{1F000}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}\u{200D}\u{20E3}]/gu, ' ')
      .normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^A-Za-z0-9]+/g, ' ').trim().toLowerCase();
  }
  const ALIAS = { arbitral: 'futbol', futbol: 'futbol', eventos: 'eventos', festivos: 'festivos', salud: 'salud', personal: 'personal', finanzas: 'finanzas' };
  function catDe(nombre) {
    const p = limpiar(nombre).split(' ')[0];
    const k = ALIAS[p] || p;
    return CATS.find((c) => c.k === k) || null;
  }
  const colorDe = (ev) => (catDe(ev.category) || { c: 'var(--sec)' }).c;
  const tinteDe = (ev) => (catDe(ev.category) || { t: 'var(--tarjeta)' }).t;

  async function cargarLista() {
    if (listaImg) return listaImg;
    try { const r = await fetch('img/lista.json', { cache: 'force-cache' }); const j = await r.json(); listaImg = Array.isArray(j) ? j : []; } catch (e) { listaImg = []; }
    return listaImg;
  }
  const RELLENO = ['de', 'del', 'la', 'el', 'los', 'las', 'y', 'e', 'estadio', 'stadium', 'stadion', 'arena', 'park', 'field', 'ground'];
  const img = (n) => 'img/escena_' + n + '.webp';
  function imagenDe(ev) {
    const l = listaImg || [];
    const tiene = (n) => l.indexOf(n) >= 0;
    const lug = limpiar(ev.location).split(' ').filter((w) => w && RELLENO.indexOf(w) < 0).join(' ');
    if (lug) {
      const hit = l.filter((n) => n.indexOf('estadio_') === 0).find((n) => {
        const nom = n.replace('estadio_', '').replace(/_/g, ' ');
        return nom.length > 3 && lug.indexOf(nom) >= 0;
      });
      if (hit) return img(hit);
    }
    const esc = String(ev.scene || '').trim().toLowerCase();
    if (esc && esc.indexOf('crest_') !== 0 && esc !== 'estadio_neutro' && tiene(esc)) return img(esc);
    const cat = catDe(ev.category);
    const base = cat ? ({ futbol: 'estadio_neutro', eventos: 'cat_eventos', festivos: 'cat_festivos', salud: 'cat_salud', personal: 'cat_personal', finanzas: 'cat_finanzas' })[cat.k] : '';
    if (base && tiene(base)) return img(base);
    return '';
  }

  const dos = (n) => String(n).padStart(2, '0');
  const ymd = (d) => d.getFullYear() + '-' + dos(d.getMonth() + 1) + '-' + dos(d.getDate());
  const mismoDia = (a, b) => a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
  const MESES = ['enero', 'febrero', 'marzo', 'abril', 'mayo', 'junio', 'julio', 'agosto', 'septiembre', 'octubre', 'noviembre', 'diciembre'];
  const DIAS = ['lun', 'mar', 'mié', 'jue', 'vie', 'sáb', 'dom'];
  const DIASL = ['lunes', 'martes', 'miércoles', 'jueves', 'viernes', 'sábado', 'domingo'];
  function hora(ms) {
    const d = new Date(ms); let h = d.getHours(); const m = d.getMinutes();
    const suf = h < 12 ? 'a. m.' : 'p. m.'; h = h % 12; if (h === 0) h = 12;
    return h + ':' + dos(m) + ' ' + suf;
  }
  function lunesDe(d) { const x = new Date(d.getFullYear(), d.getMonth(), d.getDate()); const w = (x.getDay() + 6) % 7; x.setDate(x.getDate() - w); return x; }
  const delDia = (dia) => [...eventos.values()].filter((e) => mismoDia(new Date(e.startTS), dia)).sort((a, b) => a.startTS - b.startTS);
  const sinEmojis = (s) => String(s || '').replace(/[\u{1F000}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}\u{200D}]/gu, '').replace(/\s+/g, ' ').trim();

  function aviso(t) {
    const a = $('#aviso'); a.textContent = t; a.classList.remove('hidden');
    clearTimeout(aviso.t); aviso.t = setTimeout(() => a.classList.add('hidden'), 3000);
  }

  const err = $('#lockErr'), go = $('#goLock');
  async function iniciar() {
    let sobre = null;
    try { sobre = await leerSobre(); } catch (e) { err.textContent = 'No pude hablar con el servidor.'; go.disabled = true; return; }
    if (!sobre) {
      $('#lockLede').textContent = 'Primera vez: crea la contraseña de este calendario.';
      $('#pw2').classList.remove('hidden'); go.textContent = 'Crear calendario'; go.dataset.modo = 'crear'; return;
    }
    go.dataset.modo = 'abrir';
    $('#formLock').addEventListener('submit', async (ev) => {
      ev.preventDefault(); err.textContent = '';
      const pw = $('#pw').value; if (!pw) return;
      go.disabled = true; go.textContent = 'Abriendo…';
      try {
        const maestra = await abrirSobre(await derivarConKdf(pw, unb64(sobre.salA), sobre.kdf), sobre);
        KEY = await llaveDe(maestra, true);
        await abrir();
      } catch (e) {
        err.textContent = e && e.message === 'sobre-raro'
          ? 'Tu calendario está guardado en un formato que esta página todavía no entiende. Avísame y lo arreglo.'
          : 'Esa no es la contraseña del calendario.';
      }
      finally { go.disabled = false; go.textContent = 'Abrir'; }
    });
  }
  $('#formLock').addEventListener('submit', async (ev) => {
    if (go.dataset.modo !== 'crear') return;
    ev.preventDefault(); err.textContent = '';
    const pw = $('#pw').value, pw2 = $('#pw2').value;
    if (pw.length < 8) { err.textContent = 'Usa al menos 8 caracteres.'; return; }
    if (pw !== pw2) { err.textContent = 'Las dos no coinciden.'; return; }
    go.disabled = true; go.textContent = 'Creando…';
    try {
      const maestra = azar(32); KEY = await llaveDe(maestra, true);
      const sal = azar(16); const bytes = await derivar(pw, sal); const k = await llaveDe(bytes, false);
      const sobreA = await cifrarCrudo(k, maestra);
      await guardarSobre({ salA: b64(sal), sobreA, kdf: 'argon2id', creado: new Date().toISOString() });
      await abrir();
    } catch (e) { err.textContent = 'No se pudo crear. Inténtalo otra vez.'; }
    finally { go.disabled = false; go.textContent = 'Crear calendario'; }
  });

  async function abrir() {
    $('#lock').classList.add('hidden'); $('#app').classList.remove('hidden');
    await cargarLista();
    await traerEventos(); pintar();
  }

  function pintar() {
    const v = $('#vista'); v.innerHTML = '';
    const cap = (t) => t.charAt(0).toUpperCase() + t.slice(1);
    $('#titulo').textContent = vista === 'mes' ? cap(MESES[cursor.getMonth()]) + ' ' + cursor.getFullYear()
      : vista === 'ano' ? String(cursor.getFullYear()) : vista === 'dia' ? cap(MESES[cursor.getMonth()]) + ' ' + cursor.getDate()
      : vista === 'semana' ? 'Semana' : 'Agenda';
    $('#hoyBtn').textContent = new Date().getDate();
    if (vista === 'mes') pintarMes(v);
    else if (vista === 'agenda') pintarAgenda(v);
    else if (vista === 'dia') pintarDia(v);
    else if (vista === 'semana') pintarSemana(v);
    else pintarAno(v);
  }

  function tarjeta(ev) {
    const c = catDe(ev.category);
    const foto = imagenDe(ev);
    const b = document.createElement('button');
    b.className = 'tarj' + (foto ? '' : ' sinfoto');
    b.style.background = tinteDe(ev);
    if (foto) {
      const f = document.createElement('div'); f.className = 'foto'; f.style.backgroundImage = 'url(' + foto + ')'; b.appendChild(f);
      const vel = document.createElement('div'); vel.className = 'velo'; b.appendChild(vel);
    }
    const barra = document.createElement('div'); barra.className = 'barra'; barra.style.background = colorDe(ev); b.appendChild(barra);
    const cu = document.createElement('div'); cu.className = 'cuerpo';
    const h = document.createElement('div'); h.className = 'h';
    const d0 = new Date(ev.startTS);
    h.textContent = DIAS[(d0.getDay() + 6) % 7] + ' ' + d0.getDate() + ' · ' + hora(ev.startTS) + ' - ' + hora(ev.endTS);
    const t = document.createElement('div'); t.className = 't';
    t.textContent = (c ? c.e + ' ' : '') + (ev.title || 'Sin título');
    const s = document.createElement('div'); s.className = 's';
    s.textContent = (c ? c.n + ' · ' : '') + (sinEmojis(ev.description).split('\n')[0] || sinEmojis(ev.location) || '');
    cu.appendChild(h); cu.appendChild(t); if (s.textContent.trim() && s.textContent.trim() !== '·') cu.appendChild(s);
    b.appendChild(cu);
    b.onclick = () => abrirHoja(ev);
    return b;
  }

  function pintarAgenda(v) {
    const desde = new Date(); desde.setHours(0, 0, 0, 0);
    const fut = [...eventos.values()].filter((e) => e.endTS >= desde.getTime()).sort((a, b) => a.startTS - b.startTS);
    if (!fut.length) { const p = document.createElement('p'); p.className = 'lede'; p.textContent = 'No hay eventos próximos.'; v.appendChild(p); return; }
    let clave = '';
    for (const ev of fut) {
      const d = new Date(ev.startTS), k = ymd(d);
      if (k !== clave) {
        clave = k;
        const t = document.createElement('div'); t.className = 'diatit';
        t.textContent = DIASL[(d.getDay() + 6) % 7] + ' ' + d.getDate();
        v.appendChild(t);
      }
      v.appendChild(tarjeta(ev));
    }
  }

  function pintarMes(v) {
    const primero = new Date(cursor.getFullYear(), cursor.getMonth(), 1);
    const inicio = lunesDe(primero);
    const rej = document.createElement('div'); rej.className = 'mes';
    for (const d of DIAS) { const c = document.createElement('div'); c.className = 'dw'; c.textContent = d; rej.appendChild(c); }
    const hoy = new Date();
    for (let i = 0; i < 42; i++) {
      const dia = new Date(inicio); dia.setDate(inicio.getDate() + i);
      const c = document.createElement('div'); c.className = 'dia';
      if (dia.getMonth() !== cursor.getMonth()) c.classList.add('otro');
      if (mismoDia(dia, hoy)) c.classList.add('hoy');
      const del = delDia(dia);
      const n = document.createElement('div'); n.className = 'n'; n.textContent = dia.getDate();
      if (del.length) n.style.color = colorDe(del[0]);
      if (mismoDia(dia, hoy)) n.style.color = 'var(--hoy)';
      c.appendChild(n);
      del.slice(0, 3).forEach((e) => {
        const ch = document.createElement('div'); ch.className = 'chip';
        ch.style.background = tinteDe(e); ch.style.color = colorDe(e);
        ch.textContent = sinEmojis(e.title) || 'Sin título'; c.appendChild(ch);
      });
      if (del.length > 3) { const m = document.createElement('div'); m.className = 'chip mas'; m.textContent = '+' + (del.length - 3); c.appendChild(m); }
      c.onclick = () => { cursor = dia; vista = 'dia'; pintar(); };
      rej.appendChild(c);
    }
    v.appendChild(rej);
  }

  function pintarDia(v) {
    const H0 = 6, H1 = 24, alto = 46;
    const caja = document.createElement('div'); caja.className = 'rej';
    caja.style.position = 'relative'; caja.style.height = ((H1 - H0) * alto) + 'px';
    for (let h = H0; h < H1; h++) {
      const l = document.createElement('div'); l.className = 'hlab';
      l.textContent = (h % 12 === 0 ? 12 : h % 12) + (h < 12 ? ' AM' : ' PM');
      l.style.position = 'absolute'; l.style.left = '0'; l.style.width = '48px'; l.style.top = ((h - H0) * alto) + 'px';
      caja.appendChild(l);
      const li = document.createElement('div'); li.className = 'lineaH'; li.style.top = ((h - H0) * alto) + 'px'; caja.appendChild(li);
    }
    const bl = document.createElement('div'); bl.className = 'bloques';
    const dia = new Date(cursor.getFullYear(), cursor.getMonth(), cursor.getDate());
    for (const ev of delDia(dia)) {
      const ini = new Date(ev.startTS), fin = new Date(ev.endTS);
      const a = Math.max(H0 * 60, ini.getHours() * 60 + ini.getMinutes());
      const b = Math.min(H1 * 60, Math.max(a + 30, fin.getHours() * 60 + fin.getMinutes()));
      const d = document.createElement('div'); d.className = 'blq';
      d.style.top = ((a - H0 * 60) / 60 * alto) + 'px';
      d.style.height = ((b - a) / 60 * alto - 2) + 'px';
      d.style.background = tinteDe(ev); d.style.borderLeft = '4px solid ' + colorDe(ev); d.style.color = 'var(--texto)';
      const bb = document.createElement('b'); bb.textContent = sinEmojis(ev.title) || 'Sin título'; d.appendChild(bb);
      const ss = document.createElement('span'); ss.textContent = hora(ev.startTS) + ' - ' + hora(ev.endTS); d.appendChild(ss);
      d.onclick = () => abrirHoja(ev);
      bl.appendChild(d);
    }
    caja.appendChild(bl);
    const ahora = new Date();
    if (mismoDia(ahora, dia)) {
      const m = ahora.getHours() * 60 + ahora.getMinutes();
      if (m >= H0 * 60 && m <= H1 * 60) {
        const ln = document.createElement('div'); ln.className = 'ahora';
        ln.style.top = ((m - H0 * 60) / 60 * alto) + 'px'; caja.appendChild(ln);
      }
    }
    v.appendChild(caja);
  }

  function pintarSemana(v) {
    const l = lunesDe(cursor);
    const g = document.createElement('div'); g.className = 'semana';
    const hoy = new Date();
    for (let i = 0; i < 7; i++) {
      const d = new Date(l); d.setDate(l.getDate() + i);
      const col = document.createElement('div'); col.className = 'col';
      const esHoy = mismoDia(d, hoy);
      const h = document.createElement('div'); h.className = 'dh' + (esHoy ? ' hoy' : '');
      h.appendChild(document.createTextNode(DIAS[i]));
      const num = document.createElement('b'); num.textContent = d.getDate(); h.appendChild(num);
      col.appendChild(h);
      if (esHoy) col.classList.add('hoy');
      const mini = document.createElement('div'); mini.className = 'mini';
      delDia(d).forEach((ev) => {
        const c = document.createElement('div'); c.className = 'mc';
        c.style.background = tinteDe(ev); c.style.color = colorDe(ev);
        const bh = document.createElement('b');
        bh.textContent = hora(ev.startTS).replace(/\s?([ap])\.\s?m\./, '$1').replace(' ', '');
        c.appendChild(bh);
        c.appendChild(document.createTextNode(' ' + (sinEmojis(ev.title) || 'Sin título')));
        c.onclick = () => abrirHoja(ev); mini.appendChild(c);
      });
      col.appendChild(mini); g.appendChild(col);
    }
    v.appendChild(g);
    // Al entrar, el dia de hoy queda en el medio de la pantalla, no al final.
    const centrar = () => {
      const el = g;
      const col = el.querySelector('.col.hoy') || el.querySelector('.col');
      if (!col || !el.clientWidth) return;
      const r0 = el.getBoundingClientRect(), r1 = col.getBoundingClientRect();
      const destino = (r1.left - r0.left) + el.scrollLeft - (el.clientWidth - r1.width) / 2;
      el.scrollLeft = Math.max(0, Math.round(destino));
    };
    centrar();
    requestAnimationFrame(centrar);
    setTimeout(centrar, 120);
  }

  function pintarAno(v) {
    const g = document.createElement('div'); g.className = 'ano';
    const hoy = new Date();
    for (let m = 0; m < 12; m++) {
      const caja = document.createElement('div'); caja.className = 'miniMes';
      const h = document.createElement('h4'); h.textContent = MESES[m]; caja.appendChild(h);
      const grid = document.createElement('div'); grid.className = 'g';
      const primero = new Date(cursor.getFullYear(), m, 1);
      const inicio = lunesDe(primero);
      for (let i = 0; i < 42; i++) {
        const d = new Date(inicio); d.setDate(inicio.getDate() + i);
        const e = document.createElement('div'); e.className = 'd';
        e.textContent = d.getDate();
        if (d.getMonth() !== m) e.style.opacity = '.25';
        if (mismoDia(d, hoy)) e.classList.add('hoy');
        else if (d.getMonth() === m && delDia(d).length) e.classList.add('ev');
        grid.appendChild(e);
      }
      caja.appendChild(grid);
      caja.onclick = () => { cursor = new Date(cursor.getFullYear(), m, 1); vista = 'mes'; pintar(); };
      g.appendChild(caja);
    }
    v.appendChild(g);
  }

  function cerrarHoja() { $('#hoja').classList.add('hidden'); }
  $('#hoja').addEventListener('click', (e) => { if (e.target.id === 'hoja') cerrarHoja(); });

  function abrirHoja(ev) {
    const caja = $('#hojaCaja'); caja.innerHTML = '';
    $('#hoja').classList.remove('hidden');
    if (!ev) { formulario(null); return; }
    const c = catDe(ev.category);
    const foto = imagenDe(ev);
    if (foto) {
      const f = document.createElement('div'); f.className = 'hfoto'; f.style.backgroundImage = 'url(' + foto + ')';
      if (c) { const p = document.createElement('span'); p.className = 'punt'; p.style.background = c.t; p.style.color = c.c; p.textContent = c.e + ' ' + c.n; f.appendChild(p); }
      caja.appendChild(f);
    }
    const cu = document.createElement('div'); cu.className = 'hcuerpo';
    const t = document.createElement('div'); t.className = 'htit'; t.textContent = (c ? c.e + ' ' : '') + (ev.title || 'Sin título'); cu.appendChild(t);
    if (ev.location) {
      const l = document.createElement('div'); l.className = 'hlugar';
      const pin = document.createElement('span'); pin.className = 'pin'; pin.textContent = '📍'; l.appendChild(pin);
      const sp = document.createElement('span'); sp.textContent = ev.location; l.appendChild(sp);
      cu.appendChild(l);
    }
    const h = document.createElement('div'); h.className = 'hhora';
    h.textContent = new Date(ev.startTS).toLocaleDateString('es', { day: 'numeric', month: 'long' }) + ' · ' + hora(ev.startTS) + ' - ' + hora(ev.endTS);
    cu.appendChild(h);
    if (ev.description) { const d = document.createElement('div'); d.className = 'hdesc'; d.textContent = ev.description; cu.appendChild(d); }
    const acc = document.createElement('div'); acc.className = 'hacc';
    const ed = document.createElement('button'); ed.textContent = 'Editar la descripción'; ed.onclick = () => formulario(ev); acc.appendChild(ed);
    const ce = document.createElement('button'); ce.textContent = 'Cerrar'; ce.onclick = cerrarHoja; acc.appendChild(ce);
    cu.appendChild(acc);
    caja.appendChild(cu);
  }

  function formulario(ev) {
    const caja = $('#hojaCaja'); caja.innerHTML = '';
    $('#hoja').classList.remove('hidden');
    const cu = document.createElement('div'); cu.className = 'hcuerpo';
    const base = ev ? new Date(ev.startTS) : (() => { const d = new Date(); d.setHours(9, 0, 0, 0); return d; })();
    const fin = ev ? new Date(ev.endTS) : new Date(base.getTime() + 3600e3);
    const dos2 = (n) => String(n).padStart(2, '0');
    const local = (d) => d.getFullYear() + '-' + dos2(d.getMonth() + 1) + '-' + dos2(d.getDate()) + 'T' + dos2(d.getHours()) + ':' + dos2(d.getMinutes());
    cu.innerHTML = '<label class="campo"><span>Título</span><input id="fTit" type="text"></label>'
      + '<label class="campo"><span>Calendario</span><select id="fCat"></select></label>'
      + '<label class="campo"><span>Empieza</span><input id="fIni" type="datetime-local" value="' + local(base) + '"></label>'
      + '<label class="campo"><span>Termina</span><input id="fFin" type="datetime-local" value="' + local(fin) + '"></label>'
      + '<label class="campo"><span>Aviso</span><select id="fAvi"></select></label>'
      + '<label class="campo"><span>Lugar</span><input id="fLug" type="text"></label>'
      + '<label class="campo"><span>Descripción</span><textarea id="fDes"></textarea></label>'
      + '<div class="hacc"><button class="ok" id="fOk">Guardar</button><button id="fNo">Cancelar</button></div>'
      + '<div class="hacc" id="fDelCaja" style="display:none"><button class="del" id="fDel">Borrar el evento</button></div>';
    const sel = cu.querySelector('#fCat');
    const opt0 = document.createElement('option'); opt0.value = ''; opt0.textContent = 'Sin calendario'; sel.appendChild(opt0);
    for (const c of CATS) { const o = document.createElement('option'); o.value = c.n; o.textContent = c.e + ' ' + c.n; sel.appendChild(o); }
    const cat = catDe(ev && ev.category);
    sel.value = cat ? cat.n : '';
    const avi = cu.querySelector('#fAvi');
    const minutos = minutosDe(ev);
    for (const a of AVISOS) { const o = document.createElement('option'); o.value = String(a.m); o.textContent = a.t; avi.appendChild(o); }
    if (!AVISOS.some((a) => a.m === minutos)) {
      const o = document.createElement('option'); o.value = String(minutos); o.textContent = minutos + ' minutos antes'; avi.appendChild(o);
    }
    avi.value = String(minutos);
    cu.querySelector('#fTit').value = ev ? (ev.title || '') : '';
    cu.querySelector('#fLug').value = ev ? (ev.location || '') : '';
    cu.querySelector('#fDes').value = ev ? (ev.description || '') : '';
    if (ev) cu.querySelector('#fDelCaja').style.display = 'flex';
    cu.querySelector('#fNo').onclick = () => (ev ? abrirHoja(ev) : cerrarHoja());
    cu.querySelector('#fOk').onclick = async () => {
      const ini = new Date(cu.querySelector('#fIni').value).getTime();
      const f = new Date(cu.querySelector('#fFin').value).getTime();
      if (!ini || !f || f <= ini) { aviso('Revisa las horas.'); return; }
      const nuevo = { id: ev ? ev.id : 'w' + Date.now().toString(36) + Math.random().toString(36).slice(2, 7),
        startTS: ini, endTS: f, title: cu.querySelector('#fTit').value.trim(),
        location: cu.querySelector('#fLug').value.trim(), description: cu.querySelector('#fDes').value.trim(),
        category: sel.value, reminderMinutes: Number(cu.querySelector('#fAvi').value),
        flags: ev ? (ev.flags || 0) : 0, scene: ev ? (ev.scene || '') : '' };
      try { await subirEvento(nuevo); eventos.set(nuevo.id, nuevo); cerrarHoja(); pintar(); aviso('Guardado.'); }
      catch (e) { aviso('No se pudo guardar.'); }
    };
    if (ev) cu.querySelector('#fDel').onclick = async () => {
      if (!confirm('¿Borrar este evento?')) return;
      try { await borrarEnServidor(ev.id); eventos.delete(ev.id); cerrarHoja(); pintar(); aviso('Borrado.'); }
      catch (e) { aviso('No se pudo borrar.'); }
    };
    caja.appendChild(cu);
  }

  $('#menu').onclick = () => {
    const c = $('#cajon'); c.classList.toggle('hidden');
    if (!c.classList.contains('hidden')) {
      const mc = $('#misCals'); mc.innerHTML = '';
      for (const cat of CATS) {
        const d = document.createElement('div'); d.className = 'cal';
        const i = document.createElement('i'); i.style.background = cat.c; d.appendChild(i);
        const s = document.createElement('span'); s.textContent = cat.e + ' ' + cat.n; d.appendChild(s);
        mc.appendChild(d);
      }
    }
  };
  document.querySelectorAll('.cj').forEach((b) => { b.onclick = () => { vista = b.dataset.v; $('#cajon').classList.add('hidden'); pintar(); }; });
  $('#nuevo').onclick = () => { cursor = new Date(); formulario(null); };
  $('#hoyBtn').onclick = () => { cursor = new Date(); pintar(); };
  $('#titBtn').onclick = () => {
    if (vista === 'mes' || vista === 'dia') { cursor.setMonth(cursor.getMonth() + 1); pintar(); }
    else if (vista === 'ano') { cursor = new Date(cursor.getFullYear() + 1, 0, 1); pintar(); }
    else pintar();
  };

  iniciar();
})();
