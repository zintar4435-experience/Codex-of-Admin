// Каркас панели: главный экран из сот, переходы, данные, сообщения и общие
// кирпичики. Сами разделы — в соседних файлах, каждый регистрируется через
// P.sec(...). Ошибка в одном разделе не должна ронять остальные.
//
// БЕЗОПАСНОСТЬ: всё, что пришло с сервера, попадает в разметку только через
// esc() — имя человека или подключения может быть чужим (например, из файла
// копии), и иначе оно выполнилось бы здесь с правами владельца.
'use strict';
window.P = (function () {
  const CFG = window.PANEL || {};
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const $ = (q, r) => (r || document).querySelector(q);
  const $$ = (q, r) => Array.from((r || document).querySelectorAll(q));
  const wait = ms => new Promise(r => setTimeout(r, ms));

  // ── Тексты и числа ────────────────────────────────────────────
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
  const plu = (n, a, b, c) => n + ' ' + (n % 10 === 1 && n % 100 !== 11 ? a
    : n % 10 > 1 && n % 10 < 5 && (n % 100 < 12 || n % 100 > 14) ? b : c);
  const num = (x, d) => Number(x).toFixed(d === undefined ? 1 : d).replace(/\.0+$/, '').replace('.', ',');
  const bytes = n => {
    n = Number(n) || 0;
    if (!n) return '0';
    const K = 1024;
    if (n < K * K) return num(n / K, 0) + ' КБ';
    if (n < K * K * K) return num(n / K / K, n < 10 * K * K ? 1 : 0) + ' МБ';
    if (n < K * K * K * K) return num(n / K / K / K) + ' ГБ';
    return num(n / K / K / K / K, 2) + ' ТБ';
  };
  const two = n => String(n).padStart(2, '0');
  const MON = ['января', 'февраля', 'марта', 'апреля', 'мая', 'июня', 'июля', 'августа',
    'сентября', 'октября', 'ноября', 'декабря'];
  /** Сервер отдаёт время по Гринвичу, местами без пометки: дописываем её. */
  const dt = iso => new Date(/T/.test(iso) && !/(Z|[+-]\d\d:?\d\d)$/i.test(iso) ? iso + 'Z' : iso);
  const day = iso => { const d = dt(iso); return isNaN(d) ? '—' : `${d.getDate()} ${MON[d.getMonth()]}` + (d.getFullYear() !== new Date().getFullYear() ? ' ' + d.getFullYear() : ''); };
  /** «14:02», «вчера, 21:40», «27 декабря». */
  const when = iso => {
    const d = dt(iso);
    if (isNaN(d)) return '—';
    const t = new Date(), t0 = new Date(t.getFullYear(), t.getMonth(), t.getDate());
    const hm = two(d.getHours()) + ':' + two(d.getMinutes());
    if (d >= t0) return hm;
    if (d >= new Date(t0 - 864e5)) return 'вчера, ' + hm;
    return day(iso) + ', ' + hm;
  };
  /** Сколько минут прошло; null — времени нет. */
  const mins = iso => iso ? Math.max(0, Math.round((Date.now() - dt(iso).getTime()) / 6e4)) : null;
  const span = m => m < 60 ? plu(m, 'минуту', 'минуты', 'минут')
    : m < 2880 ? plu(Math.round(m / 60), 'час', 'часа', 'часов')
      : plu(Math.round(m / 1440), 'день', 'дня', 'дней');

  // ── Сообщения ─────────────────────────────────────────────────
  function say(text, kind) {
    const box = $('#says'), el = document.createElement('div');
    el.className = 'say ' + (kind || '');
    el.setAttribute('role', kind === 'bad' ? 'alert' : 'status');
    const s = document.createElement('span');
    s.textContent = text;                       // разметка не разбирается
    const x = document.createElement('button');
    x.textContent = '×';
    x.setAttribute('aria-label', 'Закрыть');
    x.onclick = () => el.remove();
    el.append(s, x);
    // Обычные сменяют друг друга, а ошибки остаются, пока их не прочтут.
    if (!kind) $$('.say:not(.bad):not(.warn)', box).forEach(q => q.remove());
    box.append(el);
    setTimeout(() => el.remove(), kind ? 14000 : 4500);
  }
  const fail = e => { console.error(e); if (!e.quiet) say(e.message || 'Что-то пошло не так', 'bad'); };

  // ── Запросы к серверу ─────────────────────────────────────────
  // Перезапуск Caddy или Xray может оборвать связь молча: ответа уже не будет,
  // а браузер ждёт его без конца. Поэтому у каждого запроса есть предел.
  const LONG = /\/(stealth|split-tunnel|exits|backup)\/|\/(update|sub-check)$/;
  const reread = method => method === 'GET' || method === 'DELETE';
  const noReply = late => Object.assign(new Error(late
    ? 'Сервер долго не отвечает. Возможно, всё уже сделано: обновите страницу и проверьте.'
    : 'Панель не отвечает. Проверьте интернет и попробуйте ещё раз.'), { net: true });

  /** Чтение и удаление при обрыве повторяем сами: второй раз не повредит. */
  async function api(method, url, body) {
    try { return await ask(method, url, body); } catch (e) { if (!e.net || !reread(method)) throw e; }
    await wait(1000);
    try { return await ask(method, url, body); } catch (e) {
      // Первая попытка дошла, потерялся только ответ.
      if (method === 'DELETE' && e.status === 404) return {};
      throw e;
    }
  }
  async function ask(method, url, body) {
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(), method === 'GET' ? 25000 : LONG.test(url) ? 180000 : 60000);
    try { return await once(method, url, body, stop.signal); } finally { clearTimeout(timer); }
  }
  async function once(method, url, body, signal) {
    const o = { method, signal, cache: 'no-store', headers: {} };
    if (method !== 'GET') {
      o.headers['X-CSRF-Token'] = CFG.csrf || '';
      if (body instanceof FormData) o.body = body;
      else { o.headers['Content-Type'] = 'application/json'; o.body = JSON.stringify(body || {}); }
    }
    let r;
    try {
      r = await (CFG.fetch || window.fetch.bind(window))(url, o);
    } catch (_) {
      throw noReply(signal.aborted);
    }
    // Вход истёк: сервер отвечает страницей входа вместо данных.
    if (r.status === 401 && !/change-password/.test(url) || r.redirected && /\/auth\/login/.test(r.url)) {
      location.href = '/auth/login';
      const e = new Error('Нужно войти заново');
      e.quiet = true;
      throw e;
    }
    const data = await r.json().catch(e => {
      if (e instanceof SyntaxError) return {};  // ответ пришёл, но это не данные
      throw noReply(signal.aborted);            // связь оборвалась на полуслове
    });
    if (!r.ok) {
      // Пароль сменили или вошли заново в другой вкладке: защитный код этой
      // страницы устарел, нужен новый.
      if (r.status === 403 && data.stale) {
        setTimeout(() => location.reload(), 2500);
        throw new Error('Страница устарела: вы входили в другой вкладке. Сейчас обновлю её, потом повторите.');
      }
      const e = new Error(data.error || (r.status === 429 ? 'Слишком часто. Подождите минуту.'
        : r.status === 404 ? 'Этого уже нет. Обновите страницу.' : 'Сервер ответил ошибкой ' + r.status));
      e.status = r.status;
      e.data = data;
      throw e;
    }
    return data;
  }

  /** Настройки применяются в фоне: ждём итога и говорим о нём, только если
   *  что-то пошло не так. */
  async function applied(id) {
    if (!id) return;
    for (let i = 0; i < 30; i++) {
      await wait(1200);
      let s;
      try { s = await api('GET', '/api/system/apply-status/' + encodeURIComponent(id)); } catch (e) { if (e.net) continue; return; }
      if (s.status === 'ok') { if (s.msg) say(s.msg, 'warn'); return; }
      if (s.status === 'error') { say('Не применилось: ' + (s.msg || 'причина неизвестна'), 'bad'); return; }
      if (s.status === 'unknown') return;
    }
  }

  // ── Данные ────────────────────────────────────────────────────
  const D = {}, ERR = {};
  const SRC = {
    inb: '/api/inbounds/',
    cl: '/api/clients/',
    status: '/api/system/status',
    ip: '/api/system/server-ip',
    hist: '/api/system/traffic-history?hours=24',
    rel: '/api/relays/',
    ext: '/api/exits/',
    rules: '/api/routing/',
    pre: '/api/security/presets',
    split: '/api/split-tunnel/',
    set: '/api/system/settings',
  };
  async function load(...keys) {
    await Promise.all(keys.map(async k => {
      try { D[k] = await api('GET', SRC[k]); delete ERR[k]; } catch (e) { ERR[k] = e; }
    }));
  }
  /** Перечитать и перерисовать. */
  async function fresh(...keys) { await load(...keys); redraw(); }

  // ── Как подключения называются по-человечески ─────────────────
  // Своего имени у подключения нет, только технический тег. Имя выводим из
  // вида; если таких несколько — добавляем порт, а совпал и он — тег.
  const PROTO = { vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan', shadowsocks: 'Shadowsocks', socks: 'SOCKS5', http: 'HTTP', dokodemo: 'Dokodemo' };
  const NET = { tcp: '', ws: 'WebSocket', grpc: 'gRPC', kcp: 'mKCP', httpupgrade: 'HTTPUpgrade', splithttp: 'SplitHTTP' };
  const isReal = ib => ib.engine === 'xray' && !!(ib.transport_config || {}).reality_public_key;
  const isBehind = ib => ib.engine === 'xray' && !!(ib.transport_config || {}).behind_caddy;
  /** [имя, пояснение]; без esc() — экранируйте при выводе. */
  function conKind(ib) {
    if (ib.engine === 'naive') return ['NaiveProxy', 'Похоже на обычный браузер'];
    if (ib.engine === 'ssh') return ['Запасной SSH', 'Когда остальное режут'];
    const p = PROTO[ib.protocol] || String(ib.protocol).toUpperCase(), net = NET[ib.transport || 'tcp'];
    if (isReal(ib)) return [ib.port === 443 ? 'Под ваш сайт' : 'Под известный сайт', p + ' + Reality'];
    if (isBehind(ib)) return ['За вашим сайтом', p + (net ? ' + ' + net : '')];
    return [p + (net ? ' через ' + net : ''), ib.tls_enabled ? 'С шифрованием TLS' : 'Без шифрования'];
  }
  /** Имя подключения; принимает само подключение или его номер. */
  function conName(x) {
    const all = D.inb || [], ib = x && typeof x === 'object' ? x : all.find(i => String(i.id) === String(x));
    if (!ib) return 'удалённое подключение';
    const n = conKind(ib)[0], same = all.filter(i => i.id !== ib.id && conKind(i)[0] === n);
    if (!same.length) return n;
    return ib.port && !same.some(i => i.port === ib.port) ? `${n}, порт ${ib.port}` : `${n}, ${ib.engine === 'naive' && ib.domain || ib.tag}`;
  }

  /** Люди. Записи с одной ссылкой подписки — один человек с несколькими
   *  подключениями (rows): доступ, срок и лимит общие, трафик складывается. */
  function people() {
    const all = new Map(), sum = (a, k) => a.reduce((n, c) => n + (c[k] || 0), 0);
    for (const c of D.cl || []) {
      const k = c.share_token || c.id;
      if (all.has(k)) all.get(k).push(c); else all.set(k, [c]);
    }
    return [...all.values()].map(rows => Object.assign({}, rows[0], {
      rows, enabled: rows.some(c => c.enabled), traffic_used_up: sum(rows, 'traffic_used_up'), traffic_used_down: sum(rows, 'traffic_used_down'),
    }));
  }
  /** Чем человек подключается: одно или два названия, дальше числом. */
  const conNames = c => c.rows.length > 2 ? plu(c.rows.length, 'подключение', 'подключения', 'подключений') : c.rows.map(r => conName(r.inbound_id)).join(', ');

  // ── Копирование ───────────────────────────────────────────────
  // navigator.clipboard есть только на https и localhost. При первой
  // настройке панель открыта по http://IP:5000 — там нужен старый способ.
  function oldCopy(text) {
    const t = document.createElement('textarea');
    t.value = text;
    t.readOnly = true;
    t.style.cssText = 'position:fixed;top:-1000px';
    document.body.append(t);
    t.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (_) { /* скажем ниже */ }
    t.remove();
    return ok;
  }
  async function copy(text) {
    let ok = false;
    if (window.isSecureContext && navigator.clipboard) {
      try { await navigator.clipboard.writeText(text); ok = true; } catch (_) { /* попробуем старым */ }
    }
    if (!ok) ok = oldCopy(text);
    if (!ok) say('Не получилось скопировать. Выделите текст и нажмите Ctrl+C.', 'bad');
    return ok;
  }

  // ── Состояние экрана ──────────────────────────────────────────
  const ids = ['ppl', 'con', 'trf', 'stl', 'rel', 'ext', 'rul', 'srv'];
  const NAME = { ppl: 'Люди', con: 'Подключения', trf: 'Трафик', stl: 'Заметность', rel: 'Промежуточные', ext: 'Выход', rul: 'Правила', srv: 'Сервер' };
  const PATH = { '': '/dashboard', ppl: '/people', con: '/inbounds', trf: '/traffic', stl: '/stealth', rel: '/relays', ext: '/cascade', rul: '/security', srv: '/server' };
  const SEC = {};
  const blank = () => ({ sec: '', tab: '', sel: null, add: false, flt: null, f: {} });
  let st = blank();
  let stage, pan, phone = false, mood = 'go';

  const sec = (id, def) => { SEC[id] = def; };
  const tabsOf = w => typeof w.tabs === 'function' ? w.tabs(st) : w.tabs || [];

  // ── Кирпичики разметки ────────────────────────────────────────
  const val = (id, def) => st.f[id] !== undefined ? st.f[id] : def;
  const attrs = o => Object.entries(o || {}).map(([k, v]) => v === true ? ` ${k}` : v == null || v === false ? '' : ` ${k}="${esc(v)}"`).join('');
  const help = t => t ? `<span class="hlp">${t}</span>` : '';
  const ui = {
    /** a — действие «имя:аргумент»; w — «Во время|После». */
    big: (l, a, w, o) => `<button type="button" class="big" data-a="${esc(a)}"${w ? ` data-w="${esc(w)}"` : ''}${attrs(o)}>${l}</button>`,
    alt: (l, a, w, o) => `<button type="button" class="alt" data-a="${esc(a)}"${w ? ` data-w="${esc(w)}"` : ''}${attrs(o)}>${l}</button>`,
    /** Опасное: первое нажатие спрашивает, второе делает. */
    bad: (l, a, q, w) => `<button type="button" class="alt bad" data-a="${esc(a)}" data-sure="${esc(q || 'Точно удалить?')}"${w ? ` data-w="${esc(w)}"` : ''}>${l}</button>`,
    txt: (l, a) => `<button type="button" class="txt" data-a="${esc(a)}">${l}</button>`,
    tgl: (a, on, l) => `<button type="button" class="sg2" data-a="${esc(a)}" aria-pressed="${!!on}" aria-label="${esc(l)}"><i class="tg"></i></button>`,
    /** Строка с отметкой-сотой: выбор одного из нескольких. */
    opt: (a, on, l, sub, end) => `<div class="rw"><i class="mk ${on ? 'y' : ''}"></i><button type="button" class="nm" data-a="${esc(a)}" aria-pressed="${!!on}">${l}${sub ? `<small>${sub}</small>` : ''}</button>${end || ''}</div>`,
    ev: (c, l, sub, end) => `<div class="rw"><i class="mk ${c}"></i><span class="nm">${l}${sub ? `<small>${sub}</small>` : ''}</span>${end || ''}</div>`,
    ft: (a, b) => `<div class="ft"><span>${a}</span><b>${b}</b></div>`,
    nt: (t, c) => `<p class="nt ${c || ''}">${t}</p>`,
    /** Поля формы: введённое живёт в st.f, пока открыт этот экран. */
    inp: (id, l, o) => { o = o || {}; const { v, help: h, type, ...rest } = o; return `${l ? `<label class="lab" for="i-${id}">${l}</label>` : ''}<input id="i-${id}" data-i="${id}" type="${type || 'text'}" value="${esc(val(id, v == null ? '' : v))}" autocomplete="${type === 'password' ? 'new-password' : 'off'}" spellcheck="false"${attrs(rest)}>${help(h)}`; },
    area: (id, l, o) => { o = o || {}; const { v, help: h, ...rest } = o; return `<label class="lab" for="i-${id}">${l}</label><textarea id="i-${id}" data-i="${id}" spellcheck="false"${attrs(rest)}>${esc(val(id, v == null ? '' : v))}</textarea>${help(h)}`; },
    /** opts: [[значение, подпись], …]; смена всегда перерисовывает. */
    slc: (id, l, opts, o) => { o = o || {}; const cur = String(val(id, o.v == null ? '' : o.v)); return `${l ? `<label class="lab" for="i-${id}">${l}</label>` : ''}<select id="i-${id}" data-i="${id}"${o.label ? ` aria-label="${esc(o.label)}"` : ''}>${opts.map(([v, t]) => `<option value="${esc(v)}"${String(v) === cur ? ' selected' : ''}>${esc(t)}</option>`).join('')}</select>${help(o.help)}`; },
    chips: (id, opts, def) => { const cur = String(val(id, def)); return `<div class="ch">${opts.map(([v, t]) => `<button type="button" data-a="fs:${esc(id)}:${esc(v)}" aria-pressed="${String(v) === cur}">${t}</button>`).join('')}</div>`; },
    chk: (id, l, def, sub) => `<div class="rw"><span class="nm">${l}${sub ? `<small>${sub}</small>` : ''}</span>${ui.tgl('ff:' + id, val(id, def), l.replace(/<[^>]*>/g, ''))}</div>`,
    lab: t => `<span class="lab">${t}</span>`,
    bar: (pct, c) => `<span class="mt"><i class="${c || ''}" style="width:${Math.max(0, Math.min(100, pct || 0))}%"></i></span>`,
    code: t => `<code class="cd">${esc(t)}</code>`,
    /** Свёрнутая часть формы. */
    fold: (id, title, html) => `<div class="bt">${ui.alt(st.f['_' + id] ? 'Скрыть' : title, 'fold:' + id)}</div>${st.f['_' + id] ? html() : ''}`,
    qr: text => {
      try {
        const d = document.createElement('div');
        const m = new QRCode(d, { text, width: 10, height: 10, correctLevel: QRCode.CorrectLevel.L })._oQRCode;
        const n = m.getModuleCount();
        let p = '';
        for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (m.isDark(r, c)) p += `M${c} ${r}h1v1h-1z`;
        return `<svg viewBox="0 0 ${n} ${n}" shape-rendering="crispEdges" role="img" aria-label="QR-код"><path d="${p}" fill="#1d2122"/></svg>`;
      } catch (_) { return ''; }
    },
  };

  // ── Рисунок шестигранника (тот же, что в приложении) ──────────
  const RAW = {
    seg: ['<circle class="dt" cx="5070.6" cy="643.0" r="8.5"/>', '<path class="ln" d="M5142.24 684.4 L5070.59 643.04"/>', '<path class="ln" d="M5174.11 702.84 L5157.55 693.27"/>', '<path class="ln" d="M5304.77 903.12 L5304.77 778.26 L5236.33 738.78"/>', '<circle class="dt" cx="5304.8" cy="988.2" r="8.5"/>', '<path class="ln" d="M5304.77 1089.35 L5304.77 995.64"/>', '<path class="ln" d="M5304.77 1119.88 L5304.77 1109.52"/>', '<circle class="dt" cx="5199.0" cy="1256.3" r="8.5"/>', '<path class="ln" d="M5116.51 1303.91 L5186.59 1263.41"/>', '<path class="ln" d="M5028.68 1354.53 L5095.71 1315.84"/>', '<circle class="dt" cx="4889.4" cy="1330.2" r="8.5"/>', '<path class="ln" d="M4817.65 1288.84 L4889.39 1330.2"/>', '<path class="ln" d="M4785.79 1270.48 L4802.35 1279.97"/>', '<path class="ln" d="M4655.12 1070.12 L4655.12 1194.98 L4723.56 1234.53"/>', '<circle class="dt" cx="4655.1" cy="985.1" r="8.5"/>', '<path class="ln" d="M4655.12 883.89 L4655.12 977.59"/>', '<path class="ln" d="M4655.12 853.44 L4655.12 863.72"/>', '<circle class="dt" cx="4760.9" cy="717.0" r="8.5"/>', '<path class="ln" d="M4843.48 669.41 L4773.32 709.9"/>', '<path class="ln" d="M4931.21 618.71 L4864.19 657.4"/>'],
    a: '<path class="pl" d="M4604.12 1244.58 L4604.12 963.63 L4523.52 1036.45 L4523.52 1287.11 L4943.53 1529.77 L4943.53 1440.53 Z"/><path class="ln" d="M4979.95 518.07 L4562.59 759.03 L4562.59 959.6"/>',
    b: '<path class="pl" d="M5016.36 470.23 L5016.36 559.45 L5355.79 755.42 L5355.79 963.63 L5436.39 1036.45 L5436.39 963.63 L5436.39 712.89 Z"/><path class="ln" d="M4979.95 1481.93 L5397.32 1240.97 L5397.32 1042.71"/>',
  };
  const hex = () => `<svg class="hx" viewBox="4503.5 450.2 952.9 1099.5" aria-hidden="true"><g>${RAW.seg.map((s, k) => `<g class="sg" style="--i:${k}">${s}</g>`).join('')}</g><path class="rg" d="M4979.95 590.6L5304.77 778.2V1194.9L4979.95 1382.4L4655.12 1194.9V778.2Z"/><g class="sd a">${RAW.a}</g><g class="sd b">${RAW.b}</g></svg>`;

  // ── Здоровье сервера ──────────────────────────────────────────
  // Каждая неполадка: сначала простыми словами (plain), потом техническая
  // причина (tech). То же коротко — на соте раздела, где её чинят.
  function troubles() {
    const out = [], s = D.status;
    if (ERR.status && (ERR.status.net || !s)) {
      return [{ lvl: 'lost', word: 'Нет<br>связи', plain: 'Панель не отвечает', tech: ERR.status.net ? 'Проверьте интернет у себя, потом сам сервер. Цифры на экране могли устареть.' : esc(ERR.status.message), sec: 'srv', cell: 'не отвечает' }];
    }
    if (s) {
      if (!s.xray.active) out.push({ lvl: 'lost', word: 'Не<br>работает', plain: 'VPN сейчас не работает', tech: 'Служба Xray остановлена. Запустить: Сервер → Состояние.', sec: 'srv', cell: 'VPN стоит', cellTech: 'Xray выключен' });
      if (!s.caddy.active) out.push({ lvl: s.xray.active ? 'weak' : 'lost', plain: 'Панель и подписки не открываются по домену', tech: 'Служба Caddy остановлена. Запустить: Сервер → Состояние.', sec: 'srv', cell: 'домен не открыт', cellTech: 'Caddy выключен' });
      else if (!s.caddy.api_reachable) out.push({ lvl: 'weak', plain: 'Новые настройки домена не применятся', tech: 'Caddy работает, но не принимает настройки (не отвечает его API). Помогает перезапуск: Сервер → Состояние.', sec: 'srv', cell: 'нужен перезапуск', cellTech: 'Caddy API' });
      const pct = s.system.disk_total ? s.system.disk_used / s.system.disk_total * 100 : 0;
      if (pct >= 90) out.push({ lvl: 'weak', plain: 'На сервере почти кончилось место', tech: `Диск занят на ${Math.round(pct)}%: ${bytes(s.system.disk_used)} из ${bytes(s.system.disk_total)}.`, sec: 'srv', cell: 'мало места', cellTech: `диск ${Math.round(pct)}%` });
    }
    const R = (D.rel && D.rel.relays || []).filter(r => r.enabled && r.last_seen);
    const left = R.filter(r => r.role !== 'sub' && mins(r.last_seen) <= 10).length;
    R.forEach(r => {
      const m = mins(r.last_seen), sub = r.role === 'sub', n = esc(r.name);
      if (m > 10) {
        out.push({
          lvl: 'weak', sec: 'rel', cell: 'один молчит', cellTech: 'нет связи ' + span(m),
          plain: sub ? `Сервер подписки «${n}» не отвечает` : `Промежуточный «${n}» не отвечает`,
          tech: `Нет связи ${span(m)}. ` + (sub ? 'Ссылки у людей могут не обновляться.' : left ? 'Люди идут через остальные.' : 'Других нет, люди подключаются напрямую.'),
        });
      } else if (r.quality === 'bad') {
        out.push({ lvl: 'weak', sec: 'rel', plain: `Через «${n}» данные доходят плохо`, tech: qualityText(r), cell: 'один работает плохо', cellTech: r.quality_loss ? `потери ${r.quality_loss}%` : '' });
      }
    });
    return out.sort((a, b) => (b.lvl === 'lost') - (a.lvl === 'lost'));
  }
  function qualityText(r) {
    const p = [];
    if (r.quality_loss != null) p.push(`Теряется ${r.quality_loss}% данных`);
    if (r.quality_rtt != null) p.push(`задержка ${r.quality_rtt} мс`);
    const size = D.rel && D.rel.probe_size;
    if (r.quality_bytes != null && size && r.quality_bytes < size) p.push(`из пробных ${bytes(size)} дошло ${bytes(r.quality_bytes)}`);
    return p.join(', ') + '.';
  }

  const MOOD = {
    go: { word: 'Проверяю', c: ['#5b657f', '#ebe8e0', '#000000', '17%'] },
    on: { word: 'Всё<br>работает', c: ['#2d56b4', '#ebe8e0', '#000000', '17%'] },
    weak: { word: 'Внимание', c: ['#e0b22e', '#211808', '#ffffff', '17%'] },
    lost: { word: 'Не<br>работает', c: ['#ba3733', '#f0e9e0', '#000000', '17%'] },
  };
  let checking = true;

  function homeText(list) {
    if (checking) return ['Опрашиваю сервер', ''];
    if (list.length) return [list[0].plain + (list.length > 1 ? ` и ещё ${plu(list.length - 1, 'замечание', 'замечания', 'замечаний')}` : ''), list[0].tech];
    const n = (D.rel && D.rel.relays || []).filter(r => r.enabled && r.role !== 'sub' && r.last_seen).length;
    return [n ? 'Сервер и промежуточные на связи' : 'Сервер на связи', ''];
  }
  const serverIp = () => (D.ip && (D.ip.configured || D.ip.detected)) || (D.rel && D.rel.target) || '';

  // ── Где что стоит ─────────────────────────────────────────────
  // Размеры — из макета (1240×700 и 360×740), дальше растягиваем под окно.
  const clamp = (a, x, b) => Math.max(a, Math.min(b, x));
  function geometry() {
    const W = document.documentElement.clientWidth, H = window.innerHeight;
    const ph = W < 880;
    if (ph) {
      const s = clamp(.8, Math.min(W / 360, H / 760), 1.5), ox = (W - 360 * s) / 2, oy = Math.max(0, (H - 760 * s) / 2);
      const c = [[12, 26], [126, 26], [240, 26], [12, 452], [126, 452], [240, 452], [69, 551], [183, 551]];
      return { ph, s, h: 760 * s, tap: [ox + 180 * s, oy + 302 * s, .245 * s, 20 * s], cells: c.map(([x, y]) => [ox + x * s, oy + y * s, 108 * s, Math.max(12.5, 15 * s)]), msg: oy + 684 * s };
    }
    if (st.sec) {
      const k = clamp(.72, Math.min(H / 700, Math.max(.8, W / 1240)), 1.25), c = [[18, 0], [128, 0], [73, 1], [18, 2], [128, 2], [73, 3], [18, 4], [128, 4]];
      return { ph, s: k, h: 686 * k, rail: 250 * k, tap: [125 * k, 92 * k, .145 * k, 14 * k], cells: c.map(([x, r]) => [x * k, (184 + r * 95.5) * k, 104 * k, Math.max(12, 14.2 * k)]), msg: 575 * k };
    }
    const s = clamp(.72, Math.min(W / 1240, H / 700), 2.4), ox = (W - 1240 * s) / 2, oy = Math.max(0, (H - 700 * s) / 2);
    const w = 138, h = w * 1.155, g = 6, L = 78, R = 1240 - L - w, d = h * .75 + 5, y = 318 - h / 2;
    const quad = (x, o) => [[x + o * (w + g) / 2, y - d], [x, y], [x + o * (w + g), y], [x + o * (w + g) / 2, y + d]];
    return { ph, s, h: 700 * s, tap: [ox + 620 * s, oy + 318 * s, .42 * s, 31 * s], cells: [...quad(L, 1), ...quad(R, -1)].map(([x, y]) => [ox + x * s, oy + y * s, w * s, 18 * s]), msg: oy + 572 * s };
  }
  const put = (el, o) => Object.entries(o).forEach(([k, v]) => el.style.setProperty('--' + k, v));
  function place() {
    const g = geometry();
    phone = g.ph;
    stage.classList.toggle('ph', phone);
    stage.classList.toggle('pc', !phone);
    stage.classList.toggle('sub', !!st.sec);
    if (g.rail) document.documentElement.style.setProperty('--rail', g.rail + 'px');
    const [x, y, k, f] = g.tap, T = $('.tap', stage);
    put(T, { x: x - 476.45 * k, y: y - 549.8 * k, w: 952.9 * k, f });
    T.setAttribute('aria-label', st.sec ? 'На главный экран' : 'Проверить сервер');
    $$('.cell', stage).forEach((q, i) => {
      const [cx, cy, w, fs] = g.cells[i];
      put(q, { x: cx, y: cy, w, f: fs });
      q.classList.toggle('cur', !phone && q.dataset.c === st.sec);
    });
    // Надписи вокруг сот растут вместе с ними, но мельче исходных не бывают.
    if (phone || !st.sec) put(stage, { t: clamp(1, g.s * .85, 2) });
    const m = $('.msg', stage);
    put(m, { y: g.msg });
    stage.style.minHeight = Math.max(window.innerHeight, g.h, st.sec && !phone ? 0 : g.msg + m.offsetHeight + 8) + 'px';
  }

  // ── Главный экран ─────────────────────────────────────────────
  const poly = (x, y, r) => `polygon(${[[0, -1], [.866, -.5], [.866, .5], [0, 1], [-.866, .5], [-.866, -.5]].map(q => `${x + q[0] * r}px ${y + q[1] * r}px`).join(',')})`;
  function home() {
    const list = checking ? [] : troubles();
    const m = checking ? 'go' : list.length ? list[0].lvl : 'on';
    const [plain, tech] = homeText(list);
    $('.tap b', stage).innerHTML = !checking && list[0] && list[0].word || MOOD[m].word;
    $('.msg p', stage).innerHTML = plain;
    $('.msg small', stage).innerHTML = tech;
    const ip = serverIp(), B = $('.ip', stage);
    B.hidden = !ip;
    B.innerHTML = `Адрес сервера <b>${esc(ip)}</b>`;
    $$('.cell', stage).forEach(q => {
      const id = q.dataset.c, t = list.find(x => x.sec === id);
      let v = '';
      if (t) v = `<i>${t.cell}</i>${t.cellTech ? `<u>${t.cellTech}</u>` : ''}`;
      else { try { const x = SEC[id] && SEC[id].val ? SEC[id].val() : ''; v = `<i>${x || '…'}</i>`; } catch (_) { v = '<i>…</i>'; } }
      const html = `<span>${NAME[id]}</span>${v}`;
      if (q._h !== html) { q.innerHTML = html; q._h = html; }
      q.classList.toggle('hot', !!t && !st.sec);
      q.classList.toggle('cur', !phone && id === st.sec);
    });
    paintMood(m);
    place();
  }
  function paintMood(m) {
    const first = !stage.dataset.m;
    if (stage.dataset.m === m) return;
    stage.dataset.m = mood = m;
    const [bg, ink, cm, k] = MOOD[m].c, f = $('.fl', stage), old = getComputedStyle(f).backgroundColor;
    f.getAnimations().forEach(a => a.cancel());
    stage.style.backgroundColor = old;
    put(document.documentElement, { bg, ink, cm, k });
    f.style.background = bg;
    Object.keys(MOOD).forEach(x => stage.classList.toggle(x, x === m));
    const meta = $('meta[name=theme-color]');
    if (meta) meta.content = bg;
    if (first || calm) { stage.style.backgroundColor = bg; return; }
    const r = $('.tap', stage).getBoundingClientRect(), q = stage.getBoundingClientRect();
    const x = r.left - q.left + r.width / 2, y = r.top - q.top + r.height / 2, far = Math.hypot(q.width, q.height) * 1.2;
    f.animate([{ clipPath: poly(x, y, 0) }, { clipPath: poly(x, y, far) }], { duration: 850, easing: 'cubic-bezier(.5,0,.3,1)' });
  }
  /** Нажатие на шестигранник: опросить всё заново. */
  let checkNo = 0;
  async function check() {
    const no = ++checkNo;
    checking = true;
    home();
    // Сервер отвечает из памяти и обновляет её в фоне: первый запрос
    // подталкивает, второй получает свежее.
    await Promise.all([load('status', 'rel', 'inb', 'cl', 'hist'), wait(1400)]);
    await load('status');
    if (no !== checkNo) return;
    checking = false;
    redraw();
  }

  // ── Раздел ────────────────────────────────────────────────────
  // Меняем на экране только то, что отличается: поле, в котором печатают,
  // остаётся тем же самым (иначе на телефоне сбивается клавиатура), а
  // переключатели плавно доезжают до нового положения.
  function same(a, b) {
    if (a.nodeType === 3) { if (a.data !== b.data) a.data = b.data; return; }
    if (a.nodeType !== 1) return;
    a._sure = null;                             // вопрос «Точно?» снят вместе с подписью
    Array.from(a.attributes).forEach(x => { if (!b.hasAttribute(x.name)) a.removeAttribute(x.name); });
    Array.from(b.attributes).forEach(x => { if (a.getAttribute(x.name) !== x.value) a.setAttribute(x.name, x.value); });
    kids(a, b);
    if (/^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName) && a.value !== b.value) a.value = b.value;
  }
  function kids(a, b) {
    const was = Array.from(a.childNodes), now = Array.from(b.childNodes);
    now.forEach((n, i) => {
      const o = was[i];
      if (!o) a.append(n);
      else if (o.nodeType !== n.nodeType || o.nodeName !== n.nodeName) o.replaceWith(n);
      else same(o, n);
    });
    was.slice(now.length).forEach(n => n.remove());
  }
  /** hard — это уже другой экран: рисуем заново, без плавных превращений. */
  function fill(el, html, hard) {
    if (el._h === html) return;
    const a = document.activeElement, id = a && el.contains(a) ? a.dataset.i || a.dataset.a : '';
    if (hard) el.innerHTML = html;
    else {
      const t = document.createElement('template');
      t.innerHTML = html;
      kids(el, t.content);
    }
    el._h = html;
    if (!id) return;
    const n = document.activeElement;
    if (n && el.contains(n) && (n.dataset.i || n.dataset.a) === id) return;
    const m = $$('[data-i],[data-a]', el).find(x => (x.dataset.i || x.dataset.a) === id);
    if (!m) return;
    m.focus({ preventScroll: true });
    // Курсор — в конец написанного, а не в начало.
    if (/^(INPUT|TEXTAREA)$/.test(m.tagName) && m.type !== 'file') { const v = m.value; m.value = ''; m.value = v; }
  }
  function render() {
    if (!st.sec) return;
    const w = SEC[st.sec];
    let title = NAME[st.sec], tabs = [], act = '', list = '', side = '';
    if (!w) list = ui.nt('Раздел не загрузился. Обновите страницу: Ctrl+F5.', 'err');
    else {
      title = w.title || title;
      try {
        tabs = tabsOf(w);
        const need = (typeof w.need === 'function' ? w.need(st) : w.need || []), miss = need.filter(k => D[k] === undefined);
        const bad = miss.find(k => ERR[k]);
        if (bad) list = ui.nt(esc(ERR[bad].message), 'err') + `<div class="bt">${ui.alt('Попробовать ещё раз', 'again', 'Загружаю|')}</div>`;
        else if (miss.length) list = ui.nt('Загружаю…');
        else {
          act = (typeof w.act === 'function' ? w.act(st) : w.act) || '';
          list = w.list(st) || '';
          side = w.side && w.side(st) || '';
        }
      } catch (e) {
        console.error(e);
        list = ui.nt('Не получилось показать раздел: ' + esc(e.message), 'err');
        side = '';
      }
    }
    const deep = phone && !!side && (st.add || st.sel != null);
    fill($('.hd', pan), `<button type="button" class="bk" data-a="back">Назад</button><h2>${title}</h2>${act && !phone ? ui.big(act, 'add') : ''}`);
    const T = $('.tb', pan);
    T.hidden = deep;
    fill(T, tabs.map(([k, l, c]) => `<button type="button" data-a="tab:${k}" class="${c || ''}" aria-pressed="${k === st.tab}">${l}</button>`).join(''));
    const L = $('.ls', pan), R = $('.sde', pan);
    const k1 = [st.sec, st.tab, st.flt].join(), k2 = [k1, st.sel, st.add, !!st.f._edit, st.f._step || ''].join();
    L.hidden = deep;
    fill($('.in', L), (act && phone ? `<div style="margin:4px 0 12px">${ui.big(act, 'add')}</div>` : '') + list, L._k !== k1);
    // На телефоне правая часть — отдельный экран; подсказки там не нужны.
    R.hidden = !side || phone && !deep;
    fill(R, R.hidden ? '' : side, R._k !== k2);
    if (L._k !== k1) { L.scrollTop = 0; L._k = k1; }
    if (R._k !== k2) { R.scrollTop = 0; R._k = k2; }
    if (phone) { const c = $('[aria-pressed=true]', T); if (c && T._k !== k1) { T._k = k1; T.scrollLeft = c.offsetLeft - 90; } }
    paint();
    if (w && w.after) { try { w.after(st, pan); } catch (e) { console.error(e); } }
  }
  function redraw() { home(); render(); }

  /** Полоса «идёт работа» на кнопке переживает перерисовку. */
  const busy = {};
  function paint() {
    $$('[data-w]', stage).forEach(b => {
      const s = busy[b.dataset.a];
      if (s) {
        if (b.dataset.o == null) { b.dataset.o = b.innerHTML; b.style.minWidth = b.offsetWidth + 'px'; }
        const t = b.dataset.w.split('|');
        b.textContent = (s === 'done' ? t[1] : t[0]) || t[0];
        b.classList.toggle('run', s === 'run');
      } else if (b.dataset.o != null) {
        b.innerHTML = b.dataset.o;
        delete b.dataset.o;
        b.style.minWidth = '';
        b.classList.remove('run');
      }
    });
  }

  // ── Переходы ──────────────────────────────────────────────────
  const slide = x => calm || $$('.ls,.sde,.hd h2', pan).forEach(q => q.animate([{ transform: `translateX(${x}px)`, opacity: 0 }, { transform: 'none', opacity: 1 }], { duration: 260, easing: 'cubic-bezier(.2,.7,.2,1)' }));
  const sideIn = () => phone ? slide(30) : calm || $('.sde', pan).animate([{ transform: 'translateX(24px)', opacity: .2 }, { transform: 'none', opacity: 1 }], { duration: 240, easing: 'cubic-bezier(.2,.7,.2,1)' });
  function keep(push) {
    const s = { sec: st.sec, tab: st.tab, sel: st.sel, add: st.add, flt: st.flt, n: (history.state && history.state.n || 0) + (push ? 1 : 0) };
    const q = new URLSearchParams();
    if (st.sec) {
      const t = SEC[st.sec] ? tabsOf(SEC[st.sec]) : [];
      if (t.length && st.tab !== t[0][0]) q.set('tab', st.tab);
      if (st.flt != null) q.set('con', st.flt);
      if (st.sel != null) q.set('id', st.sel);
    }
    const url = PATH[st.sec] + (q.size || String(q) ? '?' + q : '');
    try { history[push ? 'pushState' : 'replaceState'](s, '', CFG.demo ? undefined : url); } catch (_) { /* не критично */ }
    document.title = (st.sec ? NAME[st.sec] + ' — ' : '') + 'Codex of Admin';
  }
  function needs() {
    const w = SEC[st.sec];
    return w ? (typeof w.need === 'function' ? w.need(st) : w.need || []) : [];
  }
  async function pull() {
    const was = st.sec + st.tab;
    await load(...needs());
    if (was === st.sec + st.tab) redraw();
  }
  function enter(o) {
    st = Object.assign(blank(), o);
    const w = SEC[st.sec];
    if (w) {
      const t = tabsOf(w);
      if (!t.some(x => x[0] === st.tab)) st.tab = t.length ? t[0][0] : '';
      if (w.enter) { try { w.enter(st); } catch (e) { console.error(e); } }
    }
  }
  /** Открыть раздел. o: {tab, sel, add, flt, f}. */
  function open(id, o, quiet) {
    const first = !st.sec;
    enter(Object.assign({ sec: id }, o));
    if (!quiet) keep(true);
    home();
    render();
    pull();
    if (!first) { slide(30); return; }
    pan.getAnimations().forEach(a => a.cancel());
    pan.classList.add('op');
    if (calm || quiet === 'now') return;
    if (phone) {
      const r = $(`.cell[data-c="${id}"]`, stage).getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2;
      pan.animate([{ clipPath: poly(x, y, r.width * .57) }, { clipPath: poly(x, y, Math.hypot(innerWidth, innerHeight) * 1.2) }], { duration: 480, easing: 'cubic-bezier(.5,0,.3,1)' });
    } else pan.animate([{ transform: 'translateX(100%)' }, { transform: 'none' }], { duration: 500, easing: 'cubic-bezier(.4,0,.1,1)' });
  }
  /** Раздел открыт внутри мастер-приложения (см. _app в app/views.py). */
  const inApp = () => !!(CFG.start && CFG.start.app);
  function shut(quiet) {
    // Приложение ловит этот переход и само закрывает раздел.
    if (inApp()) { location.href = PATH['']; return; }
    const id = st.sec;
    st = blank();
    if (!quiet) keep(true);
    home();
    pan.getAnimations().forEach(a => a.cancel());
    if (calm || !id) { pan.classList.remove('op'); return; }
    const r = $(`.cell[data-c="${id}"]`, stage).getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2;
    const a = pan.animate(phone
      ? [{ clipPath: poly(x, y, Math.hypot(innerWidth, innerHeight) * 1.2) }, { clipPath: poly(x, y, 0) }]
      : [{ transform: 'none' }, { transform: 'translateX(100%)' }], { duration: 420, easing: 'cubic-bezier(.5,0,.2,1)', fill: 'forwards' });
    a.onfinish = () => { if (!st.sec) pan.classList.remove('op'); a.cancel(); };
  }
  /** Изменить экран внутри раздела. На телефоне это шаг, который отменяет
   *  кнопка «Назад» самого телефона; на компьютере — просто выбор строки.
   *  Введённое сбрасывается, остаются только поля самого списка (поиск):
   *  их имена начинаются с «q». */
  function go(o, step) {
    const f = o.f || {};
    Object.keys(st.f).forEach(k => { if (k[0] === 'q' && f[k] === undefined) f[k] = st.f[k]; });
    st = Object.assign({}, st, o, { f });
    keep(step !== false && (phone || step === true));
    render();
  }
  window.addEventListener('popstate', e => {
    const s = e.state;
    if (!s) return;
    if (!s.sec) { if (st.sec) shut(true); return; }
    if (s.sec !== st.sec) { open(s.sec, { tab: s.tab, sel: s.sel, add: s.add, flt: s.flt }, true); return; }
    st = Object.assign(blank(), { sec: s.sec, tab: s.tab, sel: s.sel, add: s.add, flt: s.flt });
    render();
    slide(-30);
    pull();
  });

  // ── Действия, общие для всех разделов ─────────────────────────
  const ON = {
    back() {
      if (history.state && history.state.n > 0) history.back();
      else if (st.add || st.sel != null) go({ add: false, sel: null }, false);
      else shut();
    },
    tab([k]) { enter({ sec: st.sec, tab: k }); keep(false); render(); slide(20); pull(); },
    sel([id]) { go({ sel: id, add: false }); sideIn(); },
    add() { go({ add: true, sel: null }); sideIn(); },
    cancel() { if (phone) ON.back(); else { go(st.add ? { add: false, sel: null } : {}); sideIn(); } },
    to([id, tab, sel]) { open(id, { tab: tab || '', sel: sel || null }); },
    /** Поле формы: выбрать значение / переключить. */
    fs([id, ...v]) { st.f[id] = v.join(':'); changed(id); render(); },
    ff([id], el) { st.f[id] = el.getAttribute('aria-pressed') !== 'true'; changed(id); render(); },
    fold([id]) { st.f['_' + id] = !st.f['_' + id]; render(); },
    copyip: async () => { if (await copy(serverIp())) say('Адрес сервера скопирован'); },
    copyval: async (_, el) => { const c = el.previousElementSibling || el; return copy(c.textContent); },
    async again() { await load(...needs()); redraw(); },
    async out() {
      const f = $('#bye');
      if (f) f.submit();
    },
  };
  const changed = id => { const w = SEC[st.sec]; if (w && w.changed) w.changed(id, st); };
  /** Переключатель двигается сразу, не дожидаясь сервера. */
  function flip(el) {
    const on = el.getAttribute('aria-pressed') !== 'true';
    el.setAttribute('aria-pressed', on);
    const box = el.closest('.in,.sde');
    if (box) box._h = null;       // если сервер откажет, вернём как было
    return on;
  }
  async function act(el) {
    const key = el.dataset.a, [name, ...args] = key.split(':');
    const w = SEC[st.sec], fn = w && w.on && w.on[name] || ON[name];
    if (!fn || busy[key]) return;
    const words = (el.dataset.w || '').split('|');
    if (el.dataset.sure) {
      if (!el._sure) {
        el._sure = el.innerHTML;                // прежняя подпись: вернём её
        el.textContent = el.dataset.sure;
        setTimeout(() => { if (el._sure) { el.innerHTML = el._sure; el._sure = null; } }, 5000);
        return;
      }
      el.innerHTML = el._sure;
      el._sure = null;
    }
    let r;
    try { r = fn(args, el); } catch (e) { fail(e); return; }
    if (!r || !r.then) return;
    busy[key] = 'run';
    paint();
    let ok = true;
    try { ok = await r; } catch (e) { ok = false; fail(e); }
    if (ok !== false && words[1]) {
      busy[key] = 'done';
      paint();
      await wait(1500);
    }
    delete busy[key];
    paint();
    if (ok === false) redraw();
  }

  // ── Запуск ────────────────────────────────────────────────────
  function start() {
    stage = $('#st');
    pan = $('.pan', stage);
    stage.classList.add('zero');
    $('.tap', stage).insertAdjacentHTML('afterbegin', hex());
    $('.tap', stage).insertAdjacentHTML('afterend', ids.map(i => `<button type="button" class="cell" data-c="${i}"></button>`).join(''));
    pan.innerHTML = '<div class="hd"></div><div class="tb"></div><div class="bd"><div class="ls"><div class="in"></div></div><div class="sde"></div></div>';

    stage.addEventListener('click', e => {
      const c = e.target.closest('.cell');
      if (c) { if (c.dataset.c !== st.sec) open(c.dataset.c); return; }
      if (e.target.closest('.tap')) { if (st.sec) shut(); else check(); return; }
      const b = e.target.closest('[data-a]');
      if (b && !b.disabled) act(b);
    });
    const take = (t, type) => {
      const id = t.dataset && t.dataset.i;
      if (!id) return;
      st.f[id] = t.type === 'file' ? t.files[0] : t.value;
      if (t.tagName === 'SELECT' || t.type === 'file') {
        if (type === 'change') { changed(id); render(); }
      } else if (type === 'input') {
        changed(id);
        if (t.dataset.live != null) render();
      }
    };
    pan.addEventListener('input', e => take(e.target, 'input'));
    pan.addEventListener('change', e => take(e.target, 'change'));
    pan.addEventListener('submit', e => e.preventDefault());
    document.addEventListener('keydown', e => {
      if (e.key === 'Escape' && st.sec && !/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) { if (st.add) ON.cancel(); else shut(); }
    });
    let t;
    window.addEventListener('resize', () => { clearTimeout(t); t = setTimeout(() => { place(); render(); }, 80); });

    // Какой раздел открыть: адрес страницы → раздел (см. app/views.py).
    const s = CFG.start || {}, q = new URLSearchParams(location.search);
    try { history.replaceState({ sec: '', n: 0 }, ''); } catch (_) { /* не критично */ }
    home();
    if (s.sec) {
      open(s.sec, { tab: q.get('tab') || s.tab || '', sel: q.get('id') || null, flt: q.get('con') || s.flt || null }, 'now');
      keep(false);
    }
    void stage.offsetWidth;
    requestAnimationFrame(() => stage.classList.remove('zero'));

    load('ip').then(home);
    load('ext', 'pre', 'rules', 'split').then(redraw);
    check();

    // Тихое обновление. Пока человек печатает, экран не трогаем.
    let n = 0;
    setInterval(async () => {
      if (document.hidden || checking) return;
      n++;
      const w = SEC[st.sec];
      await load('status', ...(n % 2 ? [] : ['rel']), ...(n % 2 && w && w.poll || []), ...(n % 20 ? [] : ['inb', 'cl', 'hist']));
      if (checking) return;
      home();
      const a = document.activeElement;
      if (!(a && pan.contains(a) && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName))) render();
    }, 15000);
  }

  return {
    CFG, $, $$, D, ERR, SRC, ui, esc, plu, num, bytes, day, when, mins, span, wait, say, fail, api, applied, load, fresh,
    copy, sec, open, shut, inApp, go, render, redraw, home, flip, val, hex, start, qualityText, serverIp, troubles, sideIn, ON,
    dt, conKind, conName, conNames, people, isReal, isBehind,
    get st() { return st; },
    get phone() { return phone; },
  };
})();
