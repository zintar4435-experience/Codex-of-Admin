// Раздел «Люди»: кто пользуется, сколько потратил, ссылка и QR-код.
// Записи с одной ссылкой — один человек с несколькими подключениями (c.rows).
// Список можно сузить до одного подключения (st.flt) — тогда «Все» гаснет,
// горит вкладка с названием подключения, а над списком стоит яркая полоса.
'use strict';
(() => {
  const { D, ui, esc, plu, bytes, api } = P;
  const GB = 1073741824;
  const all = P.people;
  const goes = (c, ib) => c.rows.some(r => String(r.inbound_id) === String(ib));
  const consOf = c => (D.inb || []).filter(i => goes(c, i.id));
  // Карточка открыта по номеру записи. Убрали то подключение — запись исчезла,
  // но человек остался: moved помнит, под каким номером его искать.
  const moved = {};
  const by = id => all().find(c => c.rows.some(r => String(r.id) === String(id)));
  const find = id => by(id) || by(moved[id]);

  // ── Трафик, срок, причина закрытого доступа ───────────────────
  /** Лимитов два (к человеку и от него): показываем тот, что ближе к концу. */
  function use(c) {
    const a = [[c.traffic_used_down, c.traffic_limit_down], [c.traffic_used_up, c.traffic_limit_up]]
      .filter(x => x[1] > 0).sort((x, y) => y[0] / y[1] - x[0] / x[1])[0];
    if (!a) return { t: bytes((c.traffic_used_up || 0) + (c.traffic_used_down || 0)), pct: null };
    return { t: `${bytes(a[0])} из ${bytes(a[1])}`, pct: a[0] / a[1] * 100 };
  }
  const days = c => c.expire_at ? Math.ceil((P.dt(c.expire_at) - Date.now()) / 864e5) : null;
  const left = c => {
    const d = days(c);
    return d === null ? 'без срока' : c.is_expired || d <= 0 ? 'срок вышел' : d === 1 ? 'последний день' : 'ещё ' + plu(d, 'день', 'дня', 'дней');
  };
  /** Почему человек сейчас не подключится: [цвет, текст]. */
  function why(c) {
    const cons = consOf(c);
    if (!c.enabled) return ['', 'Доступ закрыт'];
    if (c.is_expired) return ['r', 'Срок вышел, не подключится'];
    if (c.is_over_limit) return ['r', 'Лимит исчерпан, не подключится'];
    if (cons.length && !cons.some(i => i.enabled)) return ['y', cons.length > 1 ? 'Подключения выключены' : 'Подключение выключено'];
    return null;
  }
  const ending = c => c.enabled && (c.is_expired || c.is_over_limit || (use(c).pct || 0) >= 80 || (days(c) !== null && days(c) <= 7));

  // ── Список ────────────────────────────────────────────────────
  function shown(st) {
    const q = (st.f.q || '').trim().toLowerCase();
    return all().filter(c => (st.tab !== 'warn' || ending(c))
      && (st.flt == null || goes(c, st.flt))
      && (!q || [c.name, ...c.rows.map(r => r.email || '')].join(' ').toLowerCase().includes(q)))
      .sort((a, b) => a.name.localeCompare(b.name, 'ru'));
  }
  const cur = st => st.add ? null : st.sel != null ? find(st.sel) : P.phone ? null : shown(st)[0];

  function row(c, now) {
    const u = use(c), w = why(c), d = days(c);
    return `<div class="rw${now && now.id === c.id ? ' sel' : ''}${c.enabled ? '' : ' off'}">`
      + `<button type="button" class="nm" data-a="sel:${c.id}">${esc(c.name)}<small>${esc(P.conNames(c))}<span class="p">, ${u.t}, ${left(c)}</span></small>${w && c.enabled ? `<small class="${w[0]}">${w[1]}</small>` : ''}</button>`
      + `<em class="w3 x">${u.t}${u.pct === null ? '' : ui.bar(u.pct, u.pct >= 100 ? 'r' : u.pct >= 80 ? 'o' : '')}</em>`
      + `<em class="w2 x${d !== null && d <= 0 ? ' r' : d !== null && d <= 7 ? ' o' : ''}">${left(c)}</em>`
      + ui.tgl('tg:' + c.id, c.enabled, 'Доступ: ' + c.name) + '</div>';
  }

  function list(st) {
    const inb = D.inb || [];
    if (!inb.length) return ui.nt('Сначала нужно подключение: через него люди и будут заходить.') + `<div class="bt">${ui.alt('Создать подключение', 'newcon')}</div>`;
    if (!all().length) return ui.nt('Здесь пока никого нет. Нажмите «Добавить человека»: панель выдаст ссылку, которую нужно ему отправить.');
    const a = shown(st), now = cur(st);
    const total = all().filter(c => st.flt == null || goes(c, st.flt)).length;
    let h = `<div class="tools">${ui.inp('q', '', { type: 'search', placeholder: 'Найти человека', 'aria-label': 'Найти человека', 'data-live': true })}`
      + (st.tab !== 'warn' && inb.length > 1 ? ui.slc('only', '', [['', 'Все подключения'], ...inb.map(i => [i.id, P.conName(i)])], { v: st.flt == null ? '' : st.flt, label: 'Показать людей с подключением' }) : '') + '</div>';
    if (st.flt != null) {
      h += `<div class="only"><span>Показаны только люди с подключением <b>«${esc(P.conName(st.flt))}»</b><small>${total} из ${all().length}</small></span>${ui.alt('Показать всех', 'tab:all')}</div>`;
    }
    const tw = st.flt == null && st.tab !== 'warn' && !st.f.q ? twins() : [];
    if (tw.length) {
      const names = tw.slice(0, 3).map(g => esc(g[0].name)).join(', ') + (tw.length > 3 ? ` и ещё ${tw.length - 3}` : '');
      h += `<div class="only"><span>Записаны несколько раз: <b>${names}</b><small>Если это один человек, объедините записи: ссылка станет одна.</small></span>${ui.alt('Объединить', 'join')}</div>`;
    }
    h += a.map(c => row(c, now)).join('');
    if (!a.length) {
      h += ui.nt(st.f.q ? 'Никого не нашлось.' : st.tab === 'warn' ? 'Ни у кого ничего не заканчивается.'
        : 'С этим подключением пока никого нет.');
    }
    return h;
  }

  // ── Карточка человека ─────────────────────────────────────────
  // Адрес для ссылок свежий: имя подписки и домен меняют без перезагрузки страницы.
  const base = () => (D.rel && D.rel.base !== undefined ? D.rel.base : P.CFG.base) || '';
  const kind = () => P.val('qkind', base() ? 'sub' : 'link');
  const direct = c => c.rows.find(r => String(r.id) === String(P.val('lcon'))) || c.rows[0];
  const url = c => kind() === 'sub' ? (base() && c.share_token ? base() + '/sub/' + encodeURIComponent(c.share_token) : '') : direct(c).link || '';
  /** Подключения выходят в интернет из разных мест: приложение между ними само не переходит. */
  function apart(cons) {
    const on = cons.filter(i => i.enabled).map(i => i.exit_tag ? i.exit_tag + !!i.exit_ru_direct : '');
    return new Set(on).size < 2 ? '' : '<span class="hlp">Эти подключения выходят в интернет через разные серверы. Само приложение между ними не переключится: у человека посреди работы сменился бы адрес.</span>';
  }

  function card(c) {
    const w = why(c), u = url(c), sub = kind() === 'sub', svg = u ? ui.qr(u) : '';
    let h = `<h3>${esc(c.name)}</h3>`;
    if (w) h += ui.nt(`<b>${w[1]}.</b>` + (c.is_expired ? ' Продлите срок: «Изменить».' : c.is_over_limit ? ' Обнулите трафик или поднимите лимит.' : ''), w[0] === 'r' ? 'err' : 'warn');
    h += ui.chips('qkind', [['sub', 'Подписка'], ['link', 'Прямая ссылка']], kind());
    if (!sub && c.rows.length > 1) h += '<div style="margin-top:8px">' + ui.chips('lcon', c.rows.map(r => [r.id, esc(P.conName(r.inbound_id))]), c.id) + '</div>';
    if (u) {
      h += `<div class="qr" style="margin-top:12px">${svg ? `<div>${svg}</div>` : ''}<div class="ln2">${esc(u)}</div></div>` + ui.big('Скопировать ссылку', 'copy:' + c.id, 'Копирую|Скопировано')
        + `<span class="hlp">${sub ? 'Подписка сама обновляется в приложении, если вы что-то поменяете.' : 'Прямая ссылка не обновляется: после изменений её придётся отправить заново.'}</span>`;
    } else {
      h += ui.nt(sub ? 'Подписка заработает, когда к панели подключат домен: Сервер → Настройки. Пока отправьте прямую ссылку.'
        : 'Прямой ссылки нет: у человека свой ключ, и панель его не знает.', 'warn');
    }
    const lim = (x, l) => bytes(x) + (l > 0 ? ' из ' + bytes(l) : '');
    const part = r => { const ib = (D.inb || []).find(i => i.id === r.inbound_id); return bytes((r.traffic_used_up || 0) + (r.traffic_used_down || 0)) + (ib && !ib.enabled ? ', выключено' : ''); };
    h += '<div style="margin-top:14px">' + (c.rows.length > 1
      ? ui.lab('Подключения') + c.rows.map(r => ui.ft(esc(P.conName(r.inbound_id)), part(r))).join('') + apart(consOf(c)) + ui.lab('Всего')
      : ui.ft('Подключение', esc(P.conName(c.inbound_id))))
      + ui.ft('Скачано', lim(c.traffic_used_down, c.traffic_limit_down)) + ui.ft('Отправлено', lim(c.traffic_used_up, c.traffic_limit_up))
      + ui.ft('Срок', c.expire_at ? `${P.day(c.expire_at)}, ${left(c)}` : 'без срока') + ui.ft('Доступ', c.enabled ? 'открыт' : 'закрыт')
      + ui.ft('Добавлен', P.day(c.created_at)) + '</div>';
    return h + '<div class="bt">' + ui.alt('Изменить', 'edit:' + c.id)
      + (all().length > 1 ? ui.alt('Объединить с другим', 'with:' + c.id) : '')
      + ui.alt('Обнулить трафик', 'zero:' + c.id, 'Обнуляю|Обнулено', { 'data-sure': 'Точно обнулить?' })
      + (sub && u ? ui.alt('Сменить ссылку', 'turn:' + c.id, 'Меняю|Новая готова', { 'data-sure': 'Старая перестанет работать. Сменить?' }) : '')
      + ui.bad('Удалить', 'del:' + c.id, 'Точно удалить?', 'Удаляю|') + '</div>';
  }

  // ── Один человек, записанный несколько раз ────────────────────
  const norm = s => String(s).trim().toLowerCase().replace(/\s+/g, ' ');
  const idle = r => !r.traffic_used_up && !r.traffic_used_down;
  /** Можно объединить: общих подключений нет, либо одной из двух записей в нём не пользовались. */
  const fits = (a, b) => a.rows.every(x => b.rows.every(y => x.inbound_id !== y.inbound_id || idle(x) || idle(y)));
  /** Люди с одинаковыми именами: [[человек, человек], …]. */
  function twins() {
    const m = new Map();
    all().forEach(c => { const k = norm(c.name); if (m.has(k)) m.get(k).push(c); else m.set(k, [c]); });
    return [...m.values()].filter(g => g.length > 1 && g.every((a, i) => g.slice(i + 1).every(b => fits(a, b))));
  }
  /** Что получится: срок самый поздний, лимиты складываются (как на сервере). */
  function together(a) {
    const end = a.every(c => c.expire_at) ? a.map(c => c.expire_at).sort().pop() : null;
    const lim = a.every(c => c.traffic_limit_down > 0) ? a.reduce((n, c) => n + c.traffic_limit_down, 0) : 0;
    return { cons: [...new Set(a.flatMap(c => c.rows.map(r => r.inbound_id)))].map(i => P.conName(i)).join(', '), end: left({ expire_at: end }), lim: lim ? 'до ' + bytes(lim) : 'без лимита' };
  }
  const KEPT = '<span class="hlp">Срок и лимит станут общими: срок останется самый поздний, лимиты сложатся. Прежние ссылки продолжат работать, заново ничего отправлять не нужно.</span>';

  function joinAll() {
    const g = twins();
    return '<h3>Объединить записи</h3>' + (g.length
      ? ui.nt('Эти имена записаны несколько раз. После объединения у человека одна ссылка на все его подключения. Если под одним именем разные люди, выключите переключатель.')
        + g.map(a => { const t = together(a); return ui.chk('j' + a[0].id, esc(a[0].name), true, `${esc(t.cons)}, ${t.end}, ${t.lim}`); }).join('')
        + KEPT + ui.big('Объединить', 'merge', 'Объединяю|Готово')
      : ui.nt('Одинаковых имён больше нет.')) + `<div class="bt">${ui.alt(g.length ? 'Отмена' : 'Закрыть', 'cancel')}</div>`;
  }
  const mates = c => all().filter(x => x.id !== c.id && fits(c, x))
    .sort((a, b) => (norm(b.name) === norm(c.name)) - (norm(a.name) === norm(c.name)) || a.name.localeCompare(b.name, 'ru'));
  const chosen = (c, a) => a.find(x => String(x.id) === String(P.val('with', a.length && norm(a[0].name) === norm(c.name) ? a[0].id : '')));
  function joinOne(c) {
    const a = mates(c), x = chosen(c, a), t = x && together([c, x]);
    return `<h3>Объединить: ${esc(c.name)}</h3>` + (a.length
      ? ui.slc('with', 'С кем', [['', 'Выберите человека'], ...a.map(m => [m.id, `${m.name} (${P.conNames(m)})`])], { v: x ? x.id : '' })
        + (x ? `<div style="margin-top:14px">${ui.ft('Имя', esc(c.name))}${ui.ft('Подключения', esc(t.cons))}${ui.ft('Срок', t.end)}${ui.ft('Можно скачать', t.lim)}</div>`
          + KEPT + ui.big('Объединить', 'merge:' + c.id, 'Объединяю|Готово') : '')
      : ui.nt('Объединить не с кем: остальные пользуются теми же подключениями.')) + `<div class="bt">${ui.alt('Отмена', 'cancel')}</div>`;
  }

  async function merge(id) {
    const f = P.st.f, c = id && find(id);
    const g = id ? [[c, c && chosen(c, mates(c))]] : twins().filter(a => P.val('j' + a[0].id, true));
    if (!g.length) throw new Error('Включите хотя бы одно имя');
    if (!g[0][1]) throw new Error('Выберите, с кем объединить');
    const r = await api('POST', '/api/clients/merge', { groups: g.map(a => a.map(x => x.id)) });
    g.forEach((a, i) => a.forEach(x => x.rows.forEach(y => { moved[y.id] = r.ids[i]; })));
    P.applied(r.apply_id);
    await P.load('cl', 'inb');
    P.home();
    P.say(g.length > 1 ? 'Готово: у каждого теперь одна ссылка' : `${g[0][0].name}: теперь одна ссылка`);
    if (P.st.f !== f) return;
    if (P.phone) P.ON.back(); else P.go({ add: false, sel: String(r.ids[0]) });
  }

  // ── Добавить / изменить ───────────────────────────────────────
  /** Какие поля нужны этому протоколу: лишнее не показываем и не шлём. */
  function vis(ib) {
    const p = ib ? ib.protocol : 'vless', tc = ib && ib.transport_config || {};
    return {
      uuid: p === 'vless' || p === 'vmess',
      flow: p === 'vless' && (ib && ib.transport || 'tcp') === 'tcp' && !!(ib && (ib.tls_enabled || tc.reality_public_key)),
      login: ['naive', 'socks', 'http'].includes(p),
      pass: ['trojan', 'shadowsocks', 'naive', 'socks', 'http'].includes(p),
      ssh: p === 'ssh',
    };
  }
  const defCon = st => { const a = D.inb || [], is = v => a.find(x => String(x.id) === String(v)), i = is(st.f.con) || is(st.flt) || a.find(x => x.enabled) || a[0]; return i ? i.id : null; };
  /** Включённые в форме подключения. */
  const picked = (st, c) => (D.inb || []).filter(i => P.val('con' + i.id, c ? goes(c, i.id) : i.id === defCon(st)));
  /** Ключ, логин и метку можно вписать самому, только когда подключение одно
   *  и то же. Иначе их придумывает панель: у каждого подключения свои. */
  const alone = (cons, c) => cons.length === 1 && (!c || c.rows.length === 1 && goes(c, cons[0].id)) ? cons[0] : null;
  const LIM = ['0', '50', '100', '200'];
  const gb = n => n ? String(Math.round(n / GB * 100) / 100) : '';

  function form(st, c) {
    const inb = D.inb || [], cons = picked(st, c), one = alone(cons, c), v = one ? vis(one) : {};
    const lim = c ? gb(c.traffic_limit_down) || '0' : '0', std = LIM.includes(lim);
    let h = `<h3>${c ? 'Изменить: ' + esc(c.name) : 'Новый человек'}</h3>` + ui.inp('name', 'Имя', { v: c ? c.name : '', placeholder: 'Например: Аня', maxlength: 128 });
    h += ui.lab('Подключения') + inb.map(i => ui.chk('con' + i.id, esc(P.conName(i)), cons.includes(i), i.enabled ? '' : 'Сейчас выключено')).join('')
      + `<span class="hlp">${c ? 'Ссылка у человека не изменится: приложение заберёт новое, когда обновит подписку.' : 'Можно включить несколько: ссылка у человека всё равно будет одна.'}</span>` + apart(cons);
    const more = c && cons.filter(i => !goes(c, i.id)), dup = more && all().find(x => x.id !== c.id && norm(x.name) === norm(c.name) && more.some(i => goes(x, i.id)));
    if (dup) h += ui.nt(`«${esc(dup.name)}» уже есть отдельной записью: ${esc(P.conNames(dup))}. Если это один человек, переключатель не нужен: объедините записи.`, 'warn') + `<div class="bt">${ui.alt('Объединить', 'with:' + c.id)}</div>`;
    h += ui.lab(c ? 'Срок, считая с сегодня' : 'Срок') + ui.chips('day', [...(c ? [['', 'Не менять']] : []), ['0', 'Без срока'], ['30', '30 дней'], ['90', '90 дней'], ['365', 'Год'], ['x', 'Другой']], c ? '' : '0');
    if (P.val('day') === 'x') h += ui.inp('days', 'Сколько дней', { type: 'number', min: 1, inputmode: 'numeric' });
    h += ui.lab('Сколько можно скачать') + ui.chips('lim', [['0', 'Сколько угодно'], ['50', '50 ГБ'], ['100', '100 ГБ'], ['200', '200 ГБ'], ['x', 'Другое']], std ? lim : 'x');
    if (P.val('lim', std ? lim : 'x') === 'x') h += ui.inp('limx', 'Сколько ГБ', { v: std ? '' : lim, inputmode: 'decimal' });
    h += ui.fold('more', 'Ещё поля', () => ui.inp('limup', 'Сколько можно отправить, ГБ', { v: c ? gb(c.traffic_limit_up) : '', placeholder: 'Сколько угодно', inputmode: 'decimal' })
      + (!one ? ui.nt('Ключи, логины и метки у каждого подключения свои, панель придумывает их сама.')
        : ui.inp('email', 'Метка для статистики (email)', { v: c ? c.email : '', placeholder: 'Придумается сама', help: 'Письма на неё не приходят. У каждого своя.' }))
      + (v.uuid && !c ? ui.inp('uuid', 'UUID', { placeholder: 'Придумается сам', class: 'mono' }) : '')
      + (v.flow ? ui.slc('flow', 'Flow (XTLS)', [['', 'Нет'], ['xtls-rprx-vision', 'xtls-rprx-vision'], ['xtls-rprx-vision-udp443', 'xtls-rprx-vision-udp443']], { v: c && c.flow || '' }) : '')
      + (v.login ? ui.inp('login', 'Логин', { v: c ? c.username : '', placeholder: 'Как имя' }) : '')
      + (v.pass ? ui.inp('pass', 'Пароль', { placeholder: c ? 'Оставьте пустым, чтобы не менять' : 'Придумается сам' }) : '')
      + (v.ssh && !c ? ui.inp('ssh', 'Свой открытый ключ SSH', { placeholder: 'ssh-ed25519 AAAA…', class: 'mono', help: 'Пусто — панель создаст пару ключей сама. Со своим ключом готовой ссылки не будет.' }) : ''));
    return h + ui.big(c ? 'Сохранить' : 'Создать и показать ссылку', c ? 'save:' + c.id : 'save', c ? 'Сохраняю|Сохранено' : 'Создаю|Готово')
      + `<div class="bt">${ui.alt('Отмена', 'cancel')}</div>`;
  }

  async function save(c) {
    const st = P.st, f = st.f, txt = (id, d) => String(P.val(id, d) || '').trim();
    const cons = picked(st, c), one = alone(cons, c), v = one ? vis(one) : {}, name = txt('name', c ? c.name : '');
    if (!cons.length) throw new Error('Включите хотя бы одно подключение');
    if (!name) throw new Error('Впишите имя');
    const gbs = (id, d, what) => {
      const s = txt(id, d).replace(',', '.');
      if (!s) return 0;
      if (!(Number(s) >= 0)) throw new Error(`${what}: нужно число, например 50`);
      return Math.round(Number(s) * GB);
    };
    const b = { name };
    const lim = c ? gb(c.traffic_limit_down) || '0' : '0', pick = P.val('lim', LIM.includes(lim) ? lim : 'x');
    b.traffic_limit_down = pick === 'x' ? gbs('limx', LIM.includes(lim) ? '' : lim, 'Сколько можно скачать') : Number(pick) * GB;
    b.traffic_limit_up = gbs('limup', c ? gb(c.traffic_limit_up) : '', 'Сколько можно отправить');
    const day = P.val('day', c ? '' : '0'), n = day === 'x' ? parseInt(txt('days'), 10) : Number(day);
    if (day === 'x' && !(n > 0)) throw new Error('Срок: впишите, сколько дней');
    if (n > 0) b.expire_days = n;
    else if (c && day === '0') b.expire_at = null;
    if (one) {
      if (txt('email', c ? c.email : '')) b.email = txt('email', c ? c.email : '');
      b.flow = v.flow ? P.val('flow', c && c.flow || '') || null : null;
      if (v.login && txt('login', c ? c.username : '')) b.username = txt('login', c ? c.username : '');
      if (v.pass && txt('pass')) b.password = txt('pass');
      if (!c && v.uuid && txt('uuid')) b.uuid = txt('uuid');
      if (!c && v.ssh && txt('ssh')) b.ssh_public_key = txt('ssh');
    } else b.inbound_ids = cons.map(i => i.id);

    const r = c ? await api('PUT', '/api/clients/' + c.id, b) : await api('POST', '/api/clients/' + (one ? 'inbound/' + one.id : 'person'), b);
    if (c) c.rows.forEach(x => { if (x.id !== r.id) moved[x.id] = r.id; });
    P.applied(r.apply_id);
    await P.load('cl', 'inb');
    P.home();
    if (P.st.f !== f) return;                 // ушли с формы, пока сохранялось
    if (c) { P.phone ? P.ON.back() : P.go({ sel: String(r.id) }); return; }
    P.go(Object.assign({ add: false, sel: String(r.id) }, st.flt != null && !cons.some(i => String(i.id) === String(st.flt)) ? { flt: null, tab: 'all' } : {}), false);
    P.say('Готово. Отправьте человеку ссылку или покажите код.');
  }

  // ── Раздел ────────────────────────────────────────────────────
  P.sec('ppl', {
    title: 'Люди',
    tabs: st => {
      const n = all().filter(ending).length;
      return [['all', 'Все'], ['warn', 'Скоро закончится' + (n ? `<em>${n}</em>` : '')],
        ...(st.flt != null ? [["con", `<span class="t">${esc(P.conName(st.flt))}</span><span aria-label="Показать всех">✕</span>`, "fl1"]] : [])];
    },
    act: () => (D.inb || []).length ? 'Добавить человека' : '',
    need: ['cl', 'inb'],
    poll: ['cl'],
    enter(st) { if (st.flt != null) st.tab = 'con'; },
    list,
    side(st) {
      if (st.add) return st.f._step === 'join' ? joinAll() : form(st);
      const c = cur(st);
      return !c ? '' : st.f._step === 'with' ? joinOne(c) : st.f._edit ? form(st, c) : card(c);
    },
    val: () => D.cl ? plu(all().length, 'человек', 'человека', 'человек') : '',
    changed(id, st) {
      if (id === 'only') { const v = st.f.only; P.go({ flt: v || null, tab: v ? 'con' : 'all', sel: null }, false); }
    },
    on: {
      // Нажатие на горящую вкладку-фильтр снимает фильтр.
      tab([k]) { P.ON.tab([k === 'con' ? 'all' : k]); },
      newcon() { P.open('con', { add: true }); },
      edit([id]) { P.go({ sel: id, f: { _edit: true } }); P.sideIn(); },
      join() { P.go({ add: true, sel: null, f: { _step: 'join' } }); P.sideIn(); },
      with([id]) { P.go({ sel: id, f: { _step: 'with' } }); P.sideIn(); },
      merge: ([id]) => merge(id),
      save: ([id]) => save(id ? find(id) : null),
      copy: ([id]) => P.copy(url(find(id))),
      async tg([id], el) {
        P.flip(el);
        const r = await api('POST', `/api/clients/${id}/toggle`);
        P.applied(r.apply_id);
        await P.fresh('cl');
      },
      async zero([id]) { await api('POST', `/api/clients/${id}/reset-traffic`); await P.fresh('cl'); },
      async turn([id]) { await api('POST', `/api/clients/${id}/rotate-token`); await P.fresh('cl'); P.say('Ссылка новая. Отправьте её человеку: старая больше не работает.'); },
      async del([id]) {
        const n = find(id), r = await api('DELETE', '/api/clients/' + id);
        P.applied(r.apply_id);
        await P.load('cl', 'inb');
        P.home();
        P.say(`${n ? n.name : 'Человек'}: удалено`);
        if (P.phone && P.st.sel != null) P.ON.back(); else P.go({ sel: null }, false);
      },
    },
  });
})();
