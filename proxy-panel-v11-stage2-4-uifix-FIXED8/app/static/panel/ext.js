// Раздел «Выход»: откуда люди выходят в интернет — прямо с этого сервера или
// через другой. Сначала добавляют другой сервер, потом выбирают его у
// подключения; несколько серверов можно собрать в группу.
'use strict';
(() => {
  const { D, ui, esc, plu, api } = P;
  const E = () => D.ext || { exits: [], groups: [], inbounds: [], server_region: 'intl' };
  const exit = id => E().exits.find(e => String(e.id) === String(id));
  const group = id => E().groups.find(g => String(g.id) === String(id));
  const link = id => E().inbounds.find(i => String(i.id) === String(id));
  const WHERE = { ru: 'в России', intl: 'не в России' };
  const byTag = tag => E().exits.find(e => e.tag === tag) || E().groups.find(g => g.tag === tag);
  const isGroup = tag => E().groups.some(g => g.tag === tag);
  const label = tag => { const x = byTag(tag); return !x ? tag : isGroup(tag) ? `Группа «${x.name}»` : x.name || x.tag; };
  /** Сервер отдаёт «подключение vless-reality-1a2b»: меняем тег на имя. */
  const users = a => (a || []).map(s => {
    const m = /^подключение (.+)$/.exec(s), ib = m && (D.inb || []).find(i => i.tag === m[1]);
    return ib ? P.conName(ib) : s;
  }).join(', ');

  const probe = {};      // номер сервера → итог последней проверки
  const pr = id => {
    const p = probe[id];
    return !p ? '' : p === 'run' ? 'проверяю…' : p.ok ? `работает, ${p.ms} мс${p.country ? ', ' + esc(p.country) : ''}` : 'не работает';
  };
  async function test(id) {
    probe[id] = 'run';
    P.render();
    try { probe[id] = await api('POST', `/api/exits/${id}/test`); } catch (e) { probe[id] = { ok: false, error: e.message }; }
    P.render();
    return probe[id].ok;
  }

  const listOf = st => st.tab === 'out' ? E().exits : st.tab === 'grp' ? E().groups : E().inbounds;
  const cur = st => st.add ? null : st.sel != null ? listOf(st).find(x => String(x.id) === String(st.sel)) : P.phone ? null : listOf(st)[0];
  const row = (st, x) => { const c = cur(st); return `<div class="rw${c && c.id === x.id ? ' sel' : ''}`; };

  // ── Списки ────────────────────────────────────────────────────
  function cons(st) {
    if (!E().inbounds.length) return ui.nt('Подключений пока нет.') + `<div class="bt">${ui.alt('Создать подключение', 'to:con')}</div>`;
    return (E().exits.length ? '' : ui.nt('Сейчас все выходят в интернет прямо с этого сервера. Чтобы выпускать людей через другой, сначала добавьте его: вкладка «Другие серверы».'))
      + E().inbounds.map(i => `${row(st, i)}${i.enabled ? '' : ' off'}"><button type="button" class="nm" data-a="sel:${i.id}">${esc(P.conName(i.id))}<small>${esc(P.conKind((D.inb || []).find(x => x.id === i.id) || i)[1])}</small>${i.exit_broken ? '<small class="y">Выбранный сервер не работает, люди идут напрямую</small>' : ''}</button><em>${i.exit_tag ? esc(label(i.exit_tag)) : 'напрямую'}</em></div>`).join('');
  }
  function outs(st) {
    if (!E().exits.length) return ui.nt('Других серверов пока нет. Понадобится ключ того сервера (vless://…): его выдаёт панель того сервера, как обычному человеку.');
    return E().exits.map(e => {
      const p = probe[e.id], c = !e.enabled ? '' : !e.usable || p && p !== 'run' && !p.ok ? 'r' : p && p.ok ? 'y' : '';
      const s = !e.enabled ? 'выключен' : !e.usable ? 'ключ повреждён' : pr(e.id) || 'не проверяли';
      return `${row(st, e)}${e.enabled ? '' : ' off'}"><i class="mk ${c}"></i><button type="button" class="nm" data-a="sel:${e.id}">${esc(e.name || e.tag)}<small>${esc(e.address)}<span class="p">, ${s}</span></small></button><em class="w3 x">${s}</em>${ui.tgl('tg:' + e.id, e.enabled, e.name || e.tag)}</div>`;
    }).join('');
  }
  function grps(st) {
    if (E().exits.length < 2) return ui.nt('Группа нужна, когда других серверов два и больше: трафик сам идёт через самый быстрый, а если один упал, через остальные.') + `<div class="bt">${ui.alt('К другим серверам', 'tab:out')}</div>`;
    return E().groups.map(g => `${row(st, g)}"><i class="mk ${!g.enabled ? '' : g.usable ? 'y' : 'r'}"></i><button type="button" class="nm" data-a="sel:${g.id}">${esc(g.name)}<small>${esc(g.members.map(label).join(', '))}</small></button><em class="x">${!g.enabled ? 'выключена' : g.usable ? plu(g.members.length, 'сервер', 'сервера', 'серверов') : 'нет рабочих'}</em>${ui.tgl('tgg:' + g.id, g.enabled, g.name)}</div>`).join('')
      + ui.nt((E().groups.length ? '' : 'Групп пока нет. ') + 'Раз в минуту проверяется каждый сервер группы. Трафик идёт через самый быстрый из живых.');
  }

  // ── Правая часть ──────────────────────────────────────────────
  function conSide(i) {
    let h = `<h3>${esc(P.conName(i.id))}</h3>`;
    if (!i.can_exit) return h + ui.nt('NaiveProxy и SSH выходят в интернет только прямо с этого сервера.');
    h += ui.nt('Откуда люди с этим подключением выходят в интернет.');
    if (i.exit_broken) h += ui.nt('<b>Выбранный сервер выключен или сломан.</b> Пока трафик идёт прямо с этого сервера.', 'warn');
    h += ui.opt(`ex:${i.id}:`, !i.exit_tag, 'Прямо с этого сервера', 'Сервер ' + WHERE[E().server_region])
      + E().exits.map(e => ui.opt(`ex:${i.id}:${e.tag}`, i.exit_tag === e.tag, esc(e.name || e.tag), (WHERE[e.region] || '') + (e.enabled ? pr(e.id) ? ', ' + pr(e.id) : '' : ', выключен'))).join('')
      + E().groups.map(g => ui.opt(`ex:${i.id}:${g.tag}`, i.exit_tag === g.tag, `Группа «${esc(g.name)}»`, 'Самый быстрый из живых')).join('');
    if (i.exit_tag) h += `<div class="rw" style="margin-top:10px"><span class="nm">Российские сайты напрямую<small>С этого сервера, мимо выбранного</small></span>${ui.tgl('ru:' + i.id, i.exit_ru_direct, 'Российские сайты напрямую')}</div>`;
    return h + ui.nt('После смены людям нужно обновить подписку: приложение само узнает, откуда теперь выход.');
  }
  function outForm(e) {
    const f = P.st.f, way = P.val('way', 'key');
    let h = `<h3>${e ? 'Изменить: ' + esc(e.name || e.tag) : 'Другой сервер'}</h3>`;
    if (!e) h += ui.chips('way', [['key', 'По ключу'], ['proxy', 'Прокси']], 'key');
    if (!e && way === 'proxy') {
      return h + ui.nt('Обычный прокси SOCKS5 или HTTP, для опытных.') + ui.slc('pp', 'Вид', [['socks', 'SOCKS5'], ['http', 'HTTP']], { v: 'socks' })
        + ui.inp('pa', 'Адрес', { placeholder: '192.0.2.10' }) + ui.inp('po', 'Порт', { type: 'number', inputmode: 'numeric', placeholder: '1080' })
        + ui.inp('pu', 'Логин, если есть') + ui.inp('pw', 'Пароль, если есть') + ui.big('Добавить', 'proxy', 'Добавляю|Добавлен') + `<div class="bt">${ui.alt('Отмена', 'cancel')}</div>`;
    }
    h += e ? '' : ui.nt('Ключ выдаёт панель того сервера, как обычному человеку: раздел «Люди» → «Прямая ссылка».');
    h += ui.area('key', e ? 'Новый ключ, если сменился' : 'Ключ', { placeholder: 'vless://…', class: 'mono' });
    const p = f._p;
    if (p) h += p.error ? ui.nt(esc(p.error), 'err') : ui.nt(`Сервер <b>${esc(p.address)}:${esc(p.port)}</b>, ${esc(String(p.protocol).toUpperCase())}${p.security && p.security !== 'none' ? ' + ' + esc(p.security) : ''}${p.sni ? ', похож на ' + esc(p.sni) : ''}`, 'ok');
    return h + ui.inp('en', 'Название', { v: e ? e.name : '', placeholder: 'Например: Нидерланды', maxlength: 128 })
      + ui.lab('Где стоит тот сервер') + ui.chips('reg', [['intl', 'Не в России'], ['ru', 'В России']], e ? e.region : 'intl')
      + (p && p.region ? '<span class="hlp">Взято из ключа: он выдан такой же панелью.</span>' : '')
      + ui.big(e ? 'Сохранить' : 'Добавить', e ? 'saveo:' + e.id : 'saveo', 'Проверяю ключ|Готово') + `<div class="bt">${ui.alt('Отмена', 'cancel')}</div>`;
  }
  function outSide(e) {
    const p = probe[e.id];
    let h = `<h3>${esc(e.name || e.tag)}</h3>`;
    if (!e.usable && e.enabled) h += ui.nt('<b>Ключ повреждён.</b> Нажмите «Изменить» и вставьте его заново.', 'err');
    if (p && p !== 'run') h += p.ok ? ui.nt(`Работает: сайт открылся за ${p.ms} мс${p.ip ? `, снаружи виден адрес ${esc(p.ip)}` : ''}.`, 'ok') : ui.nt('<b>Не работает.</b> ' + esc(p.error || ''), 'err');
    return h + ui.ft('Адрес', `${esc(e.address)}:${esc(e.port)}`) + ui.ft('Вид', esc(String(e.protocol).toUpperCase()) + (e.security && e.security !== 'none' ? ' + ' + esc(e.security) : ''))
      + ui.ft('Стоит', WHERE[e.region] || esc(e.region)) + ui.ft('Кто выходит через него', esc(users(e.used_by)) || 'пока никто')
      + ui.big('Проверить', 'test:' + e.id, 'Открываю сайт|Готово') + `<div class="bt">${ui.alt('Изменить', 'edit:' + e.id)}${ui.bad('Удалить', 'del:' + e.id, 'Точно удалить?', 'Удаляю|')}</div>`;
  }
  function grpForm(g) {
    const m = members(g);
    return `<h3>${g ? 'Изменить: ' + esc(g.name) : 'Новая группа'}</h3>` + ui.inp('gn', 'Название', { v: g ? g.name : '', placeholder: 'Например: Европа', maxlength: 128 })
      + ui.lab('Серверы') + E().exits.map(e => { const n = m.indexOf(e.tag); return ui.opt('mem:' + e.tag, n >= 0, esc(e.name || e.tag), (WHERE[e.region] || '') + (n === 0 ? ', запасной' : '')); }).join('')
      + ui.nt('Все серверы группы должны стоять в одной зоне: все в России или все не в ней. Первый отмеченный работает как запасной, если проверка не видит ни одного живого.')
      + ui.big(g ? 'Сохранить' : 'Создать', g ? 'saveg:' + g.id : 'saveg', 'Сохраняю|Готово') + `<div class="bt">${ui.alt('Отмена', 'cancel')}</div>`;
  }
  const members = g => P.st.f._m || (g ? g.members.slice() : []);
  const grpSide = g => `<h3>${esc(g.name)}</h3>` + (g.enabled && !g.usable ? ui.nt('<b>Нет рабочих серверов.</b> Проверьте их на вкладке «Другие серверы».', 'err') : '')
    + ui.ft('Серверы', esc(g.members.map(label).join(', '))) + ui.ft('Кто выходит через неё', esc(users(g.used_by)) || 'пока никто')
    + `<div class="bt">${ui.alt('Изменить', 'edit:' + g.id)}${ui.bad('Удалить', 'delg:' + g.id, 'Точно удалить?', 'Удаляю|')}</div>`;

  // ── Сохранение ────────────────────────────────────────────────
  async function done(r, f) {
    P.applied(r.apply_id);
    await P.load('ext', 'inb');
    P.home();
    if (f && P.st.f !== f) return;
    if (P.st.add) P.go({ add: false, sel: r.id ? String(r.id) : null }, false);
    else if (P.phone) P.ON.back(); else P.go({});
  }
  async function saveOut(e) {
    const f = P.st.f, key = String(f.key || '').trim(), b = { name: String(P.val('en', e ? e.name : '') || '').trim(), region: P.val('reg', e ? e.region : 'intl') };
    if (key) b.link = key;
    else if (!e) throw new Error('Вставьте ключ сервера');
    const r = e ? await api('PUT', '/api/exits/' + e.id, b) : await api('POST', '/api/exits/', b);
    await done(r, f);
    test(r.id);
  }
  async function drop(url) {
    const r = await api('DELETE', url);
    P.applied(r.apply_id);
    await P.load('ext', 'inb');
    P.home();
    if (P.phone && P.st.sel != null) P.ON.back(); else P.go({ sel: null }, false);
  }
  async function setCon(id, body) {
    const r = await api('PUT', '/api/exits/inbound/' + id, body);
    P.applied(r.apply_id);
    P.say('Сохранено. Людям с этим подключением нужно обновить подписку.');
    await P.fresh('ext', 'inb');
  }

  let timer;
  P.sec('ext', {
    title: 'Выход в интернет',
    tabs: [['con', 'По подключениям'], ['out', 'Другие серверы'], ['grp', 'Группы']],
    act: st => st.tab === 'out' ? 'Добавить сервер' : st.tab === 'grp' && E().exits.length > 1 ? 'Создать группу' : '',
    need: ['ext', 'inb'],
    list: st => st.tab === 'out' ? outs(st) : st.tab === 'grp' ? grps(st) : cons(st),
    side(st) {
      const c = cur(st), ed = st.f._edit;
      if (st.tab === 'out') return st.add ? outForm() : !c ? '' : ed ? outForm(c) : outSide(c);
      if (st.tab === 'grp') return st.add ? grpForm() : !c ? '' : ed ? grpForm(c) : grpSide(c);
      return c ? conSide(c) : '';
    },
    val: () => {
      if (!D.ext) return '';
      const a = E().inbounds.filter(i => i.enabled), n = a.filter(i => i.exit_tag && !i.exit_broken).length;
      return a.some(i => i.exit_broken) ? 'сервер не отвечает' : !n ? 'напрямую' : n === a.length ? 'через другой сервер' : 'частично через другой';
    },
    changed(id, st) {
      if (id !== 'key') return;
      // Разбираем ключ, как только его вставили: видно, что получилось.
      const f = st.f;
      clearTimeout(timer);
      timer = setTimeout(async () => {
        const key = String(f.key || '').trim();
        if (!key) f._p = null;
        else {
          try {
            const p = f._p = await api('POST', '/api/exits/parse', { link: key });
            if (p.region) f.reg = p.region;
            if (!f.en && p.name) f.en = p.name;
          } catch (e) { f._p = { error: e.message }; }
        }
        if (P.st.f === f) P.render();
      }, 350);
    },
    on: {
      ex: ([id, tag]) => {
        const i = link(id), b = { exit_tag: tag || null };
        if ((i.exit_tag || '') === (tag || '')) return null;
        // Сервер в России, выход за границей: российские сайты по умолчанию
        // выпускаем отсюда — быстрее, и сайты видят российский адрес.
        if (tag && !i.exit_tag) b.exit_ru_direct = E().server_region === 'ru';
        return setCon(id, b);
      },
      ru: ([id], el) => setCon(id, { exit_ru_direct: P.flip(el) }),
      test: ([id]) => test(id),
      edit([id]) { P.go({ sel: id, f: { _edit: true } }); P.sideIn(); },
      saveo: ([id]) => saveOut(id ? exit(id) : null),
      async proxy() {
        const f = P.st.f, t = k => String(f[k] || '').trim();
        if (!t('pa') || !parseInt(t('po'), 10)) throw new Error('Впишите адрес и порт');
        const tag = 'proxy-' + Array.from(crypto.getRandomValues(new Uint8Array(6)), x => (x % 36).toString(36)).join('');
        const r = await api('POST', '/api/outbounds/', { tag, protocol: P.val('pp', 'socks'), address: t('pa'), port: parseInt(t('po'), 10), username: t('pu') || null, password: t('pw') || null });
        await done(r, f);
        test(r.id);
      },
      mem([tag]) {
        const st = P.st, m = members(st.add ? null : group(st.sel) || cur(st)).slice(), i = m.indexOf(tag);
        if (i >= 0) m.splice(i, 1); else m.push(tag);
        st.f._m = m;
        P.render();
      },
      async saveg([id]) {
        const f = P.st.f, g = id ? group(id) : null, b = { name: String(P.val('gn', g ? g.name : '') || '').trim(), members: members(g) };
        if (!b.name) throw new Error('Впишите название');
        if (!b.members.length) throw new Error('Отметьте хотя бы один сервер');
        await done(g ? await api('PUT', '/api/exits/groups/' + id, b) : await api('POST', '/api/exits/groups', b), f);
      },
      async tg([id], el) { const r = await api('PUT', '/api/exits/' + id, { enabled: P.flip(el) }); P.applied(r.apply_id); await P.fresh('ext'); },
      async tgg([id], el) { const r = await api('PUT', '/api/exits/groups/' + id, { enabled: P.flip(el) }); P.applied(r.apply_id); await P.fresh('ext'); },
      del: ([id]) => drop('/api/exits/' + id),
      delg: ([id]) => drop('/api/exits/groups/' + id),
    },
  });
})();
