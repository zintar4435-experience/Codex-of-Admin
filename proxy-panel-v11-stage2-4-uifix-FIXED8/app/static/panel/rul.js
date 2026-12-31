// Раздел «Правила»: что запретить и что пустить мимо VPN. Готовые правила
// включаются переключателем, свои — для опытных, списки — сразу много адресов.
'use strict';
(() => {
  const { D, ui, esc, plu, api } = P;
  const SEC = '[security] ';          // так сервер помечает готовые правила
  const DO = { direct: 'мимо VPN', block: 'запрещено', inbound: 'через подключение', outbound: 'через другой сервер', proxy: 'через VPN' };
  const csv = s => String(s || '').split(/[,\n]/).map(x => x.trim()).filter(Boolean);

  // Тексты сервера технические, показываем свои; незнакомое — как есть.
  const PRE = {
    'block-bittorrent': ['Запретить торренты', 'Чтобы хостер не прислал жалобу'],
    'block-ads-trackers': ['Блокировать рекламу и трекеры', ''],
    'block-adult': ['Блокировать сайты для взрослых', 'Список неполный, ловит большинство'],
  };
  const pres = () => D.pre && (Array.isArray(D.pre) ? D.pre : D.pre.presets) || [];
  const rules = () => D.rules || [];
  const lists = () => D.split || [];

  const listOf = st => st.tab === 'own' ? rules() : lists();
  const cur = st => st.add || st.tab === 'rdy' ? null : st.sel != null ? listOf(st).find(x => String(x.id) === String(st.sel)) : P.phone ? null : listOf(st)[0];
  const sel = (st, x) => { const c = cur(st); return c && c.id === x.id ? ' sel' : ''; };

  // ── Готовые ───────────────────────────────────────────────────
  function ready() {
    const has = Array.isArray(D.pre) || D.pre.has_xray_inbounds;
    return (has ? '' : ui.nt('<b>Сейчас эти правила ничего не меняют.</b> Они действуют на подключения Xray (VLESS, Trojan), а у вас таких нет.', 'warn'))
      + pres().map(p => { const t = PRE[p.id] || [esc(p.title), esc(p.description)]; return `<div class="rw"><span class="nm">${t[0]}${t[1] ? `<small>${t[1]}</small>` : ''}</span>${ui.tgl('pre:' + p.id, p.enabled, t[0])}</div>`; }).join('')
      + ui.nt('Действует на подключения Xray. На NaiveProxy и SSH эти правила не распространяются.');
  }

  // ── Свои ──────────────────────────────────────────────────────
  const name = r => String(r.name || '').startsWith(SEC) ? (PRE[r.name.slice(SEC.length)] || [r.name])[0] : r.name;
  const cond = r => [...(r.match_domains || []), ...(r.match_ips || []), ...(r.match_protocols || []), r.match_ports ? 'порты ' + r.match_ports : '', r.match_network ? 'только ' + r.match_network.toUpperCase() : ''].filter(Boolean);
  const target = r => r.action === 'inbound' ? P.conName(r.dst_inbound_id) : r.action === 'outbound' ? outName(r.dst_outbound_tag) : '';
  const outs = () => D.ext ? D.ext.exits : [];
  const outName = tag => { const e = outs().find(x => x.tag === tag); return e && e.name || tag || ''; };
  const broken = r => (r.validation_warnings || []).length;

  function own(st) {
    if (!rules().length) return ui.nt('Своих правил нет: весь трафик идёт обычным путём. Правило нужно, чтобы пустить часть сайтов мимо VPN или запретить их.');
    return rules().map(r => {
      const c = cond(r);
      return `<div class="rw${sel(st, r)}${r.enabled ? '' : ' off'}"><em class="x" title="Порядок">${r.priority}</em><button type="button" class="nm" data-a="sel:${r.id}">${esc(name(r))}<small>${esc(c.slice(0, 2).join(', ') || 'всё подряд')}${c.length > 2 ? ` и ещё ${c.length - 2}` : ''}<span class="p">, ${DO[r.action] || ''}</span></small>${broken(r) ? '<small class="r">Не действует: незнакомый код внутри</small>' : ''}</button><em class="w3 x">${DO[r.action] || esc(r.action)}</em>${ui.tgl('rt:' + r.id, r.enabled, name(r))}</div>`;
    }).join('') + ui.nt('Проверяются по порядку: меньше число — раньше. Срабатывает первое подходящее.');
  }
  function ownSide(r) {
    return `<h3>${esc(name(r))}</h3>` + (broken(r) ? ui.nt(`<b>Правило не действует.</b> На сервере нет таких списков: ${esc(r.validation_warnings.join(', '))}. Нажмите «Изменить» и уберите их.`, 'err') : '')
      + ui.ft('Что делать', (DO[r.action] || esc(r.action)) + (target(r) ? ': ' + esc(target(r)) : '')) + ui.ft('Чей трафик', r.src_inbound_id ? esc(P.conName(r.src_inbound_id)) : 'всех подключений')
      + (r.match_domains || []).map((d, i) => ui.ft(i ? '' : 'Сайты', esc(d))).join('') + (r.match_ips || []).map((d, i) => ui.ft(i ? '' : 'Адреса', esc(d))).join('')
      + ((r.match_protocols || []).length ? ui.ft('Протоколы', esc(r.match_protocols.join(', '))) : '') + (r.match_ports ? ui.ft('Порты', esc(r.match_ports)) : '') + (r.match_network ? ui.ft('Только', esc(r.match_network.toUpperCase())) : '')
      + ui.ft('Порядок', r.priority) + `<div class="bt">${ui.alt('Изменить', 'edit:' + r.id)}${ui.bad('Удалить', 'rd:' + r.id, 'Точно удалить?', 'Удаляю|')}</div>`;
  }
  const HINT = [['dom', 'geosite:category-ru', 'Российские сайты'], ['ips', 'geoip:ru', 'Российские адреса'], ['dom', 'geosite:category-ads-all', 'Реклама'], ['ips', 'geoip:private', 'Локальная сеть']];
  function ownForm(r) {
    const act = P.val('do', r ? r.action : 'direct'), pr = csv(P.val('prot', r ? (r.match_protocols || []).join(', ') : ''));
    const via = (D.inb || []).filter(i => ['socks', 'http'].includes(i.protocol));   // сервер принимает только такие
    let h = `<h3>${r ? 'Изменить правило' : 'Новое правило'}</h3>` + ui.inp('rn', 'Название', { v: r ? r.name : '', placeholder: 'Например: Российские сайты напрямую', maxlength: 128 })
      + ui.lab('Что делать') + ui.chips('do', [['direct', 'Мимо VPN'], ['block', 'Запретить'], ...(outs().length || act === 'outbound' ? [['outbound', 'Через другой сервер']] : []), ...(via.length || act === 'inbound' ? [['inbound', 'Через подключение']] : [])], act);
    if (act === 'outbound') h += ui.slc('dout', 'Через какой сервер', outs().map(e => [e.tag, e.name || e.tag]), { v: r && r.dst_outbound_tag || (outs()[0] || {}).tag });
    if (act === 'inbound') h += ui.slc('dinb', 'Через какое подключение', via.map(i => [i.id, P.conName(i)]), { v: r && r.dst_inbound_id || (via[0] || {}).id });
    h += ui.lab('Добавить готовое') + `<div class="ch">${HINT.map(([k, v, t]) => `<button type="button" data-a="hint:${k}:${v}">${t}</button>`).join('')}</div>`
      + ui.area('dom', 'Сайты', { v: r ? (r.match_domains || []).join('\n') : '', placeholder: 'domain:vk.com', class: 'mono', help: 'По одному на строку или через запятую.' })
      + ui.area('ips', 'Адреса', { v: r ? (r.match_ips || []).join('\n') : '', placeholder: '10.0.0.0/8', class: 'mono' })
      + ui.fold('more', 'Ещё условия', () => ui.lab('Протоколы') + `<div class="ch">${['http', 'tls', 'bittorrent', 'quic'].map(p => `<button type="button" data-a="prot:${p}" aria-pressed="${pr.includes(p)}">${p}</button>`).join('')}</div>`
        + ui.inp('ports', 'Порты', { v: r ? r.match_ports : '', placeholder: '80,443,8000-9000', class: 'mono' })
        + ui.lab('Вид соединения') + ui.chips('nw', [['', 'Любой'], ['tcp', 'Только TCP'], ['udp', 'Только UDP']], r ? r.match_network || '' : '')
        + ui.slc('src', 'Чей трафик', [['', 'Всех подключений'], ...(D.inb || []).map(i => [i.id, P.conName(i)])], { v: r ? r.src_inbound_id || '' : '' })
        + ui.inp('prio', 'Порядок: меньше — раньше', { v: r ? r.priority : 100, type: 'number', inputmode: 'numeric' }));
    return h + ui.big('Сохранить', r ? 'rs:' + r.id : 'rs', 'Сохраняю|Сохранено') + `<div class="bt">${ui.alt('Отмена', 'cancel')}</div>`;
  }

  // ── Списки ────────────────────────────────────────────────────
  // Коды взяты из установленной базы: «geosite:ru» в ней нет, правильно
  // «category-ru».
  const GOOD = [
    ['Российские сайты', { name: 'Российские сайты', list_type: 'domain', action: 'direct', content: 'geosite:category-ru\ngeosite:yandex' }],
    ['Российские адреса', { name: 'Российские адреса', list_type: 'ip', action: 'direct', content: 'geoip:ru' }],
    ['Локальная сеть', { name: 'Локальная сеть', list_type: 'ip', action: 'direct', content: 'geoip:private\n10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\n127.0.0.0/8' }],
    ['Реклама', { name: 'Реклама', list_type: 'domain', action: 'block', content: 'geosite:category-ads-all' }],
  ];
  function many(st) {
    return lists().map(l => `<div class="rw${sel(st, l)}${l.enabled ? '' : ' off'}"><button type="button" class="nm" data-a="sel:${l.id}">${esc(l.name)}<small>${plu(l.entry_count, 'запись', 'записи', 'записей')}${l.source_url ? ', ' + (l.last_updated ? 'обновлён ' + P.when(l.last_updated) : 'ещё не загружен') : ''}<span class="p">, ${DO[l.action]}</span></small></button><em class="w2 x">${DO[l.action] || esc(l.action)}</em>${ui.tgl('lt:' + l.id, l.enabled, l.name)}</div>`).join('')
      + (lists().length ? '' : ui.nt('Список — это сразу много сайтов или адресов с одним действием. Его можно вписать руками или брать по ссылке: тогда он сам обновляется каждые 6 часов.'))
      + '<h3>Добавить готовый</h3><div class="bt">' + GOOD.map((g, i) => ui.alt(g[0], 'good:' + i, 'Добавляю|Добавлен')).join('') + '</div>';
  }
  const listSide = l => `<h3>${esc(l.name)}</h3>` + ui.ft('Что делать', DO[l.action] || esc(l.action)) + ui.ft('Внутри', l.list_type === 'ip' ? 'адреса' : 'сайты') + ui.ft('Записей', l.entry_count)
    + (l.source_url ? ui.ft('Обновлён', l.last_updated ? P.when(l.last_updated) : 'ещё нет') + ui.ft('Ссылка', esc(l.source_url)) + ui.big('Обновить сейчас', 'lr:' + l.id, 'Загружаю|Обновлён') : '')
    + `<div class="bt">${ui.alt('Изменить', 'edit:' + l.id)}${ui.bad('Удалить', 'ld:' + l.id, 'Точно удалить?', 'Удаляю|')}</div>`;
  const listForm = l => `<h3>${l ? 'Изменить список' : 'Новый список'}</h3>` + ui.inp('ln', 'Название', { v: l ? l.name : '', placeholder: 'Например: Банки', maxlength: 128 })
    + ui.lab('Что делать') + ui.chips('la', [['direct', 'Мимо VPN'], ['block', 'Запретить'], ['proxy', 'Через VPN']], l ? l.action : 'direct')
    + ui.lab('Что внутри') + ui.chips('lk', [['domain', 'Сайты'], ['ip', 'Адреса']], l ? l.list_type : 'domain')
    + ui.inp('lu', 'Ссылка на список', { v: l ? l.source_url : '', placeholder: 'https://…/list.txt', inputmode: 'url', help: 'Пусто — список вписываете ниже. По ссылке он обновляется сам каждые 6 часов.' })
    + ui.area('lc', 'Список, по одному на строку', { v: l ? l.content || '' : '', rows: 8, class: 'mono', placeholder: 'domain:example.com\n1.2.3.0/24' })
    + ui.big('Сохранить', l ? 'ls:' + l.id : 'ls', 'Сохраняю|Сохранено') + `<div class="bt">${ui.alt('Отмена', 'cancel')}</div>`;

  // ── Сохранение ────────────────────────────────────────────────
  const KEYS = ['rules', 'pre', 'split'];
  async function done(r, f) {
    P.applied(r.apply_id);
    await P.load(...KEYS);
    P.home();
    if (P.st.f !== f) return;
    if (P.st.add) P.go({ add: false, sel: r.id ? String(r.id) : null }, false);
    else if (P.phone) P.ON.back(); else P.go({});
  }
  async function drop(url) {
    const r = await api('DELETE', url);
    P.applied(r.apply_id);
    await P.load(...KEYS);
    P.home();
    if (P.phone && P.st.sel != null) P.ON.back(); else P.go({ sel: null }, false);
  }
  async function flip(url, el) { const r = await api('PUT', url, { enabled: P.flip(el) }); P.applied(r.apply_id); await P.fresh(...KEYS); }

  P.sec('rul', {
    title: 'Правила',
    tabs: [['rdy', 'Готовые'], ['own', 'Свои'], ['lst', 'Списки']],
    act: st => st.tab === 'own' ? 'Новое правило' : st.tab === 'lst' ? 'Новый список' : '',
    need: st => st.tab === 'rdy' ? ['pre'] : st.tab === 'own' ? ['rules', 'inb', 'ext'] : ['split'],
    list: st => st.tab === 'own' ? own(st) : st.tab === 'lst' ? many(st) : ready(),
    side(st) {
      const c = cur(st), o = st.tab === 'own';
      if (st.add) return o ? ownForm() : listForm();
      return !c ? '' : st.f._edit ? (o ? ownForm(c) : listForm(Object.assign({ content: st.f._body }, c))) : o ? ownSide(c) : listSide(c);
    },
    val: () => {
      if (!D.pre || !D.rules || !D.split) return '';
      const n = pres().filter(p => p.enabled).length + rules().filter(r => r.enabled && !String(r.name).startsWith(SEC)).length + lists().filter(l => l.enabled).length;
      return rules().some(r => r.enabled && broken(r)) ? 'одно не работает' : n ? plu(n, 'включено', 'включены', 'включены') : 'выключены';
    },
    on: {
      async pre([id], el) {
        const on = P.flip(el), r = await api('POST', `/api/security/presets/${encodeURIComponent(id)}/${on ? 'enable' : 'disable'}`);
        P.applied(r.apply_id);
        await P.fresh('pre', 'rules');
      },
      async edit([id]) {
        const f = { _edit: true };
        // Содержимое списка в общий ответ не входит, а без него сохранение
        // стёрло бы список: сначала берём его, потом открываем форму.
        if (P.st.tab === 'lst') f._body = (await api('GET', '/api/split-tunnel/' + id)).content || '';
        P.go({ sel: id, f });
        P.sideIn();
      },
      hint([k, ...v]) {
        const val = v.join(':'), st = P.st, r = st.add ? null : cur(st);
        const now = csv(P.val(k, r ? ((k === 'dom' ? r.match_domains : r.match_ips) || []).join('\n') : ''));
        if (!now.includes(val)) now.push(val);
        st.f[k] = now.join('\n');
        P.render();
      },
      prot([p]) {
        const st = P.st, r = st.add ? null : cur(st), now = csv(P.val('prot', r ? (r.match_protocols || []).join(', ') : '')), i = now.indexOf(p);
        if (i >= 0) now.splice(i, 1); else now.push(p);
        st.f.prot = now.join(', ');
        P.render();
      },
      async rs([id]) {
        const f = P.st.f, r = id ? rules().find(x => String(x.id) === id) : null, V = (k, d) => P.val(k, d == null ? '' : d);
        const act = V('do', r ? r.action : 'direct'), via = (D.inb || []).filter(i => ['socks', 'http'].includes(i.protocol));
        const b = {
          name: String(V('rn', r && r.name)).trim(), priority: parseInt(V('prio', r ? r.priority : 100), 10) || 100, src_inbound_id: parseInt(V('src', r && r.src_inbound_id), 10) || null,
          match_domains: csv(V('dom', r && (r.match_domains || []).join('\n'))), match_ips: csv(V('ips', r && (r.match_ips || []).join('\n'))),
          match_protocols: csv(V('prot', r && (r.match_protocols || []).join(', '))), match_ports: String(V('ports', r && r.match_ports)).trim() || null, match_network: V('nw', r && r.match_network),
          action: act, dst_inbound_id: act === 'inbound' ? parseInt(V('dinb', r && r.dst_inbound_id || (via[0] || {}).id), 10) || null : null,
          dst_outbound_tag: act === 'outbound' ? V('dout', r && r.dst_outbound_tag || (outs()[0] || {}).tag) || null : null,
        };
        if (!b.name) throw new Error('Впишите название');
        if (!b.match_domains.length && !b.match_ips.length && !b.match_protocols.length && !b.match_ports && !b.match_network) {
          throw new Error('Впишите хотя бы одно условие, иначе правило подействует на весь трафик');
        }
        await done(r ? await api('PUT', '/api/routing/' + id, b) : await api('POST', '/api/routing/', b), f);
      },
      rt: ([id], el) => flip('/api/routing/' + id, el),
      rd: ([id]) => drop('/api/routing/' + id),
      async ls([id]) {
        const f = P.st.f, l = id ? lists().find(x => String(x.id) === id) : null, V = (k, d) => P.val(k, d == null ? '' : d);
        const b = { name: String(V('ln', l && l.name)).trim(), list_type: V('lk', l ? l.list_type : 'domain'), action: V('la', l ? l.action : 'direct'), source_url: String(V('lu', l && l.source_url)).trim() || null, content: V('lc', l && f._body) };
        if (!b.name) throw new Error('Впишите название');
        if (!b.source_url && !b.content.trim()) throw new Error('Впишите список или ссылку на него');
        const r = l ? await api('PUT', '/api/split-tunnel/' + id, b) : await api('POST', '/api/split-tunnel/', b);
        // Новая ссылка: загружаем сразу, а не через 6 часов.
        if (b.source_url && (!l || l.source_url !== b.source_url)) {
          try { await api('POST', `/api/split-tunnel/${r.id}/refresh`); } catch (e) { P.say('Список сохранён, но по ссылке не загрузился: ' + e.message, 'warn'); }
        }
        await done(r, f);
      },
      async good([i]) { const r = await api('POST', '/api/split-tunnel/', GOOD[i][1]); P.applied(r.apply_id); await P.fresh(...KEYS); },
      async lr([id]) { const r = await api('POST', `/api/split-tunnel/${id}/refresh`); P.applied(r.apply_id); await P.fresh(...KEYS); },
      lt: ([id], el) => flip('/api/split-tunnel/' + id, el),
      ld: ([id]) => drop('/api/split-tunnel/' + id),
    },
  });
})();
