// Раздел «Промежуточные»: серверы между человеком и этим сервером. Одни
// передают VPN, другой только раздаёт подписку. Ставятся одной командой,
// дальше сами сообщают панели адрес, связь, качество канала и трафик.
'use strict';
(() => {
  const { D, ui, esc, api } = P;
  const R = () => D.rel || { relays: [], ports: [] };
  const role = st => st.tab === 'sub' ? 'sub' : 'vpn';
  const listOf = st => R().relays.filter(r => (r.role === 'sub') === (role(st) === 'sub'));
  const find = id => R().relays.find(r => String(r.id) === String(id));
  const cur = st => st.add || st.tab === 'ios' ? null : st.sel != null ? find(st.sel) : P.phone ? null : listOf(st)[0];

  // ── Состояние словами ─────────────────────────────────────────
  const age = r => P.mins(r.last_seen);
  const alive = r => r.last_seen && age(r) <= 10;
  function link(r) {
    if (!r.last_seen) return 'ждёт установки';
    return alive(r) ? 'связь есть' : 'молчит ' + P.span(age(r));
  }
  const old = r => r.agent_version && Number(r.agent_version) < Number(R().agent_version);
  function mark(r) { return !r.enabled || !r.last_seen ? '' : !alive(r) ? 'r' : r.quality === 'bad' ? 'r' : r.quality === 'warn' ? 'o' : 'y'; }
  const total = r => (r.traffic_up || 0) + (r.traffic_down || 0);

  // ── Списки ────────────────────────────────────────────────────
  function rows(st) {
    const now = cur(st);
    return listOf(st).map(r => {
      const s = alive(r) && r.quality_rtt != null ? r.quality_rtt + ' мс' : link(r), bad = r.enabled && r.last_seen && !alive(r);
      return `<div class="rw${now && now.id === r.id ? ' sel' : ''}${r.enabled ? '' : ' off'}"><i class="mk ${mark(r)}"></i><button type="button" class="nm" data-a="sel:${r.id}">${esc(r.name)}<small>${esc(r.public_host || 'адрес появится после установки')}<span class="p">, ${s}</span></small>${bad ? `<small class="r p">Нет связи ${P.span(age(r))}</small>` : alive(r) && r.quality === 'bad' ? '<small class="r">Данные доходят плохо</small>' : ''}</button>`
        + `<em class="w2 x${bad ? ' r' : ''}">${s}</em><em class="w1 x rt">${r.traffic_since ? P.bytes(total(r)) : '—'}</em>${ui.tgl('tg:' + r.id, r.enabled, r.name)}</div>`;
    }).join('');
  }
  const noWay = () => !R().panel_https ? ui.nt('<b>Сначала подключите к панели домен:</b> Сервер → Настройки. Без него команда установки работать не будет.', 'err')
    : !R().target ? ui.nt('<b>Не удалось узнать адрес этого сервера,</b> пересылать некуда. Впишите его: Сервер → Настройки.', 'err') : '';

  function vpn(st) {
    return noWay() + (rows(st) || ui.nt('Пока ни одного. Промежуточный сервер помогает, когда сеть режет соединения с этим сервером: телефон подключается к промежуточному, а тот передаёт всё сюда. Он ничего не расшифровывает.'))
      + (listOf(st).length ? ui.nt('Приложение ходит через них само; если не работает ни один, подключается напрямую.' + (R().ports.length ? ` Передаются порты: ${R().ports.map(esc).join(', ')}.` : '')) : '');
  }
  function sub(st) {
    const d = R().sub_domain, now = P.val('dom', d || '');
    return noWay() + (rows(st) || ui.nt('Сервера подписки пока нет, подписку раздаёт сама панель.'))
      + ui.inp('dom', 'Имя для подписки: отдельный домен, не домен панели', { v: d || '', placeholder: 'sub.example.net', inputmode: 'url', 'data-live': true })
      + (!d ? ui.nt('Имя не задано: ссылки выдаются с доменом панели.')
        : !R().sub_checked ? ui.nt('<b>Имя не проверено.</b> Новые ссылки пока выдаются с доменом панели.', 'warn') : ui.nt('Имя проверено, новые ссылки выдаются с ним.', 'ok'))
      + `<div class="tools" style="margin-top:12px">${now.trim() !== (d || '') ? ui.big('Сохранить имя', 'dom', 'Сохраняю|Сохранено') : d ? ui.big('Проверить имя', 'check', 'Проверяю|Открывается') : ''}</div>`
      + (R().sub_checked ? ui.fold('mv', 'Перевести на это имя тех, у кого приложение уже стоит', () => ui.nt('Запустите на GitHub действие «Domain moves» с такой строкой:') + '<div>' + ui.code(`${R().panel_domain} ${d}`) + ui.alt('Скопировать', 'copyval:mv', 'Копирую|Скопировано', { style: 'margin-top:8px' }) + '</div>' + ui.nt('Если домен уже меняли раньше, добавьте старые в ту же строку через «;», каждый сразу на новое имя.')) : '');
  }
  const ios = () => `<div class="rw"><span class="nm">Добавлять серверы «через РФ» в подписку<small>Для айфонов и чужих приложений</small></span>${ui.tgl('ios', R().variants, 'Добавлять серверы через РФ в подписку')}</div>`
    + ui.nt('Codex of Connect выбирает промежуточный сам. Другие приложения (Streisand, V2Box, Shadowrocket) так не умеют: в них человек сам берёт сервер с пометкой «через РФ», когда сеть режет связь.')
    + ui.nt('Работает для VLESS. Для NaiveProxy и SSH на порту 22 таких копий нет.');

  // ── Правая часть ──────────────────────────────────────────────
  const cmd = r => r.install_command ? `<div>${ui.code(r.install_command)}${ui.big('Скопировать команду', 'cmd:' + r.id, 'Копирую|Скопировано')}</div>` : noWay();
  function card(r) {
    const isSub = r.role === 'sub';
    let h = `<h3>${esc(r.name)}</h3>`;
    if (!r.last_seen) {
      return h + ui.nt('<b>Осталось установить.</b> Выполните эту команду на промежуточном сервере от имени root (Ubuntu или Debian). Адрес он сообщит сам, через минуту здесь появится связь.') + cmd(r) + tail(r);
    }
    if (r.enabled && !alive(r)) h += ui.nt(`<b>Не выходит на связь ${P.span(age(r))}.</b> Проверьте у хостера, включён ли сервер. Если включён, выполните на нём команду установки ещё раз.`, 'err');
    else if (r.quality === 'bad') h += ui.nt(`<b>Данные доходят плохо.</b> ${esc(P.qualityText(r))} Приложение берёт его последним.`, 'err');
    if (old(r)) h += ui.nt('На сервере старая версия программы: часть проверок не работает. Выполните команду установки ещё раз.', 'warn');
    if (isSub) h += ui.nt('Только раздаёт ссылки, VPN через него не идёт. Если его адрес заблокируют, поставьте другой и поменяйте запись имени: ссылки у людей останутся прежними.');
    h += ui.ft('Связь', alive(r) ? 'есть' : 'нет, была ' + P.when(r.last_seen)) + ui.ft('Адрес', esc(r.public_host || '—') + (r.host ? '' : ', определён сам'));
    if (r.quality_rtt != null) h += ui.ft('Задержка до основного', r.quality_rtt + ' мс');
    if (r.quality_loss != null) h += ui.ft('Потери', r.quality_loss + '%');
    if (r.quality_bytes != null && R().probe_size) h += ui.ft('Пробные данные', r.quality_bytes >= R().probe_size ? 'проходят' : `дошло ${P.bytes(r.quality_bytes)} из ${P.bytes(R().probe_size)}`);
    if (r.traffic_since) h += ui.ft('От людей', P.bytes(r.traffic_up)) + ui.ft('К людям', P.bytes(r.traffic_down)) + ui.ft('Считается', 'с ' + P.day(r.traffic_since)) + '<span class="hlp">У хостера цифра примерно вдвое больше: он считает и вход, и выход.</span>';
    return h + ui.fold('cmd', 'Команда установки', () => ui.nt('Выполнять на промежуточном сервере от имени root.') + cmd(r)) + tail(r);
  }
  const tail = r => `<div class="bt">${ui.alt('Изменить', 'edit:' + r.id)}${r.traffic_since ? ui.alt('Обнулить трафик', 'zero:' + r.id, 'Обнуляю|Обнулено', { 'data-sure': 'Точно обнулить?' }) : ''}${ui.bad('Удалить', 'del:' + r.id, 'Точно удалить?', 'Удаляю|')}</div>`;
  const form = (r, isSub) => `<h3>${r ? 'Изменить: ' + esc(r.name) : isSub ? 'Сервер подписки' : 'Новый сервер'}</h3>` + (r ? '' : noWay())
    + ui.inp('rn', 'Название', { v: r ? r.name : '', placeholder: isSub ? 'Например: Подписка' : 'Например: Первый', maxlength: 128 })
    + ui.inp('rh', 'Адрес', { v: r ? r.host : '', placeholder: 'Определится сам', inputmode: 'decimal', help: 'Обычно вписывать не нужно: сервер сообщит адрес после установки.' })
    + ui.big(r ? 'Сохранить' : 'Получить команду', r ? 'save:' + r.id : 'save', 'Сохраняю|Готово') + `<div class="bt">${ui.alt('Отмена', 'cancel')}</div>`;

  async function put(id, body) { await api('PUT', '/api/relays/' + id, body); await P.fresh('rel'); }
  P.sec('rel', {
    title: 'Промежуточные',
    tabs: [['vpn', 'Для VPN'], ['sub', 'Для подписки'], ['ios', 'Другие приложения']],
    act: st => st.tab === 'ios' || st.tab === 'sub' && listOf(st).length ? '' : 'Добавить сервер',
    need: ['rel'],
    poll: ['rel'],
    list: st => st.tab === 'ios' ? ios() : st.tab === 'sub' ? sub(st) : vpn(st),
    side(st) {
      if (st.add) return form(null, role(st) === 'sub');
      const r = cur(st);
      return !r ? '' : st.f._edit ? form(r, r.role === 'sub') : card(r);
    },
    val: () => {
      if (!D.rel) return '';
      const a = R().relays.filter(r => r.role !== 'sub' && r.enabled), n = a.filter(alive).length;
      return !a.length ? 'нет ни одного' : n === a.length ? (n === 1 ? 'на связи' : `на связи все ${n}`) : `на связи ${n} из ${a.length}`;
    },
    on: {
      edit([id]) { P.go({ sel: id, f: { _edit: true } }); P.sideIn(); },
      cmd: ([id]) => P.copy(find(id).install_command),
      async save([id]) {
        const st = P.st, f = st.f, r = id ? find(id) : null;
        const b = { name: String(P.val('rn', r ? r.name : '') || '').trim(), host: String(P.val('rh', r ? r.host : '') || '').trim() };
        const x = r ? await api('PUT', '/api/relays/' + id, b) : await api('POST', '/api/relays/', Object.assign({ role: role(st) }, b));
        await P.load('rel');
        P.home();
        if (P.st.f !== f) return;
        if (r) { P.phone ? P.ON.back() : P.go({}); } else P.go({ add: false, sel: String(x.id) }, false);
      },
      async dom() {
        const r = await api('PUT', '/api/relays/sub-domain', { domain: String(P.val('dom', '') || '').trim() });
        P.st.f.dom = r.sub_domain;
        await P.fresh('rel');
        P.say(r.sub_domain ? 'Имя сохранено. Теперь нажмите «Проверить имя».' : 'Имя убрано: ссылки снова выдаются с доменом панели.');
      },
      async check() {
        const r = await api('POST', '/api/relays/sub-check');
        await P.load('rel');
        P.say(r.message, r.ok ? '' : 'bad');
        P.redraw();
        return r.ok;
      },
      tg: ([id], el) => put(id, { enabled: P.flip(el) }),
      async ios(_, el) { await api('PUT', '/api/relays/settings', { variants: P.flip(el) }); await P.fresh('rel'); },
      async zero([id]) { await api('POST', `/api/relays/${id}/reset-traffic`); await P.fresh('rel'); },
      async del([id]) {
        await api('DELETE', '/api/relays/' + id);
        await P.load('rel');
        P.home();
        P.say('Удалено. Пересылка на том сервере снимется сама за пару минут.');
        if (P.phone && P.st.sel != null) P.ON.back(); else P.go({ sel: null }, false);
      },
    },
  });
})();
