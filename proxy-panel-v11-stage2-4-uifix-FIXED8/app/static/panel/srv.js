// Раздел «Сервер»: работает ли всё, домен и почта, тонкости Xray, пароль и
// вход по коду, журналы, кто что делал в панели.
'use strict';
(() => {
  const { D, ui, esc, api, bytes } = P;
  Object.assign(P.SRC, { tf: '/api/system/2fa/status', dev: '/api/devices/' });
  const here = tab => P.st.sec === 'srv' && P.st.tab === tab;
  const box = h => `<div class="tools" style="margin-top:14px">${h}</div>`;
  const row = (l, sub, end, cls) => `<div class="rw"><span class="nm">${l}${sub ? `<small${cls ? ` class="${cls}"` : ''}>${sub}</small>` : ''}</span>${end || ''}</div>`;

  /** Отдать текст файлом. */
  function file(name, text, type) {
    const u = URL.createObjectURL(new Blob([text], { type: type + ';charset=utf-8' })), a = document.createElement('a');
    a.href = u;
    a.download = name;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(u), 10000);
  }
  const stamp = () => { const d = new Date(), z = n => String(n).padStart(2, '0'); return `${d.getFullYear()}-${z(d.getMonth() + 1)}-${z(d.getDate())}-${z(d.getHours())}${z(d.getMinutes())}`; };

  // ── Состояние ─────────────────────────────────────────────────
  let ver = null;                         // ответ проверки обновления Xray
  const disk = () => { const s = D.status && D.status.system; return s && s.disk_total ? s.disk_used / s.disk_total * 100 : 0; };

  function stateView() {
    const s = D.status, ip = P.serverIp(), I = D.ip || {}, other = I.configured && I.detected && I.configured !== I.detected;
    const svc = (id, ok, half, name, tech) => ui.ev(!ok ? 'r' : half ? 'o' : 'y', name, tech,
      ui.alt(ok ? 'Перезапустить' : 'Запустить', 're:' + id, (ok ? 'Перезапускаю' : 'Запускаю') + '|Работает'));
    const p = disk(), la = s.system.load_avg || [];
    return row('Адрес сервера', other ? `Вписан в настройках. Сам сервер видит у себя ${esc(I.detected)}` : 'На нём стоит эта панель', ip ? `<em class="mono">${esc(ip)}</em>${ui.alt('Скопировать', 'copyip')}` : '<em>не определился</em>', other ? 'y' : '')
      + svc('xray', s.xray.active, false, 'VPN', `Xray ${s.xray.version ? esc(s.xray.version) + ', ' : ''}${s.xray.active ? 'работает' : 'остановлен'}`)
      + svc('caddy', s.caddy.active, !s.caddy.api_reachable, 'Домен и подписки', `Caddy, ${!s.caddy.active ? 'остановлен' : s.caddy.api_reachable ? 'работает' : 'работает, но не принимает новые настройки'}`)
      + (s.system.disk_total ? row('Место на диске', `Занято ${bytes(s.system.disk_used)} из ${bytes(s.system.disk_total)}`, `<em class="w2">${ui.bar(p, p >= 90 ? 'r' : p >= 80 ? 'o' : '')}</em>`) : '')
      + (la.length ? row('Нагрузка', 'Средняя за 1, 5 и 15 минут', `<em>${la.map(x => P.num(x)).join(' / ')}</em>`) : '')
      + (ver && ver.update_available
        ? row('Вышел новый Xray', `Стоит ${esc(ver.current)}, есть ${esc(ver.latest)}`, ui.alt('Обновить', 'upd', 'Обновляю, до 2 минут|Обновлено', { 'data-sure': 'VPN прервётся на минуту. Обновить?' }), 'y')
        : row('Обновление Xray', !ver ? 'Проверяется по кнопке' : ver.latest ? 'Стоит последняя версия' : 'Не удалось узнать: GitHub не отвечает', ui.alt('Проверить', 'ver', 'Проверяю|Проверено')))
      + (s.panel && s.panel.version ? row('Версия панели', '', `<em>${esc(s.panel.version)}</em>`) : '');
  }

  // ── Настройки ─────────────────────────────────────────────────
  const DEF = {
    server_title: '', panel_domain: '', acme_email: '', server_ip: '', server_region: 'intl',
    xray_log_level: 'warning', xray_domain_strategy: 'IPIfNonMatch', xray_api_port: '10085',
    xray_dns: '', xray_dns_query_strategy: 'UseIP', xray_access_log: '0',
  };
  const was = k => String((D.set || {})[k] || DEF[k]);
  const now = k => String(P.val(k, was(k)) == null ? '' : P.val(k, was(k))).trim();
  const diff = keys => { const b = {}; keys.forEach(k => { if (now(k) !== was(k)) b[k] = now(k); }); return b; };

  function setView(st) {
    const dom = was('panel_domain'), nd = now('panel_domain'), I = D.ip || {};
    let h = ui.inp('server_title', 'Название сервера', { v: was('server_title'), maxlength: 40, 'data-live': true, placeholder: 'Например: Германия', help: 'Под этим именем сервер видят люди в приложении. Без него там стоит имя человека, и серверы не различить.' })
      + (now('server_title') !== was('server_title') ? ui.nt('У людей поменяется само в течение дня. Сразу — если в приложении нажать «Обновить список».') : '')
      + '<div class="two"><div>' + (dom
      ? ui.inp('panel_domain', 'Домен панели', { v: dom, inputmode: 'url', 'data-live': true })
      : ui.lab('Домен панели') + ui.nt('Не подключён. С доменом панель откроется по защищённому адресу, а у людей заработает подписка.') + '<div class="bt"><a class="alt" href="/setup">Подключить домен</a></div>')
      + '</div><div>' + ui.inp('acme_email', 'Почта для сертификата', { v: was('acme_email'), type: 'email', placeholder: 'admin@example.com', help: 'На неё пишут, если сертификат не продлился.' }) + '</div></div>';
    if (dom && nd !== dom) {
      h += nd ? ui.nt(`<b>Панель переедет на https://${esc(nd)}.</b> Сначала направьте этот домен на ${esc(P.serverIp() || 'адрес сервера')} (запись типа A). Старый адрес перестанет открываться.`, 'warn')
        : ui.nt('<b>Без домена панель не откроется через интернет,</b> только через SSH-туннель. Подписки у людей перестанут обновляться.', 'err');
    }
    h += ui.inp('server_ip', 'Адрес сервера', { v: was('server_ip'), placeholder: I.detected ? I.detected + ' (определён сам)' : '', inputmode: 'decimal', help: 'Подставляется в ссылки, если нет домена, и нужен промежуточным серверам. Обычно вписывать не нужно.' });
    h += ui.lab('Где стоит сервер')
      + ui.opt('fs:server_region:intl', now('server_region') === 'intl', 'Не в России', 'Российские сайты и приложения идут напрямую, остальное через сервер')
      + ui.opt('fs:server_region:ru', now('server_region') === 'ru', 'В России', 'Для людей за границей: российские сайты, банки и Госуслуги идут через сервер, остальное напрямую')
      + (now('server_region') !== was('server_region') ? ui.nt('После смены людям нужно обновить подписку в приложении.') : '')
      + '<span class="hlp">Если у подключения выбран другой выход, расположение берётся у него.</span>'
      + box(ui.big('Применить', 'save', 'Применяю|Применено'));

    h += '<h3>Копия</h3>' + ui.nt('Файл со всеми подключениями, людьми, выходами и правилами. Пригодится, если сервер придётся ставить заново. Внутри ключи доступа: никому его не отправляйте.')
      + '<div class="bt"><a class="alt" href="/api/backup/export">Сохранить в файл</a>' + ui.alt('Загрузить из файла', 'pick') + '</div>'
      + '<input type="file" id="bk-file" data-i="bk" accept=".json,application/json" hidden>';
    if (st.f.bk) {
      h += `<div class="box">${ui.nt(`Файл <b>${esc(st.f.bk.name)}</b>. Если такое подключение уже есть:`)}`
        + ui.opt('fs:bkm:skip', P.val('bkm', 'skip') === 'skip', 'Оставить как есть', 'Добавится только то, чего не хватает')
        + ui.opt('fs:bkm:replace', P.val('bkm') === 'replace', 'Заменить на то, что в файле', 'Подключения с тем же названием и их люди станут такими, как в файле')
        + box(P.val('bkm') === 'replace' ? ui.big('Загрузить', 'load', 'Загружаю|Загружено', { 'data-sure': 'Точно заменить?' }) : ui.big('Загрузить', 'load', 'Загружаю|Загружено')) + '</div>';
    }
    return h + (st.f._res || '');
  }

  /** Сохранить только то, что изменили. */
  async function put(b) {
    if (!Object.keys(b).length) throw new Error('Вы ничего не поменяли');
    const f = P.st.f, r = await api('PUT', '/api/system/settings', b);
    if (r.warning) P.say(r.warning, 'warn');
    await P.load('set', 'ip', 'rel');
    P.home();
    if (P.st.f === f) P.go({}, false);
    return !r.warning;
  }

  // ── Xray ──────────────────────────────────────────────────────
  const DNS = [['', 'Как на сервере'], ['https://1.1.1.1/dns-query', 'Cloudflare'], ['https://8.8.8.8/dns-query', 'Google'], ['https://9.9.9.9/dns-query', 'Quad9'], ['https://94.140.14.14/dns-query', 'AdGuard, без рекламы']];
  const dnsPick = () => P.val('dnsp', DNS.some(x => x[0] === was('xray_dns')) ? was('xray_dns') : 'x');
  function xrView() {
    return ui.lab('Кого спрашивать об адресах сайтов (DNS)')
      + `<div class="ch">${[...DNS, ['x', 'Свой']].map(([v, t]) => `<button type="button" data-a="fs:dnsp:${esc(v)}" aria-pressed="${v === dnsPick()}">${t}</button>`).join('')}</div>`
      + (dnsPick() === 'x' ? ui.inp('xray_dns', 'Адрес DNS', { v: was('xray_dns'), placeholder: 'https://1.1.1.1/dns-query', inputmode: 'url' }) : '')
      + ui.lab('Насколько подробный журнал') + ui.chips('xray_log_level', [['none', 'Выключен'], ['error', 'Ошибки'], ['warning', 'Предупреждения'], ['info', 'Подробно'], ['debug', 'Всё подряд']], was('xray_log_level'))
      + '<div style="margin-top:12px">' + ui.chk('acc', 'Записывать, кто какие сайты открывает', was('xray_access_log') === '1', 'Включайте только на время поиска поломки') + '</div>'
      + ui.fold('fine', 'Тонкие настройки', () => ui.slc('xray_domain_strategy', 'Как правила сверяют адреса (domain strategy)', [['IPIfNonMatch', 'IPIfNonMatch, обычно лучше всего'], ['AsIs', 'AsIs, только по имени'], ['IPOnDemand', 'IPOnDemand, всегда узнавать IP']], { v: was('xray_domain_strategy') })
        + ui.slc('xray_dns_query_strategy', 'Какие адреса запрашивать (query strategy)', [['UseIP', 'IPv4 и IPv6'], ['UseIPv4', 'Только IPv4'], ['UseIPv6', 'Только IPv6']], { v: was('xray_dns_query_strategy'), help: '«Только IPv4» помогает, если на сервере не работает IPv6.' })
        + ui.inp('xray_api_port', 'Внутренний порт для подсчёта трафика', { v: was('xray_api_port'), inputmode: 'numeric', help: 'Меняйте, только если порт занят.' }))
      + ui.nt('Когда применяете, связь у людей прервётся на пару секунд.')
      + box(ui.big('Применить', 'xr', 'Применяю|Применено'));
  }

  // ── Вход ──────────────────────────────────────────────────────
  function secView(st) {
    const T = D.tf, w = st.f._tw, codes = st.f._codes;
    let h = '<h3>Сменить пароль</h3><div class="two"><div>' + ui.inp('p1', 'Пароль сейчас', { type: 'password' }) + '</div><div></div><div>'
      + ui.inp('p2', 'Новый, от 10 символов', { type: 'password' }) + '</div><div>' + ui.inp('p3', 'Новый ещё раз', { type: 'password' }) + '</div></div>'
      + box(ui.big('Сменить пароль', 'pw', 'Меняю|Пароль сменён')) + '<h3>Вход по коду из приложения</h3>';
    if (codes) {
      h += ui.nt('<b>Готово, теперь при входе нужен код.</b> Сохраните запасные коды: каждый сработает один раз, если телефона не будет под рукой. Больше они не покажутся.', 'warn')
        + '<div>' + ui.code(codes.join('\n')) + ui.alt('Скопировать', 'copyval:rc', 'Копирую|Скопировано', { style: 'margin-top:8px' }) + '</div>'
        + '<div class="bt">' + ui.alt('Сохранить файлом', 'codes') + ui.alt('Я сохранил коды', 'saved') + '</div>';
    } else if (T.enabled) {
      h += ui.ev('y', 'Включён', `Без кода не войти, даже зная пароль. Запасных кодов осталось: ${esc(T.recovery_left)}`)
        + ui.fold('off', 'Отключить', () => '<div class="two"><div>' + ui.inp('tp', 'Ваш пароль', { type: 'password' }) + '</div><div>' + ui.inp('tc', 'Код из приложения или запасной', { inputmode: 'text' }) + '</div></div><div class="bt">' + ui.bad('Отключить вход по коду', 'tfoff', 'Точно отключить?', 'Отключаю|') + '</div>');
    } else if (w) {
      const q = ui.qr(w.uri);
      h += ui.nt('1. Откройте на телефоне приложение для кодов (Google Authenticator, Aegis, 1Password) и наведите на этот рисунок.')
        + `<div class="qr">${q ? `<div>${q}</div>` : ''}<div><span class="hlp">Или впишите ключ руками:</span>${ui.code(w.secret)}${ui.alt('Скопировать', 'copyval:sk', 'Копирую|Скопировано', { style: 'margin-top:8px' })}</div></div>`
        + ui.inp('code', '2. Впишите код, который оно показывает', { inputmode: 'numeric', maxlength: 6, placeholder: '000000' })
        + box(ui.big('Включить', 'tfon', 'Проверяю|Включено') + ui.alt('Отмена', 'tfno'));
    } else {
      h += ui.ev('', 'Выключен', 'Включите, и чужой человек не войдёт, даже узнав пароль', ui.alt('Включить', 'tf', 'Готовлю|'));
    }
    return h + appView(st) + (P.inApp() ? '' : '<h3>Выход</h3><div class="bt">' + ui.alt('Выйти из панели', 'out') + '</div>');
  }

  // ── Приложения с доступом ─────────────────────────────────────
  function appView(st) {
    const V = D.dev, c = st.f._dc;
    let h = '<h3>Приложения с доступом</h3>' + (V.devices.map(d => ui.ev('', esc(d.name),
      `${d.kind === 'pc' ? 'Компьютер' : 'Телефон'}, подключено ${P.day(d.created_at)}, ${d.last_seen_at ? 'последний раз ' + P.when(d.last_seen_at) : 'ещё не заходило'}`,
      ui.bad('Отключить', 'doff:' + d.id, 'Точно отключить?', 'Отключаю|'))).join('')
      || ui.nt('Пока ни одного. Мастер-приложение управляет сервером с телефона или компьютера, пароль ему не нужен.'));
    if (V.devices.length) h += '<span class="hlp">Смена пароля их не отключает: у каждого устройства свой ключ.</span>';
    if (c) {
      const q = ui.qr(c.text);
      return h + `<div class="qr" style="margin-top:14px">${q ? `<div>${q}</div>` : ''}<div>${ui.nt('<b>На телефоне</b> откройте приложение и наведите камеру на этот рисунок.')}${ui.nt('<b>На компьютере</b> скопируйте код и вставьте в приложение.')}</div></div>`
        + '<div>' + ui.code(c.text) + ui.alt('Скопировать код', 'copyval:dc', 'Копирую|Скопировано', { style: 'margin-top:8px' }) + '</div>'
        + ui.nt('Код действует 2 минуты и подходит одному устройству. Никому его не отправляйте.')
        + '<div class="bt">' + ui.alt('Скрыть код', 'dhide') + '</div>';
    }
    if (!V.domain) return h + ui.nt('Чтобы подключить приложение, нужен домен. Его вписывают на вкладке «Настройки».');
    return h + ui.fold('dev', 'Подключить приложение', () => '<div class="two"><div>' + ui.inp('dp', 'Ваш пароль от панели', { type: 'password' })
      + '</div><div></div></div><span class="hlp">Приложение получит полный доступ, поэтому пароль нужен ещё раз.</span>' + box(ui.big('Показать код', 'dcode', 'Готовлю|')));
  }
  // Пока код на экране, ждём, что им воспользуются.
  setInterval(async () => {
    const f = P.st.f, c = f._dc;
    if (!c || !here('sec') || document.hidden) return;
    await P.load('dev');
    if (f._dc !== c) return;
    const d = D.dev.devices.find(x => !c.had.includes(x.id));
    if (d) P.say(`Подключено: ${d.name}`);
    else if (Date.now() > c.till) P.say('Код устарел. Если не успели, покажите новый.', 'warn');
    else return;
    delete f._dc;
    if (here('sec')) P.render();
  }, 3000);

  // ── Журналы ───────────────────────────────────────────────────
  const log = { k: '', n: 0, t: null, err: '' };
  const logKey = () => P.val('lg', 'error') + ' ' + P.val('ln', '100');
  async function pullLog() {
    const k = logKey(), [w, n] = k.split(' ');
    if (log.k !== k) log.t = null;        // другой журнал: прежний текст не показываем
    log.k = k;
    try {
      const r = await api('GET', w === 'caddy' ? '/api/system/logs/caddy?lines=' + n : `/api/system/logs/xray?type=${w}&lines=${n}`);
      if (log.k !== k) return;
      if (log.t !== r.log) log.n++;
      log.t = r.log || '';
      log.err = '';
    } catch (e) {
      if (log.k !== k) return;
      log.t = '';
      log.err = e.message;
    }
    if (here('log')) P.render();
  }
  function logView() {
    const w = P.val('lg', 'error');
    return ui.chips('lg', [['error', 'VPN (Xray)'], ['access', 'Посещения'], ['caddy', 'Домен (Caddy)']], 'error')
      + `<div class="tools" style="margin-top:12px">${ui.slc('ln', '', [['100', 'Последние 100 строк'], ['500', 'Последние 500 строк'], ['1000', 'Последние 1000 строк'], ['5000', 'Последние 5000 строк']], { v: '100', label: 'Сколько строк' })}${ui.alt('Обновить', 'pull', 'Обновляю|Обновлено')}${ui.alt('Скачать', 'dl')}</div>`
      + ui.chk('auto', 'Обновлять самому каждые 10 секунд', false)
      + (w === 'access' && was('xray_access_log') !== '1' ? ui.nt('Сейчас посещения не записываются. Включить можно на вкладке «Xray».') : '')
      + (log.err ? ui.nt(esc(log.err), 'err') : log.t === null || log.k !== logKey() ? ui.nt('Загружаю…') : log.t.trim() ? `<code class="cd log" tabindex="0">${esc(log.t)}</code>` : ui.nt('Журнал пуст.'));
  }
  setInterval(() => { if (here('log') && P.st.f.auto && !document.hidden) pullLog(); }, 10000);

  // ── Действия ──────────────────────────────────────────────────
  // [текст, цвет отметки]: r — удаление и неудачный вход, o — сброс и настройки.
  const DID = {
    'auth.login': ['Вход в панель', 'y'], 'auth.login_failed': ['Неудачный вход', 'r'], 'auth.logout': ['Выход из панели'],
    'auth.onboarding_handoff': ['Вход после подключения домена', 'y'], 'auth.recovery_code_used': ['Вход по запасному коду', 'o'],
    'auth.2fa_enabled': ['Включён вход по коду', 'y'], 'auth.2fa_disabled': ['Отключён вход по коду', 'r'],
    'inbound.create': ['Создано подключение', 'y'], 'inbound.update': ['Изменено подключение'], 'inbound.delete': ['Удалено подключение', 'r'], 'inbound.exit': ['Изменён выход у подключения'],
    'client.create': ['Добавлен человек', 'y'], 'client.update': ['Изменён человек'], 'client.delete': ['Удалён человек', 'r'], 'client.merge': ['Объединены записи человека', 'y'],
    'client.reset_traffic': ['Обнулён трафик', 'o'], 'client.rotate_token': ['Сменена ссылка', 'o'],
    'rule.create': ['Создано правило', 'y'], 'rule.update': ['Изменено правило'], 'rule.delete': ['Удалено правило', 'r'],
    'security.preset_enable': ['Включено готовое правило', 'y'], 'security.preset_disable': ['Выключено готовое правило', 'o'],
    'outbound.create': ['Добавлен прокси', 'y'], 'outbound.update': ['Изменён прокси'], 'outbound.delete': ['Удалён прокси', 'r'],
    'exit.create': ['Добавлен сервер для выхода', 'y'], 'exit.update': ['Изменён сервер для выхода'], 'exit.delete': ['Удалён сервер для выхода', 'r'],
    'exit_group.create': ['Создана группа серверов', 'y'], 'exit_group.update': ['Изменена группа серверов'], 'exit_group.delete': ['Удалена группа серверов', 'r'],
    'relay.create': ['Добавлен промежуточный сервер', 'y'], 'relay.update': ['Изменён промежуточный сервер'], 'relay.delete': ['Удалён промежуточный сервер', 'r'],
    'relay.reset_traffic': ['Обнулён трафик промежуточного', 'o'], 'relay.settings': ['Подписка для других приложений', 'o'], 'relay.sub_domain': ['Изменено имя для подписки', 'o'],
    'split.create': ['Создан список сайтов', 'y'], 'split.update': ['Изменён список сайтов'], 'split.delete': ['Удалён список сайтов', 'r'], 'split.refresh': ['Обновлён список сайтов'],
    'service.restart': ['Перезапуск', 'o'], 'xray.update': ['Обновление Xray', 'o'],
    'settings.update': ['Изменены настройки', 'o'], 'settings.skip_domain': ['Настройка домена отложена', 'o'],
    'device.add': ['Подключено приложение', 'y'], 'device.delete': ['Отключено приложение', 'r'], 'device.code': ['Код для нового приложения', 'o'],
    'password.change': ['Смена пароля', 'o'], 'backup.export': ['Сохранена копия', 'o'], 'backup.import': ['Загружена копия', 'o'],
  };
  const TOGGLE = { 'inbound.toggle': ['Включено подключение', 'Выключено подключение'], 'client.toggle': ['Открыт доступ', 'Закрыт доступ'] };
  const SETS = {
    server_title: 'название сервера', panel_domain: 'домен', acme_email: 'почта', server_ip: 'адрес сервера', server_region: 'где стоит сервер', xray_log_level: 'журнал', xray_domain_strategy: 'domain strategy',
    xray_api_port: 'порт подсчёта трафика', xray_dns: 'DNS', xray_dns_query_strategy: 'адреса DNS', xray_access_log: 'запись посещений',
  };
  const KINDS = [['', 'Все действия'], ['auth.', 'Входы'], ['client.', 'Люди'], ['inbound.', 'Подключения'], ['relay.', 'Промежуточные'], ['exit', 'Выход: серверы и группы'], ['outbound.', 'Выход: прокси'],
    ['rule.', 'Свои правила'], ['security.', 'Готовые правила'], ['split.', 'Списки сайтов'], ['settings.', 'Настройки'], ['service.', 'Перезапуски'], ['xray.', 'Обновления Xray'], ['password.', 'Пароль'], ['device.', 'Приложения'], ['backup.', 'Копии']];
  const WHY = { bad_current: 'неверный текущий пароль', bad_credentials: 'неверный логин или пароль', bad_2fa: 'неверный код', timeout: 'не дождались загрузки' };

  const aud = { k: null, rows: [], total: 0, err: '' };
  const audKey = () => P.val('af', '') + '\n' + String(P.val('au', '') || '').trim();
  const audUrl = (limit, offset) => { const [a, u] = audKey().split('\n'), q = new URLSearchParams({ limit, offset }); if (a) q.set('action', a); if (u) q.set('user', u); return '/api/system/audit-logs?' + q; };
  async function pullAud(more) {
    const k = aud.k = audKey();
    try {
      const r = await api('GET', audUrl(50, more ? aud.rows.length : 0));
      if (aud.k !== k) return;
      const have = more ? aud.rows : [];
      // Пока листали, могли появиться новые записи: повторы убираем.
      aud.rows = have.concat(r.entries.filter(e => !have.some(x => x.id === e.id)));
      aud.total = r.total;
      aud.err = '';
    } catch (e) {
      if (aud.k !== k) return;
      if (!more) aud.rows = [];
      aud.err = e.message;
    }
    aud.ok = k;
    if (here('act')) P.render();
  }
  function deed(e) {
    const d = e.details && typeof e.details === 'object' ? e.details : {}, t = TOGGLE[e.action];
    let [l, c] = t ? [t[d.enabled === false ? 1 : 0], d.enabled === false ? 'o' : 'y'] : DID[e.action] || [esc(e.action)];
    if (d.ok === false) { l += ', не вышло'; c = 'r'; }
    const x = [];
    if (e.username) x.push(esc(e.username)); else x.push('сама панель');
    if (d.device) x.push('с устройства «' + esc(d.device) + '»');
    if (e.ip) x.push(esc(e.ip));
    if (d.inbound_tag) x.push('подключение ' + esc(d.inbound_tag));
    if (d.protocol) x.push(esc(d.protocol) + (d.port ? ', порт ' + esc(d.port) : ''));
    if (d.version) x.push('версия ' + esc(d.version));
    if (Array.isArray(d.keys)) x.push(d.keys.map(k => esc(SETS[k] || k)).join(', '));
    if (Array.isArray(d.fields) && d.fields.length) x.push(esc(d.fields.slice(0, 4).join(', ')) + (d.fields.length > 4 ? '…' : ''));
    if (d.reason) x.push(esc(WHY[d.reason] || d.reason));
    const n = e.action === 'service.restart' ? { xray: 'VPN (Xray)', caddy: 'домен (Caddy)' }[e.target_name] || e.target_name : e.action === 'relay.settings' ? (/on$/.test(e.target_name) ? 'включена' : 'выключена') : /^(auth|password)\.|^xray\./.test(e.action) ? '' : e.target_name;
    return ui.ev(c || '', l + (n ? ': ' + esc(n) : ''), x.join(' · '), `<em>${P.when(e.timestamp)}</em>`);
  }
  function actView() {
    return `<div class="tools">${ui.slc('af', '', KINDS, { v: '', label: 'Какие действия показать' })}${ui.inp('au', '', { type: 'search', placeholder: 'Кто: имя для входа', 'aria-label': 'Кто: имя для входа', 'data-live': true })}${ui.alt('Скачать таблицей', 'csv', 'Скачиваю|Скачано')}</div>`
      + (aud.err ? ui.nt(esc(aud.err), 'err') : '')
      + (aud.ok !== audKey() ? ui.nt('Загружаю…') : aud.rows.map(deed).join('') || (aud.err ? '' : ui.nt('Записей нет.')))
      + (aud.ok === audKey() && aud.rows.length < aud.total ? `<div class="bt">${ui.alt('Показать ещё', 'more', 'Загружаю|')}</div>` : '')
      + (aud.ok === audKey() && aud.total ? ui.nt(`Показано ${aud.rows.length} из ${aud.total}.`) : '');
  }
  // Имя в неудачном входе пишет кто угодно; «=…» в начале ячейки Excel
  // выполнил бы как формулу. Апостроф превращает её в обычный текст.
  const cell = v => { const s = String(v == null ? '' : v); return `"${(/^[=+\-@\t\r]/.test(s) ? "'" + s : s).replace(/"/g, '""')}"`; };

  // ── Раздел ────────────────────────────────────────────────────
  const VIEW = { st: stateView, set: setView, xr: xrView, sec: secView, log: logView, act: actView };
  const NEED = { st: ['status'], set: ['set'], xr: ['set'], sec: ['tf', 'dev'], log: ['set'], act: [] };
  let later;
  P.sec('srv', {
    title: 'Сервер',
    tabs: [['st', 'Состояние'], ['set', 'Настройки'], ['xr', 'Xray'], ['sec', 'Вход'], ['log', 'Журналы'], ['act', 'Действия']],
    need: st => NEED[st.tab] || [],
    enter() {
      log.k = '';
      aud.k = aud.ok = null;
      if (!D.ip) P.load('ip').then(P.redraw);
    },
    list: st => (VIEW[st.tab] || stateView)(st),
    val: () => !D.status ? '' : D.status.system.disk_total ? `диск ${Math.round(disk())}%` : 'работает',
    after(st, pan) {
      if (st.tab === 'log') {
        const c = P.$('.log', pan);
        if (c && c._n !== log.n) { c._n = log.n; c.scrollTop = c.scrollHeight; }
        if (log.k !== logKey()) pullLog();
      }
      // Имя набирают по букве: спрашиваем сервер, когда остановились.
      if (st.tab === 'act' && aud.k !== audKey()) { clearTimeout(later); later = setTimeout(() => { if (here('act') && aud.k !== audKey()) pullAud(); }, aud.k === null ? 0 : 400); }
    },
    on: {
      async re([id]) {
        let r;
        try { r = await api('POST', '/api/system/restart/' + id); } catch (e) {
          // Панель открыта через Caddy, а при Reality на 443 и через Xray: на
          // перезапуске ответ может оборваться.
          if (!e.net) throw e;
          r = { ok: true };
          await P.wait(2000);
        }
        if (!r.ok) throw new Error(`Не вышло: ${r.message || 'причина неизвестна'}`);
        // Состояние сервер помнит до 10 секунд: ждём, пока увидит новое.
        for (let i = 0; i < 9; i++) {
          await P.load('status');
          if (D.status && D.status[id].active) break;
          await P.wait(1300);
        }
        P.redraw();
      },
      async ver() { ver = await api('GET', '/api/system/xray/versions'); P.render(); },
      async upd() {
        const r = await api('POST', '/api/system/xray/update');
        ver = null;
        if (r.message) P.say(r.message);
        await P.fresh('status');
      },

      async save() {
        const b = diff(['server_title', 'panel_domain', 'acme_email', 'server_ip', 'server_region']), old = was('panel_domain');
        await put(b);
        if (!('panel_domain' in b) && !('acme_email' in b)) return;
        // Caddy заново берёт домен; если мы открыты по старому, связь тут и оборвётся.
        let c = null;
        try { c = await api('POST', '/api/system/restart/caddy'); } catch (e) { if (!e.net) throw e; }
        if (c && !c.ok) throw new Error('Сохранено, но домен не включился: ' + c.message);
        if (b.panel_domain && location.hostname === old) P.say(`Панель переехала. Откройте https://${b.panel_domain}`, 'warn');
      },
      pick() { P.$('#bk-file').click(); },
      async load() {
        const f = P.st.f, src = f.bk;
        let data;
        try { data = JSON.parse(await src.text()); } catch (_) { throw new Error('Это не файл копии: внутри не то, что сохраняет панель'); }
        const r = await api('POST', '/api/backup/import', { mode: P.val('bkm', 'skip'), data });
        Object.values(r.apply_ids || {}).forEach(id => P.applied(id));
        f._res = ui.nt(`<b>Загружено:</b> подключений ${r.created_inbounds}, людей ${r.created_clients}`
          + (r.created_exits ? `, выходов ${r.created_exits}` : '') + (r.created_rules ? `, правил ${r.created_rules}` : '') + '.'
          + (r.skipped_inbounds || r.skipped_clients ? ` Пропущено: подключений ${r.skipped_inbounds}, людей ${r.skipped_clients}.` : ''), 'ok')
          + (r.errors || []).map(e => ui.nt(esc(e), 'warn')).join('');
        delete f.bk;
        await P.fresh('inb', 'cl', 'rel', 'ext', 'rules', 'pre');
      },

      async xr() {
        const f = P.st.f;
        f.xray_access_log = P.val('acc', was('xray_access_log') === '1') ? '1' : '0';
        if (dnsPick() !== 'x') f.xray_dns = dnsPick();
        else if (!now('xray_dns')) throw new Error('Впишите адрес DNS или выберите готовый');
        return put(diff(['xray_dns', 'xray_dns_query_strategy', 'xray_log_level', 'xray_domain_strategy', 'xray_api_port', 'xray_access_log']));
      },

      async pw() {
        const [a, b, c] = ['p1', 'p2', 'p3'].map(k => P.val(k, ''));
        if (!a) throw new Error('Впишите пароль, который действует сейчас');
        if (b.trim().length < 10) throw new Error('Новый пароль: нужно хотя бы 10 символов');
        if (b !== c) throw new Error('Новые пароли не совпадают');
        await api('POST', '/api/system/change-password', { current_password: a, password: b });
        // Сервер выдал новый вход и новый защитный код запросов: берём их,
        // загрузив страницу заново.
        setTimeout(() => location.reload(), 1300);
      },
      async tf() { P.st.f._tw = await api('POST', '/api/system/2fa/setup'); P.render(); },
      tfno() { delete P.st.f._tw; delete P.st.f.code; P.render(); },
      async tfon() {
        const f = P.st.f, code = String(P.val('code', '')).replace(/\s/g, '');
        if (!code) throw new Error('Впишите код из приложения');
        const r = await api('POST', '/api/system/2fa/enable', { code });
        f._codes = r.recovery_codes;
        delete f._tw;
        delete f.code;
        await P.fresh('tf');
      },
      codes() { file('codex-zapasnye-kody.txt', P.st.f._codes.join('\r\n') + '\r\n', 'text/plain'); },
      saved() { delete P.st.f._codes; P.render(); },
      async tfoff() {
        await api('POST', '/api/system/2fa/disable', { password: P.val('tp', ''), code: String(P.val('tc', '')).trim() });
        await P.load('tf');
        P.go({}, false);
        P.say('Вход по коду отключён');
      },

      async dcode() {
        const f = P.st.f, password = P.val('dp', '');
        if (!password) throw new Error('Впишите пароль, с которым входите в панель');
        const r = await api('POST', '/api/devices/code', { password });
        f._dc = { text: r.text, had: D.dev.devices.map(d => d.id), till: Date.now() + r.expires_in * 1000 };
        delete f.dp;
        delete f._dev;
        P.render();
      },
      dhide() { delete P.st.f._dc; P.render(); },
      async doff([id]) {
        await api('DELETE', '/api/devices/' + id);
        await P.fresh('dev');
      },

      pull: () => pullLog(),
      dl() { file(`${P.val('lg', 'error')}-${stamp()}.log`, log.t || '', 'text/plain'); },
      more: () => pullAud(true),
      async csv() {
        const r = await api('GET', audUrl(500, 0));
        const a = [['Время', 'Кто', 'Действие', 'С чем', 'IP', 'Подробности'], ...r.entries.map(e => [e.timestamp, e.username, e.action, e.target_name, e.ip, e.details ? JSON.stringify(e.details) : ''])];
        file(`deistviya-${stamp()}.csv`, '\uFEFF' + a.map(x => x.map(cell).join(',')).join('\r\n'), 'text/csv');
      },
    },
  });
})();
