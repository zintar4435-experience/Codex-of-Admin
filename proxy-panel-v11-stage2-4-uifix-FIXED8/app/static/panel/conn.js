// Раздел «Подключения»: через что люди заходят. Новое создаётся из готового
// варианта с уже заполненными полями; всё редкое — под кнопкой «Все поля».
//
// Все поля формы живут в st.f: их заполняет seed() (новое) или take()
// (правка), а form() только показывает.
'use strict';
(() => {
  const { D, ui, esc, plu, api } = P;
  P.SRC.fw = '/api/system/firewall';
  const all = () => D.inb || [];
  const find = id => all().find(i => String(i.id) === String(id));
  const cur = st => st.add ? null : st.sel != null ? find(st.sel) : P.phone ? null : all()[0];

  const SITE = 'www.samsung.com';
  // Для маскировки под сайт — привычные сайтам запасные порты HTTPS. 8443 не
  // берём: при общем 443 его занимает Caddy. Для режима «за сайтом» порт
  // внутренний, снаружи его не видно.
  const OUTER = [2083, 2087, 2096, 9443, 10443, 11443, 12443], INNER = [10001, 10002, 10003, 10004, 10005, 10006];
  const free = list => { const u = new Set(all().map(i => i.port)); return String(list.find(p => !u.has(p)) || list[0]); };
  const rnd = n => Array.from(crypto.getRandomValues(new Uint8Array(n)), x => (x % 36).toString(36)).join('');
  /** Из вписанного оставляем только имя сайта: без https://, пути и порта. */
  const host = s => String(s || '').trim().toLowerCase().replace(/^[a-z]+:\/\//, '').split('/')[0].split(':')[0];
  const setSite = (f, h) => { f.site = h; f.dest = h ? h + ':443' : ''; f.snames = h; };

  // ── Открыт ли порт на сервере (UFW) ───────────────────────────
  function fw(port, proto) {
    const d = D.fw, p = Number(port);
    if (!d || !(p >= 1 && p <= 65535)) return null;
    if (!d.available) {
      return ['', d.reason === 'binary_not_found' ? 'Фаервола UFW на сервере нет, порты открыты. Если у хостера есть свой фаервол, проверьте его.'
        : 'Не получилось узнать, открыт ли порт: нет прав на проверку. Помогает команда <b>bash update.sh panel</b> на сервере.'];
    }
    if (!d.active) return ['', 'Фаервол UFW на сервере выключен, порты открыты. Если у хостера есть свой фаервол, проверьте его.'];
    const ok = d.default_in === 'allow' || (d.allowed_ports || []).some(r => {
      if (r.action !== 'ALLOW' || r.proto != null && r.proto !== proto) return false;
      const [a, b] = String(r.port || '').split(':').map(Number);
      return b ? p >= a && p <= b : p === a;
    });
    return ok ? ['ok', `Порт ${p} открыт.`] : ['shut', `<b>Порт ${p} закрыт на сервере.</b> Люди не подключатся, пока его не открыть. Выполните на сервере:`];
  }
  function fwHtml(port, proto, quiet) {
    const r = fw(port, proto || 'tcp');
    if (!r || quiet && r[0] !== 'shut') return '';
    if (r[0] !== 'shut') return `<span class="hlp">${r[1]}</span>`;
    return ui.nt(r[1], 'warn') + '<div>' + ui.code(`sudo ufw allow ${Number(port)}/${proto || 'tcp'}`) + `<button type="button" class="alt" style="margin-top:8px" data-a="copyval:fw" data-w="Копирую|Скопировано">Скопировать команду</button></div>`;
  }
  const net = ib => ib.transport === 'kcp' ? 'udp' : 'tcp';
  /** Нужен ли этому подключению свой открытый порт. */
  const outer = ib => ib.engine === 'xray' && !P.isBehind(ib) || ib.engine === 'ssh';

  // ── Список ────────────────────────────────────────────────────
  const portText = ib => P.isBehind(ib) || ib.engine === 'naive' ? 'порт 443' : ib.port ? 'порт ' + ib.port : '';
  const people = ib => plu(ib.client_count, 'человек', 'человека', 'человек');
  const reason = ib => !ib.enabled && ib.extra_config && ib.extra_config.auto_disabled_reason || '';

  function list(st) {
    if (!all().length) return ui.nt('Подключений пока нет. Нажмите «Новое подключение» и выберите первый вариант: он подходит почти всем, а поля уже заполнены.');
    const now = cur(st);
    return all().map(ib => `<div class="rw${now && now.id === ib.id ? ' sel' : ''}${ib.enabled ? '' : ' off'}">`
      + `<button type="button" class="nm" data-a="sel:${ib.id}">${esc(P.conName(ib))}<small>${esc(P.conKind(ib)[1])}<span class="p">, ${portText(ib)}, ${people(ib)}</span></small>${reason(ib) ? '<small class="r">Панель выключила сама, причина внутри</small>' : ''}</button>`
      + `<em class="w2 x">${portText(ib)}</em><em class="w2 x">${people(ib)}</em>${ui.tgl('tg:' + ib.id, ib.enabled, P.conName(ib))}</div>`).join('');
  }

  // ── Карточка ──────────────────────────────────────────────────
  function exitName(tag) {
    if (!tag) return 'прямо с этого сервера';
    const e = D.ext && (D.ext.exits.find(x => x.tag === tag) || D.ext.groups.find(x => x.tag === tag));
    return e ? e.name || e.tag : tag;
  }
  function card(ib) {
    const tc = ib.transport_config || {}, names = tc.reality_server_names || [];
    const looks = P.isReal(ib) ? ib.port === 443 ? 'ваш сайт на домене панели' : names[0] || '—'
      : P.isBehind(ib) || ib.engine === 'naive' ? 'ваш сайт ' + (ib.domain || '') : ib.engine === 'ssh' ? 'обычный вход на сервер' : '';
    let h = `<h3>${esc(P.conName(ib))}</h3>`;
    if (reason(ib)) h += ui.nt('<b>Панель выключила это подключение сама.</b> ' + esc(reason(ib)), 'err');
    else if (!ib.enabled) h += ui.nt('Сейчас выключено: через него никто не подключится.', 'warn');
    if (outer(ib)) h += fwHtml(ib.port, net(ib), true);
    const open = outer(ib) && fw(ib.port, net(ib));
    h += ui.ft('Протокол', esc(P.conKind(ib)[1])) + ui.ft('Порт', portText(ib).replace('порт ', '') + (open && open[0] === 'ok' ? ', открыт' : open && open[0] === 'shut' ? ', закрыт' : ''))
      + (looks ? ui.ft('Снаружи похоже на', esc(looks)) : '') + (ib.domain && !looks.includes(ib.domain) ? ui.ft('Домен', esc(ib.domain)) : '')
      + ui.ft('Выход в интернет', esc(exitName(ib.exit_tag))) + ui.ft('Людей', ib.client_count) + ui.ft('Тег', esc(ib.tag)) + ui.ft('Создано', P.day(ib.created_at));
    h += ib.client_count ? ui.big('Показать людей', 'who:' + ib.id) : ui.big('Добавить человека', 'addto:' + ib.id);
    return h + '<div class="bt">' + (ib.client_count ? ui.alt('Добавить человека', 'addto:' + ib.id) : '')
      + (ib.engine === 'xray' ? ui.alt('Выход в интернет', `to:ext:con:${ib.id}`) : '') + ui.alt('Изменить', 'edit:' + ib.id)
      + ui.bad('Удалить', 'del:' + ib.id, ib.client_count ? `Удалить вместе с людьми (${ib.client_count})?` : 'Точно удалить?', 'Удаляю|') + '</div>';
  }

  // ── Готовые варианты ──────────────────────────────────────────
  const TPL = [
    ['site', 'Под известный сайт', 'VLESS + Reality. Лучший выбор: порт 443 не занимает'],
    ['behind', 'За вашим сайтом', 'VLESS + WebSocket. Снаружи виден обычный сайт, нужен ещё один домен'],
    ['naive', 'NaiveProxy', 'Похоже на обычный браузер, нужен ещё один домен'],
    ['wstls', 'VLESS с TLS', 'WebSocket, нужен домен с сертификатом'],
    ['trojan', 'Trojan', 'WebSocket и TLS, нужен домен с сертификатом'],
    ['ssh', 'Запасной SSH', 'Когда остальное режут. Один на сервер'],
    ['hand', 'Вручную', 'Все поля сразу, для опытных'],
  ];
  const TAG = { site: 'vless-reality', behind: 'vless-site', naive: 'naive', wstls: 'vless-ws-tls', trojan: 'trojan-ws-tls', ssh: 'ssh', hand: 'inbound' };
  const blank = () => ({ eng: 'xray', proto: 'vless', port: '', tag: '', domain: '', tls: false, tr: 'tcp', path: '', svc: '', bc: false, real: false, pub: '', priv: '', dest: '', snames: '', sids: '', site: '', probe: '' });

  function seed(key) {
    const f = Object.assign(blank(), { _tpl: key, _step: key, tag: TAG[key] + '-' + rnd(4) });
    if (key === 'site') { f.real = true; f.port = free(OUTER); setSite(f, SITE); }
    if (key === 'behind') Object.assign(f, { bc: true, tr: 'ws', path: '/' + rnd(12), port: free(INNER) });
    if (key === 'naive') Object.assign(f, { eng: 'naive', proto: 'naive', tls: true });
    if (key === 'wstls') Object.assign(f, { tls: true, tr: 'ws', path: '/vless', port: free(OUTER) });
    if (key === 'trojan') Object.assign(f, { proto: 'trojan', tls: true, tr: 'ws', path: '/trojan', port: free(OUTER) });
    if (key === 'ssh') Object.assign(f, { eng: 'ssh', proto: 'ssh', port: '22' });
    if (key === 'hand') { f._all = true; f.port = free(OUTER); }
    return f;
  }
  /** Поля уже созданного подключения. */
  function take(ib) {
    const tc = ib.transport_config || {}, names = tc.reality_server_names || [];
    return Object.assign(blank(), {
      _edit: true, _step: 'edit', eng: ib.engine, proto: ib.protocol, port: ib.port ? String(ib.port) : ib.engine === 'ssh' ? '22' : '', tag: ib.tag, domain: ib.domain || '',
      tls: !!ib.tls_enabled, tr: ib.transport || 'tcp', path: tc.path || '', svc: tc.service_name || '', bc: !!tc.behind_caddy, real: !!tc.reality_public_key,
      pub: tc.reality_public_key || '', priv: tc.reality_private_key || '', dest: tc.reality_dest || '', snames: names.join(', '),
      sids: (tc.reality_short_ids || []).filter(Boolean).join(', '), site: ib.port === 443 ? '' : names[0] || '',
    });
  }

  /** Ключи Reality делает сервер. Закрытый ключ на экран не выводим. */
  async function keys(f) {
    const r = await api('POST', '/api/inbounds/reality-keys', {});
    f.priv = r.private_key || '';
    f.pub = r.public_key || '';
    if (P.st.f === f) P.render();
  }

  // ── Сайт для маскировки ───────────────────────────────────────
  function picker(f) {
    const p = f._pick, h = host(f.site);
    if (!p) return '';
    const rows = (a, k) => a.map((x, i) => ui.opt(`site1:${k}:${i}`, x.host === h, esc(x.host), '', `<em>${x.ms != null ? x.ms + ' мс' : ''}</em>`)).join('');
    const part = (a, err, k, none) => a ? rows(a, k) || ui.nt(none) : ui.nt(err ? esc(err) : 'Проверяю, до 20 секунд…');
    return ui.lab('Крупные известные сайты, лучше брать их') + part(p.pop, p.popErr, 'pop', 'С этого сервера ни один не подошёл.')
      + ui.lab('Соседи сервера, для опытных') + part(p.nb, p.nbErr, 'nb', 'Подходящих соседей нет.');
  }
  async function pick() {
    const f = P.st.f, p = f._pick = { pop: null, nb: null, popErr: '', nbErr: '' };
    const show = () => { if (P.st.f === f && f._pick === p) P.render(); };
    show();
    await Promise.all([
      api('POST', '/api/stealth/popular').then(r => { p.pop = (r.results || []).filter(x => x.ok); }).catch(e => { p.popErr = e.message; }).then(show),
      api('POST', '/api/stealth/neighbors').then(r => { if (r.error) p.nbErr = r.error; else p.nb = r.candidates || []; }).catch(e => { p.nbErr = e.message; }).then(show),
    ]);
  }
  async function test() {
    const f = P.st.f, h = host(f.site);
    if (!h) throw new Error('Впишите сайт');
    const r = await api('POST', '/api/stealth/target', { host: h });
    f._st = r.ok ? ['ok', `${esc(h)} подходит${r.ms != null ? `, отвечает за ${r.ms} мс` : ''}.`]
      : ['warn', `<b>${esc(h)} не подходит:</b> ${esc((r.problems || []).join('; ') || 'не ответил')}.`];
    if (P.st.f === f) P.render();
  }
  function mask(f) {
    const own = f.port === '443';
    let h = ui.lab('На что похоже снаружи')
      + ui.opt('mask:site', !own, 'На известный сайт', 'Встаёт на отдельный порт, 443 не трогает. Работает у большинства')
      + ui.opt('mask:own', own, 'На ваш сайт', 'Порт 443, домен панели. У части операторов малоизвестные домены замирают: текст идёт, картинки нет');
    if (own) return h + ui.nt('Порт 443 станет общим: всё, что не VPN, подключение передаёт дальше панели и NaiveProxy. Адреса подставятся сами.');
    h += ui.inp('site', 'Какой сайт изображать', { placeholder: SITE, inputmode: 'url' });
    if (f._st) h += ui.nt(f._st[1], f._st[0]);
    return h + `<div class="bt">${ui.alt('Проверить сайт', 'test', 'Проверяю|Готово')}${ui.alt('Подобрать другой', 'pick', 'Ищу|Готово')}</div>` + picker(f);
  }

  // ── Форма ─────────────────────────────────────────────────────
  function form(st, ib) {
    const f = st.f, x = f.eng === 'xray', ip = P.serverIp(), real = x && f.real, bc = x && f.bc;
    const t = TPL.find(q => q[0] === f._tpl), needDom = bc || f.eng === 'naive' || x && f.tls;
    let h = `<h3>${ib ? 'Изменить: ' + esc(P.conName(ib)) : t ? t[1] : 'Новое подключение'}</h3>`;
    if (!ib && f._tpl !== 'hand') h += ui.nt(needDom ? 'Осталось вписать домен, остальное заполнено.' : 'Поля уже заполнены, можно сразу создавать.');
    if (f.eng === 'ssh') h += ui.nt('Вход идёт через SSH самого сервера: панель его не настраивает, только заводит людей и считает трафик. Изменения доходят за минуту. Не прячется: видно, что это SSH, зато его редко режут. Звонки и игры через него работают хуже.');
    if (needDom) {
      h += ui.inp('domain', 'Домен', { placeholder: 'vpn.example.com', inputmode: 'url', help: f.eng === 'naive' || bc
        ? `Отдельный, не тот, на котором открыта панель. Его запись A должна вести на ${ip ? esc(ip) : 'этот сервер'}.`
        : 'Сертификат подставится сам, если Caddy уже выпустил его для этого домена: это домен панели или NaiveProxy.' });
    }
    if (real) h += mask(f);
    if (f.eng !== 'naive' && !bc) {
      h += ui.inp('port', f.eng === 'ssh' ? 'Порт, на котором уже работает SSH' : 'Порт', { inputmode: 'numeric', maxlength: 5, 'data-live': true });
      if (x) h += fwHtml(f.port, f.tr === 'kcp' ? 'udp' : 'tcp');
      if (ib && Number(f.port) !== ib.port) h += ui.nt('Порт записан в ссылках. У кого подписка, тем хватит обновить её; прямую ссылку придётся отправить заново.', 'warn');
    }
    h += ui.fold('all', 'Все поля', () => {
      let a = ib ? ui.ft('Тег', esc(ib.tag)) + ui.ft('Протокол', esc(P.conKind(ib)[1]))
        : ui.slc('eng', 'Чем обслуживать', [['xray', 'Xray'], ['naive', 'NaiveProxy'], ['ssh', 'SSH']]) + ui.inp('tag', 'Тег: своё имя латиницей', { class: 'mono', maxlength: 64 });
      if (f.eng === 'naive') a += ui.inp('probe', 'Секретный адрес против проверок', { class: 'mono', placeholder: 'Не нужен', help: 'Запись probe_resistance: по этому адресу прокси отзовётся, на остальные ответит как обычный сайт.' });
      if (x) {
        if (!ib) a += ui.slc('proto', 'Протокол', [['vless', 'VLESS'], ['trojan', 'Trojan']]);
        a += real ? ui.ft('Транспорт', 'TCP, другой с Reality не работает')
          : ui.slc('tr', 'Транспорт', (bc ? [['ws', 'WebSocket'], ['httpupgrade', 'HTTPUpgrade']] : [['tcp', 'TCP'], ['ws', 'WebSocket'], ['grpc', 'gRPC'], ['kcp', 'mKCP'], ['httpupgrade', 'HTTPUpgrade'], ['splithttp', 'SplitHTTP']]));
        if (['ws', 'httpupgrade', 'splithttp'].includes(f.tr) && !real) a += ui.inp('path', bc ? 'Секретный путь, от 8 символов' : 'Путь', { class: 'mono', placeholder: '/' });
        if (f.tr === 'grpc' && !real) a += ui.inp('svc', 'Имя службы gRPC', { class: 'mono' });
        if (bc) a += ui.inp('port', 'Внутренний порт', { type: 'number', inputmode: 'numeric', help: 'Виден только внутри сервера, открывать его не нужно.' });
        if (f.proto === 'vless') a += ui.chk('real', 'Reality', false, 'Маскировка под чужой сайт') + ui.chk('bc', 'За вашим сайтом', false, 'Снаружи только ваш сайт на порту 443');
        a += ui.chk('tls', 'TLS', false, 'Своё шифрование с сертификатом домена');
        if (real) {
          a += ui.inp('dest', 'Куда отправлять чужих (dest)', { class: 'mono' }) + ui.inp('snames', 'Имена сайта (serverNames), через запятую', { class: 'mono' })
            + ui.inp('sids', 'Короткие метки (shortIds), можно пусто', { class: 'mono' }) + ui.lab('Открытый ключ') + ui.code(f.pub || 'ещё не готов')
            + `<div class="bt">${ui.alt('Сделать новые ключи', 'keys', 'Делаю|Готово', { 'data-sure': ib ? 'Ссылки у людей перестанут работать. Сделать?' : 'Точно сделать новые?' })}</div>`;
        }
      }
      if (!needDom) a += ui.inp('domain', 'Адрес в ссылках', { placeholder: 'Домен панели или IP сервера', help: 'Менять не нужно, если сервер один.' });
      return a;
    });
    return h + ui.big(ib ? 'Сохранить' : 'Создать', ib ? 'save:' + ib.id : 'save', ib ? 'Сохраняю|Сохранено' : 'Создаю|Готово')
      + `<div class="bt">${ib ? '' : ui.alt('Выбрать другое', 'add')}${ui.alt('Отмена', 'cancel')}</div>`;
  }
  const choose = () => '<h3>Каким будет</h3>' + TPL.map(([k, n, d]) => k === 'ssh' && all().some(i => i.engine === 'ssh')
    ? ui.ev('y', n, 'Уже есть, второй не нужен') : ui.opt('tpl:' + k, false, n, d)).join('');

  async function save(ib) {
    const st = P.st, f = st.f, t = k => String(f[k] == null ? '' : f[k]).trim(), x = f.eng === 'xray', real = x && f.real, bc = x && f.bc;
    const csv = k => t(k).split(',').map(s => s.trim()).filter(Boolean);
    if (!ib && !/^[A-Za-z0-9_-]{1,64}$/.test(t('tag'))) throw new Error('Тег: только латинские буквы, цифры, дефис и подчёркивание');
    if ((bc || f.eng === 'naive') && !host(f.domain)) throw new Error('Впишите домен');
    if (bc && (t('path')[0] !== '/' || t('path').replace(/^\/+|\/+$/g, '').length < 8)) throw new Error('Секретный путь: начните с «/» и дайте не меньше 8 символов');
    if (real && !f.priv) await keys(f);
    if (real && !f.priv) throw new Error('Ключи Reality не готовы. Попробуйте ещё раз.');

    // Чужие, незнакомые форме настройки транспорта сохраняем как были.
    const tc = Object.assign({}, ib && ib.transport_config);
    if (x) {
      ['behind_caddy', 'reality_dest', 'reality_server_names', 'reality_short_ids', 'reality_private_key', 'reality_public_key'].forEach(k => delete tc[k]);
      if (bc) tc.behind_caddy = true;
      if (f.tr === 'grpc') tc.service_name = t('svc');
      if (real) {
        const ids = csv('sids');
        Object.assign(tc, { reality_dest: t('dest'), reality_server_names: csv('snames'), reality_short_ids: ids.length ? ids : [''], reality_private_key: f.priv, reality_public_key: f.pub });
      }
    }
    tc.path = t('path') || '/';
    const b = { domain: f.eng === 'naive' || bc ? host(f.domain) : t('domain') || null, transport: real ? 'tcp' : f.tr, transport_config: tc };
    if (f.eng !== 'naive') b.port = parseInt(f.port, 10) || (f.eng === 'ssh' ? 22 : null);
    const tls = f.eng === 'naive' || x && f.tls && !real && !bc;
    // Сервер перепроверяет сертификат, если тронуть TLS: без нужды не трогаем.
    if (!ib || !!ib.tls_enabled !== tls) b.tls_enabled = tls;
    if (f.eng === 'naive' && (!ib || f._probe)) b.probe_resistance_secret = t('probe') || null;
    if (!ib) Object.assign(b, { engine: f.eng, tag: t('tag'), protocol: f.proto });

    const r = ib ? await api('PUT', '/api/inbounds/' + ib.id, b) : await api('POST', '/api/inbounds/', b);
    P.applied(r.apply_id);
    await P.load('inb', 'fw', 'ext');
    P.home();
    if (P.st.f !== f) return;
    if (ib) { P.phone ? P.ON.back() : P.go({}); return; }
    P.go({ add: false, sel: String(r.id) }, false);
    P.say('Подключение создано. Теперь добавьте в него людей.');
  }

  // ── Раздел ────────────────────────────────────────────────────
  P.sec('con', {
    title: 'Подключения',
    act: 'Новое подключение',
    need: ['inb'],
    poll: ['inb'],
    enter() { P.load('fw', 'ext').then(P.render); },
    list,
    side(st) {
      if (st.add) return st.f._tpl ? form(st) : choose();
      const ib = cur(st);
      return !ib ? '' : st.f._edit ? form(st, ib) : card(ib);
    },
    val: () => {
      if (!D.inb) return '';
      const n = all().filter(i => i.enabled).length;
      return !all().length ? 'нет ни одного' : n ? plu(n, 'включено', 'включены', 'включены') : 'все выключены';
    },
    changed(id, st) {
      const f = st.f;
      if (id === 'probe') f._probe = true;        // вписали сами: пришедший позже ответ не затрёт
      if (id === 'site') { const h = host(f.site); f.dest = h ? h + ':443' : ''; f.snames = h; f._st = null; }
      if (id === 'proto' && f.proto !== 'vless') { f.real = false; f.bc = false; }
      if (id === 'eng') {
        Object.assign(f, { proto: f.eng === 'xray' ? 'vless' : f.eng, real: false, bc: false, tls: f.eng === 'naive', port: f.eng === 'ssh' ? '22' : f.eng === 'xray' ? free(OUTER) : '' });
      }
      if (id === 'tls' && f.tls) { f.real = false; f.bc = false; }
      if (id === 'bc' && f.bc) {
        f.real = false;
        f.tls = false;
        if (!['ws', 'httpupgrade'].includes(f.tr)) f.tr = 'ws';
        if (f.path.replace(/^\/+|\/+$/g, '').length < 8) f.path = '/' + rnd(12);
        if (!f.port || f.port === '443') f.port = free(INNER);
      }
      if (id === 'real' && f.real) {
        f.bc = false;
        f.tls = false;
        f.tr = 'tcp';
        if (!f.site && f.port !== '443') setSite(f, SITE);
        if (!f.priv) keys(f).catch(P.fail);
      }
    },
    on: {
      add() { P.go({ add: true, sel: null }, P.st.add ? false : undefined); P.sideIn(); },
      tpl([k]) {
        const f = seed(k);
        P.go({ add: true, f }, false);
        P.sideIn();
        if (f.real) keys(f).catch(P.fail);
      },
      async edit([id]) {
        const ib = find(id), f = take(ib);
        P.go({ sel: id, f });
        P.sideIn();
        // Секрет в общий список не входит. Пока он не пришёл, не шлём его и
        // при сохранении — иначе затёрли бы пустым.
        if (ib.engine === 'naive') {
          const s = await api('GET', `/api/inbounds/${id}/secret`);
          if (!f._probe) f.probe = s.probe_resistance_secret || '';
          f._probe = true;
          if (P.st.f === f) P.render();
        }
      },
      mask([m]) {
        const f = P.st.f;
        if (m === 'own') f.port = '443';
        else {
          if (!f.port || f.port === '443') f.port = free(OUTER);
          if (!f.site) setSite(f, host(f.snames.split(',')[0]) || SITE);
        }
        P.render();
      },
      test,
      pick,
      site1([k, i]) {
        const f = P.st.f, x = f._pick && f._pick[k] && f._pick[k][i];
        if (!x) return;
        setSite(f, x.host);
        // У соседа имя может вести в другое место: тогда dest — его адрес.
        if (x.dest) f.dest = x.dest;
        f._st = ['ok', `Выбран ${esc(x.host)}.`];
        P.render();
      },
      keys: () => keys(P.st.f),
      save: ([id]) => save(id ? find(id) : null),
      who([id]) { P.open('ppl', { flt: id }); },
      addto([id]) { P.open('ppl', { add: true, f: { con: String(id) } }); },
      async tg([id], el) {
        P.flip(el);
        const r = await api('POST', `/api/inbounds/${id}/toggle`);
        P.applied(r.apply_id);
        await P.fresh('inb');
      },
      async del([id]) {
        const n = P.conName(id), r = await api('DELETE', '/api/inbounds/' + id);
        P.applied(r.apply_id);
        await P.load('inb', 'cl');
        P.home();
        P.say(`«${n}» удалено`);
        if (P.phone && P.st.sel != null) P.ON.back(); else P.go({ sel: null }, false);
      },
    },
  });
})();
