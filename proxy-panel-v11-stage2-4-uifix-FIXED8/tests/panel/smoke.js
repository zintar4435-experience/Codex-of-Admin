// Обход новой панели без браузера: открывает каждый раздел, вкладку, карточку и
// форму на выдуманных данных (demo.js), жмёт основные кнопки и следит, чтобы
// ничего не упало. Запускает tests/test_panel_ui.py; вручную: node smoke.js
//
// Что считается ошибкой: исключение, «undefined»/«NaN» на экране, незакрытый
// тег, чужое имя, попавшее в страницу как разметка, кнопка без обработчика.
'use strict';
const fs = require('fs'), path = require('path'), vm = require('vm');
const DIR = path.join(__dirname, '..', '..', 'app', 'static', 'panel');
const later = setTimeout;
const bad = [];
let where = 'запуск', seen = 0;
const fault = t => { const s = `${where}: ${t}`; if (!bad.includes(s)) bad.push(s); };
console.error = (...a) => fault(a.map(x => x && x.stack || String(x)).join(' '));

// ── Подставная страница: ровно то, чего касается код панели ─────
class El {
  constructor() {
    Object.assign(this, { dataset: {}, childNodes: [], attributes: [], innerHTML: '', textContent: '', value: '', hidden: false, offsetWidth: 100, offsetHeight: 40, offsetLeft: 0, scrollTop: 0, scrollLeft: 0, scrollHeight: 0 });
    this.style = { setProperty() {} };
    this.classList = { toggle() {}, add() {}, remove() {}, contains: () => false };
    this.content = { childNodes: [] };
    this.found = {};
  }
  querySelector(q) { return this.found[q] = this.found[q] || new El(); }
  querySelectorAll() { return []; }
  getBoundingClientRect() { return { left: 0, top: 0, width: 100, height: 100 }; }
  getAnimations() { return []; }
  animate() { return { cancel() {} }; }
  getAttribute() { return this.pressed || null; }
  setAttribute() {}
  contains() { return false; }
  closest() { return null; }
}
['append', 'remove', 'replaceWith', 'addEventListener', 'insertAdjacentHTML', 'focus', 'click', 'submit', 'select'].forEach(k => { El.prototype[k] = () => {}; });

const G = globalThis, doc = new El(), html = new El();
const put = (k, v) => Object.defineProperty(G, k, { value: v, configurable: true, writable: true });
put('window', G);
put('document', Object.assign(doc, { documentElement: html, body: new El(), activeElement: null, hidden: false, title: '', createElement: () => new El() }));
put('matchMedia', () => ({ matches: true }));
put('getComputedStyle', () => ({ backgroundColor: '#000' }));
put('requestAnimationFrame', f => f());
put('addEventListener', () => {});
put('location', { search: '', hostname: 'panel.example.com', href: '', reload() {} });
put('history', { state: null, pushState(s) { this.state = s; }, replaceState(s) { this.state = s; } });
put('localStorage', { getItem: () => null, setItem() {} });
put('innerWidth', 1240);
put('innerHeight', 700);
const ticks = [];                                // то, что панель делает по часам
put('setInterval', f => { ticks.push(f); return 0; });
put('setTimeout', f => later(f, 0));             // ждать по-настоящему незачем
if (!G.crypto) put('crypto', require('crypto').webcrypto);

const run = file => vm.runInThisContext(fs.readFileSync(file, 'utf8'), { filename: file });
const settle = () => new Promise(r => later(r, 25));

(async () => {
  run(path.join(__dirname, 'demo.js'));
  DEMO.delay = 0;
  G.PANEL = { demo: true, csrf: 't', base: 'https://panel.example.com', fetch: DEMO.fetch, start: {} };
  run(path.join(DIR, 'core.js'));
  const defs = {}, reg = P.sec;
  P.sec = (id, d) => { defs[id] = d; reg(id, d); };
  ['ppl', 'conn', 'trf', 'stl', 'rel', 'ext', 'rul', 'srv'].forEach(f => { where = f; run(path.join(DIR, f + '.js')); });
  P.fail = e => fault('не вышло: ' + (e.stack || e.message));

  /** Посмотреть на экран, который сейчас открыт. */
  function look(name) {
    where = `${name}${P.phone ? ' (телефон)' : ''}, ${DEMO.mood}`;
    seen++;
    const st = P.st, d = defs[st.sec];
    let parts;
    try {
      const tabs = typeof d.tabs === 'function' ? d.tabs(st) : d.tabs || [];
      parts = [d.list(st), d.side ? d.side(st) : '', d.val ? d.val() : '', (typeof d.act === 'function' ? d.act(st) : d.act) || '', ...tabs.map(t => t[1])];
      if (d.after) d.after(st, new El());
    } catch (e) { fault(e.stack); return ''; }
    const h = parts.join('\n');
    const odd = /undefined|NaN|\[object |Invalid Date|>null<|"null"/.exec(h);
    if (odd) fault(`на экране «${odd[0]}»: …${h.slice(Math.max(0, odd.index - 90), odd.index + 40)}…`);
    if (/<img|<script|<b>root/.test(h)) fault('чужой текст попал в страницу как разметка');
    ['div', 'span', 'button', 'small', 'em', 'b', 'p', 'code', 'select', 'option', 'textarea', 'label', 'h3', 'h4', 'a', 'i', 'svg'].forEach(t => {
      const o = (h.match(new RegExp(`<${t}[\\s>]`, 'g')) || []).length, c = (h.match(new RegExp(`</${t}>`, 'g')) || []).length;
      if (o !== c) fault(`тег <${t}>: открыт ${o} раз, закрыт ${c}`);
    });
    for (const m of h.matchAll(/data-a="([^":]+)/g)) if (!(d.on && d.on[m[1]]) && !P.ON[m[1]]) fault(`кнопка «${m[1]}» ничего не делает`);
    return h;
  }
  /** Нажать кнопку раздела. */
  async function press(sec, name, args, el) {
    where = `${sec}: кнопка ${name} ${args || ''}`;
    try { await (defs[sec].on[name] || P.ON[name])((args || []).map(String), el || new El()); } catch (e) { fault(e.stack); }
    await settle();
  }

  where = 'главный экран';
  html.clientWidth = 1240;
  P.start();
  await settle();
  await settle();

  // ── Все разделы, вкладки, карточки и формы ────────────────────
  const D = P.D;
  const rows = {
    ppl: () => D.cl, con: () => D.inb, rel: () => D.rel.relays,
    ext: t => t === 'out' ? D.ext.exits : t === 'grp' ? D.ext.groups : D.ext.inbounds,
    rul: t => t === 'own' ? D.rules : t === 'lst' ? D.split : [],
  };
  for (const mood of ['on', 'weak', 'lost']) {
    DEMO.mood = mood;
    await P.load(...Object.keys(P.SRC));
    where = 'причины, ' + mood;
    const tr = P.troubles();
    if (!!tr.length !== (mood !== 'on')) fault('главный экран говорит не то: ' + JSON.stringify(tr));
    for (const width of [1240, 360]) {
      html.clientWidth = width;
      P.home();
      for (const id of Object.keys(defs)) {
        const d = defs[id];
        P.open(id);
        const tabs = (typeof d.tabs === 'function' ? d.tabs(P.st) : d.tabs || [['']]).map(t => t[0]);
        for (const tab of tabs) {
          P.open(id, { tab });
          await settle();
          look(`${id}/${tab}`);
          const list = rows[id] ? rows[id](tab) : [];
          if (tab === 'ios' || id === 'rel' && tab === 'sub') continue;
          for (const x of list) {
            P.open(id, { tab, sel: String(x.id) });
            look(`${id}/${tab}, карточка ${x.id}`);
            if (d.on.edit && !(id === 'ext' && tab === 'con')) {
              await press(id, 'edit', [x.id]);
              P.st.f._all = P.st.f._more = true;
              look(`${id}/${tab}, правка ${x.id}`);
            }
          }
          if (typeof d.act === 'function' ? d.act(P.st) : d.act) {
            P.open(id, { tab, add: true, f: { _more: true, day: 'x', lim: 'x' } });
            await settle();
            look(`${id}/${tab}, новое`);
          }
        }
        P.shut();
      }
    }
  }
  html.clientWidth = 1240;
  DEMO.mood = 'on';
  await P.load(...Object.keys(P.SRC));
  P.home();

  // ── Фильтр «Показать людей»: видно, что список неполный ───────
  await press('con', 'who', [1]);
  let h = look('люди одного подключения');
  if (P.st.tab !== 'con' || !/class="only"/.test(h) || !/Показаны только люди/.test(h)) fault('не видно, что список отфильтрован');
  if (/Лена/.test(h) || !/Марат/.test(h)) fault('фильтр показывает не тех людей');

  // ── Основные действия ─────────────────────────────────────────
  P.open('ppl', { add: true, f: { name: 'Проба', con: '1' } });
  await press('ppl', 'save');
  if (!D.cl.some(c => c.name === 'Проба')) fault('человек не добавился');
  look('новый человек');
  await press('ppl', 'tg', [1]);
  await press('ppl', 'zero', [1]);
  await press('ppl', 'del', [1]);

  // ── Один человек, несколько подключений, одна ссылка ──────────
  const count = (t, re) => (t.match(re) || []).length, named = n => P.people().find(c => c.name === n);
  P.open('ppl');
  if (count(defs.ppl.list(P.st), />Марат</g) !== 1) fault('человек с двумя подключениями стоит в списке дважды');
  P.open('ppl', { flt: '2' });
  if (!/>Марат</.test(defs.ppl.list(P.st))) fault('фильтр не нашёл человека по второму подключению');
  P.open('trf', { tab: 'who' });
  if (count(defs.trf.list(P.st), />Марат</g) !== 1) fault('в «Трафике» один человек стоит дважды');
  P.open('ppl', { sel: '2', f: { qkind: 'link' } });
  if (count(look('прямые ссылки двух подключений'), /data-a="fs:lcon:/g) !== 2) fault('прямую ссылку второго подключения не взять');
  await press('ppl', 'tg', [2]);
  if (named('Марат').rows.some(c => c.enabled)) fault('доступ закрылся не во всех подключениях');
  await press('ppl', 'tg', [2]);

  P.open('ppl', { add: true, f: { name: 'Семья', con: '1', con2: true, _more: true } });
  h = look('новый человек, два подключения');
  if (/data-i="email"/.test(h)) fault('у двух подключений просят одну метку');
  await press('ppl', 'save');
  if (!named('Семья') || named('Семья').rows.length !== 2) fault('человек с двумя подключениями не добавился');
  const was = named('Семья').id;
  await press('ppl', 'edit', [was]);
  P.st.f.con1 = false;
  P.st.f.con3 = true;
  if (!/через разные серверы/.test(look('подключения с разным выходом'))) fault('не сказано, что приложение само не переключится');
  await press('ppl', 'save', [was]);
  if (named('Семья').rows.map(c => c.inbound_id).sort().join() !== '2,3') fault('подключения человека не поменялись');
  P.open('ppl', { sel: String(was) });
  if (!/<h3>Семья</.test(look('карточка по старому номеру'))) fault('карточка потерялась вместе с убранным подключением');
  await press('ppl', 'del', [named('Семья').id]);
  if (named('Семья')) fault('человек удалился не целиком');

  // ── Один человек записан дважды: панель предлагает объединить ─
  const many = n => P.people().filter(c => c.name === n);
  P.open('ppl');
  if (many('Оля').length !== 2 || !/data-a="join"/.test(look('одинаковые имена'))) fault('не предложено объединить записи');
  await press('ppl', 'edit', [3]);
  P.st.f.con1 = true;
  if (!/data-a="with:3"/.test(look('включают подключение, где человек уже есть'))) fault('не сказано, что человек там уже записан');
  await press('ppl', 'join');
  if (!/data-a="ff:j3"/.test(look('объединить одинаковые имена'))) fault('в списке на объединение нет нужного человека');
  await press('ppl', 'merge');
  if (many('Оля').length !== 1 || many('Оля')[0].rows.length !== 2) fault('записи не объединились');
  P.open('ppl');
  if (/data-a="join"/.test(look('после объединения'))) fault('предлагает объединить ещё раз');
  await press('ppl', 'with', [7]);
  look('объединить с другим');
  P.st.f.with = '5';
  if (!/data-a="merge:7"/.test(look('объединить с другим, выбран'))) fault('нет кнопки «Объединить»');
  await press('ppl', 'merge', [7]);
  if (!named('Ноутбук') || named('Ноутбук').rows.length !== 2 || named('Лена, работа')) fault('люди с разными именами не объединились');

  for (const k of ['site', 'behind', 'naive', 'wstls', 'trojan', 'hand']) {
    const n = D.inb.length;
    P.open('con', { add: true });
    await press('con', 'tpl', [k]);
    P.st.f._all = true;
    look('новое подключение ' + k);
    P.st.f.domain = 'new-' + k + '.example.com';
    await press('con', 'save');
    if (D.inb.length !== n + 1) fault('подключение не создалось');
  }
  const ports = D.inb.map(i => i.port).filter(Boolean);
  if (new Set(ports.filter(p => p !== 443)).size !== ports.filter(p => p !== 443).length) fault('два подключения получили один порт: ' + ports);
  P.open('con', { add: true });
  await press('con', 'tpl', ['site']);
  await press('con', 'pick');
  look('подбор сайта');
  await press('con', 'site1', ['pop', 1]);
  await press('con', 'mask', ['own']);
  look('под свой сайт');

  P.open('rel', { add: true, f: { rn: 'Третий' } });
  await press('rel', 'save');
  look('команда установки');

  P.open('ext', { tab: 'out', add: true, f: { key: 'vless://demo', en: 'Новый' } });
  await press('ext', 'saveo');
  await press('ext', 'test', [2]);
  look('проверенный сервер');
  P.open('ext', { tab: 'con', sel: '1' });
  await press('ext', 'ex', [1, 'exit-nl']);
  look('выход выбран');

  P.open('rul', { tab: 'own', add: true, f: { rn: 'Проба', dom: 'domain:example.com' } });
  await press('rul', 'hint', ['ips', 'geoip', 'ru']);
  await press('rul', 'rs');
  await press('rul', 'pre', ['block-adult']);
  P.open('rul', { tab: 'lst' });
  await press('rul', 'edit', [1]);
  if (!/geosite:yandex/.test(look('правка списка'))) fault('содержимое списка не подставилось, сохранение стёрло бы его');
  await press('rul', 'ls', [1]);

  P.open('trf', { f: { _tbl: true } });
  look('трафик числами');
  P.open('stl');
  await press('stl', 'run');
  look('проверка заметности');
  P.open('stl', { tab: 'site', f: { host: 'bad.example' } });
  for (const n of ['one', 'pop', 'nb']) { await press('stl', n); look('сайты, ' + n); }

  P.open('srv');
  for (const n of ['ver', 'upd']) { await press('srv', n); look('сервер, ' + n); }
  await press('srv', 're', ['xray']);
  P.open('srv', { tab: 'set', f: { server_title: 'Финляндия', acme_email: 'new@example.org', server_region: 'ru' } });
  look('настройки изменены');
  await press('srv', 'save');
  if (D.set.server_title !== 'Финляндия') fault('название сервера не сохранилось');
  P.open('srv', { tab: 'set', f: { bk: { name: 'copy.json', text: async () => '{"format":"x"}' }, bkm: 'replace' } });
  look('копия выбрана');
  await press('srv', 'load');
  look('копия загружена');
  P.open('srv', { tab: 'xr', f: { _fine: true, dnsp: 'x', xray_dns: 'https://1.1.1.1/dns-query', acc: true } });
  look('xray, все поля');
  await press('srv', 'xr');
  if (D.set.xray_access_log !== '1') fault('запись посещений не включилась');
  P.open('srv', { tab: 'sec' });
  await settle();
  await press('srv', 'tf');
  look('подключение кода');
  P.st.f.code = '123456';
  await press('srv', 'tfon');
  if (!/a1b2-c3d4/.test(look('запасные коды'))) fault('запасные коды не показаны');
  await press('srv', 'saved');
  P.st.f._off = true;
  look('код включён');
  P.open('srv', { tab: 'sec', f: { p1: 'старый-пароль', p2: 'новый-пароль-1', p3: 'новый-пароль-1' } });
  await press('srv', 'pw');
  P.open('srv', { tab: 'sec', f: { _dev: true, dp: 'пароль' } });
  await settle();
  look('спрашивает пароль');
  await press('srv', 'dcode');
  if (!/panel\.example\.com#K7F2-9QXM-4TRD/.test(look('код для приложения'))) fault('код не показан');
  for (let i = 0; i < 6 && P.st.f._dc; i++) for (const f of ticks) await f();
  if (P.st.f._dc) fault('приложение подключилось, а код всё ещё на экране');
  if (!/Новый телефон/.test(look('приложение подключено'))) fault('нового устройства нет в списке');
  await press('srv', 'doff', ['demo-phone']);
  if (D.dev.devices.some(d => d.id === 'demo-phone')) fault('устройство не отключилось');
  for (const tab of ['log', 'act']) {
    P.open('srv', { tab });
    await settle();
    await settle();
    h = look('сервер/' + tab + ', загружено');
    if (/Загружаю…/.test(h)) fault('так и не загрузилось');
  }
  await press('srv', 'more');
  look('действия, ещё');

  // ── Раздел внутри мастер-приложения ───────────────────────────
  P.open('srv', { tab: 'sec' });
  await settle();
  if (!/data-a="out"/.test(look('вход, обычная панель'))) fault('нет кнопки «Выйти»');
  G.PANEL.start.app = true;
  if (/data-a="out"/.test(look('вход, внутри приложения'))) fault('внутри приложения выходить некуда');
  P.shut();
  if (location.href !== '/dashboard') fault('раздел не закрылся: ' + location.href);
  G.PANEL.start.app = false;

  // ── Сервер замолчал: кнопка не должна крутиться вечно ─────────
  where = 'сервер молчит';
  const mute = o => new Promise((_ok, no) => o.signal.addEventListener('abort', () => no(new Error('стоп'))));
  let tries = 0;
  G.PANEL.fetch = (_u, o) => { tries++; return mute(o); };
  for (const [method, want] of [['GET', 2], ['POST', 1]]) {
    tries = 0;
    const e = await P.api(method, '/api/inbounds/').then(() => null, x => x);
    if (!e || !e.net || tries !== want) fault(`${method}: попыток ${tries}, ошибка ${e && e.message}`);
  }
  // Удаление дошло, а ответ потерялся: повтор отвечает «уже нет», это успех.
  tries = 0;
  G.PANEL.fetch = (_u, o) => ++tries === 1 ? mute(o)
    : Promise.resolve({ ok: false, status: 404, redirected: false, json: async () => ({}) });
  await P.api('DELETE', '/api/inbounds/1').catch(e => fault('удаление: ' + e.message));
  if (tries !== 2) fault('удаление: попыток ' + tries);
  G.PANEL.fetch = DEMO.fetch;

  if (seen < 200) { where = 'обход'; fault('осмотрено экранов: ' + seen + ', должно быть больше'); }
  process.stdout.write(bad.length ? `Ошибок: ${bad.length}\n\n${bad.slice(0, 40).join('\n\n')}\n` : `Осмотрено экранов: ${seen}, ошибок нет\n`);
  process.exit(bad.length ? 1 : 0);
})().catch(e => { process.stdout.write(`${where}: ${e.stack}\n`); process.exit(1); });
