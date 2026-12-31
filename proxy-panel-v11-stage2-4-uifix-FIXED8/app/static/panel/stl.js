// Раздел «Заметность»: как сервер выглядит снаружи и какой сайт лучше
// изображать. Проверка идёт по кнопке; последний итог помнит браузер, чтобы
// на соте главного экрана было что показать.
'use strict';
(() => {
  const { ui, esc, api } = P;
  const KEY = 'coc-stl';
  let last = null;
  try { last = JSON.parse(localStorage.getItem(KEY)); } catch (_) { /* нет или испорчен */ }
  if (!last || !Array.isArray(last.findings)) last = null;
  const MARK = { bad: 'r', warn: 'o', info: '', ok: 'y' };
  const count = l => last ? last.findings.filter(f => f.level === l).length : 0;

  // ── Проверка ──────────────────────────────────────────────────
  function checkList() {
    if (!last) return ui.nt('Здесь ещё ничего не проверяли. Панель посмотрит на сервер чужими глазами: какие порты открыты, что видит посторонний, хорошо ли подобран сайт для маскировки.');
    return last.findings.map(f => ui.ev(MARK[f.level] || '', esc(f.title), esc(f.detail || ''))).join('') || ui.nt('Замечаний нет.');
  }
  const run = () => ui.big('Проверить сейчас', 'run', 'Смотрю снаружи|Готово');

  // ── Сайт для маскировки ───────────────────────────────────────
  let rows = null, note = '';
  const row = r => `<div class="rw"><i class="mk ${r.ok ? 'y' : 'r'}"></i><span class="nm">${esc(r.host)}<small>${r.ok ? 'Подходит' + (r.pluses && r.pluses.length ? ', ' + esc(r.pluses.join(', ')) : '') : 'Не подходит: ' + esc((r.problems || []).join('; ') || 'не ответил')}</small></span>`
    + `${r.ms != null ? `<em class="x">${r.ms} мс</em>` : ''}${r.ok ? `<button type="button" class="alt" data-a="cp:${esc(r.host)}" data-w="Копирую|Готово">Скопировать</button>` : ''}</div>`;
  function siteList() {
    return `<div class="tools">${ui.inp('host', '', { placeholder: 'Свой вариант: www.example.com', 'aria-label': 'Сайт для проверки', inputmode: 'url' })}${ui.big('Проверить', 'one', 'Проверяю|Готово')}</div>`
      + `<div class="bt">${ui.alt('Проверить крупные сайты', 'pop', 'Проверяю|Готово')}${ui.alt('Найти соседей сервера', 'nb', 'Ищу, до 20 секунд|Готово')}</div>`
      + (note ? ui.nt(note) : '') + (rows ? rows.map(row).join('') || ui.nt('Подходящих не нашлось.') : '');
  }
  const why = () => '<h3>Зачем это</h3>' + ui.nt('Подключение «Под известный сайт» снаружи выглядит как заход на этот сайт. Нужен сайт с современным шифрованием, который не заблокирован.')
    + ui.nt('<b>Крупные известные сайты надёжнее.</b> Малоизвестные у части операторов замирают: текст идёт, картинки и страницы нет.')
    + ui.nt('Сменить сайт: Подключения → выбрать подключение → Изменить → «Какой сайт изображать». Там же есть кнопка «Подобрать другой».');

  P.sec('stl', {
    title: 'Заметность',
    tabs: [['chk', 'Проверка'], ['site', 'Сайт для маскировки']],
    list: st => st.tab === 'site' ? siteList() + (P.phone ? why() : '') : checkList() + (P.phone ? run() : ''),
    side: st => P.phone ? '' : st.tab === 'site' ? why() : '<h3>Как вас видно</h3>'
      + ui.nt('Панель смотрит на сервер так, как его видит сканер блокировок. Занимает до 20 секунд, на работу людей не влияет.')
      + (last ? ui.ft('Последняя проверка', P.when(last.t)) : '') + run(),
    val: () => !last ? 'не проверяли' : count('bad') ? 'есть проблема' : count('warn') ? 'есть совет' : 'всё хорошо',
    on: {
      async run() {
        const r = await api('POST', '/api/stealth/self-check');
        last = { t: new Date().toISOString(), findings: r.findings || [] };
        try { localStorage.setItem(KEY, JSON.stringify(last)); } catch (_) { /* не запомнится, не страшно */ }
        P.redraw();
      },
      async one() {
        const h = String(P.val('host', '') || '').trim();
        if (!h) throw new Error('Впишите адрес сайта');
        rows = [await api('POST', '/api/stealth/target', { host: h })];
        note = '';
        P.render();
      },
      async pop() {
        const r = await api('POST', '/api/stealth/popular');
        rows = (r.results || []).sort((a, b) => b.ok - a.ok);
        note = '';
        P.render();
      },
      async nb() {
        const r = await api('POST', '/api/stealth/neighbors');
        if (r.error) throw new Error(r.error);
        rows = (r.candidates || []).map(c => ({ host: c.host, ms: c.ms, ok: true, pluses: ['сосед сервера', ...(c.dns_match ? [] : ['имя ведёт на другой адрес'])] }));
        note = `Проверено ${r.scanned} адресов из ${r.total}${r.partial ? ', остальные не успели: можно повторить' : ''}. Соседи малоизвестны, это вариант для опытных.`;
        P.render();
      },
      cp: ([h]) => P.copy(h),
    },
  });
})();
