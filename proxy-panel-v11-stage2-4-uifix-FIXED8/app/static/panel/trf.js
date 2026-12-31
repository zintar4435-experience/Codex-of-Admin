// Раздел «Трафик»: сколько прошло за сутки по часам и кто сколько потратил.
'use strict';
(() => {
  const { D, ui, esc, bytes } = P;
  const MB = 1048576, GB = 1073741824;
  const used = c => (c.traffic_used_up || 0) + (c.traffic_used_down || 0);
  const H = () => D.hist || [];
  const sum = f => H().reduce((n, x) => n + f(x), 0);
  const both = x => (x.up || 0) + (x.down || 0);

  // ── За сутки ──────────────────────────────────────────────────
  const two = n => String(n).padStart(2, '0');
  const hm = (iso, add) => { const d = new Date(P.dt(iso).getTime() + (add || 0) * 36e5); return two(d.getHours()) + ':' + two(d.getMinutes()); };
  /** Верх графика: ближайшее круглое число, чтобы подпись читалась. */
  function top(m) {
    const u = m >= GB ? GB : MB, x = m / u;
    return ([1, 2, 4, 5, 10, 20, 50, 100, 200, 500, 1000].find(n => x <= n) || Math.ceil(x)) * u;
  }
  function dayView(st) {
    const h = H(), all = sum(both);
    if (!all) return ui.nt('За последние сутки через сервер ничего не проходило.');
    const m = top(Math.max(...h.map(both))), last = h.length - 1;
    return `<div class="sum"><b>${bytes(all)}</b><span>к людям ${bytes(sum(x => x.down || 0))}, от людей ${bytes(sum(x => x.up || 0))}</span></div>`
      + `<div class="cht"><span class="yl">${bytes(m)} в час</span><div class="bars">`
      + h.map((x, i) => `<button type="button" data-h="${i}" aria-label="${hm(x.ts)}: ${bytes(both(x))}"><i style="height:${both(x) / m * 100}%"></i></button>`).join('')
      + `</div><div class="tip"></div><div class="ax">${[0, 6, 12, 18].filter(i => i < last).map(i => `<span>${hm(h[i].ts)}</span>`).join('')}<span>сейчас</span></div></div>`
      + ui.fold('tbl', 'Показать числами', () => h.slice().reverse().map(x => ui.ft(`${hm(x.ts)}–${hm(x.ts, 1)}`, bytes(both(x)))).join(''))
      + (st.f._tbl ? '' : ui.nt('Панель записывает трафик раз в минуту, у NaiveProxy раз в пять. Последний столбик ещё растёт.'));
  }
  /** Подсказка над столбиком: наводят мышью, пальцем или клавишей Tab. */
  function hint(e, pan) {
    const T = P.$('.tip', pan);
    if (!T) return;
    const b = e.type !== 'mouseleave' && e.target.closest && e.target.closest('[data-h]'), x = b && H()[+b.dataset.h];
    if (!x) { T.style.display = 'none'; return; }
    T.innerHTML = `${hm(x.ts)}–${hm(x.ts, 1)}<br><b>${bytes(both(x))}</b><br>к людям ${bytes(x.down)}<br>от людей ${bytes(x.up)}`;
    T.style.display = 'block';
    const W = T.parentNode.offsetWidth, half = T.offsetWidth / 2 + 4;
    T.style.left = Math.max(half, Math.min(W - half, b.offsetLeft + b.offsetWidth / 2)) + 'px';
  }

  // ── По людям ──────────────────────────────────────────────────
  const rank = () => (D.cl || []).filter(c => used(c) > 0).sort((a, b) => used(b) - used(a));
  function who() {
    const a = rank(), m = a.length ? used(a[0]) : 1, none = (D.cl || []).length - a.length;
    if (!a.length) return ui.nt('Пока никто ничего не скачал.');
    return a.map(c => `<div class="rw"><button type="button" class="nm" data-a="to:ppl::${c.id}">${esc(c.name)}<small>${esc(P.conName(c.inbound_id))}</small></button>`
      + `<em class="w3 x">${ui.bar(used(c) / m * 100)}</em><em class="w1 rt">${bytes(used(c))}</em></div>`).join('')
      + ui.nt('Считается с последнего обнуления.' + (none ? ` Ещё ${P.plu(none, 'человек', 'человека', 'человек')} без трафика.` : ''));
  }

  P.sec('trf', {
    title: 'Трафик',
    tabs: [['day', 'За сутки'], ['who', 'По людям']],
    need: st => st.tab === 'who' ? ['cl', 'inb'] : ['hist', 'cl'],
    poll: ['hist', 'cl'],
    list: st => st.tab === 'who' ? who() : dayView(st),
    side(st) {
      const a = rank().slice(0, 5);
      if (st.tab === 'who' || P.phone || !a.length) return '';
      return '<h3>Больше всех скачали</h3>' + a.map(c => `<div class="rw"><button type="button" class="nm" data-a="to:ppl::${c.id}">${esc(c.name)}</button><em>${bytes(used(c))}</em></div>`).join('')
        + '<span class="hlp">С последнего обнуления, а не за сутки.</span>' + `<div class="bt">${ui.alt('Все люди', 'tab:who')}</div>`;
    },
    val: () => D.hist ? (sum(both) ? bytes(sum(both)) + ' за сутки' : 'за сутки пусто') : '',
    after(st, pan) {
      if (pan._tip) return;
      pan._tip = true;
      ['mouseover', 'focusin', 'click'].forEach(t => pan.addEventListener(t, e => hint(e, pan)));
      pan.addEventListener('mouseleave', e => hint(e, pan));
    },
  });
})();
