// Выдуманные данные и поддельный сервер: на них проверяется новый вид панели
// (smoke.js) и открывается предпросмотр. Все имена и адреса ненастоящие.
// DEMO.mood: on — всё хорошо, weak — молчит промежуточный, lost — VPN стоит.
'use strict';
(root => {
  const GB = 1073741824;
  const ago = m => new Date(Date.now() - m * 6e4).toISOString(), ahead = d => new Date(Date.now() + d * 864e5).toISOString();
  const copy = x => JSON.parse(JSON.stringify(x));
  const DEMO = root.DEMO = { mood: 'on', delay: 250 };

  const inb = [
    { id: 1, tag: 'vless-reality-k3x9', engine: 'xray', protocol: 'vless', port: 2083, domain: null, tls_enabled: false, transport: 'tcp', transport_config: { path: '/', reality_public_key: 'QmFzZTY0UHVibGljS2V5RXhhbXBsZQ', reality_private_key: 'cHJpdmF0ZQ', reality_dest: 'www.samsung.com:443', reality_server_names: ['www.samsung.com'], reality_short_ids: [''] }, extra_config: {}, enabled: true, exit_tag: null, exit_ru_direct: false, created_at: ago(90000) },
    { id: 2, tag: 'naive-7b1c', engine: 'naive', protocol: 'naive', port: 443, domain: 'photo.example.com', tls_enabled: true, transport: 'tcp', transport_config: { path: '/' }, extra_config: {}, enabled: true, exit_tag: null, exit_ru_direct: false, created_at: ago(80000) },
    { id: 3, tag: 'vless-site-p0q2', engine: 'xray', protocol: 'vless', port: 10001, domain: 'files.example.com', tls_enabled: false, transport: 'ws', transport_config: { path: '/k2m9x4w7q1zz', behind_caddy: true }, extra_config: {}, enabled: true, exit_tag: 'exit-nl', exit_ru_direct: true, created_at: ago(40000) },
    { id: 4, tag: 'ssh-u8d3', engine: 'ssh', protocol: 'ssh', port: 22, domain: null, tls_enabled: false, transport: 'tcp', transport_config: { path: '/' }, extra_config: { auto_disabled_reason: 'на сервере не нашёлся SSH на порту 22' }, enabled: false, exit_tag: null, exit_ru_direct: false, created_at: ago(20000) },
  ];
  const who = [
    ['Аня', 1, 41.2, 2.1, 0, null], ['Марат', 1, 88.4, 6.3, 100, 45], ['Оля', 2, 12.7, .9, 0, 5], ['Дядя Витя', 1, 3.1, .2, 50, null], ['Лена, работа', 3, 57.9, 4.4, 0, 120],
    ['Тимур', 2, 103, 9.8, 100, 30], ['Ноутбук', 1, 21.5, 7.7, 0, null], ['Гость', 4, 0, 0, 0, -2],
    ['<img src=x onerror=alert(1)>', 3, 0, 0, 0, null],       // чужое имя с разметкой: должно остаться просто текстом
    ['Марат', 2, 5.5, .4, 100, 45, 1],       // второе подключение того же Марата: ссылка одна
    ['Оля', 1, 4.2, .3, 0, null],            // та же Оля, но записана отдельно: панель предложит объединить
  ];
  const cl = who.map(([name, ib, down, up, lim, days, same], i) => ({
    id: i + 1, inbound_id: ib, name, uuid: `00000000-0000-4000-8000-00000000000${i}`, username: 'user' + i, email: `user${i}@panel.local`, password: 'demo', flow: ib === 1 ? 'xtls-rprx-vision' : null, has_ssh_key: false,
    expire_at: days === null ? null : ahead(days).slice(0, 19), traffic_limit_up: 0, traffic_limit_down: lim * GB, traffic_used_up: Math.round(up * GB), traffic_used_down: Math.round(down * GB),
    share_token: 'demo-token-' + (same === undefined ? i : same), is_expired: days !== null && days < 0, is_over_limit: lim > 0 && down >= lim, is_active: true, enabled: i !== 3, created_at: ago(70000 - i * 5000),
    link: ib === 4 ? null : `vless://00000000-0000-4000-8000-00000000000${i}@203.0.113.10:2083?security=reality&sni=www.samsung.com#${encodeURIComponent(name)}`,
  }));
  const hist = Array.from({ length: 25 }, (_, i) => {
    const d = new Date(Date.now() - (24 - i) * 36e5);
    d.setMinutes(0, 0, 0);
    const v = (1.1 + Math.sin((d.getHours() - 9) / 24 * 2 * Math.PI)) * 1.6 * (i === 24 ? .3 : 1) + (i * 7 % 5) / 6;
    return { ts: d.toISOString(), up: Math.round(v * .09 * GB), down: Math.round(v * .91 * GB) };
  });
  const relay = (id, name, host, role, o) => Object.assign({
    id, name, host: null, detected_ip: host, public_host: host, role, enabled: true, last_seen: ago(0), agent_version: '7', traffic_up: 3 * GB, traffic_down: 61 * GB, traffic_since: ago(30000),
    quality: 'ok', quality_loss: 0, quality_rtt: 38, quality_bytes: 262144, install_command: `curl -fsSL https://panel.example.com/relay-agent/install/demo-${id} | bash`,
  }, o);
  const relays = [relay(1, 'Первый', '198.51.100.21', 'vpn', {}), relay(2, 'Второй', '198.51.100.44', 'vpn', { quality_rtt: 52, traffic_down: 18 * GB }), relay(3, 'Подписка', '198.51.100.70', 'sub', { traffic_since: null })];
  const R = { target: '203.0.113.10', ports: [2083, 443, 22], panel_https: true, agent_version: '7', probe_size: 262144, variants: true, sub_domain: 'sub.example.net', sub_checked: true, panel_domain: 'panel.example.com' };
  const exits = [
    { id: 1, tag: 'exit-nl', protocol: 'vless', address: '192.0.2.15', port: 443, username: null, enabled: true, name: 'Нидерланды', region: 'intl', security: 'reality', network: 'tcp', sni: 'www.example.org', usable: true, used_by: ['подключение vless-site-p0q2'] },
    { id: 2, tag: 'exit-fi', protocol: 'trojan', address: '192.0.2.80', port: 2087, username: null, enabled: true, name: 'Финляндия', region: 'intl', security: 'tls', network: 'ws', sni: 'fi.example.org', usable: true, used_by: [] },
  ];
  const groups = [{ id: 1, tag: 'grp-eu', name: 'Европа', members: ['exit-nl', 'exit-fi'], enabled: true, usable: true, region: 'intl', used_by: [] }];
  const rules = [
    { id: 1, name: '[security] block-bittorrent', priority: 10, src_inbound_id: null, match_domains: [], match_ips: [], match_protocols: ['bittorrent'], match_ports: null, match_network: null, action: 'block', dst_inbound_id: null, dst_outbound_tag: null, enabled: true, created_at: ago(9000), validation_warnings: [] },
    { id: 2, name: 'Банки напрямую', priority: 50, src_inbound_id: 1, match_domains: ['domain:bank.example', 'domain:pay.example', 'geosite:category-ru'], match_ips: [], match_protocols: [], match_ports: null, match_network: null, action: 'direct', dst_inbound_id: null, dst_outbound_tag: null, enabled: true, created_at: ago(8000), validation_warnings: [] },
    { id: 3, name: 'Через Нидерланды', priority: 60, src_inbound_id: null, match_domains: ['domain:video.example'], match_ips: ['192.0.2.0/24'], match_protocols: [], match_ports: '443', match_network: 'tcp', action: 'outbound', dst_inbound_id: null, dst_outbound_tag: 'exit-nl', enabled: false, created_at: ago(7000), validation_warnings: ['geosite:net-takogo'] },
  ];
  const pre = { has_xray_inbounds: true, presets: [['block-bittorrent', true], ['block-ads-trackers', false], ['block-adult', false]].map(([id, enabled]) => ({ id, title: id, description: '', enabled })) };
  const split = [
    { id: 1, name: 'Российские сайты', list_type: 'domain', action: 'direct', source_url: null, entry_count: 2, last_updated: null, enabled: true, content: 'geosite:category-ru\ngeosite:yandex' },
    { id: 2, name: 'Реклама', list_type: 'domain', action: 'block', source_url: 'https://lists.example.org/ads.txt', entry_count: 14210, last_updated: ago(200), enabled: false, content: 'domain:ads.example' },
  ];
  const set = { server_title: 'Германия', panel_domain: 'panel.example.com', acme_email: 'admin@example.org', server_ip: '', server_region: 'intl', xray_log_level: 'warning', xray_domain_strategy: 'IPIfNonMatch', xray_api_port: '10085', xray_dns: '', xray_dns_query_strategy: 'UseIP', xray_access_log: '0' };
  const tf = { enabled: false, recovery_left: 0 };
  const devices = [
    { id: 'demo-phone', name: 'Телефон', kind: 'phone', created_at: ago(9000), last_seen_at: ago(12), last_ip: '192.0.2.7', current: false },
    { id: 'demo-pc', name: '<b>root</b>', kind: 'pc', created_at: ago(3000), last_seen_at: null, last_ip: null, current: false },
  ];
  let joins = 0;                    // через сколько опросов «подключится» новое устройство
  const deed = (id, m, action, target_name, details, username, ip) => ({ id, timestamp: ago(m), username: username === undefined ? 'admin' : username, action, target_type: null, target_id: null, target_name, ip: ip || '192.0.2.7', details: details || null });
  const audit = [
    deed(14, 2, 'device.add', 'Телефон'), deed(13, 3, 'client.toggle', 'Аня', { enabled: true, device: 'Телефон' }),
    deed(12, 4, 'auth.login'), deed(11, 30, 'client.update', 'Марат', { fields: ['traffic_limit_down'] }), deed(10, 95, 'client.reset_traffic', 'Оля'), deed(9, 700, 'service.restart', 'xray', { ok: true, message: 'Xray перезапущен' }),
    deed(8, 1500, 'auth.login_failed', null, { reason: 'bad_credentials' }, '<b>root</b>', '198.51.100.99'), deed(7, 1600, 'client.toggle', 'Дядя Витя', { enabled: false }), deed(6, 3000, 'settings.update', null, { keys: ['xray_dns', 'panel_domain'] }),
    deed(5, 4000, 'inbound.create', 'naive-7b1c', { protocol: 'naive', port: 443 }), deed(4, 5000, 'relay.settings', 'variants=on'), deed(3, 6000, 'xray.update', 'xray', { version: '25.10.15', ok: false, reason: 'timeout' }), deed(2, 7000, 'inbound.toggle', 'ssh-u8d3', { enabled: false }, null), deed(1, 8000, 'thing.create', 'неизвестное'),
  ];
  const LOG = '2026/12/30 14:02:11 [Info] config loaded\n2026/12/30 14:02:12 [Info] listening TCP on 0.0.0.0:2083\n2026/12/30 14:02:12 [Warning] core: Xray 25.10.15 started\n2026/12/30 14:20:41 [Warning] rejected <script>: invalid request user id\n';
  const HOSTS = [['www.samsung.com', 21], ['www.microsoft.com', 34], ['www.nvidia.com', 40], ['www.lenovo.com', 58]];

  const nextId = a => Math.max(0, ...a.map(x => x.id)) + 1;
  const byId = (a, id) => a.find(x => String(x.id) === String(id));
  const drop = (a, id) => { const i = a.findIndex(x => String(x.id) === String(id)); if (i >= 0) a.splice(i, 1); };
  const ok = x => [200, Object.assign({ ok: true, apply_id: 'demo' }, x)];
  const mates = id => { const t = (byId(cl, id) || {}).share_token; return cl.filter(x => x.share_token === t); };      // все подключения человека
  const counted = () => inb.map(i => Object.assign({}, i, { client_count: cl.filter(c => c.inbound_id === i.id).length }));
  const join = (b, ids) => {        // новый человек в этих подключениях
    const first = nextId(cl);
    ids.forEach(i => cl.push(Object.assign({}, cl[0], {
      id: nextId(cl), inbound_id: i, name: b.name, traffic_used_up: 0, traffic_used_down: 0, traffic_limit_down: b.traffic_limit_down || 0,
      expire_at: b.expire_days ? ahead(b.expire_days) : null, created_at: ago(0), share_token: 'demo-new-' + first,
    })));
    return first;
  };
  const link = i => ({ id: i.id, tag: i.tag, engine: i.engine, protocol: i.protocol, port: i.port, enabled: i.enabled, can_exit: i.engine === 'xray', exit_tag: i.exit_tag, exit_ru_direct: i.exit_ru_direct, exit_broken: false, region: 'intl' });

  // [метод, адрес, ответ]. Скобки в адресе приходят в ответ по порядку.
  const API = [
    ['GET', '/api/inbounds/', counted],
    ['POST', '/api/inbounds/reality-keys', () => ({ private_key: 'bmV3LXByaXZhdGU', public_key: 'bmV3LXB1YmxpYy1rZXk' })],
    ['GET', '/api/inbounds/(\\d+)/secret', () => ({ probe_resistance_secret: 'tajna.example' })],
    ['POST', '/api/inbounds/(\\d+)/toggle', (b, id) => { const i = byId(inb, id); i.enabled = !i.enabled; i.extra_config = {}; return ok({ enabled: i.enabled }); }],
    ['POST', '/api/inbounds/', b => { const i = Object.assign({ id: nextId(inb), extra_config: {}, enabled: true, exit_tag: null, exit_ru_direct: false, created_at: ago(0) }, b); inb.push(i); return ok({ id: i.id }); }],
    ['PUT', '/api/inbounds/(\\d+)', (b, id) => { Object.assign(byId(inb, id), b); return ok({ id: +id }); }],
    ['DELETE', '/api/inbounds/(\\d+)', (b, id) => { drop(inb, id); cl.slice().forEach(c => { if (String(c.inbound_id) === id) drop(cl, c.id); }); return ok(); }],

    ['GET', '/api/clients/', () => cl],
    ['POST', '/api/clients/inbound/(\\d+)', (b, ib) => ok({ id: join(b, [+ib]) })],
    ['POST', '/api/clients/person', b => ok({ id: join(b, b.inbound_ids) })],
    ['POST', '/api/clients/merge', b => ok({ ids: b.groups.map(g => {
      const a = g.map(mates), c = a[0][0];
      a.slice(1).forEach(rows => rows.forEach(x => Object.assign(x, { name: c.name, share_token: c.share_token })));
      return c.id;
    }) })],
    ['POST', '/api/clients/(\\d+)/toggle', (b, id) => { const a = mates(id), on = !a.some(c => c.enabled); a.forEach(c => { c.enabled = on; }); return ok({ enabled: on }); }],
    ['POST', '/api/clients/(\\d+)/reset-traffic', (b, id) => { mates(id).forEach(c => Object.assign(c, { traffic_used_up: 0, traffic_used_down: 0, is_over_limit: false })); return ok(); }],
    ['POST', '/api/clients/(\\d+)/rotate-token', (b, id) => { const t = 'demo-' + Date.now(); mates(id).forEach(c => { c.share_token = t; }); return ok(); }],
    ['PUT', '/api/clients/(\\d+)', (b, id) => {
      const { expire_days: n, inbound_ids: ids, ...rest } = b, c = Object.assign(byId(cl, id), rest), a = mates(id);
      a.forEach(x => Object.assign(x, { name: c.name, traffic_limit_up: c.traffic_limit_up, traffic_limit_down: c.traffic_limit_down }, n ? { expire_at: ahead(n), is_expired: false } : {}));
      if (!ids) return ok({ id: +id });
      ids.filter(i => !a.some(x => x.inbound_id === i)).forEach(i => cl.push(Object.assign({}, c, { id: nextId(cl), inbound_id: i, traffic_used_up: 0, traffic_used_down: 0 })));
      a.filter(x => !ids.includes(x.inbound_id)).forEach(x => drop(cl, x.id));
      return ok({ id: (byId(cl, id) || cl.find(x => x.share_token === c.share_token)).id });
    }],
    ['DELETE', '/api/clients/(\\d+)', (b, id) => { mates(id).forEach(c => drop(cl, c.id)); return ok(); }],

    ['GET', '/api/system/status', () => ({ panel: { version: 'предпросмотр' }, xray: { name: 'xray', active: DEMO.mood !== 'lost', version: '25.10.15' }, caddy: { name: 'caddy', active: true, api_reachable: true }, system: { platform: 'Linux', load_avg: [.31, .4, .42], disk_total: 40 * GB, disk_used: 16.4 * GB } })],
    ['GET', '/api/system/server-ip', () => ({ detected: '203.0.113.10', configured: set.server_ip })],
    ['GET', '/api/system/traffic-history', () => hist],
    ['GET', '/api/system/settings', () => set],
    ['PUT', '/api/system/settings', b => { Object.assign(set, b); return ok(); }],
    ['GET', '/api/system/firewall', () => ({ available: true, active: true, default_in: 'deny', allowed_ports: [{ port: '22', proto: 'tcp', action: 'ALLOW' }, { port: '80', proto: 'tcp', action: 'ALLOW' }, { port: '443', proto: null, action: 'ALLOW' }, { port: '2083', proto: 'tcp', action: 'ALLOW' }] })],
    ['GET', '/api/system/apply-status/.*', () => ({ status: 'ok' })],
    ['GET', '/api/system/xray/versions', () => ({ current: '25.10.15', latest: '25.12.8', update_available: true })],
    ['POST', '/api/system/xray/update', () => ok({ message: 'Xray обновлён до v25.12.8' })],
    ['POST', '/api/system/restart/(xray|caddy)', () => { DEMO.mood = 'on'; return ok({ message: 'OK' }); }],
    ['GET', '/api/system/2fa/status', () => tf],
    ['POST', '/api/system/2fa/setup', () => ({ secret: 'JBSWY3DPEHPK3PXP', uri: 'otpauth://totp/Codex:admin?secret=JBSWY3DPEHPK3PXP&issuer=Codex' })],
    ['POST', '/api/system/2fa/enable', () => { Object.assign(tf, { enabled: true, recovery_left: 8 }); return ok({ recovery_codes: ['a1b2-c3d4', 'e5f6-g7h8', 'j9k1-m2n3', 'p4q5-r6s7'] }); }],
    ['POST', '/api/system/2fa/disable', () => { Object.assign(tf, { enabled: false, recovery_left: 0 }); return ok(); }],
    ['GET', '/api/devices/', () => { if (joins && !--joins) devices.push({ id: 'demo-' + Date.now(), name: 'Новый телефон', kind: 'phone', created_at: ago(0), last_seen_at: ago(0), last_ip: '192.0.2.9', current: false }); return { domain: set.panel_domain, devices }; }],
    ['POST', '/api/devices/code', b => { if (!b.password) return [400, { error: 'Неверный пароль' }]; joins = 4; return { code: 'K7F2-9QXM-4TRD', text: set.panel_domain + '#K7F2-9QXM-4TRD', expires_in: 120 }; }],
    ['DELETE', '/api/devices/(.+)', (b, id) => { drop(devices, id); return ok(); }],
    ['GET', '/api/system/logs/.*', () => ({ log: LOG })],
    ['GET', '/api/system/audit-logs', (b, q) => { const a = audit.filter(e => e.action.startsWith(q.get('action') || '') && (!q.get('user') || e.username === q.get('user'))), o = +q.get('offset') || 0; return { total: a.length, entries: a.slice(o, o + 8) }; }],
    ['POST', '/api/backup/import', () => ok({ created_inbounds: 1, skipped_inbounds: 3, created_clients: 2, skipped_clients: 0, created_exits: 0, created_rules: 0, errors: ['inbound \'x\' пропущен: порт занят'], apply_ids: { xray: 'demo' } })],

    ['GET', '/api/relays/', () => Object.assign({}, R, { relays: relays.map(r => DEMO.mood === 'weak' && r.id === 2 ? Object.assign({}, r, { last_seen: ago(47) }) : Object.assign({}, r, r.last_seen ? { last_seen: ago(0) } : {})) })],
    ['PUT', '/api/relays/sub-domain', b => { Object.assign(R, { sub_domain: b.domain, sub_checked: false }); return ok({ sub_domain: b.domain }); }],
    ['POST', '/api/relays/sub-check', () => { R.sub_checked = true; return ok({ message: 'Подписка открывается' }); }],
    ['PUT', '/api/relays/settings', b => { R.variants = b.variants; return ok(); }],
    ['POST', '/api/relays/(\\d+)/reset-traffic', (b, id) => { Object.assign(byId(relays, id), { traffic_up: 0, traffic_down: 0, traffic_since: ago(0) }); return ok(); }],
    ['POST', '/api/relays/', b => { const r = relay(nextId(relays), b.name || 'Новый', null, b.role, { host: b.host || null, public_host: b.host || null, last_seen: null, traffic_since: null, quality: null, quality_loss: null, quality_rtt: null, quality_bytes: null }); relays.push(r); return ok({ id: r.id }); }],
    ['PUT', '/api/relays/(\\d+)', (b, id) => { Object.assign(byId(relays, id), b); return ok(); }],
    ['DELETE', '/api/relays/(\\d+)', (b, id) => { drop(relays, id); return ok(); }],

    ['GET', '/api/exits/', () => ({ server_region: set.server_region, exits, groups, inbounds: inb.map(link) })],
    ['POST', '/api/exits/parse', b => /^(vless|trojan|vmess|ss):\/\//.test(b.link) ? { protocol: 'vless', address: '192.0.2.99', port: 443, name: 'Германия', region: 'intl', security: 'reality', network: 'tcp', sni: 'www.example.org' } : [400, { error: 'Это не ключ: он начинается с vless://, trojan:// или ss://' }]],
    ['POST', '/api/exits/(\\d+)/test', (b, id) => id === '2' ? { ok: false, error: 'сервер не ответил за 10 секунд' } : { ok: true, ms: 143, ip: '192.0.2.15', country: 'NL' }],
    ['PUT', '/api/exits/inbound/(\\d+)', (b, id) => { Object.assign(byId(inb, id), b); return ok(); }],
    ['POST', '/api/exits/groups', b => { const g = Object.assign({ id: nextId(groups), tag: 'grp-' + Date.now(), enabled: true, usable: true, region: 'intl', used_by: [] }, b); groups.push(g); return ok({ id: g.id }); }],
    ['PUT', '/api/exits/groups/(\\d+)', (b, id) => { Object.assign(byId(groups, id), b); return ok({ id: +id }); }],
    ['DELETE', '/api/exits/groups/(\\d+)', (b, id) => { drop(groups, id); return ok(); }],
    ['POST', '/api/(?:exits|outbounds)/', b => { const e = Object.assign({}, exits[0], { id: nextId(exits), tag: b.tag || 'exit-' + Date.now(), name: b.name || b.tag, region: b.region || 'intl', used_by: [] }); exits.push(e); return ok({ id: e.id }); }],
    ['PUT', '/api/exits/(\\d+)', (b, id) => { const { link: _, ...rest } = b; Object.assign(byId(exits, id), rest); return ok({ id: +id }); }],
    ['DELETE', '/api/exits/(\\d+)', (b, id) => { drop(exits, id); return ok(); }],

    ['GET', '/api/routing/', () => rules],
    ['POST', '/api/routing/', b => { const r = Object.assign({ id: nextId(rules), enabled: true, created_at: ago(0), validation_warnings: [] }, b); rules.push(r); return ok({ id: r.id }); }],
    ['PUT', '/api/routing/(\\d+)', (b, id) => { Object.assign(byId(rules, id), b); return ok({ id: +id }); }],
    ['DELETE', '/api/routing/(\\d+)', (b, id) => { drop(rules, id); return ok(); }],
    ['GET', '/api/security/presets', () => pre],
    ['POST', '/api/security/presets/([^/]+)/(enable|disable)', (b, id, what) => { pre.presets.find(p => p.id === id).enabled = what === 'enable'; return ok(); }],
    ['GET', '/api/split-tunnel/', () => split.map(({ content, ...x }) => x)],
    ['GET', '/api/split-tunnel/(\\d+)', (b, id) => byId(split, id)],
    ['POST', '/api/split-tunnel/(\\d+)/refresh', (b, id) => { byId(split, id).last_updated = ago(0); return ok(); }],
    ['POST', '/api/split-tunnel/', b => { const l = Object.assign({ id: nextId(split), enabled: true, last_updated: null, entry_count: (b.content || '').split('\n').filter(Boolean).length }, b); split.push(l); return ok({ id: l.id }); }],
    ['PUT', '/api/split-tunnel/(\\d+)', (b, id) => { Object.assign(byId(split, id), b); return ok({ id: +id }); }],
    ['DELETE', '/api/split-tunnel/(\\d+)', (b, id) => { drop(split, id); return ok(); }],

    ['POST', '/api/stealth/self-check', () => ({ server_ip: '203.0.113.10', findings: [{ level: 'ok', title: 'Порт 443 отвечает как обычный сайт', detail: 'Посторонний видит страницу, а не VPN.' }, { level: 'warn', title: 'Открыт порт 8080', detail: 'Закройте его, если он не нужен.' }, { level: 'info', title: 'Reality: www.samsung.com', detail: 'Сайт доступен и подходит.' }] })],
    ['POST', '/api/stealth/target', b => b.host.includes('bad') ? { host: b.host, ok: false, problems: ['нет TLS 1.3'] } : { host: b.host, ok: true, ms: 27, pluses: ['TLS 1.3', 'HTTP/2'] }],
    ['POST', '/api/stealth/popular', () => ({ results: HOSTS.map(([host, ms]) => ({ host, ms, ok: true, pluses: ['TLS 1.3'] })) })],
    ['POST', '/api/stealth/neighbors', () => ({ scanned: 254, total: 254, partial: false, candidates: [{ host: 'shop.example.org', ms: 3, dest: '203.0.113.44:443', dns_match: true }] })],
    ['POST', '.*', () => ok()],
  ].map(([m, p, f]) => [m, new RegExp('^' + p + '$'), f]);

  DEMO.fetch = async (url, o) => {
    if (DEMO.delay) await new Promise(r => setTimeout(r, DEMO.delay));
    const [path, query] = String(url).split('?'), method = (o && o.method) || 'GET';
    const body = o && typeof o.body === 'string' ? JSON.parse(o.body) : {};
    let status = 404, data = { error: 'В предпросмотре такого нет: ' + method + ' ' + path };
    for (const [m, re, f] of API) {
      const g = m === method && re.exec(path);
      if (!g) continue;
      const r = path.endsWith('/audit-logs') ? f(body, new URLSearchParams(query)) : f(body, ...g.slice(1));
      // Ответ с кодом ошибки записан парой [код, данные].
      [status, data] = Array.isArray(r) && r.length === 2 && typeof r[0] === 'number' ? r : [200, r];
      break;
    }
    data = copy(data);
    return { ok: status < 400, status, redirected: false, url: path, json: async () => data };
  };
})(typeof window === 'undefined' ? globalThis : window);
