'use strict';
// Tela principal: mapa da infraestrutura. Servidores (com agente) + serviços manuais em
// redes; ligações descobertas pelos agentes + conexões manuais. Arrastar move o nó (posição
// salva no painel); clicar abre o painel lateral com o que o card mostrava.
// Depende de app.js (h, fill, api, ip, ipMask, icon, toast, modal, askPassword, timeEl, STATUS…).

const KIND_LABEL = { db: 'Banco de dados', cache: 'Cache', web: 'Web / proxy', proxy: 'Proxy reverso', ssh: 'SSH', queue: 'Fila', search: 'Busca',
  docker: 'Docker', files: 'Arquivos', voip: 'VoIP', metrics: 'Métricas', vpn: 'VPN', mail: 'E-mail', dns: 'DNS', app: 'Aplicação / API',
  cloud: 'Nuvem / CDN', gpu: 'GPU' };
const GROUP_KIND = { edge: 'Borda / CDN', overlay: 'Overlay (Swarm/K8s)', vpc: 'Rede privada (VPC)', local: 'Rede local', custom: 'Outra' };
const GROUP_COLOR = { edge: '#f6821f', overlay: '#4cc2ff', vpc: '#3fb950', local: '#a371f7', custom: '#8b98a8' };
const PROTO_PORT = { postgresql: 5432, mysql: 3306, redis: 6379, mongodb: 27017, http: 80, https: 443, grpc: 50051, ssh: 22, amqp: 5672, kafka: 9092 };
Object.assign(SVC_ICONS, {
  cloud: 'M7 18h11a4 4 0 0 0 .7-7.9A6 6 0 0 0 7.1 9 4.5 4.5 0 0 0 7 18z',
  gpu: 'M4 7h16v10H4z M8 7V4 M12 7V4 M16 7V4 M8 20v-3 M12 20v-3 M16 20v-3 M8 10h8v4H8z',
  proxy: 'M4 12h6 M14 12h6 M10 8l4 4-4 4 M4 6v12 M20 6v12',
});
Object.assign(SVC_COLOR, { cloud: '#f6821f', gpu: '#a371f7', proxy: '#4cc2ff' });

// Estado da tela.
//   data     resposta de /api/netmap (o que os agentes viram + o "canvas" salvo)
//   net      rede filtrada na barra ('' = todas, '-' = sem rede, ou o id da rede)
//   selected nó aberto no painel lateral;  linking: criação de conexão em andamento
//   view     zoom/deslocamento {k, x, y};  pos: posição de cada nó no "mundo"
//   pinned   nós com posição escolhida pelo usuário (o layout automático não mexe)
//   dirtyPos posições arrastadas ainda não gravadas no painel
//   ctr      container aberto no painel lateral (nome; o servidor é o selected)
//   ctrOpen  servidores com os containers expandidos no mapa (lembrado no navegador)
//   ctrFold  grupos de containers recolhidos no painel;  ctrSearch: busca na lista
//   live     containers relidos por SSH depois de uma ação {id: {at, list}}: valem até o agente enviar algo mais novo
const map = { data: null, net: '', search: '', selected: null, linking: null, view: null, pos: {}, dirtyPos: {}, pinned: new Set(),
  ctr: null, ctrOpen: new Set(), ctrFold: new Set(), ctrSearch: '', live: {} };
try { map.ctrOpen = new Set(JSON.parse(localStorage.getItem('sentinela-ctr') || '[]')); } catch (e) { /* sem storage: tudo recolhido */ }

function showDashboard() {
  const stats = h('div', { class: 'stats' });
  const chips = h('div', { class: 'net-chips', role: 'toolbar', 'aria-label': 'Filtrar por rede' });
  const search = h('input', { type: 'search', placeholder: 'Buscar nome, IP ou tag…', 'aria-label': 'Buscar no mapa',
    oninput: e => { map.search = e.target.value.toLowerCase(); drawMap(); } });
  const eye = h('button', { class: 'btn eye', type: 'button', onclick: () => {
    showIPs = !showIPs;
    try { localStorage.setItem('sentinela-ips', showIPs ? '1' : '0'); } catch (e) { /* sem storage */ }
    applyIPs();
  } });
  const addMenu = h('div', { class: 'menu' },
    h('button', { class: 'btn primary', type: 'button', 'aria-haspopup': 'menu', onclick: e => e.currentTarget.parentElement.classList.toggle('open') }, '+ Adicionar'),
    h('div', { class: 'menu-list', role: 'menu' },
      h('button', { role: 'menuitem', onclick: () => { closeMenus(); serverForm(); } }, icon2('server'), ' Servidor (com SSH)'),
      h('button', { role: 'menuitem', onclick: () => { closeMenus(); serviceModal(); } }, icon2('db'), ' Serviço (banco, API, CDN…)'),
      h('button', { role: 'menuitem', onclick: () => { closeMenus(); groupModal(); } }, icon2('cloud'), ' Rede (VPC, overlay, borda…)'),
      h('button', { role: 'menuitem', onclick: () => { closeMenus(); startLinking(); } }, icon2('app'), ' Conexão entre dois nós')));
  const side = h('aside', { class: 'side', 'aria-live': 'polite' });
  const stage = h('div', { class: 'stage' });
  fill(app,
    h('header', { class: 'top' },
      h('div', { class: 'brand' }, 'Senti', h('b', null, 'nela')), stats, h('div', { class: 'spacer' }), search, eye, addMenu,
      h('button', { class: 'btn', onclick: () => historyModal() }, 'Histórico'),
      h('button', { class: 'btn', onclick: settingsModal }, 'Configurações'),
      h('button', { class: 'btn', onclick: async () => { await api('POST', '/api/logout'); boot(); } }, 'Sair')),
    h('div', { class: 'netbar' }, chips, h('span', { class: 'linkhint', hidden: true })),
    h('div', { class: 'workspace' }, stage, side));
  map.el = { stats, chips, side, stage };
  document.addEventListener('click', e => { if (!e.target.closest('.menu')) closeMenus(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && map.linking) stopLinking(); });
  applyIPs();
  refresh = async () => {
    try {
      const [srv, m] = await Promise.all([api('GET', '/api/servers'), api('GET', '/api/netmap')]);
      servers = srv; map.data = m;
      for (const s of servers) {
        const l = map.live[s.id], got = s.report ? new Date(s.report.collected_at).getTime() : Infinity;
        if (!l) continue;
        // o que o agente já coletou depois da releitura/ação deixa de ser reaplicado
        if (got >= (l.at || 0)) { delete l.list; delete l.services; }
        if (got >= (l.imgAt || 0)) delete l.images;
        if (s.report && (l.list || l.images)) applyLive(s, l); else delete map.live[s.id];
      }
      for (const [id, p] of Object.entries(m.canvas.pos || {})) if (!map.dirtyPos[id]) { map.pos[id] = p; map.pinned.add(id); }
      // não redesenha o painel enquanto a busca de containers tem o foco (perderia o que está sendo digitado)
      const keep = focusKey();
      drawStats(); drawChips(); drawMap(); if (map.selected && !document.activeElement?.classList.contains('ctr-search')) drawSide();
      restoreFocus(keep);
    } catch (e) { /* tenta de novo no próximo ciclo */ }
  };
  refresh();
  pollTimer = setInterval(() => { if (!map.dragging) refresh(); }, 15000);
}
const closeMenus = () => document.querySelectorAll('.menu.open').forEach(m => m.classList.remove('open'));

function drawStats() {
  const on = servers.filter(s => s.status === 'online').length;
  const off = servers.filter(s => s.status === 'offline' || s.reachable === false).length;
  const scored = servers.filter(s => s.score);
  const avg = scored.length ? Math.round(scored.reduce((a, s) => a + s.score.value, 0) / scored.length) : null;
  fill(map.el.stats,
    h('span', { class: 'stat' }, h('b', null, servers.length), 'servidores'),
    h('span', { class: 'stat' }, h('b', { class: 'ok' }, on), 'no ar'),
    h('span', { class: 'stat' }, h('b', { class: off ? 'bad' : '' }, off), 'fora do ar'),
    avg != null ? h('span', { class: 'stat' }, h('b', null, avg), 'segurança média') : null);
}

// ---------- modelo: junta o que os agentes viram com o que o usuário desenhou ----------

// model() junta numa estrutura só o que os agentes descobriram (servidores, máquinas vistas
// na rede, conexões detectadas) e o que o usuário desenhou (serviços, redes, conexões
// manuais, rede escolhida para cada nó). É recalculado a cada desenho: é barato e evita
// estado duplicado.
function model() {
  const m = map.data, c = m.canvas;
  const nodes = new Map();
  m.nodes.forEach(n => nodes.set(n.id, { ...n, type: n.known ? 'server' : 'ghost', kind: n.known ? 'server' : 'unknown' }));
  c.services.forEach(s => nodes.set(s.id, { id: s.id, name: s.name, type: 'service', kind: s.kind, ips: s.host ? [s.host] : [], networks: [], svc: s }));
  // Redes: grupos com nome + redes privadas descobertas (CIDR) que nenhum grupo assumiu.
  const groups = c.groups.map(g => ({ ...g, color: g.color || GROUP_COLOR[g.kind], named: true }));
  const claimed = new Set(groups.map(g => g.cidr).filter(Boolean));
  m.networks.filter(n => !claimed.has(n)).forEach(n => groups.push({ id: 'net:' + n, name: 'Rede privada', cidr: n, kind: 'vpc', color: GROUP_COLOR.vpc }));
  const byCidr = new Map(groups.filter(g => g.cidr).map(g => [g.cidr, g.id]));
  for (const n of nodes.values()) {
    n.group = c.node_net[n.id] || (n.networks || []).map(x => byCidr.get(x)).find(Boolean) || '';
  }
  const edges = [
    ...m.edges.map(e => ({ ...e, id: 'auto:' + e.from + e.to + e.port, auto: true, protocol: 'tcp' })),
    ...c.links.map(l => { const [svc, kind] = serviceFor(l.port, l.protocol); return { ...l, service: l.label || svc, kind, manual: true, count: 0 }; }),
  ].filter(e => nodes.has(e.from) && nodes.has(e.to));
  return { nodes, groups, edges };
}

// Nome e ícone de uma conexão manual a partir da porta (5432 → PostgreSQL) ou do protocolo.
function serviceFor(port, proto) {
  const known = { 22: ['SSH', 'ssh'], 80: ['HTTP', 'web'], 443: ['HTTPS', 'web'], 3306: ['MySQL', 'db'], 5432: ['PostgreSQL', 'db'], 27017: ['MongoDB', 'db'],
    6379: ['Redis', 'cache'], 11211: ['Memcached', 'cache'], 5672: ['RabbitMQ', 'queue'], 9092: ['Kafka', 'queue'], 9200: ['Elasticsearch', 'search'],
    2375: ['Docker API', 'docker'], 2376: ['Docker API', 'docker'], 2377: ['Docker Swarm', 'docker'], 8080: ['HTTP alt', 'web'], 50051: ['gRPC', 'app'] };
  if (known[port]) return known[port];
  return [(proto || 'tcp').toUpperCase() + ' ' + port, proto === 'http' || proto === 'https' ? 'web' : 'app'];
}

// ---------- barra de redes ----------

function drawChips() {
  const { nodes, groups } = model();
  const count = id => [...nodes.values()].filter(n => (id === '' ? true : id === '-' ? !n.group : n.group === id)).length;
  const chip = (id, label, color, extra) => h('button', { class: 'net-chip' + (map.net === id ? ' on' : ''), type: 'button', 'aria-pressed': String(map.net === id),
    style: color ? '--chip:' + color : null, onclick: () => { map.net = map.net === id && id !== '' ? '' : id; drawChips(); drawMap(); } },
    color ? h('i', { class: 'dot', style: 'background:' + color }) : null, label, h('small', null, count(id)), extra);
  fill(map.el.chips,
    chip('', 'Todas as redes'),
    groups.map(g => chip(g.id, [g.name, g.cidr ? h('span', { class: 'mono' }, ' ', ip(g.cidr)) : null], g.color)),
    count('-') ? chip('-', 'Sem rede', '#5d6b7c') : null,
    h('button', { class: 'net-chip add', type: 'button', onclick: () => groupModal() }, '+ Rede'));
}

// ---------- desenho ----------

const NODE_R = 30;
// Posições: o que o usuário arrastou fica onde ele pôs. O resto é arrumado por rede: cada
// rede é um bloco; dentro dele, colunas por "camada" (quem conecta à esquerda, quem recebe à
// direita), para as ligações correrem num sentido só e não cruzarem por cima dos nós.
function autoLayout(nodes, groups, edges) {
  const order = [...groups.map(g => g.id), ''];
  const CW = 190, RH = 132, GAP = 120, MAXW = 1700;
  const out = new Map(), inc = new Map();
  edges.forEach(e => { (out.get(e.from) || out.set(e.from, []).get(e.from)).push(e.to); (inc.get(e.to) || inc.set(e.to, []).get(e.to)).push(e.from); });
  // camada = maior distância de uma origem (ignora ciclos: no máximo 6 passos)
  const layer = new Map();
  const depth = (id, seen) => {
    if (layer.has(id)) return layer.get(id);
    if (seen.has(id) || seen.size > 6) return 0;
    seen.add(id);
    const d = Math.max(0, ...(inc.get(id) || []).map(p => depth(p, seen) + 1));
    seen.delete(id); layer.set(id, d); return d;
  };
  let x = 0, y = 0, rowH = 0;
  order.forEach(gid => {
    const all = [...nodes.values()].filter(n => n.group === gid);
    const free = all.filter(n => !map.pinned.has(n.id));
    if (!free.length) return;
    const pinned = all.filter(n => map.pinned.has(n.id));
    // camadas relativas dentro da rede
    const cols = new Map();
    free.forEach(n => {
      const isolated = !(out.get(n.id) || inc.get(n.id));
      const L = isolated ? 99 : Math.min(depth(n.id, new Set()), 5);
      (cols.get(L) || cols.set(L, []).get(L)).push(n);
    });
    const keys = [...cols.keys()].sort((a, b) => a - b);
    const w = keys.length * CW, hgt = Math.max(...keys.map(k => cols.get(k).length)) * RH;
    let ox, oy;
    if (pinned.length) {
      ox = Math.max(...pinned.map(n => map.pos[n.id].x)) + CW; oy = Math.min(...pinned.map(n => map.pos[n.id].y));
    } else {
      if (x > 0 && x + w > MAXW) { x = 0; y += rowH + GAP; rowH = 0; }
      ox = x; oy = y; x += w + GAP; rowH = Math.max(rowH, hgt);
    }
    keys.forEach((k, ci) => {
      const list = cols.get(k).sort((a, b) => (a.type === 'server' ? 0 : a.type === 'service' ? 1 : 2) - (b.type === 'server' ? 0 : b.type === 'service' ? 1 : 2) || a.name.localeCompare(b.name));
      const colH = list.length * RH;
      list.forEach((n, i) => { map.pos[n.id] = { x: ox + ci * CW, y: oy + (hgt - colH) / 2 + i * RH }; });
    });
  });
}

function drawMap() {
  if (!map.data) return;
  const { nodes, groups, edges } = model();
  autoLayout(nodes, groups, edges);
  const visible = n => (map.net === '' || (map.net === '-' ? !n.group : n.group === map.net)) &&
    (!map.search || [n.name, ...(n.ips || []), ...((servers.find(s => s.id === n.id) || {}).tags || [])].join(' ').toLowerCase().includes(map.search));
  const shown = new Set([...nodes.values()].filter(visible).map(n => n.id));

  const svg = sv('svg', { class: 'map-svg' + (map.linking ? ' linking' : ''), role: 'application', 'aria-label': 'Mapa da infraestrutura' },
    sv('defs', null,
      sv('marker', { id: 'arr', viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse' }, sv('path', { d: 'M0 0L10 5L0 10z', fill: 'context-stroke' })),
      sv('pattern', { id: 'grid', width: 32, height: 32, patternUnits: 'userSpaceOnUse' }, sv('path', { d: 'M32 0H0V32', fill: 'none', class: 'grid-line' }))));
  const world = sv('g', { class: 'world' });
  svg.append(sv('rect', { x: -1e5, y: -1e5, width: 2e5, height: 2e5, fill: 'url(#grid)', class: 'grid-bg' }), world);

  // Áreas das redes: retângulo que envolve os nós de cada rede.
  groups.forEach(g => {
    const members = [...nodes.values()].filter(n => n.group === g.id && shown.has(n.id));
    const pts = members.map(n => map.pos[n.id]);
    // Containers abertos em arco sobem acima do servidor: o quadro cresce para não cobrir o título.
    const lift = Math.max(0, ...members.map(n => map.ctrOpen.has(n.id) ? orbitHeight(n.id) : 0));
    if (!pts.length) return;
    const xs = pts.map(p => p.x), ys = pts.map(p => p.y);
    const minW = Math.max(180, g.name.length * 8.2 + 40);
    let x = Math.min(...xs) - 90, w = Math.max(...xs) - Math.min(...xs) + 180;
    if (w < minW) { x -= (minW - w) / 2; w = minW; }
    const y = Math.min(...ys) - 82 - lift, hh = Math.max(...ys) - Math.min(...ys) + 172 + lift;
    world.append(sv('g', { class: 'zone', style: '--zone:' + g.color },
      sv('rect', { x, y, width: w, height: hh, rx: 18 }),
      sv('text', { x: x + 16, y: y + 24, class: 'zone-name' }, g.name),
      sv('text', { x: x + 16, y: y + 40, class: 'zone-kind' }, (GROUP_KIND[g.kind] || '').toUpperCase(),
        g.cidr ? [sv('tspan', null, '  ·  '), sv('tspan', { class: 'zone-cidr ip', 'data-ip': g.cidr }, showIPs ? g.cidr : ipMask(g.cidr))] : null)));
  });

  // Ligações
  const pair = new Map();
  edges.filter(e => shown.has(e.from) && shown.has(e.to)).forEach(e => {
    const a = map.pos[e.from], b = map.pos[e.to];
    const pk = [e.from, e.to].sort().join('|'), k = pair.get(pk) || 0; pair.set(pk, k + 1);
    const dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy) || 1;
    const bend = (k % 2 ? -1 : 1) * (18 + Math.floor(k / 2) * 44) * (e.from < e.to ? 1 : -1);
    const sx = a.x + dx / len * (NODE_R + 4), sy = a.y + dy / len * (NODE_R + 4), ex = b.x - dx / len * (NODE_R + 8), ey = b.y - dy / len * (NODE_R + 8);
    const cx = (sx + ex) / 2 - dy / len * bend, cy = (sy + ey) / 2 + dx / len * bend;
    const t = [0.5, 0.34, 0.66, 0.24, 0.76][k % 5], u = 1 - t;
    const mx = u * u * sx + 2 * u * t * cx + t * t * ex, my = u * u * sy + 2 * u * t * cy + t * t * ey;
    const color = SVC_COLOR[e.kind] || SVC_COLOR.app;
    const label = e.manual ? (e.label || e.service) + (e.label ? '' : '') : e.service.replace(/ \((\d+)\)$/, ' $1');
    const sub = (e.protocol || 'tcp').toUpperCase() + ' ' + e.port;
    const lw = Math.max(label.length, sub.length) * 6.6 + 40;
    const g = sv('g', { class: 'link' + (e.external ? ' ext' : '') + (e.manual ? ' manual' : ''), style: 'color:' + color, tabindex: 0, role: 'button',
      'aria-label': label + ', ' + sub + (e.manual ? ' (manual)' : ' (detectada)') },
      sv('title', null, (e.manual ? 'Conexão cadastrada' : 'Conexão detectada pelo agente') + (e.external ? ' · pela internet' : '') + ' · ' + sub + (e.process ? ' · ' + e.process : '') + (e.count ? ' · ' + e.count + ' conexão(ões)' : '')),
      sv('path', { d: `M${sx},${sy} Q${cx},${cy} ${ex},${ey}`, class: 'link-hit' }),
      sv('path', { d: `M${sx},${sy} Q${cx},${cy} ${ex},${ey}`, class: 'link-line', stroke: color, 'marker-end': 'url(#arr)' }),
      e.auto && !e.external ? sv('circle', { r: 2.6, class: 'pulse', fill: color }, sv('animateMotion', { dur: '2.4s', repeatCount: 'indefinite', path: `M${sx},${sy} Q${cx},${cy} ${ex},${ey}` })) : null,
      sv('rect', { x: mx - lw / 2, y: my - 17, width: lw, height: 34, rx: 9, class: 'link-tag' }),
      svIcon(e.kind, mx - lw / 2 + 15, my, 15, color),
      sv('text', { x: mx - lw / 2 + 28, y: my - 3, class: 'link-name' }, label),
      sv('text', { x: mx - lw / 2 + 28, y: my + 11, class: 'link-sub' }, sub));
    const openLink = () => linkInfo(e, nodes);
    g.addEventListener('click', ev => { ev.stopPropagation(); openLink(); });
    g.addEventListener('keydown', ev => { if (ev.key === 'Enter') openLink(); });
    world.append(g);
  });

  // Nós (as órbitas vão numa camada por cima, para o clique não cair no nó vizinho)
  const orbits = sv('g');
  const stColor = { online: 'var(--ok)', offline: 'var(--bad)', pending: 'var(--warn)', no_agent: 'var(--muted)' };
  [...nodes.values()].filter(n => shown.has(n.id)).forEach(n => {
    const p = map.pos[n.id], s = servers.find(x => x.id === n.id);
    const ring = n.type === 'server' ? stColor[n.status] : n.type === 'service' ? (SVC_COLOR[n.kind] || 'var(--accent)') : 'var(--line)';
    const score = s && s.score ? s.score.value : null;
    const g = sv('g', { class: 'mnode ' + n.type + (map.selected === n.id ? ' sel' : '') + (map.linking && map.linking.from === n.id ? ' from' : ''),
      transform: `translate(${p.x},${p.y})`, tabindex: 0, role: 'button', 'data-fk': 'n:' + n.id, 'aria-label': n.name + (n.status ? ', ' + STATUS[n.status] : '') },
      sv('title', null, n.type === 'ghost' ? 'Máquina vista na rede, não cadastrada' : n.name),
      sv('circle', { r: NODE_R + 6, class: 'halo' }),
      n.type === 'service' ? sv('rect', { x: -NODE_R, y: -NODE_R, width: NODE_R * 2, height: NODE_R * 2, rx: 14, class: 'body', style: 'stroke:' + ring })
        : sv('circle', { r: NODE_R, class: 'body', style: 'stroke:' + ring }),
      svIcon(n.type === 'server' ? 'server' : n.type === 'ghost' ? 'unknown' : n.kind, 0, 0, 26, n.type === 'ghost' ? 'var(--muted)' : 'var(--text)'),
      n.type === 'server' && n.status === 'online' ? sv('circle', { cx: 22, cy: -22, r: 5, class: 'live' }) : null,
      score != null ? sv('g', { class: 'badge ' + scoreClass(score) }, sv('rect', { x: 14, y: 14, width: 28, height: 18, rx: 9 }), sv('text', { x: 28, y: 27 }, score)) : null,
      sv('text', { y: NODE_R + 20, class: 'mname' }, n.type === 'ghost' ? 'não cadastrada' : n.name),
      n.ips && n.ips[0] ? sv('text', { y: NODE_R + 35, class: 'mip ip', 'data-ip': n.ips[0] }, showIPs ? n.ips[0] : ipMask(n.ips[0]))
        : n.type === 'service' ? sv('text', { y: NODE_R + 35, class: 'mip' }, KIND_LABEL[n.kind] || n.kind) : null);
    makeDraggable(g, n, svg);
    g.addEventListener('keydown', ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); nodeClick(n); } });
    world.append(g);
    const cs = s && s.report && s.report.docker.installed ? s.report.docker.containers : [];
    if (cs.length) g.orbit = drawOrbit(orbits, n, s, p, cs);
  });
  world.append(orbits);

  const empty = !nodes.size ? h('div', { class: 'map-empty' }, h('h2', null, 'Nenhum servidor ainda'),
    h('p', null, 'Cadastre o primeiro servidor: o painel testa o acesso antes de salvar e instala o agente, que descobre a rede sozinho.'),
    h('button', { class: 'btn primary', onclick: () => serverForm() }, '+ Novo servidor')) : null;
  const zoomBar = h('div', { class: 'zoom-bar' },
    h('button', { class: 'btn small', title: 'Aproximar', 'aria-label': 'Aproximar', onclick: () => zoomBy(1 / 1.25) }, '+'),
    h('button', { class: 'btn small', title: 'Afastar', 'aria-label': 'Afastar', onclick: () => zoomBy(1.25) }, '−'),
    h('button', { class: 'btn small', title: 'Encaixar tudo', 'aria-label': 'Encaixar tudo', onclick: () => fitView(true) }, '⤢'));
  const legend = h('div', { class: 'legend' },
    h('span', null, h('i', { class: 'lg l-auto' }), 'detectada pelo agente'),
    h('span', null, h('i', { class: 'lg l-manual' }), 'cadastrada'),
    h('span', null, h('i', { class: 'lg l-ext' }), 'pela internet'),
    h('span', null, 'Arraste para mover · roda do mouse: zoom'));
  fill(map.el.stage, svg, zoomBar, legend, empty);
  map.svg = svg; map.world = world;
  if (!map.view) fitView(false); else applyView();
  enablePanZoom(svg);
}

// Foco do teclado sobrevive aos redesenhos (refresh de 15 s, abrir/voltar de container):
// cada elemento clicável relevante tem data-fk; depois de redesenhar, o foco volta para ele.
function focusKey() { const el = document.activeElement; return el && el.dataset ? el.dataset.fk || null : null; }
function restoreFocus(k) {
  if (!k) return;
  const el = [...document.querySelectorAll('[data-fk]')].find(e => e.dataset.fk === k);
  if (el && document.activeElement !== el) el.focus({ preventScroll: true });
}

// ---------- vista (zoom/arraste do fundo) ----------

function bounds() {
  const ps = Object.values(map.pos);
  if (!ps.length) return { x: 0, y: 0, w: 800, h: 500 };
  // Servidor com containers expandidos ganha a margem do arco mais externo (mesma conta do desenho).
  const e = Object.keys(map.pos).map(id => map.ctrOpen.has(id) ? orbitHeight(id) + 40 : 0);
  const x0 = Math.min(...ps.map((p, i) => p.x - Math.max(140, e[i]))), x1 = Math.max(...ps.map((p, i) => p.x + Math.max(140, e[i])));
  const y0 = Math.min(...ps.map((p, i) => p.y - Math.max(130, e[i]))), y1 = Math.max(...ps.map((p, i) => p.y + Math.max(130, e[i])));
  return { x: x0, y: y0, w: x1 - x0, h: y1 - y0 };
}
function fitView(animate) {
  const r = map.el.stage.getBoundingClientRect(), b = bounds();
  const k = Math.min(r.width / b.w, r.height / b.h, 1.4);
  map.view = { k, x: r.width / 2 - (b.x + b.w / 2) * k, y: r.height / 2 - (b.y + b.h / 2) * k };
  applyView(animate);
}
function applyView(animate) {
  if (!map.world) return;
  map.world.style.transition = animate ? 'transform .25s ease' : '';
  map.world.setAttribute('transform', `translate(${map.view.x},${map.view.y}) scale(${map.view.k})`);
  map.svg.querySelector('.grid-bg').setAttribute('transform', `translate(${map.view.x % (32 * map.view.k)},${map.view.y % (32 * map.view.k)}) scale(${map.view.k})`);
}
function zoomBy(f, cx, cy) {
  const r = map.el.stage.getBoundingClientRect(); cx = cx ?? r.width / 2; cy = cy ?? r.height / 2;
  const k = Math.min(3, Math.max(0.2, map.view.k / f));
  map.view.x = cx - (cx - map.view.x) * k / map.view.k; map.view.y = cy - (cy - map.view.y) * k / map.view.k; map.view.k = k;
  applyView();
}
// Arrastar o fundo move a vista; um clique sem arrastar no fundo fecha o painel lateral.
// Os nós tratam o próprio pointerdown (makeDraggable), por isso o fundo os ignora.
function enablePanZoom(svg) {
  svg.addEventListener('wheel', e => { e.preventDefault(); const r = svg.getBoundingClientRect(); zoomBy(e.deltaY > 0 ? 1.12 : 1 / 1.12, e.clientX - r.left, e.clientY - r.top); }, { passive: false });
  let pan = null;
  svg.addEventListener('pointerdown', e => {
    if (e.target.closest('.mnode, .link, .cnode, .ctr-badge')) return;
    pan = { x: e.clientX, y: e.clientY, vx: map.view.x, vy: map.view.y, moved: false }; svg.setPointerCapture(e.pointerId); svg.classList.add('panning');
  });
  svg.addEventListener('pointermove', e => {
    if (!pan) return;
    if (Math.abs(e.clientX - pan.x) + Math.abs(e.clientY - pan.y) > 3) pan.moved = true;
    map.view.x = pan.vx + e.clientX - pan.x; map.view.y = pan.vy + e.clientY - pan.y; applyView();
  });
  const end = () => { if (pan && !pan.moved && !map.linking) { map.selected = null; drawSide(); drawMap(); } pan = null; svg.classList.remove('panning'); };
  svg.addEventListener('pointerup', end); svg.addEventListener('pointercancel', () => { pan = null; svg.classList.remove('panning'); });
}

// ---------- arrastar nós ----------

let posTimer = null;
// Arrastar um nó: abaixo de 4 px conta como clique (abre o painel / escolhe o lado da conexão).
// As posições arrastadas são gravadas em lote 600 ms depois de soltar.
function makeDraggable(g, n, svg) {
  g.addEventListener('pointerdown', e => {
    e.stopPropagation();
    const start = { x: e.clientX, y: e.clientY, px: map.pos[n.id].x, py: map.pos[n.id].y };
    let moved = false;
    g.setPointerCapture(e.pointerId);
    const move = ev => {
      const dx = (ev.clientX - start.x) / map.view.k, dy = (ev.clientY - start.y) / map.view.k;
      if (!moved && Math.abs(dx) + Math.abs(dy) < 4) return;
      moved = true; map.dragging = true;
      map.pos[n.id] = { x: Math.round(start.px + dx), y: Math.round(start.py + dy) };
      g.setAttribute('transform', `translate(${map.pos[n.id].x},${map.pos[n.id].y})`);
      if (g.orbit) g.orbit.setAttribute('transform', `translate(${map.pos[n.id].x - start.px},${map.pos[n.id].y - start.py})`);
      g.classList.add('dragging');
    };
    const up = () => {
      g.removeEventListener('pointermove', move); g.removeEventListener('pointerup', up);
      map.dragging = false;
      if (!moved) { nodeClick(n); return; }
      map.dirtyPos[n.id] = map.pos[n.id]; map.pinned.add(n.id);
      drawMap();
      clearTimeout(posTimer);
      posTimer = setTimeout(savePositions, 600);
    };
    g.addEventListener('pointermove', move); g.addEventListener('pointerup', up);
  });
}
async function savePositions() {
  const batch = map.dirtyPos; map.dirtyPos = {};
  if (!Object.keys(batch).length) return;
  try { await api('PUT', '/api/canvas/pos', batch); } catch (e) { toast('Não salvei a posição: ' + e.message, true); Object.assign(map.dirtyPos, batch); }
}

// ---------- seleção e conexões ----------

function nodeClick(n) {
  if (map.linking) {
    if (!map.linking.from) { map.linking.from = n.id; setHint('Agora clique no destino (o serviço que recebe a conexão). Esc cancela.'); drawMap(); return; }
    if (map.linking.from === n.id) return;
    const from = map.linking.from; stopLinking(); linkModal(from, n.id); return;
  }
  map.selected = n.id; map.ctr = null; drawMap(); drawSide();
  // No celular o painel cobre a parte de baixo: traz o nó escolhido para cima, à vista.
  if (innerWidth <= 760 && map.view && map.pos[n.id]) {
    const r = map.el.stage.getBoundingClientRect();
    map.view.x = r.width / 2 - map.pos[n.id].x * map.view.k; map.view.y = r.height * 0.22 - map.pos[n.id].y * map.view.k;
    applyView(true);
  }
}
function startLinking(from) {
  map.linking = { from: from || null };
  setHint(from ? 'Clique no destino (o serviço que recebe a conexão). Esc cancela.' : 'Clique na origem da conexão (quem conecta). Esc cancela.');
  drawMap();
}
function stopLinking() { map.linking = null; setHint(''); drawMap(); }
function setHint(t) {
  const el = document.querySelector('.linkhint'); if (!el) return;
  el.hidden = !t; fill(el, t, t ? h('button', { class: 'btn small', onclick: stopLinking }, 'Cancelar') : null);
}
const nodeName = id => { const n = map.data && model().nodes.get(id); return n ? (n.type === 'ghost' ? (n.ips[0] || id) : n.name) : id; };

function linkModal(from, to) {
  const port = h('input', { type: 'number', min: 1, max: 65535, required: true, placeholder: 'ex.: 5432' });
  const proto = h('select', null, ['tcp', 'udp', 'http', 'https', 'grpc', 'ws', 'postgresql', 'mysql', 'redis', 'mongodb', 'amqp', 'kafka', 'ssh'].map(p => h('option', { value: p }, p.toUpperCase())));
  const label = h('input', { type: 'text', maxlength: 40, placeholder: 'opcional, ex.: API → banco' });
  proto.addEventListener('change', () => { if (!port.value && PROTO_PORT[proto.value]) port.value = PROTO_PORT[proto.value]; });
  const err = h('div', { class: 'error', hidden: true });
  const form = h('form', { onsubmit: async e => {
    e.preventDefault(); err.hidden = true;
    const p = ['postgresql', 'mysql', 'redis', 'mongodb', 'amqp', 'kafka', 'ssh'].includes(proto.value) ? 'tcp' : proto.value;
    try {
      await api('POST', '/api/canvas/links', { from, to, port: +port.value, protocol: p, label: label.value || (p !== proto.value ? proto.value.toUpperCase() : '') });
      close(); toast('Conexão criada.'); refresh();
    } catch (ex) { err.textContent = ex.message; err.hidden = false; }
  } },
    h('p', null, h('b', null, nodeName(from)), ' → ', h('b', null, nodeName(to))),
    h('div', { class: 'row' }, h('label', { class: 'field' }, h('span', null, 'Protocolo'), proto), h('label', { class: 'field' }, h('span', null, 'Porta de destino'), port)),
    h('label', { class: 'field' }, h('span', null, 'Rótulo'), label),
    h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Só desenha e documenta a ligação no painel: nada é alterado nos servidores.'),
    err, h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', onclick: () => close() }, 'Cancelar'), h('button', { class: 'btn primary' }, 'Criar conexão')));
  const close = modal('Nova conexão', form);
}

function linkInfo(e, nodes) {
  const del = e.manual ? h('button', { class: 'btn danger', onclick: async () => {
    if (!confirm('Apagar esta conexão do mapa?')) return;
    try { await api('DELETE', '/api/canvas/links/' + e.id.replace('lnk:', '')); close(); refresh(); } catch (ex) { toast(ex.message, true); }
  } }, 'Apagar conexão') : null;
  const close = modal('Conexão', h('div', null,
    h('table', null, h('tbody', null,
      h('tr', null, h('th', null, 'De'), h('td', null, nodeName(e.from))),
      h('tr', null, h('th', null, 'Para'), h('td', null, nodeName(e.to))),
      h('tr', null, h('th', null, 'Serviço'), h('td', null, icon2(e.kind), ' ', e.service)),
      h('tr', null, h('th', null, 'Protocolo e porta'), h('td', { class: 'mono' }, (e.protocol || 'tcp').toUpperCase() + ' ' + e.port)),
      h('tr', null, h('th', null, 'Origem'), h('td', null, e.manual ? 'cadastrada no painel' : 'detectada pelo agente' + (e.process ? ' (processo ' + e.process + ', ' + e.count + ' conexões abertas)' : ''))),
      h('tr', null, h('th', null, 'Caminho'), h('td', null, e.external ? 'pela internet (IP público)' : 'rede interna')))),
    h('div', { class: 'form-actions' }, del)));
}

// ---------- painel lateral ----------

function drawSide() {
  const side = map.el.side;
  if (!map.selected || !map.data) { side.classList.remove('open'); fill(side); return; }
  const { nodes, groups, edges } = model();
  const n = nodes.get(map.selected);
  if (!n) { map.selected = null; side.classList.remove('open'); return; }
  side.classList.add('open');
  const conns = edges.filter(e => e.from === n.id || e.to === n.id);
  const netSel = h('select', { 'aria-label': 'Rede deste nó', onchange: async e => {
    try { await api('PUT', '/api/canvas/node-net', { node: n.id, group: e.target.value }); map.pinned.delete(n.id); delete map.pos[n.id]; await api('PUT', '/api/canvas/pos', { [n.id]: { x: 0, y: 0, reset: true } }).catch(() => {}); refresh(); } catch (ex) { toast(ex.message, true); }
  } }, h('option', { value: '' }, '(rede descoberta / nenhuma)'), groups.filter(g => g.named).map(g => h('option', { value: g.id, selected: (map.data.canvas.node_net[n.id] || '') === g.id }, g.name)));
  const head = h('div', { class: 'side-head' },
    h('div', { class: 'side-icon ' + n.type }, svgIcon(n.type === 'server' ? 'server' : n.type === 'ghost' ? 'unknown' : n.kind)),
    h('div', { class: 'side-title' }, h('h2', null, n.type === 'ghost' ? 'Máquina não cadastrada' : n.name),
      h('div', { class: 'muted' }, n.type === 'server' ? 'Servidor' : n.type === 'service' ? KIND_LABEL[n.kind] || 'Serviço' : 'Vista na rede pelos agentes')),
    h('button', { class: 'x', 'aria-label': 'Fechar painel', onclick: () => { map.selected = null; drawSide(); drawMap(); } }, '×'));
  const connList = h('div', { class: 'side-sec' }, h('h4', null, 'Conexões (' + conns.length + ')'),
    conns.length ? h('ul', { class: 'conn-list' }, conns.map(e => h('li', { onclick: () => linkInfo(e, nodes) },
      icon2(e.kind), h('span', null, h('b', null, e.service), h('small', { class: 'muted' }, e.from === n.id ? ' → ' + nodeName(e.to) : ' ← ' + nodeName(e.from))),
      h('small', { class: 'mono' }, (e.protocol || 'tcp').toUpperCase() + ' ' + e.port + (e.manual ? ' · manual' : ''))))) : h('p', { class: 'muted' }, 'Nenhuma conexão.'),
    n.type !== 'ghost' ? h('button', { class: 'btn small', onclick: () => startLinking(n.id) }, '+ Conectar a outro nó') : null);
  const netBlock = n.type !== 'ghost' ? h('div', { class: 'side-sec' }, h('h4', null, 'Rede'), netSel) : null;

  if (n.type === 'server') {
    const s = servers.find(x => x.id === n.id);
    const c = map.ctr && s && s.report ? s.report.docker.containers.find(x => x.name === map.ctr) : null;
    if (c) { fill(side, containerSide(s, c)); applyIPs(); return; }
    map.ctr = null;
    fill(side, head, s ? serverSide(s) : null, connList, netBlock);
  } else if (n.type === 'service') {
    const sv0 = n.svc;
    fill(side, head,
      h('div', { class: 'side-sec' }, h('table', null, h('tbody', null,
        sv0.host ? h('tr', null, h('th', null, 'Endereço'), h('td', { class: 'mono' }, ip(sv0.host), sv0.port ? ':' + sv0.port : '')) : null,
        h('tr', null, h('th', null, 'Tipo'), h('td', null, KIND_LABEL[sv0.kind] || sv0.kind)),
        sv0.notes ? h('tr', null, h('th', null, 'Notas'), h('td', null, sv0.notes)) : null))),
      connList, netBlock,
      h('div', { class: 'side-actions' },
        h('button', { class: 'btn', onclick: () => serviceModal(sv0) }, 'Editar'),
        h('button', { class: 'btn danger', onclick: async () => {
          if (!confirm('Apagar o serviço "' + sv0.name + '" e as conexões dele?')) return;
          try { await api('DELETE', '/api/canvas/services/' + sv0.id.replace('svc:', '')); map.selected = null; refresh(); } catch (ex) { toast(ex.message, true); }
        } }, 'Apagar')));
  } else {
    fill(side, head,
      h('div', { class: 'side-sec' }, h('p', null, 'Endereço: ', h('span', { class: 'mono' }, ip(n.ips[0]))),
        h('p', { class: 'muted' }, 'Um dos seus servidores enxerga esta máquina na mesma rede privada, mas ela não está cadastrada no painel.'),
        h('button', { class: 'btn primary', onclick: () => serverForm(null, n.ips[0]) }, 'Cadastrar como servidor')),
      connList);
  }
  applyIPs();
}

const svgIcon = kind => { const el = icon('copy'); el.firstChild.setAttribute('d', SVC_ICONS[kind] || SVC_ICONS.app); el.setAttribute('width', 26); el.setAttribute('height', 26); return el; };

// O que o card mostrava, no painel lateral.
function serverSide(s) {
  const r = s.report;
  let statusText = STATUS[s.status], statusCls = s.status;
  if (s.status === 'no_agent' && s.reachable != null) {
    statusText += s.reachable ? ' · porta SSH responde' : ' · porta SSH não responde';
    statusCls = s.reachable ? 'no_agent' : 'offline';
  }
  const chips = [];
  if (r) {
    chips.push(h('span', { class: 'chip ' + (r.firewall.active ? 'good' : 'badc') }, r.firewall.active ? '✓ Firewall ' + r.firewall.kind : '✗ Sem firewall'));
    chips.push(h('span', { class: 'chip ' + (r.fail2ban.active ? 'good' : 'badc') }, r.fail2ban.active ? '✓ Fail2ban' : '✗ Sem fail2ban'));
    if (r.docker.installed) {
      const up = r.docker.containers.filter(c => c.state === 'running').length;
      chips.push(h('span', { class: 'chip' }, r.docker.running ? 'Docker ' + up + '/' + r.docker.containers.length : 'Docker parado'));
    }
    if (r.updates.security > 0) chips.push(h('button', { class: 'chip badc', type: 'button', 'data-fk': 'upd:' + s.id, title: 'Ver e aplicar as atualizações de segurança', onclick: () => updatesModal(s) }, r.updates.security + ' atualiz. de segurança ›'));
    if (r.updates.reboot_required) chips.push(h('span', { class: 'chip warnc', title: 'Alguma atualização (kernel, bibliotecas) só vale depois de reiniciar o servidor. O painel não reinicia sozinho.' }, 'Reinício pendente'));
  }
  s.tags.forEach(t => chips.push(h('span', { class: 'chip tag' }, '#' + t)));
  const ll = s.last_login;
  return h('div', null,
    h('div', { class: 'side-sec' },
      h('div', { class: 'side-status' }, h('span', { class: 'status ' + statusCls }, h('i', { class: 'dot' }), statusText),
        s.score ? h('button', { class: 'score ' + scoreClass(s.score.value), title: 'Ver o que compõe a nota', onclick: () => detailModal(s.id, 'seg') },
          h('b', null, s.score.value), h('small', null, 'segurança')) : null),
      h('div', { class: 'addr' }, h('span', { class: 'mono muted' }, s.user + '@', ip(s.host), ':' + s.port),
        iconCopy('copy', 'Copiar comando SSH', () => 'ssh -p ' + s.port + ' ' + s.user + '@' + s.host),
        s.has_password || s.has_key ? iconCopy('key', s.has_password ? 'Copiar senha' : 'Copiar chave privada', async () => {
          const c = await getSecrets(s, 'copy'); return c && (c.password || c.private_key);
        }) : null),
      r ? h('div', { class: 'muted', style: 'font-size:12.5px;margin-top:4px' }, r.host.os + ' · ligado há ' + uptime(r.host.uptime_sec)) : null),
    r ? h('div', { class: 'side-sec meters' },
      meter('CPU', r.cpu_pct), meter('Memória', r.mem_total_mb ? 100 * r.mem_used_mb / r.mem_total_mb : 0), meter('Disco /', r.disk_total_gb ? 100 * r.disk_used_gb / r.disk_total_gb : 0)) : null,
    !r && s.status === 'pending' ? h('div', { class: 'note' }, 'Agente instalado; aguardando o primeiro envio (até 1 minuto).') : null,
    !r && s.status === 'no_agent' ? h('div', { class: 'note' }, 'Sem agente: sem indicadores, logins nem rede. ', h('button', { class: 'btn small', onclick: e => installAgent(s, e.target) }, 'Instalar agente')) : null,
    chips.length ? h('div', { class: 'side-sec chips' }, chips) : null,
    r && r.docker.installed ? containersSec(s, r.docker) : null,
    r && r.docker.swarm && r.docker.swarm.role === 'manager' ? swarmSec(s, r.docker.swarm) : null,
    r && r.kube && r.kube.installed ? kubeSec(s, r.kube) : null,
    h('div', { class: 'side-sec access' },
      h('div', null, h('b', null, 'Último login SSH: '), ll ? [timeEl(ll.time), ' — ', h('span', { class: 'mono' }, ll.user + ' de ', ip(ll.ip))] : h('span', { class: 'muted' }, s.agent ? 'nenhum registrado' : 'requer agente')),
      h('div', null, h('b', null, 'Pelo painel: '), s.last_panel_access ? timeEl(s.last_panel_access) : h('span', { class: 'muted' }, 'nunca'))),
    h('div', { class: 'side-actions' },
      h('button', { class: 'btn', onclick: () => terminalModal(s, 'shell') }, 'Terminal'),
      h('button', { class: 'btn', onclick: () => terminalModal(s, 'htop') }, 'htop'),
      h('button', { class: 'btn', onclick: () => detailModal(s.id) }, 'Detalhes'),
      h('button', { class: 'btn', onclick: () => serverForm(s) }, 'Editar')));
}

// ---------- containers ----------

// Atributos de um elemento clicável que não é <button>: foco pelo teclado, Enter e Espaço.
const clickable = fn => ({ role: 'button', tabindex: 0, onclick: fn,
  onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn(); } } });
const CTR_STATE = { running: 'rodando', exited: 'parado', paused: 'pausado', restarting: 'reiniciando', created: 'criado', dead: 'morto', removing: 'removendo' };
const CTR_HEALTH = { healthy: 'saudável', unhealthy: 'com falha', starting: 'iniciando' };
// Cor do status: vermelho com falha no healthcheck, amarelo pausado/reiniciando, verde rodando, cinza o resto.
const ctrColor = c => c.health === 'unhealthy' ? 'var(--bad)' : c.state === 'paused' || c.state === 'restarting' || c.health === 'starting' ? 'var(--warn)'
  : c.state === 'running' ? 'var(--ok)' : 'var(--muted)';
const ctrGroup = c => c.stack ? 'Stack · ' + c.stack : c.project ? 'Compose · ' + c.project : 'Avulsos';
const ctrRank = c => (c.stack ? 0 : c.project ? 1 : 2);
const ctrSort = (a, b) => ctrRank(a) - ctrRank(b) || ctrGroup(a).localeCompare(ctrGroup(b)) || a.name.localeCompare(b.name);
const shortImage = img => (img || '').split('@')[0].split('/').pop();
const fmtMB = mb => mb >= 1024 ? (mb / 1024).toFixed(1).replace('.', ',') + ' GB' : Math.round(mb) + ' MB';
// O JSON omite zeros; mem_limit_mb presente indica que o docker stats respondeu.
const ctrUse = c => c.mem_limit_mb ? (c.cpu_pct || 0).toFixed(1).replace('.', ',') + '% · ' + fmtMB(c.mem_mb || 0) : '';

function openContainer(s, name) {
  map.selected = s.id; map.ctr = name; drawMap(); drawSide();
  restoreFocus('back:' + s.id);
}

// Seção "Containers (N)" do painel do servidor: grupos por stack → compose → avulsos.
function containersSec(s, d) {
  const total = d.containers.length + (d.truncated || 0);
  const list = h('div');
  const draw = () => {
    const q = d.containers.length > 8 ? map.ctrSearch.toLowerCase() : ''; // sem campo, sem filtro (a busca é global)
    const shown = d.containers.filter(c => !q || [c.name, c.image, c.stack, c.project, c.service].join(' ').toLowerCase().includes(q)).sort(ctrSort);
    const groups = new Map();
    shown.forEach(c => (groups.get(ctrGroup(c)) || groups.set(ctrGroup(c), []).get(ctrGroup(c))).push(c));
    fill(list, !shown.length ? h('p', { class: 'muted' }, q ? 'Nenhum container com esse nome.' : 'Nenhum container.') : [...groups].map(([g, cs]) => {
      const key = s.id + '|' + g, open = q || !map.ctrFold.has(key);
      const up = cs.filter(c => c.state === 'running').length;
      return h('div', { class: 'ctr-group' },
        h('button', { class: 'ctr-ghead', type: 'button', 'aria-expanded': String(!!open), onclick: () => { map.ctrFold.has(key) ? map.ctrFold.delete(key) : map.ctrFold.add(key); draw(); } },
          h('span', { class: 'fold', 'aria-hidden': 'true' }, open ? '▾' : '▸'), h('span', null, g), h('small', null, up + '/' + cs.length)),
        open ? h('ul', { class: 'conn-list ctr-list' }, cs.map(c => h('li', { ...clickable(() => openContainer(s, c.name)), 'data-fk': 'c:' + s.id + ':' + c.name,
          'aria-label': c.name + ', ' + (CTR_STATE[c.state] || c.state) + (c.health ? ', ' + (CTR_HEALTH[c.health] || c.health) : '') },
          h('i', { class: 'dot', style: 'background:' + ctrColor(c), 'aria-hidden': 'true' }),
          h('span', null, h('b', null, c.name), h('small', { class: 'muted' }, ' ', ip(shortImage(c.image)))),
          h('small', { class: 'mono' }, ctrUse(c))))) : null);
    }));
  };
  draw();
  const imgs = d.images || [];
  const prot = (s.docker_protected || []).length;
  return h('div', { class: 'side-sec' },
    h('div', { class: 'ctr-head' }, h('h4', null, 'Containers (' + total + ')'),
      h('button', { class: 'switch' + (s.docker_manage ? ' on' : ''), type: 'button', role: 'switch', 'aria-checked': String(!!s.docker_manage),
        'data-fk': 'sw:' + s.id, onclick: () => toggleManage(s) }, h('i', { 'aria-hidden': 'true' }), 'Gerenciar containers: ' + (s.docker_manage ? 'ligado' : 'desligado')),
      h('button', { class: 'linkbtn', type: 'button', 'data-fk': 'prot:' + s.id, onclick: () => protectedModal(s) }, 'Protegidos (' + prot + ')')),
    !s.docker_manage ? h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Ligue para poder iniciar, parar e reiniciar containers.') : null,
    !d.running ? h('p', { class: 'bad' }, 'Docker instalado, mas o serviço não respondeu.') : null,
    d.containers.length > 8 ? h('input', { type: 'search', class: 'ctr-search', placeholder: 'Buscar container…', 'aria-label': 'Buscar container',
      value: map.ctrSearch, oninput: e => { map.ctrSearch = e.target.value; draw(); } }) : null,
    list,
    d.truncated ? h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Mostrando ' + d.containers.length + ' de ' + total + '.') : null,
    h('div', { class: 'side-actions', style: 'padding:6px 0 0' },
      imgs.length || s.docker_manage ? h('button', { class: 'btn small', onclick: () => imagesModal(s) }, 'Imagens (' + (imgs.length + (d.images_truncated || 0)) + ')') : null,
      d.running ? h('button', { class: 'btn small', onclick: () => terminalModal(s, 'docker-stats') }, 'Uso ao vivo') : null,
      s.docker_manage && d.running ? h('button', { class: 'btn small', 'data-fk': 'newctr:' + s.id, onclick: () => newContainerModal(s) }, 'Novo container') : null,
      s.docker_manage && d.running ? h('button', { class: 'btn small', 'data-fk': 'newstack:' + s.id, onclick: () => newStackModal(s, d) }, 'Nova stack') : null));
}

// Container a partir de imagem: nome, imagem, portas (padrão só 127.0.0.1), variáveis, reinício, rede.
function newContainerModal(s) {
  const inp = (ph, lbl) => h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: ph, 'aria-label': lbl });
  const name = inp('ex.: meu-app', 'Nome'), image = inp('ex.: nginx:1.27', 'Imagem'), net = inp('vazio = rede padrão', 'Rede');
  const restart = h('select', { 'aria-label': 'Reinício' }, ['unless-stopped', 'always', 'on-failure', 'no'].map(v => h('option', { value: v }, v)));
  const ports = h('textarea', { rows: 3, placeholder: '8080:80\n0.0.0.0:53:53/udp', 'aria-label': 'Portas', spellcheck: 'false' });
  const env = h('textarea', { rows: 4, placeholder: 'NOME=valor (uma por linha; aspas e espaços fazem parte do valor; # comenta)', 'aria-label': 'Variáveis', spellcheck: 'false' });
  const err = h('div', { role: 'alert' }), btn = h('button', { class: 'btn primary' }, 'Criar container');
  const parse = () => {
    const pp = ports.value.split(/\r?\n/).map(l => l.trim()).filter(Boolean).map(l => {
      const m = l.match(/^(?:(0\.0\.0\.0|127\.0\.0\.1):)?(\d{1,5}):(\d{1,5})(?:\/(tcp|udp))?$/);
      if (!m) throw new Error('Porta inválida: "' + l + '". Use host:container, com 0.0.0.0: na frente para abrir para fora.');
      return { host: +m[2], container: +m[3], proto: m[4] || 'tcp', public: m[1] === '0.0.0.0' };
    });
    const ev = {};
    env.value.split(/\r?\n/).filter(l => l.trim() && !l.trim().startsWith('#')).forEach(l => {
      const i = l.indexOf('='), k = l.slice(0, i).trim();
      if (i < 1 || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) throw new Error('Variável inválida: "' + l.slice(0, 40) + '". Use NOME=valor.');
      ev[k] = l.slice(i + 1);
    });
    return { name: name.value.trim(), image: image.value.trim(), ports: pp, env: ev, restart: restart.value, network: net.value.trim() };
  };
  const form = h('form', { onsubmit: async e => {
    e.preventDefault(); fill(err);
    let body;
    try { body = parse(); } catch (ex) { fill(err, h('div', { class: 'error' }, ex.message)); return; }
    if (!body.name || !body.image) { fill(err, h('div', { class: 'error' }, 'Informe nome e imagem.')); return; }
    const pub = body.ports.filter(p => p.public).map(p => p.host);
    const pw = await askPassword('Criar ' + body.name, 'Cria e inicia o container ' + body.name + ' (' + body.image + ') em ' + s.name + ' (baixa a imagem se faltar).' +
      (pub.length ? ' Atenção: porta(s) ' + pub.join(', ') + ' abertas para fora.' : '') + ' Confirme a senha do painel.');
    if (pw == null) { btn.focus(); return; }
    btn.disabled = true; btn.textContent = 'Criando…';
    try {
      await api('POST', '/api/servers/' + s.id + '/containers/create', Object.assign({ password: pw }, body));
      close(); toast('Container ' + body.name + ' criado.');
      reloadLive(s).then(() => { drawSide(); drawMap(); });
    } catch (ex) {
      if (!err.isConnected) { toast(ex.message, true); return; }
      fill(err, h('div', { class: 'error' }, ex.message)); btn.disabled = false; btn.textContent = 'Criar container'; btn.focus();
    }
  } },
    h('div', { class: 'row' }, h('label', { class: 'field' }, h('span', null, 'Nome'), name), h('label', { class: 'field' }, h('span', null, 'Imagem'), image)),
    h('label', { class: 'field' }, h('span', null, 'Portas (host:container; só 127.0.0.1, a menos que comece com 0.0.0.0:)'), ports),
    h('label', { class: 'field' }, h('span', null, 'Variáveis de ambiente'), env),
    h('div', { class: 'row' }, h('label', { class: 'field' }, h('span', null, 'Reinício'), restart), h('label', { class: 'field' }, h('span', null, 'Rede'), net)),
    h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Volumes e limites: use "Nova stack" com um docker-compose.yml. Os nomes das variáveis ficam no histórico; os valores não.'),
    err, h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', onclick: () => close() }, 'Cancelar'), btn));
  const close = modal('Novo container — ' + s.name, form, { cls: 'wide', onClose: () => restoreFocus('newctr:' + s.id) });
}

// Stack/projeto a partir de docker-compose.yml colado: revisar (serviços, portas, avisos) e criar com senha.
function newStackModal(s, d) {
  const swarm = (d.swarm || {}).role === 'manager';
  const name = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: 'ex.: loja', 'aria-label': 'Nome' });
  const mode = h('select', { 'aria-label': 'Modo' }, h('option', { value: 'compose' }, 'docker compose'), swarm ? h('option', { value: 'swarm' }, 'Swarm (stack deploy)') : null);
  const yaml = h('textarea', { rows: 14, placeholder: 'services:\n  web:\n    image: nginx:1.27\n    ports: ["127.0.0.1:8080:80"]', 'aria-label': 'docker-compose.yml', spellcheck: 'false' });
  const err = h('div', { role: 'alert' }), review = h('div', { 'aria-live': 'polite' });
  const check = h('button', { class: 'btn primary' }, 'Revisar');
  const body = () => ({ name: name.value.trim(), mode: mode.value, yaml: yaml.value });
  let gen = 0, creating = false;
  const lock = on => { creating = on; [name, mode, yaml, check].forEach(el => { el.disabled = on; }); };
  const edit = h('form', { onsubmit: async e => {
    e.preventDefault(); fill(err); fill(review);
    check.disabled = true; check.textContent = 'Validando…';
    const g = ++gen;
    try {
      const b = body(), p = await api('POST', '/api/servers/' + s.id + '/stacks/preview', b);
      if (g !== gen) return; // editou durante a validação: a revisão seria de outro arquivo
      const create = h('button', { class: 'btn primary', type: 'button', onclick: async () => {
        const pw = await askPassword('Criar ' + b.name, 'Grava o arquivo em ' + p.dir + ' e roda ' + (b.mode === 'swarm' ? 'docker stack deploy' : 'docker compose up -d') +
          ' em ' + s.name + '.' + (p.warnings.length ? ' Você confirma os ' + p.warnings.length + ' aviso(s) acima.' : '') + ' Confirme a senha do painel.');
        if (pw == null) { create.focus(); return; }
        if (g !== gen) return;
        create.disabled = true; create.textContent = 'Subindo…'; lock(true);
        try {
          await api('POST', '/api/servers/' + s.id + '/stacks', Object.assign({ password: pw }, b));
          close(); toast((b.mode === 'swarm' ? 'Stack ' : 'Projeto ') + b.name + ' criado.');
          reloadLive(s).then(() => { drawSide(); drawMap(); });
        } catch (ex) {
          lock(false);
          if (!review.isConnected) { toast(ex.message, true); return; }
          cerr.hidden = false; fill(cerr, h('div', { class: 'error' }, ex.message)); create.disabled = false; create.textContent = 'Criar'; create.focus();
        }
      } }, 'Criar');
      const cerr = h('div', { role: 'alert', hidden: true });
      fill(review, h('h4', null, 'Vai subir em ' + p.dir),
        h('ul', { class: 'conn-list' }, p.services.map(v => h('li', null, h('span', null, h('b', null, v.name), h('small', { class: 'muted' }, ' ' + v.image)),
          h('small', { class: 'mono' }, v.ports.length ? ip(v.ports.join(', ')) : 'sem portas')))),
        p.warnings.length ? h('div', { class: 'note' }, h('b', null, 'Confira antes de criar:'), h('ul', null, p.warnings.map(w => h('li', null, ip(w))))) : null,
        cerr, h('div', { class: 'side-actions', style: 'padding:8px 0 0' }, create));
      create.focus();
      check.disabled = false; check.textContent = 'Revisar';
    } catch (ex) {
      if (g !== gen) return;
      check.disabled = false; check.textContent = 'Revisar';
      fill(err, h('div', { class: 'error' }, ex.message)); check.focus();
    }
  } },
    h('div', { class: 'row' }, h('label', { class: 'field' }, h('span', null, 'Nome da stack'), name), h('label', { class: 'field' }, h('span', null, 'Modo'), mode)),
    h('label', { class: 'field' }, h('span', null, 'docker-compose.yml'), yaml),
    h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Só imagens prontas (sem build). Nome já usado é recusado: o painel nunca sobrescreve stack existente. Variáveis em ${...} vêm do .env, editável depois em "Arquivo .env do projeto".'),
    err, h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', onclick: () => close() }, 'Cancelar'), check));
  [name, mode, yaml].forEach(el => el.addEventListener('input', () => { if (creating) return; gen++; fill(review); check.disabled = false; check.textContent = 'Revisar'; }));
  const close = modal('Nova stack — ' + s.name, h('div', null, edit, review), { cls: 'wide', onClose: () => restoreFocus('newstack:' + s.id) });
}

// Kubernetes (agente 0.5.0+): deployments por namespace, com seus pods. kube-* só leitura.
const KUBE_OK = new Set(['Running', 'Succeeded', 'Completed']);
function kubeWhy(s, d) {
  if (!s.docker_manage) return '';
  if (d.namespace.startsWith('kube-')) return 'Namespace do próprio Kubernetes: só leitura.';
  return protectedWhy(s, d.name, d.image) || protectedWhy(s, d.namespace + '/' + d.name, '');
}
function kubeSec(s, k) {
  if (k.error) return h('div', { class: 'side-sec' }, h('h4', null, 'Kubernetes'), h('p', { class: 'bad' }, k.error));
  const deps = k.deployments || [], pods = k.pods || [];
  const ns = [...new Set(deps.map(d => d.namespace).concat(pods.map(p => p.namespace)))].sort((a, b) => a.startsWith('kube-') - b.startsWith('kube-') || a.localeCompare(b));
  const podsOf = d => pods.filter(p => p.namespace === d.namespace && p.deploy === d.name);
  const known = new Set(deps.map(d => d.namespace + '/' + d.name));
  const others = n => pods.filter(p => p.namespace === n && !known.has(n + '/' + p.deploy));
  // pods de um deployment: lista aberta se algum está com problema ou se são poucos; senão recolhida
  const podList = (key, list) => {
    if (!list.length) return null;
    const auto = list.some(p => !KUBE_OK.has(p.status)) || list.length <= 3, open = map.ctrFold.has('kp|' + key) ? !auto : auto;
    return h('div', { style: 'flex-basis:100%' },
      h('button', { class: 'linkbtn', type: 'button', 'aria-expanded': String(open), 'data-fk': 'kp:' + key, onclick: () => { map.ctrFold.has('kp|' + key) ? map.ctrFold.delete('kp|' + key) : map.ctrFold.add('kp|' + key); drawSide(); restoreFocus('kp:' + key); } },
        (open ? '▾ ' : '▸ ') + list.length + ' pod(s)'),
      open ? h('ul', { class: 'conn-list kpods' }, list.map(podLi)) : null);
  };
  const acts = d => {
    const env = h('button', { class: 'btn small', type: 'button', 'data-fk': 'kenv:' + s.id + ':' + d.namespace + '/' + d.name, onclick: () => kubeEnvModal(s, d) }, 'Variáveis');
    if (!s.docker_manage) return h('div', { class: 'svc-acts' }, env);
    const why = kubeWhy(s, d), key = 'k:' + s.id + ':' + d.namespace + '/' + d.name, doing = busy[key];
    const b = (act, label, cls) => h('button', { class: 'btn small' + (cls ? ' ' + cls : ''), type: 'button', disabled: !!why || !!doing, title: why || null,
      'data-fk': 'k' + act + ':' + s.id + ':' + d.namespace + '/' + d.name, onclick: () => kubeAction(s, d, act) }, doing === act ? SVC_ACT[act] : label);
    return h('div', { class: 'svc-acts' }, b('scale', 'Escalar'), b('restart', 'Reiniciar', 'danger'), b('rollback', 'Desfazer última atualização', 'danger'), env,
      why ? h('small', { class: 'muted', style: 'flex-basis:100%' }, why) : null);
  };
  const podLi = p => h('li', { class: 'kpod' },
    h('i', { class: 'dot', style: 'background:' + (KUBE_OK.has(p.status) ? 'var(--ok)' : 'var(--bad)'), 'aria-hidden': 'true' }),
    h('span', null, h('span', { class: 'mono' }, p.name), h('small', { class: KUBE_OK.has(p.status) ? 'muted' : 'bad' }, ' ' + p.status + (p.restarts ? ' · ' + p.restarts + ' reinício(s)' : ''))),
    h('span', { class: 'svc-acts' },
      h('button', { class: 'btn small', type: 'button', 'aria-label': 'Logs de ' + p.name, 'data-fk': 'klog:' + s.id + ':' + p.namespace + '/' + p.name, onclick: () => terminalModal(s, 'kube-logs', p.namespace + '/' + p.name) }, 'Logs'),
      p.status === 'Running' ? h('button', { class: 'btn small', type: 'button', 'aria-label': 'Terminal em ' + p.name, 'data-fk': 'kexec:' + s.id + ':' + p.namespace + '/' + p.name, onclick: () => terminalModal(s, 'kube-exec', p.namespace + '/' + p.name) }, 'Terminal') : null));
  return h('div', { class: 'side-sec' },
    h('h4', null, 'Kubernetes' + (k.version ? ' ' + k.version : '') + ' (' + deps.length + ' deployments, ' + pods.length + ' pods)'),
    !deps.length && !pods.length ? h('p', { class: 'muted' }, 'Nenhum deployment.') : ns.map(n => {
      const key = s.id + '|k8s|' + n, open = !map.ctrFold.has(key) && !n.startsWith('kube-') || map.ctrFold.has(key + '|open');
      const ds = deps.filter(d => d.namespace === n), up = ds.filter(d => d.ready >= d.replicas).length, os = others(n);
      return h('div', { class: 'ctr-group' },
        h('button', { class: 'ctr-ghead', type: 'button', 'aria-expanded': String(!!open), 'data-fk': 'kns:' + s.id + ':' + n, onclick: () => {
          if (n.startsWith('kube-')) { map.ctrFold.has(key + '|open') ? map.ctrFold.delete(key + '|open') : map.ctrFold.add(key + '|open'); }
          else { map.ctrFold.has(key) ? map.ctrFold.delete(key) : map.ctrFold.add(key); }
          drawSide(); restoreFocus('kns:' + s.id + ':' + n);
        } }, h('span', { class: 'fold', 'aria-hidden': 'true' }, open ? '▾' : '▸'), h('span', null, 'namespace ' + n), h('small', null, ds.length ? up + '/' + ds.length : os.length + ' pod(s)')),
        open ? h('ul', { class: 'conn-list' }, ds.map(d => h('li', { class: 'svc-item' },
          icon2('docker'), h('span', null, h('b', null, d.name), h('small', { class: 'muted' }, ' ', ip(shortImage(d.image)))),
          h('small', { class: 'mono ' + (d.ready >= d.replicas ? '' : 'bad'), 'aria-label': d.ready + ' de ' + d.replicas + ' prontos' + (d.ready < d.replicas ? ', incompleto' : '') }, d.ready + '/' + d.replicas),
          acts(d),
          podList(s.id + ':' + d.namespace + '/' + d.name, podsOf(d)),
          k.truncated && d.replicas > 0 && !podsOf(d).length ? h('small', { class: 'muted', style: 'flex-basis:100%' }, 'pods não listados (limite do relatório)') : null)).concat(
          os.length ? [h('li', { class: 'svc-item' }, h('span', null, h('b', null, 'Outros pods'), h('small', { class: 'muted' }, ' (StatefulSet, DaemonSet, Job…: só logs e terminal)')), podList(s.id + ':' + n + '/-', os))] : [])) : null);
    }),
    k.truncated ? h('p', { class: 'muted', style: 'font-size:12.5px' }, k.truncated + ' pods a mais não mostrados.') : null);
}

async function kubeAction(s, d, act) {
  const fk = focusKey(), nm = d.namespace + '/' + d.name;
  let body = { action: act };
  if (act === 'scale') {
    const r = await askScale({ name: nm, replicas: d.ready + '/' + d.replicas }); if (!r) { restoreFocus(fk); return; }
    Object.assign(body, r);
  } else {
    const pw = await askPassword(act === 'restart' ? 'Reiniciar ' + nm : 'Desfazer última atualização de ' + nm,
      (act === 'restart' ? 'kubectl rollout restart: troca os pods de ' + nm + ' aos poucos.' : 'kubectl rollout undo: volta ' + nm + ' para a versão anterior (imagem, variáveis).') + ' Confirme a senha do painel.');
    if (pw == null) { restoreFocus(fk); return; }
    body.password = pw;
  }
  runBusy('k:' + s.id + ':' + nm, act, s, async () => {
    const r = await api('POST', '/api/servers/' + s.id + '/kube/' + d.namespace + '/' + d.name + '/action', body);
    return r.ok + '. O agente mostra os pods novos no próximo envio (até 1 minuto).';
  }, fk);
}

// Variáveis literais do 1º container do deployment (kubectl set env). Secret/ConfigMap: só o nome.
function kubeEnvModal(s, d) {
  const nm = d.namespace + '/' + d.name, url = '/api/servers/' + s.id + '/kube/' + d.namespace + '/' + d.name + '/env';
  const why = !s.docker_manage ? 'Ligue "Gerenciar containers" neste servidor para editar.' : kubeWhy(s, d);
  const box = h('div', null, h('p', { class: 'muted', role: 'status' }, 'Lendo as variáveis pelo SSH…'));
  const close = modal('Variáveis de ' + nm + ' — ' + s.name, box, { cls: 'wide', onClose: () => restoreFocus('kenv:' + s.id + ':' + nm) });
  api('GET', url).then(r => {
    const ed = envEditor(r.entries, url, !!why);
    const apply = h('button', { class: 'btn primary', type: 'button', onclick: async () => {
      fill(ed.err);
      const ch = ed.changes();
      if (ch.error) { fill(ed.err, h('div', { class: 'error' }, ch.error)); return; }
      const names = [Object.keys(ch.set).length ? 'Definir: ' + Object.keys(ch.set).join(', ') : '', ch.unset.length ? 'Remover: ' + ch.unset.join(', ') : ''].filter(Boolean).join(' · ');
      const pw = await askPassword('Aplicar variáveis de ' + nm, names + '. O Kubernetes troca os pods de ' + nm + ' aos poucos. Confirme a senha do painel.');
      apply.focus();
      if (pw == null) return;
      apply.disabled = true; apply.textContent = 'Aplicando…';
      try {
        const x = await api('PUT', url, { password: pw, set: ch.set, unset: ch.unset });
        fill(box, h('p', { role: 'status' }, 'Variáveis de ' + nm + ' alteradas.'),
          x.changed.length ? h('p', null, 'Definidas: ', h('b', { class: 'mono' }, x.changed.join(', '))) : null,
          x.removed.length ? h('p', null, 'Removidas: ', h('b', { class: 'mono' }, x.removed.join(', '))) : null,
          h('p', { class: 'muted' }, x.note),
          h('div', { class: 'note' }, 'Se o deployment veio de um arquivo (kubectl apply, Helm, GitOps), o próximo deploy volta os valores do arquivo. Mude também lá.'),
          h('button', { class: 'btn primary', type: 'button', onclick: close }, 'Fechar'));
        box.querySelector('button.primary').focus();
        toast('Variáveis de ' + nm + ' alteradas.');
      } catch (e) { fill(ed.err, h('div', { class: 'error' }, e.message)); apply.disabled = false; apply.textContent = 'Aplicar'; apply.focus(); }
    } }, 'Aplicar');
    fill(box,
      h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Container ', h('span', { class: 'mono' }, r.container), '. Valores ocultos. "Mostrar" pede a senha do painel e fica no histórico.'),
      why ? h('div', { class: 'note' }, 'Só leitura: ' + why) : null,
      r.refs.length ? h('div', { class: 'note' }, 'Vêm de Secret/ConfigMap (edite no próprio Secret/ConfigMap): ', h('span', { class: 'mono' }, r.refs.join(', '))) : null,
      ed.el, why ? null : h('div', { class: 'side-actions', style: 'padding:8px 0 0' }, apply));
    box.querySelector('input, button')?.focus();
  }).catch(e => fill(box, h('div', { class: 'error' }, e.message)));
}

// Atualizações de segurança: prévia (lista atual), escolha, ensaio, confirmação com senha e acompanhamento.
const UPD_RC = { 0: 'Atualizações instaladas.', 10: 'O ensaio falhou: nada foi instalado.', 11: 'Pouco espaço em disco: nada foi instalado.', 99: 'A atualização foi interrompida antes de terminar.' };
function updatesModal(s) {
  const base = '/api/servers/' + s.id + '/updates/';
  const box = h('div', null, h('p', { class: 'muted', role: 'status' }, 'Consultando os pacotes pelo SSH (apt-get update pode levar até 2 minutos)…'));
  let stop = false;
  const close = modal('Atualizações de segurança — ' + s.name, box, { cls: 'wide', onClose: () => { stop = true; restoreFocus('upd:' + s.id); } });
  const follow = () => {
    const log = h('pre', { class: 'diff', style: 'max-height:320px;overflow:auto', 'aria-label': 'Log da atualização' }), st = h('div', { role: 'status' });
    const running = () => fill(st, h('p', null, 'Instalando… pode fechar esta janela: a instalação continua no servidor.'));
    running();
    fill(box, st, log, h('button', { class: 'btn', type: 'button', onclick: close }, 'Fechar'));
    let fails = 0;
    const tick = async () => {
      if (stop || !box.isConnected) return;
      try {
        const r = await api('GET', base + 'status');
        if (stop || !box.isConnected) return;
        fails = 0; log.textContent = r.log || '…'; log.scrollTop = log.scrollHeight;
        const ended = r.active !== 'active' && r.active !== 'activating';
        if (ended) {
          const rc = r.rc == null ? 99 : r.rc, ok = rc === 0;
          fill(st, h('p', null, h('b', { class: ok ? 'ok' : 'bad' }, UPD_RC[rc] || 'A instalação terminou com erro (código ' + rc + '). Veja o log.')),
            rc === 99 || (!ok && rc !== 10 && rc !== 11) ? h('div', { class: 'note' }, 'Se o log terminar no meio da instalação, entre pelo terminal e rode: sudo dpkg --configure -a') : null,
            r.services && r.services.length ? h('div', { class: 'note' }, 'Estes serviços ainda usam as bibliotecas antigas até serem reiniciados (o painel não reinicia): ', h('span', { class: 'mono' }, r.services.join(' '))) : null,
            r.reboot ? h('div', { class: 'note' }, 'O servidor pede reinício para usar o kernel ou as bibliotecas novas. O painel não reinicia sozinho: escolha um horário e reinicie pelo terminal.') : null);
          toast(ok ? 'Atualizações de ' + s.name + ' instaladas.' : 'Atualização de ' + s.name + ': ' + (UPD_RC[rc] || 'terminou com erro.'), !ok);
          refresh(); return;
        }
        running();
      } catch (e) {
        if (e.status === 401) return;
        if (++fails >= 5) {
          fill(st, h('div', { class: 'error' }, 'Sem resposta do servidor: ' + e.message + ' (a instalação continua lá).'),
            h('button', { class: 'btn small', type: 'button', onclick: () => { fails = 0; running(); tick(); } }, 'Tentar de novo'));
          return;
        }
      }
      setTimeout(tick, 4000);
    };
    tick();
  };
  api('POST', base + 'preview').then(p => {
    if (stop) return;
    if (p.running) { follow(); return; }
    const last = p.last_rc != null ? h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Última execução pelo painel (' + (p.last_at || '').replace('T', ' ') + '): ' + (UPD_RC[p.last_rc] || 'código ' + p.last_rc) + ' ',
      h('button', { class: 'linkbtn', type: 'button', onclick: follow }, 'ver log')) : null;
    if (!p.packages.length) { fill(box, h('p', null, 'Nenhuma atualização de segurança pendente agora.'), last, p.warning ? h('div', { class: 'note' }, p.warning) : null); return; }
    const boxes = p.packages.map((k, i) => {
      const wid = 'updw' + i;
      const cb = h('input', { type: 'checkbox', checked: !k.sensitive, 'aria-label': 'Instalar ' + k.name, 'aria-describedby': k.sensitive ? wid : null });
      return { k, cb, row: h('tr', null, h('td', null, cb), h('td', { class: 'mono' }, k.name), h('td', { class: 'mono muted' }, k.current || '—'), h('td', { class: 'mono' }, k.new),
        h('td', null, k.sensitive ? h('small', { class: 'warn', id: wid }, k.sensitive) : null)) };
    });
    const count = h('b'), err = h('div', { role: 'alert' });
    const upd = () => { count.textContent = boxes.filter(b => b.cb.checked).length + ' de ' + boxes.length; };
    boxes.forEach(b => b.cb.addEventListener('change', upd)); upd();
    const all = on => () => { boxes.forEach(b => { b.cb.checked = on; }); upd(); };
    const markAll = h('button', { class: 'linkbtn', type: 'button', onclick: all(true) }, 'marcar todos'), unmark = h('button', { class: 'linkbtn', type: 'button', onclick: all(false) }, 'desmarcar todos');
    const lock = on => { boxes.forEach(b => { b.cb.disabled = on; }); markAll.disabled = unmark.disabled = on; };
    const lowVar = p.free_mb != null && p.free_mb < 300, lowBoot = p.boot_free_mb != null && p.boot_free_mb < 150;
    const apply = h('button', { class: 'btn primary', type: 'button', onclick: async () => {
      const pk = boxes.filter(b => b.cb.checked).map(b => b.k.name);
      if (!pk.length) { fill(err, h('div', { class: 'error' }, 'Escolha pelo menos um pacote.')); return; }
      // ensaio: o que entra de fato (dependências) e se algo seria removido; a seleção fica travada até o fim
      fill(err); lock(true); apply.disabled = true; apply.textContent = 'Ensaiando…';
      const done = () => { lock(false); apply.disabled = false; apply.textContent = 'Aplicar'; };
      let sim;
      try { sim = await api('POST', base + 'simulate', { packages: pk }); }
      catch (e) { fill(err, h('div', { class: 'error' }, e.message)); done(); apply.focus(); return; }
      if (sim.removed.length) { fill(err, h('div', { class: 'error' }, 'Para instalar isso o apt removeria ' + sim.removed.join(', ') + '. O painel não remove pacotes: desmarque o que puxa essa remoção ou atualize pelo terminal.')); done(); apply.focus(); return; }
      const sens = p.packages.filter(k => pk.includes(k.name) && k.sensitive).map(k => k.name).concat(sim.extra.filter(x => x.sensitive).map(x => x.name));
      apply.textContent = 'Aplicar';
      const pw = await askPassword('Aplicar ' + pk.length + ' atualizações em ' + s.name,
        'Instala estes pacotes de segurança, sem remover nada e mantendo as configurações atuais. O servidor NÃO é reiniciado.' +
        (sim.extra.length ? ' Por dependência também entram: ' + sim.extra.map(x => x.name).join(', ') + '.' : '') +
        (sens.length ? ' Atenção: ' + [...new Set(sens)].join(', ') + ' podem reiniciar serviços.' : '') + ' Confirme a senha do painel.');
      if (pw == null) { done(); apply.focus(); return; }
      apply.textContent = 'Iniciando…';
      try { await api('POST', base + 'apply', { password: pw, packages: pk }); follow(); }
      catch (e) { fill(err, h('div', { class: 'error' }, e.message)); done(); apply.focus(); }
    } }, 'Aplicar');
    fill(box,
      h('p', null, p.packages.length + ' pacotes de segurança (' + p.manager + '). Marcados: ', count, '. ', markAll, ' · ', unmark),
      h('div', { class: 'note' }, 'Os que reiniciam serviços (Docker, banco, SSH, kernel…) vêm desmarcados: aplique num horário calmo. Nada é removido e o servidor não é reiniciado.'),
      lowVar ? h('div', { class: 'error' }, 'Pouco espaço livre em /var (' + p.free_mb + ' MB): a instalação é recusada abaixo de 300 MB. Libere espaço antes.') : null,
      lowBoot ? h('div', { class: 'note' }, 'Pouco espaço em /boot (' + p.boot_free_mb + ' MB): atualização de kernel é recusada abaixo de 150 MB.') : null,
      p.warning ? h('div', { class: 'note' }, p.warning) : null, last,
      h('div', { style: 'max-height:360px;overflow:auto' }, h('table', { class: 'imgs upd' },
        h('thead', null, h('tr', null, h('th', null, h('span', { class: 'sr' }, 'Instalar')), h('th', null, 'Pacote'), h('th', null, 'Atual'), h('th', null, 'Nova'), h('th', null, h('span', { class: 'sr' }, 'Aviso')))),
        h('tbody', null, boxes.map(b => b.row)))),
      err, h('div', { class: 'side-actions', style: 'padding:8px 0 0' }, apply));
    apply.focus();
  }).catch(e => { if (!stop) fill(box, h('div', { class: 'error' }, e.message)); });
}

function swarmSec(s, sw) {
  const svcs = sw.services || [];
  const acts = v => {
    const env = h('button', { class: 'btn small', type: 'button', 'data-fk': 'svcenv:' + s.id + ':' + v.name, onclick: () => svcEnvModal(s, v) }, 'Variáveis');
    if (!s.docker_manage) return h('div', { class: 'svc-acts' }, env);
    const why = protectedWhy(s, v.name, v.image);
    const doing = busy['s:' + s.id + ':' + v.name];
    const b = (act, label, cls) => h('button', { class: 'btn small' + (cls ? ' ' + cls : ''), type: 'button', disabled: !!why || !!doing, title: why || null,
      'data-fk': act === 'scale' ? 'svc:' + s.id + ':' + v.name : 'svc' + act + ':' + s.id + ':' + v.name, onclick: () => svcAction(s, v, act) }, doing === act ? SVC_ACT[act] : label);
    // docker service scale só vale em modo replicated (global recusa)
    return h('div', { class: 'svc-acts' }, String(v.mode).startsWith('replicated') ? b('scale', 'Escalar') : null, b('restart', 'Reiniciar', 'danger'), b('rollback', 'Desfazer última atualização', 'danger'), env,
      why ? h('small', { class: 'muted', style: 'flex-basis:100%' }, why) : null);
  };
  return h('div', { class: 'side-sec' }, h('h4', null, 'Serviços Swarm (' + svcs.length + ')'),
    svcs.length ? h('ul', { class: 'conn-list' }, svcs.map(v => h('li', { class: 'svc-item' },
      icon2('docker'), h('span', null, h('b', null, v.name), h('small', { class: 'muted' }, ' ' + shortImage(v.image)),
        v.ports ? h('small', { class: 'mono muted', style: 'display:block' }, ip(v.ports)) : null),
      h('small', { class: 'mono' }, v.mode + ' ' + v.replicas),
      acts(v)))) : h('p', { class: 'muted' }, 'Nenhum serviço.'));
}

// Painel lateral de UM container (substitui o do servidor; "←" volta).
function containerSide(s, c) {
  const back = () => { map.ctr = null; drawSide(); drawMap(); };
  const row = (k, v) => v ? h('tr', null, h('th', null, k), h('td', null, v)) : null;
  const ports = c.ports ? c.ports.split(', ').map(p => h('div', { class: 'mono' }, ip(p))) : null;
  const memPct = c.mem_limit_mb ? 100 * c.mem_mb / c.mem_limit_mb : 0;
  return [
    h('div', { class: 'side-head' },
      h('div', { class: 'side-icon', style: 'color:' + ctrColor(c) }, svgIcon('docker')),
      h('div', { class: 'side-title' }, h('button', { class: 'btn small back', 'data-fk': 'back:' + s.id, onclick: () => { const from = 'c:' + s.id + ':' + c.name; back(); restoreFocus(from); } }, '← ' + s.name), h('h2', null, c.name),
        h('div', { class: 'muted' }, ctrGroup(c) + (c.service ? ' · ' + c.service : ''))),
      h('button', { class: 'x', 'aria-label': 'Fechar painel', onclick: () => { map.selected = null; map.ctr = null; drawSide(); drawMap(); } }, '×')),
    h('div', { class: 'side-sec' },
      h('span', { class: 'status', style: 'color:' + ctrColor(c) }, h('i', { class: 'dot', style: 'background:' + ctrColor(c) }),
        (CTR_STATE[c.state] || c.state) + (c.health ? ' · ' + (CTR_HEALTH[c.health] || c.health) : '')),
      h('div', { class: 'muted', style: 'font-size:12.5px;margin-top:4px' }, c.status)),
    c.mem_limit_mb ? h('div', { class: 'side-sec meters', style: 'grid-template-columns:1fr 1fr' },
      meter('CPU', c.cpu_pct || 0, (c.cpu_pct || 0).toFixed(1).replace('.', ',') + '%'),
      meter('Memória', memPct, fmtMB(c.mem_mb || 0) + (c.mem_limit_mb ? ' / ' + fmtMB(c.mem_limit_mb) : ''))) : null,
    h('div', { class: 'side-sec' }, h('table', null, h('tbody', null,
      row('Imagem', h('span', { class: 'mono' }, ip(c.image))),
      row('ID', c.id ? h('span', { class: 'mono' }, c.id) : null),
      row('Criado', c.created),
      row('Reinício', c.restart),
      row('Portas', ports),
      row('Redes', c.networks && c.networks.length ? c.networks.join(', ') : null),
      row('Montagens', c.mounts && c.mounts.length ? c.mounts.map(m => h('div', { class: 'mono' }, m)) : null)))),
    ctrActions(s, c),
    h('div', { class: 'side-actions' },
      h('button', { class: 'btn', onclick: () => terminalModal(s, 'docker-logs', c.name) }, 'Logs'),
      c.state === 'running' ? h('button', { class: 'btn', onclick: () => terminalModal(s, 'docker-exec', c.name) }, 'Terminal') : null,
      h('button', { class: 'btn', onclick: () => envModal(s, c) }, 'Variáveis'),
      c.project && !c.stack ? h('button', { class: 'btn', 'data-fk': 'cenv:' + s.id + ':' + c.name, onclick: () => composeEnvModal(s, c) }, 'Arquivo .env do projeto') : null),
  ];
}

// Variáveis de ambiente: lidas pelo SSH na hora, com valores mascarados. Mostrar um valor pede a
// senha do painel (se a confirmação de 5 min expirou). Os valores só existem dentro do modal.
function envModal(s, c) {
  const url = '/api/servers/' + s.id + '/containers/' + encodeURIComponent(c.name) + '/env';
  const box = h('div', null, h('p', { class: 'muted' }, 'Lendo as variáveis pelo SSH…'));
  modal('Variáveis de ' + c.name + ' — ' + s.name, box, { cls: 'wide' });
  api('POST', url, {}).then(list => fill(box,
    h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Valores ocultos. "Mostrar" pede a senha do painel e fica no histórico.'),
    !c.project && !c.stack ? h('div', { class: 'note' }, 'Container criado com docker run: as variáveis só mudam recriando o container (ainda não disponível no painel).') : null,
    list.length ? h('table', { class: 'env' }, h('tbody', null, list.map(v => {
      const cell = h('td', { class: 'mono' }, v.value_mask);
      const btn = h('button', { class: 'btn small', type: 'button', 'aria-label': 'Mostrar ' + v.name, onclick: async () => {
        btn.disabled = true;
        try { const r = await revealVar(url, v.name); if (r) { fill(cell, h('pre', { class: 'secret' }, r.value), copyBtn(r.value)); btn.remove(); } }
        catch (e) { toast(e.message, true); }
        btn.disabled = false;
      } }, 'mostrar');
      return h('tr', null, h('th', { class: 'mono' }, v.name), cell, h('td', null, btn));
    }))) : h('p', { class: 'muted' }, 'Este container não tem variáveis de ambiente.')))
    .catch(e => fill(box, h('div', { class: 'error' }, e.message)));
}

// Mostrar um valor: usa a confirmação de 5 min; se expirou, pede a senha do painel.
async function revealVar(url, name) {
  try { return await api('POST', url, { reveal: name }); }
  catch (e) {
    if (!e.data || !e.data.need_password) throw e;
    const pw = await askPassword('Confirme a senha do painel', 'Necessário para ver valores de variáveis. Vale por 5 minutos; cada valor exibido fica no histórico.');
    return pw ? api('POST', url, { password: pw, reveal: name }) : null;
  }
}

// ---------- editar variáveis (etapa 3) ----------
// Os valores (revelados ou digitados) só existem nos campos do modal: fechar descarta tudo.
const RE_ENV = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const ENV_MAX = 64 << 10, ENV_CHANGES = 50;

// Tabela NOME | valor | ações. list: [{name, value_mask}]. Devolve {el, changes()}; changes() → {set, unset} ou {error}.
function envEditor(list, revealUrl, readOnly) {
  const rows = [];
  const tbody = h('tbody');
  const row = (name, mask, fresh) => {
    const r = { name, fresh, del: false, inp: null, orig: null };
    const bad = !RE_ENV.test(name); // nome que o painel não grava (ex.: spring.profiles.active): só "mostrar"
    let shown = null; // valor revelado (só dentro do modal)
    // o painel recusa quebra de linha, e o <input> as apagaria em silêncio: valor de várias linhas não se edita aqui
    const multi = () => shown != null && /[\0\r\n]/.test(shown);
    const val = h('td', { class: 'mono' }), acts = h('td', { class: 'env-acts' });
    const tr = h('tr', null, h('th', { class: 'mono' }, name), val, acts);
    const btn = (label, aria, fn) => h('button', { class: 'btn small', type: 'button', 'aria-label': aria + ' ' + name, onclick: fn }, label);
    const newInp = cur => {
      const i = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Novo valor de ' + name, value: cur == null ? '' : cur, placeholder: cur == null ? 'novo valor' : null });
      // colar texto de várias linhas num <input> junta as linhas sem aviso
      i.addEventListener('paste', e => { if (/[\r\n]/.test(e.clipboardData.getData('text'))) { e.preventDefault(); toast('O valor colado tem várias linhas; o painel não aceita quebra de linha.', true); } });
      return i;
    };
    const draw = focus => {
      tr.classList.toggle('del', r.del);
      fill(val, r.inp && !r.del ? r.inp : shown != null ? [h('pre', { class: 'secret' }, shown), copyBtn(shown),
        multi() && !readOnly && !bad ? h('small', { class: 'muted env-multi' }, 'Este valor tem várias linhas e não pode ser editado pelo painel.') : null] : r.del && fresh ? '' : mask);
      fill(acts,
        !fresh && shown == null && !r.inp && !r.del ? btn('mostrar', 'Mostrar', async e => {
          e.target.disabled = true;
          try { const x = await revealVar(revealUrl, name); if (x) { shown = x.value; draw('button'); return; } }
          catch (ex) { toast(ex.message, true); }
          e.target.disabled = false; e.target.focus();
        }) : null,
        readOnly || bad ? null : r.del ? btn('desfazer', 'Desfazer remoção de', () => { r.del = false; r.inp = r.keep || null; r.keep = null; draw(r.inp ? 'input' : 'button'); })
          : [r.inp && !fresh ? btn('cancelar', 'Cancelar edição de', () => { r.inp = null; draw('button'); })
            : !r.inp && !multi() ? btn('editar', 'Editar', () => { r.inp = newInp(shown); r.orig = shown; draw('input'); }) : null,
          btn('remover', 'Remover', () => {
            if (fresh) { rows.splice(rows.indexOf(r), 1); tr.remove(); tbody.closest('.env-ed')?.querySelector('.env-add input')?.focus(); return; }
            r.del = true; r.keep = r.inp; r.inp = null; draw('button'); // keep: o desfazer devolve o que foi digitado
          })]);
      // sem botão de ação (só leitura, nome fora do padrão): o foco vai para o Copiar
      if (focus) (focus === 'input' ? r.inp : acts.querySelector('button') || val.querySelector('button'))?.focus();
    };
    if (fresh) r.inp = newInp(null);
    draw();
    if (bad && !readOnly) tr.title = 'Nome fora do padrão (letras, números e _): o painel não edita esta variável.';
    rows.push(r); tbody.append(tr);
  };
  list.forEach(v => row(v.name, v.value_mask, false));

  const err = h('div', { role: 'alert' });
  let add = null;
  if (!readOnly) {
    const name = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: 'NOME_DA_VARIAVEL', 'aria-label': 'Nome da nova variável' });
    const doAdd = () => {
      fill(err);
      const n = name.value.trim();
      const msg = !RE_ENV.test(n) ? 'Nome inválido: letras, números e _, sem começar por número (até 128).'
        : rows.some(r => r.name === n) ? n + ' já está na lista; use "editar".' : '';
      if (msg) { fill(err, h('div', { class: 'error' }, msg)); name.focus(); return; }
      row(n, '', true); name.value = '';
      rows[rows.length - 1].inp.focus();
    };
    name.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); doAdd(); } });
    add = h('div', { class: 'env-add' }, name, h('button', { class: 'btn small', type: 'button', onclick: doAdd }, 'Adicionar variável'));
  }
  const changes = () => {
    const set = {}, unset = [];
    for (const r of rows) {
      if (r.del) { unset.push(r.name); continue; }
      if (!r.inp) continue;
      const v = r.inp.value;
      if (!r.fresh && v === (r.orig == null ? '' : r.orig)) {
        if (r.orig == null) return { error: 'Digite o novo valor de ' + r.name + ' ou use "cancelar". Para deixar vazia, mostre o valor antes e apague.' };
        continue; // revelado e não mudou
      }
      if (/[\0\r\n]/.test(v)) return { error: 'O valor de ' + r.name + ' tem quebra de linha ou caractere nulo; não é aceito.' };
      if (new TextEncoder().encode(v).length > ENV_MAX) return { error: 'O valor de ' + r.name + ' passa de 64 KiB.' };
      set[r.name] = v;
    }
    const n = Object.keys(set).length + unset.length;
    if (!n) return { error: 'Nenhuma alteração.' };
    if (n > ENV_CHANGES) return { error: 'No máximo ' + ENV_CHANGES + ' alterações por vez.' };
    return { set, unset };
  };
  const el = h('div', { class: 'env-ed' },
    rows.length || !readOnly ? h('table', { class: 'env' }, tbody) : h('p', { class: 'muted' }, 'Nenhuma variável.'), add, err);
  return { el, changes, err };
}

// Variáveis de um serviço Swarm: docker service update --env-add/--env-rm (valores vão pela entrada padrão).
function svcEnvModal(s, v) {
  const url = '/api/servers/' + s.id + '/services/' + encodeURIComponent(v.name) + '/env';
  const why = !s.docker_manage ? 'Ligue "Gerenciar containers" neste servidor para editar.' : protectedWhy(s, v.name, v.image);
  // serviço de stack (nome "<stack>_..."): o próximo docker stack deploy volta os valores do arquivo
  const dk = (s.report && s.report.docker) || {};
  const stacks = ((dk.swarm && dk.swarm.stacks) || []).concat((dk.containers || []).map(x => x.stack).filter(Boolean));
  const stackNote = stacks.some(st => v.name.startsWith(st + '_'))
    ? h('div', { class: 'note' }, 'Este serviço é de uma stack: o próximo docker stack deploy volta as variáveis do arquivo da stack. Mude também no arquivo.') : null;
  const box = h('div', null, h('p', { class: 'muted', role: 'status' }, 'Lendo as variáveis pelo SSH…'));
  const close = modal('Variáveis do serviço ' + v.name + ' — ' + s.name, box, { cls: 'wide', onClose: () => restoreFocus('svcenv:' + s.id + ':' + v.name) });
  api('GET', url).then(list => {
    const ed = envEditor(list, url, !!why);
    const apply = h('button', { class: 'btn primary', type: 'button', onclick: async () => {
      fill(ed.err);
      const ch = ed.changes();
      if (ch.error) { fill(ed.err, h('div', { class: 'error' }, ch.error)); return; }
      const n = Object.keys(ch.set).length + ch.unset.length;
      const names = [Object.keys(ch.set).length ? 'Definir: ' + Object.keys(ch.set).join(', ') : '', ch.unset.length ? 'Remover: ' + ch.unset.join(', ') : ''].filter(Boolean).join(' · ');
      const pw = await askPassword('Aplicar variáveis de ' + v.name, names + '. O Swarm recria os containers do serviço ' + v.name + ', um a um. Confirme a senha do painel.');
      apply.focus();
      if (pw == null) return;
      apply.disabled = true; apply.textContent = 'Aplicando…';
      try {
        const r = await api('PUT', url, { password: pw, set: ch.set, unset: ch.unset });
        fill(box, h('p', { role: 'status' }, 'Variáveis do serviço ' + v.name + ' alteradas.'),
          r.changed.length ? h('p', null, 'Definidas: ', h('b', { class: 'mono' }, r.changed.join(', '))) : null,
          r.removed.length ? h('p', null, 'Removidas: ', h('b', { class: 'mono' }, r.removed.join(', '))) : null,
          h('p', { class: 'muted' }, r.note),
          h('div', { class: 'note' }, 'O Swarm troca os containers aos poucos. Se der errado, use Desfazer última atualização.'), stackNote,
          h('button', { class: 'btn primary', type: 'button', onclick: close }, 'Fechar'));
        box.querySelector('button.primary').focus();
        toast('Variáveis do serviço ' + v.name + ' alteradas.');
      } catch (e) { fill(ed.err, h('div', { class: 'error' }, e.message)); apply.disabled = false; apply.textContent = 'Aplicar'; apply.focus(); }
    } }, 'Aplicar');
    fill(box,
      h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Valores ocultos. "Mostrar" pede a senha do painel e fica no histórico. Para mudar um valor sem vê-lo, use "editar" e digite o novo.'),
      why ? h('div', { class: 'note' }, 'Só leitura: ' + why) : stackNote,
      ed.el, why ? null : h('div', { class: 'side-actions', style: 'padding:8px 0 0' }, apply));
    box.querySelector('input, button')?.focus();
  }).catch(e => fill(box, h('div', { class: 'error' }, e.message)));
}

// Arquivo .env de um projeto compose: revisar a diferença antes, gravar com senha, docker compose up -d opcional.
function composeEnvModal(s, c) {
  const url = '/api/servers/' + s.id + '/compose/' + encodeURIComponent(c.project) + '/env';
  const qurl = url + '?container=' + encodeURIComponent(c.name);
  // o painel confere o projeto e cada container dele; aqui a mesma regra, para avisar antes
  const mates = ((s.report && s.report.docker.containers) || []).filter(x => x.project === c.project);
  const why = !s.docker_manage ? 'Ligue "Gerenciar containers" neste servidor para editar.'
    : protectedWhy(s, c.project, '') || mates.map(x => protectedWhy(s, x.name, x.image)).find(Boolean) || '';
  const box = h('div', null, h('p', { class: 'muted', role: 'status' }, 'Lendo o .env pelo SSH…'));
  const close = modal('Arquivo .env do projeto ' + c.project + ' — ' + s.name, box, { cls: 'wide', onClose: () => restoreFocus('cenv:' + s.id + ':' + c.name) });
  api('GET', qurl).then(d => {
    const ed = envEditor(d.entries, qurl, !!why);
    const up = h('input', { type: 'checkbox', checked: true });
    const review = h('div', { 'aria-live': 'polite' });
    const edit = h('div', null, ed.el,
      why ? null : [h('label', { class: 'check' }, up, h('span', null, 'Recriar os containers agora (docker compose up -d)',
        h('small', { class: 'muted', style: 'display:block' }, 'Roda docker compose up -d só nos serviços do projeto ' + c.project + ' que estão rodando (os parados continuam parados); os que usam as variáveis alteradas reiniciam. Sem isso, o .env muda mas eles continuam com os valores antigos até serem recriados.'))),
      h('div', { class: 'side-actions', style: 'padding:8px 0 0' }, h('button', { class: 'btn primary', type: 'button', onclick: async e => {
        fill(ed.err);
        const ch = ed.changes();
        if (ch.error) { fill(ed.err, h('div', { class: 'error' }, ch.error)); return; }
        const body = { container: c.name, set: ch.set, unset: ch.unset, apply: up.checked };
        e.target.disabled = true;
        try {
          const p = await api('POST', url + '/preview', body);
          edit.hidden = true;
          showReview(Object.assign({ expect_sha: p.sha }, body), p.diff);
        } catch (ex) { fill(ed.err, h('div', { class: 'error' }, ex.message)); }
        e.target.disabled = false;
      } }, 'Revisar alterações'))]);
    const showReview = (body, diff) => {
      const err = h('div', { role: 'alert' });
      const back = h('button', { class: 'btn', type: 'button', onclick: () => { fill(review); edit.hidden = false; edit.querySelector('button.primary').focus(); } }, 'Voltar');
      const apply = h('button', { class: 'btn primary', type: 'button', onclick: async () => {
        fill(err);
        const pw = await askPassword('Gravar o .env de ' + c.project, 'Grava ' + (d.env_file || d.working_dir + '/.env') + ' (cópia do anterior fica ao lado)' +
          (body.apply ? ' e roda docker compose up -d nos serviços que estão rodando: os afetados reiniciam.' : '.') + ' Confirme a senha do painel.');
        apply.focus();
        if (pw == null) return;
        apply.disabled = back.disabled = true; apply.textContent = 'Gravando…';
        try {
          const r = await api('PUT', url, Object.assign({ password: pw }, body));
          fill(box, h('p', { role: 'status' }, '.env de ' + c.project + ' gravado.'), h('pre', { class: 'diff' }, r.diff.join('\n')),
            h('div', { class: 'note' }, r.applied ? 'docker compose up -d: ' + r.note + '.' : 'Os containers só passam a usar os valores novos quando forem recriados.'),
            r.aviso ? h('div', { class: 'error', role: 'alert' }, r.aviso) : null,
            h('button', { class: 'btn primary', type: 'button', onclick: close }, 'Fechar'));
          box.querySelector('button.primary').focus();
          toast('.env do projeto ' + c.project + ' gravado.');
          if (r.applied) reloadLive(s).then(() => { drawSide(); drawMap(); });
        } catch (ex) {
          // 409: o .env mudou desde a revisão (ou há outra alteração em andamento): volta para revisar de novo
          if (ex.status === 409) { fill(review); edit.hidden = false; fill(ed.err, h('div', { class: 'error' }, ex.message)); edit.querySelector('button.primary').focus(); return; }
          fill(err, h('div', { class: 'error' }, ex.message)); apply.disabled = back.disabled = false; apply.textContent = 'Gravar'; apply.focus();
        }
      } }, 'Gravar');
      fill(review, h('h4', null, 'O que vai mudar'), h('pre', { class: 'diff' }, diff.join('\n')),
        h('p', { class: 'muted', style: 'font-size:12.5px' }, '+ nova · ~ alterada · - removida' + (body.apply ? ' · depois roda docker compose up -d' : ' · sem recriar os containers')),
        err, h('div', { class: 'side-actions', style: 'padding:8px 0 0' }, back, apply));
      apply.focus();
    };
    const others = d.others || [];
    fill(box,
      h('p', null, 'Pasta do projeto: ', h('span', { class: 'mono' }, d.working_dir)),
      h('p', null, 'Arquivo: ', h('span', { class: 'mono' }, d.env_file || d.working_dir + '/.env')),
      !d.exists ? h('div', { class: 'note' }, why ? 'O projeto não tem arquivo .env.' : 'O projeto ainda não tem arquivo .env. Adicione variáveis abaixo para criá-lo.') : null,
      d.comments ? h('p', { class: 'muted', style: 'font-size:12.5px' }, d.comments + ' linha(s) de comentário ou em branco serão preservadas.') : null,
      h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Valores ocultos. "Mostrar" pede a senha do painel e fica no histórico. Para mudar um valor sem vê-lo, use "editar" e digite o novo.'),
      why ? h('div', { class: 'note' }, 'Só leitura: ' + why) : null,
      edit, review,
      others.length ? [h('h4', null, 'Definidas no compose.yml (não editáveis aqui)'),
        h('ul', { class: 'prot-auto' }, others.map(o => h('li', { class: 'mono', title: o.origem }, o.name)))] : null);
    box.querySelector('input, button')?.focus();
  }).catch(e => fill(box, h('div', { class: 'error' }, e.message)));
}

// ---------- ações em containers (etapa 2) ----------
// O painel confere tudo de novo; aqui só se decide o que mostrar.

// Mesma regra do protectedReason do painel (mesmas mensagens).
const AUTO_PROT = /^(sentinela|traefik)([_.-]|$)/;
const SWARM_TASK = /^[^.]+\.([0-9]+|[a-z0-9]{25})\.[a-z0-9]{25}$/; // réplica N ou serviço global (id do nó)
function protectedWhy(s, name, image) {
  if (AUTO_PROT.test(name)) return name + ' é protegido automaticamente (painel ou Traefik).';
  image = image || '';
  const base = image.slice(image.lastIndexOf('/') + 1);
  if (['traefik', 'sentinela'].some(p => image.startsWith(p) || base.startsWith(p))) return name + ' usa a imagem ' + image + ', protegida automaticamente.';
  const p = (s.docker_protected || []).find(p => p.endsWith('*') ? name.startsWith(p.slice(0, -1)) : name === p);
  return p ? name + ' está na lista de protegidos deste servidor (' + p + ').' : '';
}

// Ações em andamento (sobrevivem ao redesenho do refresh de 15 s): chave → ação.
const busy = {};
const curServer = s => servers.find(x => x.id === s.id) || s;

// Mescla a releitura por SSH (l = map.live[id]: list, services, images) no relatório em memória
// (portas e stats ficam do agente).
function applyLive(s, l) {
  const d = s.report.docker;
  if (l.list) {
    const old = new Map(d.containers.map(c => [c.name, c]));
    d.containers = l.list.map(n => {
      const o = old.get(n.name);
      if (!o) return n;
      const was = o.state;
      Object.assign(o, n, { ports: o.ports });
      // a leitura ao vivo não traz healthcheck: o do agente só vale se o estado não mudou
      if (o.state !== was || o.state !== 'running') delete o.health;
      if (o.state !== 'running') { delete o.cpu_pct; delete o.mem_mb; delete o.mem_limit_mb; }
      return o;
    });
    d.truncated = 0; // lista ao vivo é completa
  }
  if (l.services) d.swarm = Object.assign(d.swarm || {}, { services: l.services });
  if (l.images) d.images = l.images;
}

async function reloadLive(s0) {
  try {
    const r = await api('GET', '/api/servers/' + s0.id + '/containers/live');
    const s = curServer(s0);
    if (!s.report) return;
    // ponytail: vale até chegar relatório do agente coletado depois (relógio do navegador x do servidor; diferença de segundos só atrasa a troca).
    map.live[s.id] = Object.assign(map.live[s.id] || {}, { at: Date.now(), list: r.containers, services: r.services });
    applyLive(s, map.live[s.id]);
  } catch (e) { toast('Ação feita, mas não consegui reler os containers: ' + e.message, true); }
}

// Roda uma ação com o botão travado em "…ndo…"; depois relê os containers e redesenha.
// fk: foco de antes do modal (quando o modal fecha, o foco já está no body).
async function runBusy(key, act, s, fn, fk) {
  fk = fk || focusKey();
  busy[key] = act; drawSide();
  try { toast(await fn()); if (curServer(s).report?.docker?.installed) await reloadLive(s); }
  catch (e) { toast(e.message, true); }
  delete busy[key];
  // não rouba o foco de quem já foi para outro lugar; com a busca focada, não redesenha o painel
  const ae = document.activeElement, free = !ae || ae === document.body, keep = focusKey();
  if (!ae?.classList.contains('ctr-search')) drawSide();
  drawMap();
  if (!free) { restoreFocus(keep); return; }
  restoreFocus(fk);
  if (fk && fk.startsWith('ca:') && !document.querySelector('[data-fk="' + fk + '"]')) document.querySelector('[data-fk^="ca:"]')?.focus({ preventScroll: true }); // Parar virou Iniciar
}

async function toggleManage(s) {
  const on = !s.docker_manage;
  const pw = await askPassword(on ? 'Ligar gerenciar containers' : 'Desligar gerenciar containers',
    on ? 'Permite iniciar, parar, reiniciar e remover containers, escalar serviços e limpar imagens de ' + s.name + ' pelo painel. Cada ação fica no histórico. Confirme a senha do painel.'
      : 'O painel volta a só mostrar os containers de ' + s.name + '. Confirme a senha do painel.');
  if (pw == null) { restoreFocus('sw:' + s.id); return; }
  try {
    const r = await api('PUT', '/api/servers/' + s.id + '/docker-manage', { password: pw, enabled: on });
    curServer(s).docker_manage = r.docker_manage;
    toast('Gerenciar containers ' + (r.docker_manage ? 'ligado' : 'desligado') + ' em ' + s.name + '.');
    drawSide(); restoreFocus('sw:' + s.id);
  } catch (e) { toast(e.message, true); }
}

function protectedModal(s) {
  const auto = ((s.report && s.report.docker.containers) || []).filter(c => protectedWhy({}, c.name, c.image)).map(c => c.name);
  const ta = h('textarea', { 'aria-label': 'Containers protegidos, um por linha', rows: 6, placeholder: 'banco-producao\nclientex_*' }, (s.docker_protected || []).join('\n'));
  const pw = h('input', { type: 'password', autocomplete: 'current-password' });
  const err = h('div', { role: 'alert' });
  const btn = h('button', { class: 'btn primary' }, 'Salvar');
  const form = h('form', { onsubmit: async e => {
    e.preventDefault(); btn.disabled = true; fill(err);
    try {
      const r = await api('PUT', '/api/servers/' + s.id + '/docker-protected', { password: pw.value, list: ta.value.split('\n') });
      curServer(s).docker_protected = r.docker_protected;
      drawSide(); close(); toast('Lista de protegidos salva.');
    } catch (ex) { fill(err, h('div', { class: 'error' }, ex.message)); btn.disabled = false; }
  } },
    h('p', { class: 'muted' }, 'Protegidos não podem ser parados, pausados, reiniciados nem removidos pelo painel. Um nome de container por linha; termine com * para valer como prefixo.'),
    h('label', { class: 'field' }, h('span', null, 'Marcados por você'), ta),
    h('div', { class: 'field' }, h('span', { class: 'muted', style: 'font-size:12.5px' }, 'Automáticos (não editáveis): nomes que começam com sentinela ou traefik e containers das imagens sentinela/traefik.'),
      auto.length ? h('ul', { class: 'prot-auto' }, auto.map(n => h('li', { class: 'mono' }, n))) : null),
    h('label', { class: 'field' }, h('span', null, 'Senha do painel'), pw),
    err, btn);
  const close = modal('Containers protegidos — ' + s.name, form, { onClose: () => restoreFocus('prot:' + s.id) });
}

// Remover: digitar o nome exato + senha, num só modal. Devolve {confirm, password} ou null.
function askRemove(c) {
  return new Promise(resolve => {
    let done = false;
    const name = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Nome do container' });
    const pw = h('input', { type: 'password', autocomplete: 'current-password' });
    const btn = h('button', { class: 'btn danger', disabled: true }, 'Remover');
    name.addEventListener('input', () => { btn.disabled = name.value !== c.name; });
    const form = h('form', { onsubmit: e => { e.preventDefault(); if (name.value !== c.name) return; done = true; resolve({ confirm: name.value, password: pw.value }); close(); } },
      h('p', null, 'O container ', h('b', { class: 'mono' }, c.name), ' será removido à força (docker rm -f). Volumes nomeados ficam; o que estiver só dentro do container se perde.'),
      h('label', { class: 'field' }, h('span', null, 'Digite o nome exato do container'), name),
      h('label', { class: 'field' }, h('span', null, 'Senha do painel'), pw), btn);
    const close = modal('Remover container', form, { onClose: () => { if (!done) { done = true; resolve(null); } } });
  });
}

// [rótulo, rótulo durante, pede senha]
const CTR_ACT = {
  start: ['Iniciar', 'Iniciando…'], stop: ['Parar', 'Parando…', true], restart: ['Reiniciar', 'Reiniciando…', true],
  pause: ['Pausar', 'Pausando…', true], unpause: ['Retomar', 'Retomando…'], remove: ['Remover', 'Removendo…', true],
};
const CTR_DONE = { start: 'iniciado', stop: 'parado', restart: 'reiniciado', pause: 'pausado', unpause: 'retomado', remove: 'removido' };

function ctrAction(s, c, act) {
  const needPw = CTR_ACT[act][2], fk = focusKey();
  (async () => {
    let body = { action: act };
    if (act === 'remove') {
      const r = await askRemove(c); if (!r) { restoreFocus(fk); return; }
      Object.assign(body, r);
    } else if (needPw) {
      const pw = await askPassword(CTR_ACT[act][0] + ' ' + c.name, 'O container ' + c.name + ' ficará fora do ar' + (act === 'restart' ? ' por alguns segundos' : '') + '. Confirme a senha do painel.');
      if (pw == null) { restoreFocus(fk); return; }
      body.password = pw;
    }
    runBusy('c:' + s.id + ':' + c.name, act, s, async () => {
      await api('POST', '/api/servers/' + s.id + '/containers/' + encodeURIComponent(c.name) + '/action', body);
      return 'Container ' + c.name + ' ' + CTR_DONE[act] + '.';
    }, fk);
  })();
}

// Barra de ações do painel do container (só com "Gerenciar containers" ligado).
function ctrActions(s, c) {
  if (!s.docker_manage) return null;
  if (SWARM_TASK.test(c.name) && c.service) {
    // o botão só leva a algum lugar se este servidor é manager e lista o serviço
    const sw = s.report && s.report.docker.swarm, here = sw && sw.role === 'manager' && (sw.services || []).some(v => v.name === c.service);
    return h('div', { class: 'side-sec note', style: 'margin:0' }, 'Gerenciado pelo serviço ', h('b', null, c.service), '. Parar ou remover aqui não adianta: o Swarm recria o container. ',
      here ? h('button', { class: 'btn small', type: 'button', onclick: () => { map.ctr = null; drawSide(); drawMap(); restoreFocus('svc:' + s.id + ':' + c.service); } }, 'Ações do serviço')
        : 'Use as ações do serviço no painel do manager do Swarm.');
  }
  const acts = c.state === 'running' || c.state === 'restarting' ? ['stop', 'restart', 'pause'] : c.state === 'paused' ? ['unpause'] : ['start', 'remove'];
  const why = protectedWhy(s, c.name, c.image), doing = busy['c:' + s.id + ':' + c.name];
  return h('div', { class: 'side-sec' },
    h('div', { class: 'svc-acts', role: 'group', 'aria-label': 'Ações no container' }, acts.map(a => {
      // mesma regra do servidor (dockerops_container.go): protegido só aceita iniciar e retomar
      const locked = a !== 'start' && a !== 'unpause' && !!why;
      return h('button', { class: 'btn' + (CTR_ACT[a][2] ? ' danger' : ''), type: 'button', disabled: locked || !!doing, title: locked ? why : null,
        'aria-disabled': locked ? 'true' : null,
        'data-fk': 'ca:' + a, onclick: () => ctrAction(s, c, a) }, CTR_ACT[a][doing === a ? 1 : 0]);
    })),
    doing ? h('p', { class: 'muted', role: 'status', style: 'font-size:12.5px;margin:6px 0 0' }, CTR_ACT[doing][1]) : null,
    why ? h('p', { class: 'muted', style: 'font-size:12.5px;margin:6px 0 0' }, why) : null);
}

// Escalar: número de 0 a 50; reduzir (ou 0, que para o serviço) pede a senha. Devolve {replicas, password?} ou null.
function askScale(v) {
  return new Promise(resolve => {
    let done = false;
    const cur = parseInt(String(v.replicas).split('/').pop(), 10); // "2/3" → 3; sem barra, o próprio número
    const num = h('input', { type: 'number', min: 0, max: 50, step: 1, required: true, value: isNaN(cur) ? 1 : cur });
    const pw = h('input', { type: 'password', autocomplete: 'current-password' });
    const warn = h('div', { role: 'status' });
    const zero = () => num.value !== '' && Number(num.value) === 0;
    const less = () => num.value !== '' && (zero() || (!isNaN(cur) && Number(num.value) < cur));
    const upd = () => fill(warn, less() ? h('div', { class: 'error' }, zero() ? '0 réplicas para o serviço: todos os containers dele saem do ar. Pede a senha do painel.'
      : 'Menos réplicas: os containers a mais saem do ar. Pede a senha do painel.',
      h('label', { class: 'field', style: 'margin:8px 0 0' }, h('span', null, 'Senha do painel'), pw)) : null);
    num.addEventListener('input', upd); upd();
    const form = h('form', { onsubmit: e => {
      e.preventDefault();
      const n = Number(num.value);
      if (!Number.isInteger(n) || n < 0 || n > 50) return;
      if (less() && !pw.value) { pw.focus(); return; }
      done = true; resolve(less() ? { replicas: n, password: pw.value } : { replicas: n }); close();
    } },
      h('p', { class: 'muted' }, 'Réplicas agora: ' + v.replicas + '.'),
      h('label', { class: 'field' }, h('span', null, 'Quantas réplicas (0 a 50)'), num), warn,
      h('button', { class: 'btn primary' }, 'Escalar'));
    const close = modal('Escalar ' + v.name, form, { onClose: () => { if (!done) { done = true; resolve(null); } } });
  });
}

const SVC_ACT = { scale: 'Escalando…', restart: 'Reiniciando…', rollback: 'Desfazendo…' };
async function svcAction(s, v, act) {
  const fk = focusKey();
  let body = { action: act };
  if (act === 'scale') {
    const r = await askScale(v); if (!r) { restoreFocus(fk); return; }
    Object.assign(body, r);
  } else {
    const pw = await askPassword(act === 'restart' ? 'Reiniciar ' + v.name : 'Desfazer última atualização de ' + v.name,
      (act === 'restart' ? 'Recria todos os containers do serviço ' + v.name + ', um a um.' : 'Volta o serviço ' + v.name + ' para a configuração anterior (imagem, variáveis, réplicas).') + ' Confirme a senha do painel.');
    if (pw == null) { restoreFocus(fk); return; }
    body.password = pw;
  }
  runBusy('s:' + s.id + ':' + v.name, act, s, async () => {
    const r = await api('POST', '/api/servers/' + s.id + '/services/' + encodeURIComponent(v.name) + '/action', body);
    return r.ok + '.';
  }, fk);
}

function imagesModal(s) {
  // O refresh de 15 s troca os objetos dos servidores: sempre o relatório do servidor atual.
  const D = () => curServer(s).report.docker;
  // Baixadas/apagadas ficam em map.live até o agente trazer o estado novo (applyLive reaplica).
  const setImages = imgs => { D().images = imgs; map.live[s.id] = Object.assign(map.live[s.id] || {}, { imgAt: Date.now(), images: imgs }); draw(); drawSide(); };
  // Resumo e tabela redesenham depois de baixar/limpar (sem esperar o agente).
  const summary = h('p'), table = h('div');
  const draw = () => {
    const d = D(), imgs = (d.images || []).slice().sort((a, b) => a.in_use - b.in_use || b.size_mb - a.size_mb), unused = imgs.filter(i => !i.in_use);
    fill(summary, imgs.length + ' imagens · ', h('b', null, unused.length + ' sem uso'), ' ocupando ', h('b', null, fmtMB(unused.reduce((a, i) => a + i.size_mb, 0))));
    fill(table, d.images_truncated ? h('p', { class: 'muted' }, 'Mostrando ' + imgs.length + ' de ' + (imgs.length + d.images_truncated) + '.') : null,
      h('table', { class: 'imgs' }, h('thead', null, h('tr', null, h('th', null, 'Imagem'), h('th', null, 'ID'), h('th', null, 'Tamanho'), h('th', null, 'Criada'), h('th', null, 'Uso'))),
        h('tbody', null, imgs.map(i => h('tr', null, h('td', { class: 'mono' }, ip(i.repo + ':' + i.tag)), h('td', { class: 'mono' }, i.id),
          h('td', null, fmtMB(i.size_mb)), h('td', { title: i.created || '' }, (i.created || '—').slice(0, 10)), h('td', { class: i.in_use ? 'ok' : 'muted', style: 'white-space:nowrap' }, i.in_use ? 'em uso' : 'sem uso'))))));
  };
  const work = h('div', { 'aria-live': 'polite' });
  const ref = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: 'ex.: nginx:1.27 ou ghcr.io/empresa/app:2.1', 'aria-label': 'Imagem a baixar' });
  const pullBtn = h('button', { class: 'btn' }, 'Baixar imagem');
  const pull = h('form', { class: 'img-pull', onsubmit: async e => {
    e.preventDefault();
    if (!ref.value.trim()) { ref.focus(); return; }
    pullBtn.disabled = true; pullBtn.textContent = 'Baixando…';
    try {
      const r = await api('POST', '/api/servers/' + s.id + '/images/pull', { ref: ref.value.trim() });
      toast('Imagem baixada: ' + r.pulled); ref.value = '';
      if (r.image) {
        // tag existente atualizada: substitui a linha do mesmo repo:tag
        const cur = D().images || [], same = i => i.repo === r.image.repo && i.tag === r.image.tag;
        r.image.in_use = cur.some(i => i.id === r.image.id && i.in_use);
        setImages(cur.filter(i => !same(i)).concat(r.image));
      }
    }
    catch (ex) { toast(ex.message, true); }
    pullBtn.disabled = false; pullBtn.textContent = 'Baixar imagem';
  } }, ref, pullBtn);
  const pruneBtn = h('button', { class: 'btn danger', type: 'button', onclick: () => prunePreview(s, work, pruneBtn, removed => setImages((D().images || []).filter(i => !removed.includes(i.id)))) }, 'Limpar sem uso');
  draw();
  modal('Imagens — ' + s.name, h('div', null,
    summary,
    s.docker_manage ? h('div', { class: 'img-tools' }, pull, pruneBtn) : h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Ligue "Gerenciar containers" no painel do servidor para baixar e limpar imagens.'),
    work, table), { cls: 'wide' });
}

// Limpeza: prévia (o que nenhum container usa, sem protegidas) → marcar → senha → apagar os ids marcados.
async function prunePreview(s, work, btn, onRemoved) {
  btn.disabled = true;
  fill(work, h('p', { class: 'muted' }, 'Calculando o que pode ser apagado…'));
  let r;
  try { r = await api('POST', '/api/servers/' + s.id + '/images/prune-preview'); }
  catch (e) { fill(work, h('div', { class: 'error' }, e.message)); btn.disabled = false; return; }
  btn.disabled = false;
  if (!r.images.length) { fill(work, h('p', { class: 'note' }, 'Nada para limpar: todas as imagens estão em uso ou protegidas.')); return; }
  const boxes = r.images.map(i => h('input', { type: 'checkbox', checked: true, 'aria-label': 'Apagar ' + (i.tags || i.id) }));
  boxes.forEach((b, k) => { b.checked = true; b._img = r.images[k]; });
  const sum = h('b');
  const go = h('button', { class: 'btn danger', type: 'button' });
  const upd = () => {
    const sel = boxes.filter(b => b.checked);
    sum.textContent = sel.length + ' de ' + boxes.length + ' marcadas · ' + fmtMB(sel.reduce((a, b) => a + b._img.size_mb, 0));
    go.textContent = 'Apagar ' + sel.length + ' imagem(ns)'; go.disabled = !sel.length;
  };
  boxes.forEach(b => b.addEventListener('change', upd));
  go.addEventListener('click', async () => {
    const ids = boxes.filter(b => b.checked).map(b => b._img.id);
    const pw = await askPassword('Limpar imagens', 'Apaga ' + ids.length + ' imagem(ns) sem uso de ' + s.name + '. Não dá para desfazer (só baixando de novo). Confirme a senha do painel.');
    if (pw == null) { go.focus(); return; }
    go.disabled = true;
    // o painel aceita no máximo 40 ids por chamada: lotes em sequência, mesma senha
    const res = { removed: [], failed: [] };
    let stop = null;
    for (let k = 0; k < ids.length; k += 40) {
      go.textContent = 'Apagando ' + Math.min(k + 40, ids.length) + ' de ' + ids.length + '…';
      try {
        const x = await api('POST', '/api/servers/' + s.id + '/images/prune', { password: pw, ids: ids.slice(k, k + 40) });
        res.removed.push(...x.removed); res.failed.push(...x.failed);
      } catch (e) { stop = e; break; }
    }
    if (stop && !res.removed.length && !res.failed.length) { toast(stop.message, true); upd(); return; }
    const tag = id => { const i = r.images.find(x => x.id === id); return i && i.tags ? i.tags : id; };
    fill(work, h('div', { class: 'note' },
      h('p', { style: 'margin:0 0 6px' }, h('b', null, res.removed.length + ' apagada(s)'), res.failed.length ? ', ' + res.failed.length + ' com falha' : ''),
      stop ? h('p', { class: 'bad', style: 'margin:0 0 6px' }, 'Parou no meio: ' + stop.message) : null,
      res.removed.length ? h('ul', { class: 'prune-res' }, res.removed.map(id => h('li', { class: 'mono' }, ip(tag(id))))) : null,
      res.failed.length ? h('ul', { class: 'prune-res bad' }, res.failed.map(f => h('li', null, h('span', { class: 'mono' }, ip(tag(f.id))), ' — ', f.error))) : null));
    toast('Limpeza de imagens: ' + res.removed.length + ' apagada(s).', res.failed.length > 0 || !!stop);
    onRemoved(res.removed);
  });
  upd();
  fill(work, h('div', { class: 'note' },
    h('p', { style: 'margin:0 0 6px' }, 'Sem uso por nenhum container (as protegidas ficam de fora). Total: ', h('b', null, fmtMB(r.total_mb)), '.'),
    h('table', { class: 'imgs' }, h('tbody', null, r.images.map((i, k) => h('tr', null,
      h('td', null, boxes[k]), h('td', { class: 'mono' }, i.tags ? ip(i.tags) : h('span', { class: 'muted' }, '(sem nome)')),
      h('td', { class: 'mono' }, i.id), h('td', null, fmtMB(i.size_mb)))))),
    h('div', { class: 'form-actions', style: 'display:flex;gap:8px;align-items:center;justify-content:space-between;margin-top:8px' }, sum, go)));
}

// sv() só grava atributos: os eventos de um elemento SVG clicável entram aqui.
function bindClick(el, fn) {
  el.setAttribute('role', 'button'); el.setAttribute('tabindex', 0);
  el.addEventListener('pointerdown', e => e.stopPropagation());
  el.addEventListener('click', e => { e.stopPropagation(); fn(); });
  el.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn(); } });
}

// Mapa: selo "▦ N" ao lado do servidor; expandido, os containers orbitam o nó em anéis
// (até 40 + um nó "+N"). Seguem o servidor: não se arrastam nem entram no filtro de redes.
const CTR_R = 14, CTR_MAX = 40;

// Quanto o arco de containers de um servidor sobe acima dele (mesma conta de drawOrbit).
function orbitHeight(id) {
  const s = servers.find(x => x.id === id);
  const n = Math.min(((s && s.report && s.report.docker && s.report.docker.containers) || []).length, CTR_MAX + 1);
  const A = Math.PI * 140 / 180;
  let left = n, rad = NODE_R + 48;
  while (left > 0) { left -= Math.max(1, Math.floor(A * rad / 32) + 1); if (left > 0) rad += 34; }
  return n ? rad + CTR_R - 30 : 0;
}
function drawOrbit(world, n, s, p, cs) {
  const open = map.ctrOpen.has(n.id);
  const toggle = () => {
    open ? map.ctrOpen.delete(n.id) : map.ctrOpen.add(n.id);
    try { localStorage.setItem('sentinela-ctr', JSON.stringify([...map.ctrOpen])); } catch (e) { /* sem storage */ }
    drawMap(); restoreFocus('b:' + n.id);
  };
  const label = '▦ ' + cs.length, bw = 16 + label.length * 6.5;
  const badge = sv('g', { class: 'ctr-badge' + (open ? ' on' : ''), transform: `translate(${p.x - NODE_R - bw + 10},${p.y - NODE_R - 4})`,
    'aria-label': (open ? 'Recolher' : 'Expandir') + ' os ' + cs.length + ' containers de ' + n.name, 'aria-pressed': String(open) },
    sv('title', null, (open ? 'Recolher' : 'Expandir') + ' containers'),
    sv('rect', { width: bw, height: 18, rx: 9 }), sv('text', { x: bw / 2, y: 13 }, label));
  badge.dataset.fk = 'b:' + n.id;
  bindClick(badge, toggle);
  const wrap = sv('g'); // selo + órbita: o arraste do nó move este grupo junto
  world.append(wrap);
  if (!open) { wrap.append(badge); return wrap; }
  const list = cs.slice().sort(ctrSort), rest = list.length - CTR_MAX;
  const items = rest > 0 ? [...list.slice(0, CTR_MAX), null] : list;
  const layer = sv('g', { class: 'orbit' });
  // Arco na metade de cima (de 200° a 340°): embaixo ficam o nome/IP do servidor e, dos lados,
  // os rótulos das ligações. Cada arco seguinte fica mais longe e cabe mais containers.
  const A0 = Math.PI * 200 / 180, A1 = Math.PI * 340 / 180;
  let i = 0, rad = NODE_R + 48, ring = 0;
  while (i < items.length) {
    const k = Math.min(Math.max(1, Math.floor((A1 - A0) * rad / 32) + 1), items.length - i);
    for (let j = 0; j < k; j++, i++) {
      const a = k === 1 ? -Math.PI / 2 : A0 + (A1 - A0) * j / (k - 1), c = items[i];
      const x = p.x + Math.cos(a) * rad, y = p.y + Math.sin(a) * rad;
      const color = c ? ctrColor(c) : 'var(--muted)';
      const go = () => c ? openContainer(s, c.name) : (map.selected = s.id, map.ctr = null, drawMap(), drawSide());
      layer.append(sv('line', { x1: p.x + Math.cos(a) * NODE_R, y1: p.y + Math.sin(a) * NODE_R, x2: x - Math.cos(a) * CTR_R, y2: y - Math.sin(a) * CTR_R, class: 'cline' }));
      const g = sv('g', { class: 'cnode' + (c && map.selected === s.id && map.ctr === c.name ? ' sel' : ''), transform: `translate(${x},${y})`,
        'aria-label': c ? 'Container ' + c.name + ', ' + (CTR_STATE[c.state] || c.state) : 'Mais ' + rest + ' containers' },
        sv('title', null, c ? c.name + '\n' + (showIPs ? c.image : ipMask(c.image)) + '\n' + (CTR_STATE[c.state] || c.state) + (c.health ? ' · ' + (CTR_HEALTH[c.health] || c.health) : '') : 'Mais ' + rest + ' containers (ver no painel)'),
        sv('circle', { r: CTR_R, class: 'cbody', style: 'stroke:' + color }),
        c ? svIcon('docker', 0, 0, 14, color) : sv('text', { y: 4, class: 'cmore' }, '+' + rest));
      g.dataset.fk = 'o:' + s.id + ':' + (c ? c.name : '+');
      bindClick(g, go);
      layer.append(g);
    }
    rad += 34; ring++;
  }
  wrap.append(layer, badge);
  return wrap;
}

// ---------- cadastro de serviços e redes ----------

function serviceModal(svc) {
  const edit = !!svc;
  const name = h('input', { type: 'text', maxlength: 60, value: edit ? svc.name : '', placeholder: 'ex.: PostgreSQL gerenciado, API de pagamentos, Cloudflare' });
  const kind = h('select', null, Object.entries(KIND_LABEL).filter(([k]) => k !== 'ssh').map(([k, v]) => h('option', { value: k, selected: edit && svc.kind === k }, v)));
  const host = h('input', { type: 'text', maxlength: 120, value: edit ? svc.host || '' : '', placeholder: 'opcional: IP ou endereço' });
  const port = h('input', { type: 'number', min: 0, max: 65535, value: edit && svc.port ? svc.port : '', placeholder: 'opcional' });
  const notes = h('input', { type: 'text', maxlength: 500, value: edit ? svc.notes || '' : '' });
  const err = h('div', { class: 'error', hidden: true });
  const form = h('form', { onsubmit: async e => {
    e.preventDefault(); err.hidden = true;
    try {
      const r = await api('POST', '/api/canvas/services', { id: edit ? svc.id : '', name: name.value, kind: kind.value, host: host.value, port: +port.value || 0, notes: notes.value });
      close(); toast(edit ? 'Serviço atualizado.' : 'Serviço adicionado ao mapa.'); map.selected = r.id; refresh();
    } catch (ex) { err.textContent = ex.message; err.hidden = false; }
  } },
    h('label', { class: 'field' }, h('span', null, 'Nome'), name),
    h('div', { class: 'row' }, h('label', { class: 'field' }, h('span', null, 'Tipo'), kind), h('label', { class: 'field' }, h('span', null, 'Porta'), port)),
    h('label', { class: 'field' }, h('span', null, 'Endereço'), host),
    h('label', { class: 'field' }, h('span', null, 'Observações'), notes),
    h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Serviço é algo que aparece no mapa mas o painel não acessa por SSH (banco gerenciado, CDN, API de terceiros, container…).'),
    err, h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', onclick: () => close() }, 'Cancelar'), h('button', { class: 'btn primary' }, edit ? 'Salvar' : 'Adicionar')));
  const close = modal(edit ? 'Editar serviço' : 'Novo serviço', form);
}

function groupModal(g) {
  const edit = !!g;
  const name = h('input', { type: 'text', maxlength: 40, value: edit ? g.name : '', placeholder: 'ex.: Cloudflare Edge, Swarm overlay, VPC produção' });
  const kind = h('select', null, Object.entries(GROUP_KIND).map(([k, v]) => h('option', { value: k, selected: edit && g.kind === k }, v)));
  const cidr = h('input', { type: 'text', maxlength: 43, value: edit ? g.cidr || '' : '', placeholder: 'opcional, ex.: 10.0.0.0/16 (agrupa sozinho os servidores dessa faixa)' });
  const color = h('input', { type: 'color', value: edit && g.color ? g.color : GROUP_COLOR.vpc });
  kind.addEventListener('change', () => { if (!edit) color.value = GROUP_COLOR[kind.value]; });
  const err = h('div', { class: 'error', hidden: true });
  const groups = (map.data && map.data.canvas.groups) || [];
  const form = h('form', { onsubmit: async e => {
    e.preventDefault(); err.hidden = true;
    try { await api('POST', '/api/canvas/groups', { id: edit ? g.id : '', name: name.value, kind: kind.value, cidr: cidr.value, color: color.value }); close(); toast(edit ? 'Rede atualizada.' : 'Rede criada.'); refresh(); }
    catch (ex) { err.textContent = ex.message; err.hidden = false; }
  } },
    h('label', { class: 'field' }, h('span', null, 'Nome'), name),
    h('div', { class: 'row' }, h('label', { class: 'field' }, h('span', null, 'Tipo'), kind), h('label', { class: 'field', style: 'flex:0 0 90px' }, h('span', null, 'Cor'), color)),
    h('label', { class: 'field' }, h('span', null, 'Faixa (CIDR)'), cidr),
    h('p', { class: 'muted', style: 'font-size:12.5px' }, 'Para pôr um servidor ou serviço numa rede, selecione-o no mapa e escolha a rede no painel lateral.'),
    !edit && groups.length ? h('details', null, h('summary', null, 'Redes existentes'), h('ul', { class: 'conn-list' }, groups.map(x => h('li', null,
      h('i', { class: 'dot', style: 'background:' + (x.color || GROUP_COLOR[x.kind]) }), h('span', null, x.name),
      h('button', { class: 'btn small', type: 'button', onclick: () => { close(); groupModal(x); } }, 'Editar'),
      h('button', { class: 'btn small danger', type: 'button', onclick: async () => {
        if (!confirm('Apagar a rede "' + x.name + '"? Os nós continuam no mapa.')) return;
        try { await api('DELETE', '/api/canvas/groups/' + x.id.replace('grp:', '')); close(); refresh(); } catch (ex) { toast(ex.message, true); }
      } }, 'Apagar'))))) : null,
    err, h('div', { class: 'form-actions' }, h('button', { class: 'btn', type: 'button', onclick: () => close() }, 'Cancelar'), h('button', { class: 'btn primary' }, edit ? 'Salvar' : 'Criar rede')));
  const close = modal(edit ? 'Editar rede' : 'Nova rede', form);
}

boot();
