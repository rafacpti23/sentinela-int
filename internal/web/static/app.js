'use strict';
// Interface do Sentinela. Sem framework: tudo que vem do servidor entra na página
// como texto (nunca como HTML), porque dados dos agentes não são confiáveis.

const app = document.getElementById('app');
let servers = [];
let filter = '';
let pollTimer = null;

// ---------- utilidades ----------

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k === 'value') el.value = v;
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

// replaceChildren nativo escreve "null" e "[object …]": aqui vale a mesma regra do h().
function fill(el, ...kids) {
  el.replaceChildren(...kids.flat(Infinity).filter(k => k != null && k !== false));
  return el;
}

// IPs ficam ocultos por padrão; o olho do header mostra/esconde (lembra por navegador).
let showIPs = false;
try { showIPs = localStorage.getItem('sentinela-ips') === '1'; } catch (e) { /* sem storage: fica oculto */ }
const ipMask = v => String(v).replace(/(\d{1,3}\.){3}\d{1,3}(\/\d+)?|\b[0-9a-f]{1,4}(:[0-9a-f]{0,4}){2,7}(\/\d+)?\b/gi, m => '•'.repeat(Math.min(m.length, 12)));
// IP: texto que obedece ao olho. Hostnames passam intactos.
function ip(v) {
  if (v == null || v === '') return '';
  return h('span', { class: 'ip', 'data-ip': String(v) }, showIPs ? String(v) : ipMask(v));
}
function applyIPs() {
  document.querySelectorAll('.ip').forEach(el => { el.textContent = showIPs ? el.dataset.ip : ipMask(el.dataset.ip); });
  document.querySelectorAll('.eye').forEach(b => { b.replaceChildren(icon(showIPs ? 'eye' : 'eyeoff')); b.title = showIPs ? 'Esconder IPs' : 'Mostrar IPs';
    b.setAttribute('aria-label', b.title); b.setAttribute('aria-pressed', String(showIPs)); });
}

async function api(method, path, body) {
  const r = await fetch(path, {
    method, credentials: 'same-origin',
    headers: Object.assign({ 'X-Sentinela': '1' }, body ? { 'Content-Type': 'application/json' } : {}),
    body: body ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try { data = await r.json(); } catch (e) { /* sem corpo */ }
  if (r.status === 401 && !path.startsWith('/api/login')) { boot(); throw new Error('Sessão expirada. Entre novamente.'); }
  if (!r.ok) {
    const err = new Error((data && data.error) || 'Erro ' + r.status);
    err.data = data || {};
    err.status = r.status;
    throw err;
  }
  return data;
}

function toast(msg, isErr) {
  const box = document.getElementById('toasts');
  // mesmo aviso repetido: renova o que já está na tela em vez de empilhar
  const same = [...box.children].find(t => t.textContent === msg);
  if (same) { clearTimeout(same._t); same._t = setTimeout(() => same.remove(), isErr ? 9000 : 5000); return; }
  const t = h('div', { class: 'toast' + (isErr ? ' err' : ''), role: 'status' }, msg);
  box.append(t);
  while (box.children.length > 3) box.firstChild.remove();
  t._t = setTimeout(() => t.remove(), isErr ? 9000 : 5000);
}

function ago(iso) {
  if (!iso) return 'nunca';
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return 'agora há pouco';
  if (s < 3600) return 'há ' + Math.floor(s / 60) + ' min';
  if (s < 86400) return 'há ' + Math.floor(s / 3600) + ' h';
  return 'há ' + Math.floor(s / 86400) + ' d';
}
const when = iso => new Date(iso).toLocaleString('pt-BR');
const timeEl = iso => h('span', { title: iso ? when(iso) : '' }, ago(iso));

function uptime(sec) {
  const d = Math.floor(sec / 86400), hr = Math.floor((sec % 86400) / 3600);
  return d > 0 ? d + 'd ' + hr + 'h' : hr + 'h ' + Math.floor((sec % 3600) / 60) + 'min';
}

function modal(title, body, opts) {
  opts = opts || {};
  const close = () => { ov.remove(); document.removeEventListener('keydown', onKey); if (opts.onClose) opts.onClose(); };
  // Esc fecha só o modal de cima (senha aberta por cima de outro modal não leva o de baixo junto).
  const onKey = e => { if (e.key === 'Escape' && !opts.noEscape && [...document.querySelectorAll('.overlay')].pop() === ov) { e.stopImmediatePropagation(); close(); } };
  const foot = opts.footer ? h('footer', null, opts.footer) : null;
  const ov = h('div', { class: 'overlay' },
    h('div', { class: 'modal ' + (opts.cls || ''), role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
      h('header', null, h('h2', null, title), opts.headExtra, h('button', { class: 'x', 'aria-label': 'Fechar', onclick: close }, '×')),
      h('div', { class: 'body' }, body), foot));
  document.body.append(ov);
  document.addEventListener('keydown', onKey);
  const first = ov.querySelector('input, textarea, button.primary');
  if (first) first.focus();
  return close;
}

function askPassword(title, text) {
  return new Promise(resolve => {
    const inp = h('input', { type: 'password', autocomplete: 'current-password' });
    let done = false;
    const finish = v => { if (!done) { done = true; resolve(v); close(); } };
    const form = h('form', { onsubmit: e => { e.preventDefault(); finish(inp.value); } },
      h('p', { class: 'muted' }, text), h('label', { class: 'field' }, h('span', null, 'Senha do painel'), inp),
      h('button', { class: 'btn primary' }, 'Confirmar'));
    const close = modal(title, form, { onClose: () => { if (!done) { done = true; resolve(null); } } });
  });
}

function copyBtn(text) {
  return h('button', { class: 'btn small', type: 'button', onclick: async e => {
    try { await navigator.clipboard.writeText(text); e.target.textContent = 'Copiado'; }
    catch (err) { toast('O navegador bloqueou a cópia. Selecione e copie manualmente.', true); }
  } }, 'Copiar');
}

// Ícones desenhados em SVG (sem imagens externas).
const ICONS = {
  copy: 'M11 9h9a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-9a2 2 0 0 1-2-2v-9a2 2 0 0 1 2-2z M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1',
  key: 'M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4',
  check: 'M4 12l5 5L20 6',
  eye: 'M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z',
  eyeoff: 'M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94 M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19 M14.12 14.12a3 3 0 1 1-4.24-4.24 M1 1l22 22',
};
function icon(name) {
  const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg');
  for (const [k, v] of Object.entries({ viewBox: '0 0 24 24', width: 16, height: 16, fill: 'none', stroke: 'currentColor',
    'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' })) svg.setAttribute(k, v);
  const path = document.createElementNS(NS, 'path');
  path.setAttribute('d', ICONS[name]);
  svg.append(path);
  return svg;
}

// Botão só com ícone: copia `getText()` (pode ser assíncrono) e confirma com um ✓.
function iconCopy(iconName, label, getText) {
  const btn = h('button', { class: 'iconbtn', type: 'button', title: label, 'aria-label': label, onclick: async () => {
    let text;
    try { text = await getText(); } catch (e) { toast(e.message, true); return; }
    if (text == null) return;
    try { await navigator.clipboard.writeText(text); }
    catch (e) { // navegador não deixou copiar sozinho: mostra para copiar com um clique
      modal(label, h('div', null, h('pre', { class: 'secret' }, text), copyBtn(text)));
      return;
    }
    fill(btn, icon('check')); btn.classList.add('done');
    setTimeout(() => { fill(btn, icon(iconName)); btn.classList.remove('done'); }, 1500);
  } }, icon(iconName));
  return btn;
}

// Busca as credenciais de um servidor. Pede a senha do painel só se a
// confirmação anterior (válida por 5 minutos) já tiver expirado.
async function getSecrets(s, what) {
  try { return await api('POST', '/api/servers/' + s.id + '/reveal', { what }); }
  catch (e) {
    if (!e.data || !e.data.need_password) throw e;
    const pw = await askPassword('Confirme a senha do painel', 'Necessário para ver ou copiar credenciais. Vale por 5 minutos; cada acesso fica no histórico.');
    if (!pw) return null;
    return api('POST', '/api/servers/' + s.id + '/reveal', { password: pw, what });
  }
}

// ---------- entrada: configuração inicial e login ----------

async function boot() {
  clearInterval(pollTimer);
  document.querySelectorAll('.overlay').forEach(o => o.remove());
  let st;
  try { st = await (await fetch('/api/state')).json(); }
  catch (e) { fill(app, h('div', { class: 'center' }, h('div', { class: 'box' }, 'Painel indisponível. Recarregue a página.'))); return; }
  if (st.setup_needed) return showSetup();
  if (!st.authed) return showLogin(st.totp_enabled);
  showDashboard();
}

function authBox(title, sub, fields, btn, submit) {
  const err = h('div', { class: 'error', hidden: true });
  const button = h('button', { class: 'btn primary', style: 'width:100%' }, btn);
  const form = h('form', { class: 'box', onsubmit: async e => {
    e.preventDefault();
    err.hidden = true; button.disabled = true;
    try { await submit(); boot(); }
    catch (ex) { err.textContent = ex.message; err.hidden = false; }
    button.disabled = false;
  } }, h('h1', null, title), h('p', { class: 'muted' }, sub), fields, err, button);
  fill(app, h('div', { class: 'center' }, form));
  form.querySelector('input').focus();
}

function showSetup() {
  const code = h('input', { type: 'text', autocomplete: 'off', required: true });
  const p1 = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: 10 });
  const p2 = h('input', { type: 'password', autocomplete: 'new-password', required: true });
  authBox('Sentinela', 'Primeiro acesso: crie a senha do painel.', [
    h('label', { class: 'field' }, h('span', null, 'Código de configuração (aparece no log do painel)'), code),
    h('label', { class: 'field' }, h('span', null, 'Senha (mínimo 10 caracteres)'), p1),
    h('label', { class: 'field' }, h('span', null, 'Repita a senha'), p2),
  ], 'Criar senha e entrar', async () => {
    if (p1.value !== p2.value) throw new Error('As senhas não são iguais.');
    await api('POST', '/api/setup', { code: code.value, password: p1.value });
  });
}

function showLogin(totp) {
  const pw = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const code = h('input', { type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6 });
  authBox('Sentinela', 'Entre para gerenciar seus servidores.', [
    h('label', { class: 'field' }, h('span', null, 'Senha'), pw),
    totp ? h('label', { class: 'field' }, h('span', null, 'Código do autenticador (6 dígitos)'), code) : null,
  ], 'Entrar', () => api('POST', '/api/login', { password: pw.value, code: code.value }));
}

// ---------- painel ----------

const STATUS = { online: 'No ar', offline: 'Fora do ar', pending: 'Aguardando agente', no_agent: 'Sem agente' };

let refresh = async () => {};

function meter(label, pct, text) {
  const cls = pct >= 90 ? 'crit' : pct >= 75 ? 'hi' : '';
  return h('div', { class: 'meter' }, h('small', null, h('span', null, label), h('span', null, text || Math.round(pct) + '%')),
    h('div', { class: 'bar' }, h('i', { class: cls, style: 'width:' + Math.min(100, Math.max(0, pct)) + '%' })));
}

function scoreClass(v) { return v >= 80 ? 'good' : v >= 50 ? 'mid' : 'low'; }

async function installAgent(s, btn) {
  btn.disabled = true; btn.textContent = 'Instalando…';
  try { await api('POST', '/api/servers/' + s.id + '/agent'); toast('Agente instalado em ' + s.name + '. Os dados chegam em até 1 minuto.'); refresh(); }
  catch (e) { toast(e.message, true); btn.disabled = false; btn.textContent = 'Instalar agente'; }
}

// ---------- cadastro / edição ----------

function serverForm(s, presetHost) {
  const edit = !!s;
  const f = {
    name: h('input', { type: 'text', value: edit ? s.name : '', placeholder: 'ex.: api-producao' }),
    host: h('input', { type: 'text', value: edit ? s.host : (presetHost || ''), required: true, placeholder: '203.0.113.10 ou host.exemplo.com' }),
    port: h('input', { type: 'number', value: edit ? s.port : 22, min: 1, max: 65535 }),
    user: h('input', { type: 'text', value: edit ? s.user : 'root', required: true, autocomplete: 'off' }),
    password: h('input', { type: 'password', autocomplete: 'new-password', placeholder: edit && s.has_password ? '(manter a atual)' : '' }),
    key: h('textarea', { placeholder: (edit && s.has_key ? '(manter a atual) ' : '') + '-----BEGIN OPENSSH PRIVATE KEY-----', spellcheck: 'false' }),
    passphrase: h('input', { type: 'password', autocomplete: 'new-password', placeholder: 'se a chave tiver' }),
    tags: h('input', { type: 'text', value: edit ? s.tags.join(', ') : '', placeholder: 'producao, cliente-x' }),
    notes: h('input', { type: 'text', value: edit ? s.notes : '' }),
    agent: h('input', { type: 'checkbox', checked: !edit }),
    panelKey: h('input', { type: 'checkbox' }),
    trust: h('input', { type: 'checkbox' }),
  };
  let auth = edit ? s.auth_type : 'password';
  const authBlock = h('div');
  const drawAuth = () => {
    fill(authBlock, 
      auth === 'password' ? h('label', { class: 'field' }, h('span', null, 'Senha'), f.password) : null,
      auth === 'key' ? [h('label', { class: 'field' }, h('span', null, 'Chave privada'), f.key),
        h('label', { class: 'field' }, h('span', null, 'Frase secreta da chave'), f.passphrase)] : null,
      auth === 'panel_key' ? h('div', { class: 'note' }, 'O painel usa a própria chave. A chave pública dele (em Configurações) precisa estar no ',
        h('span', { class: 'mono' }, '~/.ssh/authorized_keys'), ' deste usuário.') : null,
      auth !== 'panel_key' ? h('label', { class: 'check' }, f.panelKey,
        h('span', null, 'Depois de validar, instalar a chave do painel no servidor e parar de guardar esta credencial',
          h('small', { class: 'muted', style: 'display:block' }, 'Mais seguro: o painel passa a entrar só com a chave dele.'))) : null);
  };
  const seg = h('div', { class: 'seg', role: 'radiogroup', 'aria-label': 'Autenticação' },
    [['password', 'Senha'], ['key', 'Chave privada'], ['panel_key', 'Chave do painel']].map(([v, t]) =>
      h('label', null, h('input', { type: 'radio', name: 'auth', checked: auth === v, onchange: () => { auth = v; drawAuth(); } }), t)));
  drawAuth();

  const err = h('div', { class: 'error', hidden: true });
  const save = h('button', { class: 'btn primary' }, edit ? 'Salvar' : 'Validar acesso e salvar');
  const form = h('form', { onsubmit: async e => {
    e.preventDefault();
    err.hidden = true; save.disabled = true;
    const label = save.textContent; save.textContent = 'Conectando ao servidor…';
    const body = {
      name: f.name.value, host: f.host.value, port: +f.port.value || 22, user: f.user.value, auth_type: auth,
      password: auth === 'password' ? f.password.value : '', private_key: auth === 'key' ? f.key.value : '',
      passphrase: auth === 'key' ? f.passphrase.value : '',
      tags: f.tags.value.split(','), notes: f.notes.value,
      install_agent: f.agent.checked, use_panel_key: auth !== 'panel_key' && f.panelKey.checked, trust_new_host_key: f.trust.checked,
    };
    try {
      const res = await api(edit ? 'PUT' : 'POST', '/api/servers' + (edit ? '/' + s.id : ''), body);
      close();
      toast(edit ? 'Servidor atualizado.' : 'Acesso validado e servidor salvo.');
      (res.warnings || []).forEach(w => toast(w, true));
      refresh();
    } catch (ex) { err.textContent = ex.message; err.hidden = false; }
    save.disabled = false; save.textContent = label;
  } },
    h('div', { class: 'row' }, h('label', { class: 'field' }, h('span', null, 'Nome'), f.name),
      h('label', { class: 'field' }, h('span', null, 'Tags (separadas por vírgula)'), f.tags)),
    h('div', { class: 'row' }, h('label', { class: 'field', style: 'flex:3' }, h('span', null, 'IP ou endereço'), f.host),
      h('label', { class: 'field' }, h('span', null, 'Porta'), f.port),
      h('label', { class: 'field', style: 'flex:2' }, h('span', null, 'Usuário'), f.user)),
    h('span', { class: 'muted', style: 'display:block;font-size:12.5px;margin-bottom:4px' }, 'Autenticação'), seg, authBlock,
    h('label', { class: 'field' }, h('span', null, 'Observações'), f.notes),
    h('label', { class: 'check' }, f.agent, h('span', null, edit ? (s.agent ? 'Reinstalar o agente de monitoramento' : 'Instalar o agente de monitoramento') : 'Instalar o agente de monitoramento',
      h('small', { class: 'muted', style: 'display:block' }, 'Necessário para indicadores de segurança, uso e histórico de logins. Precisa de root ou sudo.'))),
    edit ? h('label', { class: 'check' }, f.trust, h('span', null, 'Confiar na nova identidade (host key) do servidor',
      h('small', { class: 'muted', style: 'display:block' }, 'Marque só se o servidor foi reinstalado ou trocou de máquina.'))) : null,
    edit ? null : h('div', { class: 'note' }, 'Ao salvar, o painel conecta no servidor para validar o acesso. Senhas e chaves ficam cifradas (AES-256).'),
    err,
    h('div', { style: 'display:flex;gap:8px;justify-content:flex-end;margin-top:14px' },
      edit ? h('button', { class: 'btn danger', type: 'button', style: 'margin-right:auto', onclick: () => { close(); deleteModal(s); } }, 'Excluir') : null,
      h('button', { class: 'btn', type: 'button', onclick: () => close() }, 'Cancelar'), save));
  const close = modal(edit ? 'Editar ' + s.name : 'Novo servidor', form);
}

function deleteModal(s) {
  const un = h('input', { type: 'checkbox', checked: s.agent });
  const btn = h('button', { class: 'btn danger', onclick: async () => {
    btn.disabled = true; btn.textContent = 'Excluindo…';
    try {
      const res = await api('DELETE', '/api/servers/' + s.id + (un.checked ? '?uninstall_agent=1' : ''));
      close(); if (res.warning) toast(res.warning, true); else toast('Servidor excluído.'); refresh();
    } catch (e) { toast(e.message, true); btn.disabled = false; btn.textContent = 'Excluir'; }
  } }, 'Excluir');
  const close = modal('Excluir ' + s.name + '?', h('div', null,
    h('p', null, 'As credenciais e o histórico deste servidor serão apagados do painel. Não dá para desfazer.'),
    s.agent ? h('label', { class: 'check' }, un, h('span', null, 'Desinstalar também o agente do servidor')) : null),
    { footer: [h('button', { class: 'btn', onclick: () => close() }, 'Cancelar'), btn] });
}

// ---------- detalhes ----------

function eventsTable(events, showServer) {
  if (!events.length) return h('p', { class: 'muted' }, 'Nada registrado ainda.');
  const kind = { ssh_login: 'Login SSH', panel_session: 'Sessão pelo painel', alert: 'Alerta', reveal: 'Credencial exibida', admin: 'Painel' };
  const name = id => (servers.find(x => x.id === id) || {}).name || '—';
  return h('table', null,
    h('thead', null, h('tr', null, h('th', null, 'Quando'), showServer ? h('th', null, 'Servidor') : null, h('th', null, 'O quê'), h('th', null, 'Quem'), h('th', null, 'Origem'), h('th', null, 'Detalhe'))),
    h('tbody', null, events.map(e => h('tr', null,
      h('td', { title: ago(e.time) }, when(e.time)), showServer ? h('td', null, name(e.server_id)) : null,
      h('td', null, kind[e.kind] || e.kind), h('td', { class: 'mono' }, e.user || ''),
      h('td', { class: 'mono' }, ip(e.ip), e.new_ip ? h('span', { class: 'chip badc', style: 'margin-left:6px' }, 'IP novo') : null),
      h('td', null, ip([e.method, e.detail, e.seconds ? 'durou ' + (e.seconds < 90 ? e.seconds + ' s' : Math.round(e.seconds / 60) + ' min') : ''].filter(Boolean).join(' · ')))))));
}

async function historyModal() {
  const box = h('div', null, 'Carregando…');
  modal('Histórico de acessos e alertas', box, { cls: 'wide' });
  try { fill(box, eventsTable(await api('GET', '/api/events'), true)); }
  catch (e) { box.textContent = e.message; }
}

function detailModal(id, startTab) {
  const s = servers.find(x => x.id === id);
  if (!s) return;
  const r = s.report;
  const pane = h('div');
  const noAgent = () => h('div', { class: 'note' }, s.agent ? 'Aguardando o primeiro envio do agente.' : 'Instale o agente para ver estas informações.');
  const tabs = {
    seg: ['Segurança', () => {
      if (!r) return noAgent();
      return h('div', null,
        h('div', { class: 'bigscore' }, h('b', { class: scoreClass(s.score.value) === 'good' ? 'ok' : scoreClass(s.score.value) === 'mid' ? 'warn' : 'bad' }, s.score.value),
          h('span', { class: 'muted' }, 'de 100 · dados de ', timeEl(s.last_seen))),
        h('ul', { class: 'items' }, s.score.items.map(i => h('li', null,
          h('span', { class: i.ok ? 'ok' : 'bad', 'aria-label': i.ok ? 'ok' : 'problema' }, i.ok ? '✓' : '✗'),
          h('div', null, i.label, h('small', null, i.detail)),
          i.ok ? null : h('span', { class: 'bad' }, '−' + i.penalty)))),
        h('h4', null, 'Fail2ban'),
        r.fail2ban.jails.length ? h('table', null, h('thead', null, h('tr', null, h('th', null, 'Jail'), h('th', null, 'IPs banidos agora'))),
          h('tbody', null, r.fail2ban.jails.map(j => h('tr', null, h('td', { class: 'mono' }, j.name), h('td', null, j.banned)))))
          : h('p', { class: 'muted' }, r.fail2ban.installed ? 'Nenhuma jail ativa.' : 'Não instalado.'),
        h('h4', null, 'SSH do servidor'),
        h('p', { class: 'mono' }, 'porta ' + (r.sshd.port || '?') + ' · PermitRootLogin ' + (r.sshd.permit_root_login || '?') + ' · PasswordAuthentication ' + (r.sshd.password_auth || '?')));
    }],
    rede: ['Firewall e portas', () => {
      if (!r) return noAgent();
      return h('div', null,
        h('h4', null, 'Firewall'),
        h('p', null, r.firewall.active ? h('span', { class: 'ok' }, '✓ Ativo') : h('span', { class: 'bad' }, '✗ Inativo'),
          ' · ' + r.firewall.kind + (r.firewall.default ? ' · padrão: ' + r.firewall.default : '')),
        r.firewall.rules.length ? h('table', null, h('thead', null, h('tr', null, h('th', null, 'Regras (liberado / bloqueado)'))),
          h('tbody', null, r.firewall.rules.map(x => h('tr', null, h('td', { class: 'mono' }, ip(x)))))) : null,
        h('h4', null, 'Portas em escuta'),
        h('table', null, h('thead', null, h('tr', null, h('th', null, 'Porta'), h('th', null, 'Protocolo'), h('th', null, 'Endereço'), h('th', null, 'Processo'), h('th', null, 'Alcance'))),
          h('tbody', null, r.ports.map(p => h('tr', null, h('td', { class: 'mono' }, p.port), h('td', null, p.proto), h('td', { class: 'mono' }, ip(p.addr)),
            h('td', { class: 'mono' }, p.process || '—'), h('td', null, p.public ? 'todas as interfaces' : h('span', { class: 'muted' }, 'só local')))))),
        h('p', { class: 'muted' }, '"Todas as interfaces" significa que o programa aceita conexões de fora; o firewall ainda pode bloquear.'));
    }],
    serv: ['Serviços', () => {
      if (!r) return noAgent();
      return h('div', null,
        h('h4', null, r.services.length + ' serviços rodando'),
        h('div', { class: 'chips' }, r.services.map(x => h('span', { class: 'chip mono' }, x))),
        h('h4', null, 'Sessões abertas agora'),
        r.sessions.length ? h('table', null, h('thead', null, h('tr', null, h('th', null, 'Usuário'), h('th', null, 'Terminal'), h('th', null, 'Desde'), h('th', null, 'Origem'))),
          h('tbody', null, r.sessions.map(x => h('tr', { class: 'mono' }, h('td', null, x.user), h('td', null, x.tty), h('td', null, x.since), h('td', null, ip(x.from))))))
          : h('p', { class: 'muted' }, 'Ninguém conectado.'),
        h('h4', null, 'Sistema'),
        h('p', { class: 'mono' }, r.host.os + ' · kernel ' + r.host.kernel + ' · ' + r.host.cpus + ' CPU · carga ' + r.load.join(' ') +
          ' · ' + r.updates.pending + ' atualizações pendentes' + (r.updates.reboot_required ? ' · reinício pendente' : '')));
    }],
    docker: ['Docker', () => {
      if (!r) return noAgent();
      if (!r.docker.installed) return h('p', { class: 'muted' }, 'Docker não está instalado neste servidor.');
      if (!r.docker.running) return h('p', { class: 'bad' }, 'Docker instalado, mas o serviço não respondeu.');
      return h('div', null,
        h('p', null, h('button', { class: 'btn small', onclick: () => terminalModal(s, 'docker-stats') }, 'Ver uso ao vivo (docker stats)')),
        h('table', null, h('thead', null, h('tr', null, h('th', null, 'Container'), h('th', null, 'Imagem'), h('th', null, 'Estado'), h('th', null, 'Portas'), h('th', null, ''))),
          h('tbody', null, r.docker.containers.map(c => h('tr', null, h('td', { class: 'mono' }, c.name), h('td', { class: 'mono' }, c.image),
            h('td', null, h('span', { class: c.state === 'running' ? 'ok' : 'bad' }, c.state === 'running' ? '● ' : '○ '), c.status),
            h('td', { class: 'mono' }, c.ports || '—'),
            h('td', null, h('button', { class: 'btn small', onclick: () => terminalModal(s, 'docker-logs', c.name) }, 'Logs')))))));
    }],
    acessos: ['Acessos', () => {
      const box = h('div', null, 'Carregando…');
      api('GET', '/api/events?server=' + s.id).then(ev => fill(box, eventsTable(ev))).catch(e => { box.textContent = e.message; });
      return box;
    }],
    bloq: ['Tentativas bloqueadas', () => {
      if (!r) return noAgent();
      const failed = r.failed || [];
      const banned = r.fail2ban.jails.flatMap(j => (j.ips || []).map(ip => [ip, j.name]));
      const total = failed.reduce((n, f) => n + f.count, 0);
      return h('div', null,
        h('h4', null, 'Banidos agora pelo fail2ban (' + banned.length + ')'),
        banned.length ? h('table', null, h('thead', null, h('tr', null, h('th', null, 'IP'), h('th', null, 'Jail'))),
          h('tbody', null, banned.map(([addr, j]) => h('tr', null, h('td', { class: 'mono' }, ip(addr)), h('td', { class: 'mono' }, j)))))
          : h('p', { class: 'muted' }, r.fail2ban.active ? 'Nenhum IP banido neste momento.' : 'Fail2ban não está ativo neste servidor.'),
        h('h4', null, 'Logins SSH recusados nas últimas 24 h (' + total + ' de ' + failed.length + ' IPs)'),
        failed.length ? h('table', null, h('thead', null, h('tr', null, h('th', null, 'IP'), h('th', null, 'Tentativas'), h('th', null, 'Usuários tentados'), h('th', null, 'Última'))),
          h('tbody', null, failed.map(f => h('tr', null, h('td', { class: 'mono' }, ip(f.ip)), h('td', null, f.count),
            h('td', { class: 'mono' }, f.users.join(', ') || '—'), h('td', null, timeEl(f.last))))))
          : h('p', { class: 'muted' }, r.failed ? 'Nenhuma tentativa recusada nas últimas 24 h.' : 'O agente deste servidor é de uma versão antiga; reinstale o agente para ver as tentativas.'),
        h('p', { class: 'muted' }, 'Dados do agente, atualizados a cada minuto. Os 100 IPs com mais tentativas.'));
    }],
    cred: ['Conexão e credenciais', () => {
      const result = h('div');
      const secrets = h('div');
      const test = h('button', { class: 'btn', onclick: async () => {
        test.disabled = true; fill(result, 'Testando…');
        try {
          const res = await api('POST', '/api/servers/' + s.id + '/test');
          fill(result, res.check.ok ? h('div', { class: 'note' }, h('span', { class: 'ok' }, '✓ Acesso funcionando'), ' · ' + res.check.info)
            : h('div', { class: 'error' }, res.check.error, res.host_key_changed ? ' Para aceitar, abra Editar e marque "Confiar na nova identidade".' : ''));
          refresh();
        } catch (e) { fill(result, h('div', { class: 'error' }, e.message)); }
        test.disabled = false;
      } }, 'Testar conexão agora');
      const reveal = h('button', { class: 'btn', onclick: async () => {
        try {
          const c = await getSecrets(s, 'show');
          if (!c) return;
          const row = (label, v) => v ? [h('div', { style: 'display:flex;gap:8px;align-items:center' }, h('b', null, label), copyBtn(v)), h('pre', { class: 'secret' }, v)] : null;
          fill(secrets, row('Senha', c.password), row('Chave privada', c.private_key), row('Frase secreta', c.passphrase),
            !c.password && !c.private_key ? h('p', { class: 'muted' }, 'Nenhuma senha ou chave guardada: o painel entra com a chave dele.') : null);
        } catch (e) { toast(e.message, true); }
      } }, 'Mostrar credenciais');
      const authName = { password: 'senha', key: 'chave privada', panel_key: 'chave do painel' }[s.auth_type];
      const priv = { root: 'root', 'sudo-nopass': 'sudo sem senha', 'sudo-pass': 'sudo com senha' }[s.privilege] || '?';
      return h('div', null,
        h('table', null, h('tbody', null,
          h('tr', null, h('th', null, 'Endereço'), h('td', { class: 'mono' }, s.user + '@', ip(s.host), ':' + s.port, ' ', copyBtn('ssh -p ' + s.port + ' ' + s.user + '@' + s.host))),
          h('tr', null, h('th', null, 'Autenticação'), h('td', null, authName + ' · privilégio: ' + priv)),
          h('tr', null, h('th', null, 'Identidade do servidor'), h('td', { class: 'mono' }, s.host_key_fp)),
          h('tr', null, h('th', null, 'Última validação'), h('td', null, s.last_check ? [timeEl(s.last_check.time), s.last_check.ok ? ' · ok' : ' · falhou: ' + s.last_check.error] : '—')),
          h('tr', null, h('th', null, 'Agente'), h('td', null, s.agent ? ['instalado · último envio ', timeEl(s.last_seen)] : 'não instalado', ' ',
            h('button', { class: 'btn small', onclick: e => installAgent(s, e.target) }, s.agent ? 'Reinstalar' : 'Instalar agente'))),
          s.notes ? h('tr', null, h('th', null, 'Observações'), h('td', null, s.notes)) : null)),
        h('p', { style: 'display:flex;gap:8px;margin-top:14px' }, test, reveal), result, secrets,
        peopleSection(s), hardenSection(s));
    }],
  };
  const bar = h('div', { class: 'tabs', role: 'tablist' });
  const show = key => {
    bar.querySelectorAll('button').forEach(b => b.classList.toggle('on', b.dataset.k === key));
    fill(pane, tabs[key][1]());
  };
  Object.entries(tabs).forEach(([k, [label]]) => bar.append(h('button', { 'data-k': k, role: 'tab', onclick: () => show(k) }, label)));
  modal(s.name, h('div', null, bar, pane), { cls: 'wide' });
  show(startTab || 'seg');
}

// ---------- endurecimento do SSH (chave, IP do painel, só chave, porta) ----------

// Ações em sequência; as que mexem no sshd pedem a senha do painel e só ficam
// disponíveis depois que o painel entra por chave e o teste de conexão passou.
function hardenSection(s, wrap, msgBox) {
  wrap = wrap || h('div');
  const out = msgBox || h('div');
  const redraw = () => { const n = servers.find(x => x.id === s.id); if (n) hardenSection(n, wrap, out); };
  const keyOK = s.auth_type === 'key' || s.auth_type === 'panel_key';
  const testOK = s.last_check && s.last_check.ok;
  const canHarden = keyOK && testOK;
  const why = !keyOK ? 'Gere a chave primeiro (passo 1).' : !testOK ? 'O último teste de conexão falhou; teste de novo.' : '';
  const sshd = s.report && s.report.sshd;

  const run = async (btn, label, fn) => {
    const old = btn.textContent;
    btn.disabled = true; btn.textContent = label;
    fill(out, );
    let ok = false;
    try { const msg = await fn(); fill(out, h('div', { class: 'note' }, h('span', { class: 'ok' }, '✓ '), msg)); toast(msg); ok = true; }
    catch (e) { fill(out, h('div', { class: 'error' }, e.message)); }
    btn.disabled = false; btn.textContent = old;
    if (ok) { await refresh(); redraw(); }
  };
  const step = (n, title, state, desc, ...controls) => h('div', { class: 'step' },
    h('div', { class: 'step-head' }, h('b', null, n + '. ' + title), state),
    h('p', { class: 'muted' }, desc), controls.length ? h('div', { class: 'step-actions' }, controls) : null);
  const done = t => h('span', { class: 'ok' }, '✓ ', t);
  const todo = t => h('span', { class: 'muted' }, t);

  const genBtn = h('button', { class: 'btn small', onclick: () => run(genBtn, 'Gerando e testando…', async () => {
    const r = await api('POST', '/api/servers/' + s.id + '/genkey');
    return 'Chave criada, gravada no servidor e testada. O painel agora entra com ela (' + r.key_fp + ').';
  }) }, s.key_fp ? 'Gerar nova chave' : 'Gerar chave e validar');

  const ipBtn = h('button', { class: 'btn small', onclick: () => run(ipBtn, 'Liberando…', async () => {
    const r = await api('POST', '/api/servers/' + s.id + '/allow-panel');
    return 'IP ' + r.ip + ' liberado: ' + r.info + '.';
  }) }, s.panel_ip ? 'Liberar de novo' : 'Liberar IP do painel');

  const revokeBtn = h('button', { class: 'btn small', onclick: async () => {
    const pw = await askPassword('Remover liberação do IP do painel',
      'Apaga do firewall (ufw/firewalld) e do fail2ban só as regras que o painel criou para o IP ' + s.panel_ip +
      '. Regras suas não são tocadas. Se depois disso o painel não conseguir mais entrar, a regra é recolocada sozinha. Confirme a senha do painel.');
    if (!pw) return;
    run(revokeBtn, 'Removendo e testando…', async () => {
      const r = await api('POST', '/api/servers/' + s.id + '/revoke-panel', { password: pw });
      return 'Liberação removida (' + r.info + '). O painel continua entrando.';
    });
  } }, 'Remover liberação');

  const allUsers = h('input', { type: 'checkbox' });
  const koBtn = h('button', { class: 'btn small danger', disabled: !canHarden, title: why, onclick: async () => {
    const all = allUsers.checked;
    const pw = await askPassword('Login só por chave',
      (all ? 'O SSH vai recusar login por senha para TODOS os usuários deste servidor. Quem entra por senha (pessoas ou scripts) perde o acesso. '
           : 'O root deixa de entrar por senha; continua entrando por chave. ') +
      'Se o painel não conseguir entrar depois da mudança, ela é desfeita sozinha em até 2 minutos. Confirme a senha do painel para continuar.');
    if (!pw) return;
    run(koBtn, 'Aplicando e testando…', async () => {
      await api('POST', '/api/servers/' + s.id + '/keys-only', { password: pw, all_users: all });
      return (all ? 'Login por senha desligado.' : 'Root só entra por chave.') + ' O painel entrou de novo com a configuração nova.';
    });
  } }, 'Remover acesso por senha');

  const restoreBtn = h('button', { class: 'btn small', onclick: async () => {
    const pw = await askPassword('Reativar login por senha',
      'Tira do SSH a restrição "só chave" colocada pelo painel e volta ao que o /etc/ssh/sshd_config do servidor define (normalmente aceita senha). A porta não muda. Se o painel não conseguir entrar depois, a mudança volta sozinha em até 2 minutos. Confirme a senha do painel.');
    if (!pw) return;
    run(restoreBtn, 'Reativando e testando…', async () => {
      await api('POST', '/api/servers/' + s.id + '/restore', { password: pw });
      return 'Login por senha reativado. O painel entrou de novo com a configuração original.';
    });
  } }, 'Reativar login por senha');

  const extraIPs = h('input', { type: 'text', placeholder: 'outros IPs liberados (opcional), separados por vírgula', style: 'flex:1;min-width:220px', autocomplete: 'off' });
  const restrictBtn = h('button', { class: 'btn small danger', disabled: !canHarden, title: why, onclick: async () => {
    const extra = extraIPs.value.split(/[\s,;]+/).filter(Boolean);
    const pw = await askPassword('Restringir o SSH ao painel',
      'O SSH deste servidor passa a aceitar conexões SÓ do painel' + (extra.length ? ' e de ' + extra.length + ' IP(s) que você listou' : '') +
      '. Você perde o SSH direto do seu computador (a não ser que o IP dele esteja na lista) e passa a entrar pelo terminal do painel. Se o painel cair, só o console do provedor reabre. Confirme a senha do painel.');
    if (!pw) return;
    run(restrictBtn, 'Fechando e testando…', async () => {
      const r = await api('POST', '/api/servers/' + s.id + '/restrict', { password: pw, extra_ips: extra });
      return 'SSH restrito. Regras abertas guardadas: ' + (r.closed || 'nenhuma') + '. O painel entrou de novo.';
    });
  } }, 'Restringir SSH ao painel');
  const reopenBtn = h('button', { class: 'btn small', onclick: async () => {
    const pw = await askPassword('Reabrir o SSH para todos', 'Recoloca as regras abertas que existiam antes da restrição e tira as regras de IP do painel. Confirme a senha do painel.');
    if (!pw) return;
    run(reopenBtn, 'Reabrindo…', async () => {
      await api('POST', '/api/servers/' + s.id + '/reopen', { password: pw });
      return 'SSH reaberto para todos os IPs.';
    });
  } }, 'Reabrir SSH para todos');

  const port = h('input', { type: 'number', min: 1024, max: 65535, placeholder: 'ex.: 2222', style: 'width:120px' });
  const portBtn = h('button', { class: 'btn small danger', disabled: !canHarden, title: why, onclick: async () => {
    const n = +port.value;
    if (!(n === 22 || (n >= 1024 && n <= 65535))) { toast('Use a porta 22 ou uma entre 1024 e 65535.', true); return; }
    const pw = await askPassword('Trocar a porta do SSH',
      'O SSH passa a escutar só na porta ' + n + '. O firewall do servidor (ufw/firewalld) é liberado automaticamente, mas um firewall do provedor (painel da hospedagem) não: libere a porta ' + n +
      ' lá antes, senão a mudança é desfeita sozinha em até 2 minutos. Atualize também scripts e o seu ~/.ssh/config. Confirme a senha do painel.');
    if (!pw) return;
    run(portBtn, 'Trocando e testando…', async () => {
      const r = await api('POST', '/api/servers/' + s.id + '/port', { password: pw, port: n });
      return 'SSH agora na porta ' + n + ' (escutando: ' + r.ports + '). O painel entrou de novo pela porta nova.';
    });
  } }, 'Trocar porta');

  const rootState = sshd && sshd.permit_root_login ? 'PermitRootLogin ' + sshd.permit_root_login : '';
  const pwState = sshd && sshd.password_auth ? 'PasswordAuthentication ' + sshd.password_auth : '';
  fill(wrap, 
    h('h4', { style: 'margin-top:22px' }, 'Acesso SSH'),
    h('table', null, h('tbody', null,
      h('tr', null, h('th', null, 'Chave do painel para este servidor'), h('td', null, s.key_fp
        ? [h('span', { class: 'mono' }, s.key_fp), ' · criada ', timeEl(s.key_created_at)] : h('span', { class: 'muted' }, 'nenhuma gerada'))),
      s.key_pub ? h('tr', null, h('th', null, 'Chave pública'), h('td', null, h('pre', { class: 'secret' }, s.key_pub), copyBtn(s.key_pub))) : null,
      h('tr', null, h('th', null, 'IP do painel liberado'), h('td', null, s.panel_ip
        ? [h('span', { class: 'mono' }, ip(s.panel_ip)), ' · ', s.panel_ip_info, ' · ', timeEl(s.panel_ip_at)] : h('span', { class: 'muted' }, 'não'))),
      h('tr', null, h('th', null, 'SSH do servidor (agente)'), h('td', { class: 'mono' }, sshd
        ? ['porta ' + (sshd.port || '?'), rootState, pwState].filter(Boolean).join(' · ') : h('span', { class: 'muted' }, 'sem dados do agente'))),
      s.keys_only_at ? h('tr', null, h('th', null, 'Só chave aplicado'), h('td', null, s.keys_only_all ? 'todos os usuários · ' : 'root · ', timeEl(s.keys_only_at))) : null)),
    step(1, 'Chave exclusiva', s.key_fp ? done('ativa') : todo('pendente'),
      'Cria uma chave ed25519 só para este servidor, grava no ~/.ssh/authorized_keys do usuário e testa o login com ela. Só troca o acesso salvo se o teste passar.',
      genBtn),
    step(2, 'Liberar o IP do painel', s.panel_ip ? done(ip(s.panel_ip)) : todo('pendente'),
      'Descobre o IP com que o painel chega neste servidor e o libera no firewall (ufw/firewalld, só na porta do SSH) e no fail2ban (nunca banir). Só acrescenta regras; não remove nenhuma.',
      ipBtn, s.panel_ip && !s.restricted_at ? revokeBtn : null),
    step(3, 'Login só por chave', s.keys_only_at ? done(s.keys_only_all ? 'todos os usuários' : 'root') : todo(rootState || 'pendente'),
      'Desliga o login por senha no SSH. A mudança vai num arquivo próprio (/etc/ssh/sshd_config.d/00-sentinela.conf), é validada pelo sshd e só fica se o painel conseguir entrar de novo; senão volta sozinha em 2 minutos.',
      h('label', { class: 'check', style: 'margin:0' }, allUsers, h('span', null, 'Para todos os usuários, não só o root')), koBtn,
      s.keys_only_at ? restoreBtn : null),
    step(4, 'Porta do SSH', todo('atual: ' + s.port),
      'Troca a porta em que o SSH escuta. Mesma proteção do passo 3: se o painel não entrar pela porta nova, tudo volta sozinho.',
      port, portBtn),
    step(5, 'SSH só para o painel', s.restricted_at ? done('restrito') : todo('aberto para todos'),
      'Fecha a porta do SSH no firewall (ufw) para todos os IPs, menos o do painel e os que você listar. As regras abertas que existiam ficam guardadas e voltam no "Reabrir". Se o painel não entrar depois de fechar, reabre sozinho em até 2 minutos.',
      s.restricted_at ? [h('span', { class: 'muted', style: 'font-size:12.5px' }, 'Liberados: '), ...(s.restricted_ips || []).flatMap((x, i) => [i ? ', ' : '', ip(x)]), reopenBtn]
        : [extraIPs, restrictBtn]),
    why ? h('p', { class: 'muted' }, 'Passos 3, 4 e 5 bloqueados: ' + why) : null,
    out);
  return wrap;
}

// ---------- pessoas com acesso ----------

// Baixa um texto como arquivo (a chave privada nunca volta do servidor depois disto).
function download(name, text) {
  const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: 'application/octet-stream' })), download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function peopleSection(s, wrap) {
  wrap = wrap || h('div');
  const redraw = () => { const n = servers.find(x => x.id === s.id); if (n) peopleSection(n, wrap); };
  const list = s.people || [];
  const addBtn = h('button', { class: 'btn small primary', onclick: () => personModal(s, async () => { await refresh(); redraw(); }) }, '+ Dar acesso a uma pessoa');
  fill(wrap,
    h('h4', { style: 'margin-top:22px' }, 'Pessoas com acesso (' + list.length + ')'),
    list.length ? h('table', null, h('thead', null, h('tr', null, h('th', null, 'Pessoa'), h('th', null, 'Entra como'), h('th', null, 'Chave'), h('th', null, 'Desde'), h('th', null, ''))),
      h('tbody', null, list.map(p => {
        const del = h('button', { class: 'btn small danger', onclick: async () => {
          const pw = await askPassword('Remover acesso de ' + p.name,
            'Tira a chave de ' + p.name + ' do servidor' + (p.own_user ? ' e apaga o usuário ' + p.login + ' (se foi criado pelo painel e não tiver outras chaves)' : '') + '. Os outros acessos não mudam. Confirme a senha do painel.');
          if (!pw) return;
          del.disabled = true;
          try { const r = await api('POST', '/api/servers/' + s.id + '/people/' + p.id + '/delete', { password: pw }); toast('Acesso de ' + p.name + ' removido' + (r.info ? ' (' + r.info + ')' : '') + '.'); await refresh(); redraw(); }
          catch (e) { toast(e.message, true); del.disabled = false; }
        } }, 'Remover');
        return h('tr', null, h('td', null, p.name), h('td', { class: 'mono' }, p.login, p.own_user ? h('small', { class: 'muted' }, ' (próprio, sem sudo)') : h('small', { class: 'bad' }, ' (privilégio total)')),
          h('td', { class: 'mono', style: 'font-size:11.5px' }, p.key_fp, h('small', { class: 'muted', style: 'display:block' }, p.generated ? 'gerada pelo painel' : 'enviada pela pessoa')),
          h('td', null, timeEl(p.created_at)), h('td', null, del));
      }))) : h('p', { class: 'muted' }, 'Ninguém além do painel tem acesso registrado aqui.'),
    addBtn);
  return wrap;
}

function personModal(s, done) {
  const name = h('input', { type: 'text', placeholder: 'ex.: João Silva', maxlength: 60 });
  const login = h('input', { type: 'text', placeholder: 'ex.: joao', autocomplete: 'off', spellcheck: 'false' });
  const pass = h('input', { type: 'password', autocomplete: 'new-password', placeholder: 'opcional, mínimo 8' });
  const pub = h('textarea', { rows: 3, spellcheck: 'false', placeholder: 'ssh-ed25519 AAAA… joao@notebook' });
  let who = 'root', how = 'gen';
  const whoBox = h('div'), howBox = h('div');
  const seg = (name, opts, cur, set) => h('div', { class: 'seg', role: 'radiogroup' },
    opts.map(([v, t]) => h('label', null, h('input', { type: 'radio', name, checked: cur === v, onchange: () => set(v) }), t)));
  const drawWho = () => fill(whoBox, who === 'root'
    ? h('div', { class: 'note' }, 'A pessoa entra como ', h('b', { class: 'mono' }, s.user), ', o mesmo usuário do painel, com ', h('b', { class: 'bad' }, 'privilégio total'), ' no servidor.')
    : [h('label', { class: 'field' }, h('span', null, 'Nome do usuário Linux da pessoa'), login),
       h('p', { class: 'muted', style: 'font-size:12.5px;margin-top:-6px' }, 'O painel cria o usuário (se não existir), sem sudo e sem senha: ele só entra com a chave. Ao remover o acesso, o usuário criado é apagado.')]);
  const drawHow = () => fill(howBox, how === 'gen'
    ? [h('label', { class: 'field' }, h('span', null, 'Senha para proteger o arquivo da chave'), pass),
       h('p', { class: 'muted', style: 'font-size:12.5px;margin-top:-6px' }, 'Recomendado: mande o arquivo e a senha por canais diferentes. A chave privada aparece uma única vez; o painel não guarda.')]
    : [h('label', { class: 'field' }, h('span', null, 'Chave pública da pessoa (conteúdo do arquivo .pub)'), pub),
       h('p', { class: 'muted', style: 'font-size:12.5px;margin-top:-6px' }, 'A pessoa gera no computador dela com ', h('span', { class: 'mono' }, 'ssh-keygen -t ed25519'), ' e manda só a linha do arquivo ', h('span', { class: 'mono' }, '~/.ssh/id_ed25519.pub'), '.')]);
  drawWho(); drawHow();
  const err = h('div', { class: 'error', hidden: true });
  const save = h('button', { class: 'btn primary' }, 'Criar acesso');
  const form = h('form', { onsubmit: async e => {
    e.preventDefault(); err.hidden = true;
    const pw = await askPassword('Criar acesso', 'Confirme a senha do painel para dar acesso SSH a ' + (name.value.trim() || 'esta pessoa') + ' em ' + s.name + '.');
    if (!pw) return;
    save.disabled = true; save.textContent = 'Criando e testando…';
    try {
      const r = await api('POST', '/api/servers/' + s.id + '/people', { password: pw, name: name.value, own_user: who === 'own',
        login: login.value, public_key: how === 'paste' ? pub.value : '', passphrase: how === 'gen' ? pass.value : '' });
      close();
      if (r.private_key) deliverModal(s, r);
      else toast('Acesso criado para ' + r.person.name + '.');
      done();
    } catch (ex) { err.textContent = ex.message; err.hidden = false; }
    save.disabled = false; save.textContent = 'Criar acesso';
  } },
    h('label', { class: 'field' }, h('span', null, 'Nome da pessoa'), name),
    h('span', { class: 'muted', style: 'display:block;font-size:12.5px;margin-bottom:4px' }, 'Entra como'),
    seg('who', [['root', 'Usuário do servidor (' + s.user + ')'], ['own', 'Usuário próprio, sem sudo']], who, v => { who = v; drawWho(); }), whoBox,
    h('span', { class: 'muted', style: 'display:block;font-size:12.5px;margin-bottom:4px' }, 'Chave'),
    seg('how', [['gen', 'O painel gera e eu entrego'], ['paste', 'A pessoa me mandou a pública']], how, v => { how = v; drawHow(); }), howBox,
    err, h('div', { style: 'display:flex;gap:8px;justify-content:flex-end;margin-top:12px' }, h('button', { class: 'btn', type: 'button', onclick: () => close() }, 'Cancelar'), save));
  const close = modal('Dar acesso em ' + s.name, form);
}

// Entrega a chave gerada: uma vez só, com o comando pronto.
function deliverModal(s, r) {
  const p = r.person;
  const file = p.login + '-' + s.name.replace(/[^a-zA-Z0-9_-]+/g, '-') + '.key';
  const cmd = 'ssh -i ' + file + (r.port !== 22 ? ' -p ' + r.port : '') + ' ' + p.login + '@' + r.host;
  modal('Chave de ' + p.name, h('div', null,
    h('div', { class: 'error' }, 'Esta é a única vez que a chave privada aparece. Baixe agora e entregue à pessoa por um canal privado.'),
    h('p', null, h('button', { class: 'btn primary', onclick: () => download(file, r.private_key) }, 'Baixar ' + file), ' ', copyBtn(r.private_key)),
    h('h4', null, 'Como a pessoa entra'),
    h('ol', null,
      h('li', null, 'Salva o arquivo e protege: ', h('span', { class: 'mono' }, 'chmod 600 ' + file)),
      h('li', null, 'Conecta: ', h('span', { class: 'mono' }, cmd.slice(0, cmd.lastIndexOf('@') + 1), ip(r.host)), ' ', copyBtn(cmd)),
      h('li', null, 'No Windows (PowerShell) o comando é o mesmo; no PuTTY, converta o arquivo com o PuTTYgen.')),
    s.restricted_at ? h('div', { class: 'note' }, 'O SSH deste servidor está restrito por IP (passo 5). O IP da pessoa precisa estar na lista liberada.') : null,
    h('p', { class: 'muted' }, 'Impressão digital: ', h('span', { class: 'mono' }, p.key_fp))), { cls: 'wide', noEscape: true });
}

// ---------- mapa da rede ----------

// Ícones dos serviços (traço 24x24). Cada ligação mostra o do serviço na porta de destino.
const SVC_ICONS = {
  db: 'M12 3c-4.4 0-8 1.3-8 3v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6c0-1.7-3.6-3-8-3z M4 6c0 1.7 3.6 3 8 3s8-1.3 8-3 M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3',
  cache: 'M13 2L4 14h7l-1 8 9-12h-7z',
  web: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z M2 12h20 M12 2c3 3 3 17 0 20 M12 2c-3 3-3 17 0 20',
  ssh: 'M4 6l6 6-6 6 M12 18h8',
  queue: 'M3 6h18 M3 12h18 M3 18h18',
  search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14z M21 21l-5-5',
  docker: 'M3 13h18c-1 4-4 7-9 7s-8-3-9-7z M6 10h3v3H6z M9 10h3v3H9z M12 10h3v3h-3z M9 7h3v3H9z',
  files: 'M3 7h6l2 2h10v10H3z',
  voip: 'M5 4h4l2 5-3 2a11 11 0 0 0 5 5l2-3 5 2v4a2 2 0 0 1-2 2A17 17 0 0 1 3 6a2 2 0 0 1 2-2z',
  metrics: 'M3 20h18 M6 16v-5 M11 16V8 M16 16v-3 M21 16V5',
  vpn: 'M12 2l8 4v6c0 5-4 9-8 10-4-1-8-5-8-10V6z',
  mail: 'M3 6h18v12H3z M3 6l9 7 9-7',
  dns: 'M4 5h16v5H4z M4 14h16v5H4z M8 7.5h0 M8 16.5h0',
  app: 'M4 4h16v16H4z M4 9h16',
  server: 'M4 4h16v6H4z M4 14h16v6H4z M8 7h0 M8 17h0',
  unknown: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z M9 9a3 3 0 1 1 4 3c-1 .5-1 1-1 2 M12 17h0',
};
const SVC_COLOR = { db: '#d29922', cache: '#f85149', web: '#4cc2ff', ssh: '#8b98a8', queue: '#a371f7', search: '#3fb950',
  docker: '#4cc2ff', files: '#d29922', voip: '#3fb950', metrics: '#a371f7', vpn: '#3fb950', mail: '#8b98a8', dns: '#8b98a8', app: '#8b98a8' };
const NS = 'http://www.w3.org/2000/svg';
function sv(tag, attrs, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v != null) el.setAttribute(k, v);
  kids.flat(Infinity).forEach(k => k != null && el.append(k instanceof Node ? k : document.createTextNode(String(k))));
  return el;
}
const svIcon = (kind, x, y, size, color) => sv('g', { transform: `translate(${x - size / 2},${y - size / 2}) scale(${size / 24})` },
  sv('path', { d: SVC_ICONS[kind] || SVC_ICONS.app, fill: 'none', stroke: color, 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }));

const icon2 = kind => { const el = icon('copy'); el.firstChild.setAttribute('d', SVC_ICONS[kind] || SVC_ICONS.app); el.style.color = SVC_COLOR[kind] || SVC_COLOR.app; el.style.verticalAlign = '-3px'; return el; };

// ---------- terminal (htop, shell, logs) ----------

function terminalModal(s, mode, arg) {
  const titles = { htop: 'htop', shell: 'Terminal', 'docker-stats': 'docker stats', 'docker-logs': 'Logs de ' + arg, 'docker-exec': 'Terminal em ' + arg, 'kube-logs': 'Logs de ' + arg, 'kube-exec': 'Terminal em ' + arg };
  const box = h('div', { id: 'termbox' });
  let ws, term, ro;
  const close = modal(titles[mode] + ' — ' + s.name, box, { cls: 'term', noEscape: true, onClose: () => {
    if (ro) ro.disconnect(); if (ws) ws.close(); if (term) term.dispose(); refresh();
  } });
  if (typeof Terminal === 'undefined') {
    fill(box, h('div', { class: 'error', style: 'margin:16px' },
      'O componente de terminal (xterm.js) não está neste build. Ele é baixado no "docker build"; fora do Docker, rode "make vendor".'));
    return;
  }
  term = new Terminal({ cursorBlink: true, fontSize: 13, fontFamily: 'ui-monospace, Menlo, Consolas, monospace', scrollback: 5000 });
  const fit = typeof FitAddon !== 'undefined' ? new FitAddon.FitAddon() : null;
  if (fit) term.loadAddon(fit);
  term.open(box);
  if (fit) fit.fit();
  const q = new URLSearchParams({ server: s.id, mode, arg: arg || '', cols: term.cols, rows: term.rows });
  ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/ws/terminal?' + q);
  ws.binaryType = 'arraybuffer';
  const send = o => { if (ws.readyState === 1) ws.send(JSON.stringify(o)); };
  ws.onmessage = e => term.write(typeof e.data === 'string' ? e.data : new Uint8Array(e.data));
  ws.onclose = () => term.write('\r\n\x1b[90m[sessão encerrada — feche esta janela]\x1b[0m\r\n');
  ws.onerror = () => term.write('\r\n\x1b[31mNão foi possível abrir a conexão com o painel.\x1b[0m\r\n');
  term.onData(d => send({ t: 'i', d }));
  term.onResize(({ cols, rows }) => send({ t: 'r', c: cols, r: rows }));
  if (fit) { ro = new ResizeObserver(() => fit.fit()); ro.observe(box); }
  term.focus();
}

// ---------- configurações ----------

// QR gerado no navegador (qrcode-generator, embutido no build): o segredo não sai do painel.
function qrImg(text) {
  if (typeof qrcode !== 'function') return null; // sem a lib, fica só a chave manual
  const q = qrcode(0, 'M');
  q.addData(text);
  q.make();
  return h('img', { class: 'qr', src: q.createDataURL(8, 2), alt: 'QR code para o app autenticador' });
}

// Integração com o papi-go: endereço, instância, API key, destinatários e tipos de aviso.
function notifyBox() {
  const box = h('div', null, 'Carregando…');
  api('GET', '/api/notify').then(n => {
    const url = h('input', { type: 'text', value: n.papi_url, placeholder: 'https://papi.exemplo.com.br', autocomplete: 'off' });
    const inst = h('input', { type: 'text', value: n.papi_instance, placeholder: 'ex.: avisos', autocomplete: 'off' });
    const key = h('input', { type: 'password', autocomplete: 'new-password', placeholder: n.has_key ? '(manter a atual)' : 'API key da instância' });
    const to = h('textarea', { rows: 3, spellcheck: 'false', placeholder: '5582999998888\n120363000000000000@g.us', style: 'min-height:70px' }, n.recipients.join('\n'));
    const kinds = n.kind_labels.map(k => [k.key, h('input', { type: 'checkbox', checked: n.kinds[k.key] }), k.label]);
    const save = h('button', { class: 'btn primary' }, 'Salvar');
    const test = h('button', { class: 'btn', type: 'button', onclick: async () => {
      test.disabled = true;
      try { const r = await api('POST', '/api/notify/test'); toast('Mensagem de teste enviada para ' + r.sent + ' destino(s).'); }
      catch (e) { toast(e.message, true); }
      test.disabled = false;
    } }, 'Enviar teste');
    fill(box, h('form', { onsubmit: async e => {
      e.preventDefault(); save.disabled = true;
      try {
        await api('PUT', '/api/notify', { papi_url: url.value, papi_instance: inst.value, papi_key: key.value,
          recipients: to.value.split(/[\n,;]+/), kinds: Object.fromEntries(kinds.map(([k, c]) => [k, c.checked])) });
        key.value = ''; key.placeholder = url.value.trim() ? '(manter a atual)' : 'API key da instância';
        toast(url.value.trim() ? 'Avisos por WhatsApp salvos. Use "Enviar teste" para conferir.' : 'Avisos por WhatsApp desligados.');
      } catch (ex) { toast(ex.message, true); }
      save.disabled = false;
    } },
      h('p', { class: 'muted' }, 'Os avisos saem pela sua instância do papi-go. Deixe o endereço vazio para desligar.'),
      h('div', { class: 'row' }, h('label', { class: 'field', style: 'flex:2' }, h('span', null, 'Endereço do papi-go'), url),
        h('label', { class: 'field' }, h('span', null, 'Nome da instância'), inst)),
      h('label', { class: 'field' }, h('span', null, 'API key da instância'), key),
      h('label', { class: 'field' }, h('span', null, 'Enviar para (um por linha: DDI+DDD+número ou JID de grupo)'), to),
      h('span', { class: 'muted', style: 'display:block;font-size:12.5px;margin-bottom:4px' }, 'Avisar quando:'),
      kinds.map(([, c, label]) => h('label', { class: 'check' }, c, h('span', null, label))),
      h('div', { style: 'display:flex;gap:8px;margin-top:10px' }, save, test)));
  }).catch(e => fill(box, h('div', { class: 'error' }, e.message)));
  return box;
}

async function settingsModal() {
  const box = h('div', null, 'Carregando…');
  modal('Configurações', box, { cls: 'wide' });
  let st;
  try { st = await api('GET', '/api/settings'); } catch (e) { box.textContent = e.message; return; }
  const totpBox = h('div');
  const drawTOTP = () => {
    if (st.totp_enabled) {
      fill(totpBox, h('p', null, h('span', { class: 'ok' }, '✓ Ativa'), ' — o login pede o código do autenticador. ',
        h('button', { class: 'btn small danger', onclick: async () => {
          const pw = await askPassword('Desativar 2FA', 'Confirme a senha do painel.');
          if (!pw) return;
          try { await api('POST', '/api/totp/disable', { password: pw }); st.totp_enabled = false; drawTOTP(); } catch (e) { toast(e.message, true); }
        } }, 'Desativar')));
      return;
    }
    fill(totpBox, h('p', null, h('span', { class: 'warn' }, 'Desativada.'), ' Recomendado: este painel guarda o acesso a todos os seus servidores. ',
      h('button', { class: 'btn small primary', onclick: async () => {
        try {
          const t = await api('POST', '/api/totp/setup');
          const code = h('input', { type: 'text', inputmode: 'numeric', maxlength: 6, style: 'width:140px' });
          fill(totpBox, 
            h('p', null, 'Escaneie com o app autenticador (Google Authenticator, Authy, 1Password…):'),
            qrImg(t.uri),
            h('p', { class: 'muted' }, 'Ou escolha "inserir chave manualmente" e use:'),
            h('pre', { class: 'secret' }, t.secret), copyBtn(t.secret),
            h('form', { style: 'display:flex;gap:8px;align-items:end;margin-top:12px', onsubmit: async e => {
              e.preventDefault();
              try { await api('POST', '/api/totp/enable', { code: code.value }); st.totp_enabled = true; drawTOTP(); toast('Verificação em duas etapas ativada.'); }
              catch (ex) { toast(ex.message, true); }
            } }, h('label', { class: 'field', style: 'margin:0' }, h('span', null, 'Código de 6 dígitos mostrado no app'), code), h('button', { class: 'btn primary' }, 'Ativar')));
        } catch (e) { toast(e.message, true); }
      } }, 'Ativar')));
  };
  drawTOTP();
  const cur = h('input', { type: 'password', autocomplete: 'current-password' });
  const nw = h('input', { type: 'password', autocomplete: 'new-password', minlength: 10 });
  fill(box, 
    h('h4', null, 'Verificação em duas etapas (2FA)'), totpBox,
    h('h4', null, 'Chave pública do painel'),
    h('p', { class: 'muted' }, 'Servidores com autenticação "Chave do painel" precisam desta linha no ~/.ssh/authorized_keys. O cadastro pode instalar para você.'),
    h('pre', { class: 'secret' }, st.panel_public_key), copyBtn(st.panel_public_key),
    h('h4', null, 'Agentes e alertas'),
    h('table', null, h('tbody', null,
      h('tr', null, h('th', null, 'Endereço que os agentes usam'), h('td', { class: 'mono' }, st.public_url || h('span', { class: 'bad' }, 'não definido (SENTINELA_PUBLIC_URL)'))),
      h('tr', null, h('th', null, 'Agente disponível para'), h('td', null, (st.agent_archs || []).join(', ') || h('span', { class: 'bad' }, 'nenhum binário encontrado'))),
      h('tr', null, h('th', null, 'Alertas por Telegram'), h('td', null, st.telegram ? h('span', { class: 'ok' }, '✓ configurado') : 'não configurado (TELEGRAM_BOT_TOKEN e TELEGRAM_CHAT_ID)')))),
    h('h4', null, 'Avisos por WhatsApp (papi-go)'), notifyBox(),
    h('h4', null, 'Trocar a senha do painel'),
    h('form', { class: 'row', style: 'align-items:end', onsubmit: async e => {
      e.preventDefault();
      try { await api('POST', '/api/password', { current: cur.value, new: nw.value }); cur.value = nw.value = ''; toast('Senha alterada.'); }
      catch (ex) { toast(ex.message, true); }
    } }, h('label', { class: 'field', style: 'margin:0' }, h('span', null, 'Senha atual'), cur),
      h('label', { class: 'field', style: 'margin:0' }, h('span', null, 'Nova senha'), nw),
      h('button', { class: 'btn', style: 'flex:0' }, 'Trocar')));
}
// boot() é chamado no fim de canvas.js (a tela principal está lá).
