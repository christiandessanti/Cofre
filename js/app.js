// Cofre de Senhas — interface.
// Toda a criptografia acontece neste aparelho. A senha mestra nunca é salva nem enviada.

import { deriveKey, newKdf, encryptVault, decryptVault, sameKdf, WrongPassword } from './crypto.js';
import { generatePassword, strength, DEFAULT_GEN } from './generator.js';
import { parseOtp, totp, secondsLeft, clearTotpCache } from './totp.js';
import { parseImport, guessCredentials } from './importer.js';
import { emptyData, newItem, live, tombstone, mergeData, liveCats, findCat, addCat, ensureCategories } from './vault.js';
import * as store from './store.js';
import * as drive from './drive.js';

const DEFAULT_SETTINGS = { autoLockMin: 5, driveConnected: false, driveFileId: null, gen: DEFAULT_GEN, lastSync: null };
const MIN_MASTER = 10;

const S = {
  view: 'loading', key: null, kdf: null, data: null,
  query: '', cat: null, sel: null, draft: null, genReturn: false, genValue: '',
  importRows: null, importFormat: null, settings: { ...DEFAULT_SETTINGS }, syncState: 'idle',
};

const $app = document.getElementById('app');
const $toast = document.getElementById('toast');

// ---------- utilidades de interface ----------

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k === 'value') el.value = v;
    else if (k === 'checked') el.checked = !!v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

let toastT;
function toast(msg) {
  $toast.textContent = msg;
  $toast.classList.add('show');
  clearTimeout(toastT);
  toastT = setTimeout(() => $toast.classList.remove('show'), 3800);
}

function modal(build) {
  return new Promise((resolve) => {
    const prev = document.activeElement;
    const close = (val) => { overlay.remove(); prev?.focus?.(); resolve(val); };
    const box = h('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true' }, build(close));
    const overlay = h('div', { class: 'overlay', onkeydown: (e) => { if (e.key === 'Escape') close(null); } }, box);
    document.body.append(overlay);
    (box.querySelector('[autofocus]') || box.querySelector('button'))?.focus();
  });
}

function askPassword(message, { confirmLabel = 'OK' } = {}) {
  return modal((close) => {
    const inp = h('input', { type: 'password', class: 'hidelen', autocomplete: 'current-password', autofocus: true, placeholder: 'Senha',
      onkeydown: (e) => { if (e.key === 'Enter') close(inp.value); } });
    return [h('p', {}, message), inp,
      h('div', { class: 'row end' },
        h('button', { class: 'btn', onclick: () => close(null) }, 'Cancelar'),
        h('button', { class: 'btn primary', onclick: () => close(inp.value) }, confirmLabel))];
  });
}

function askText(message, { value = '', placeholder = '', confirmLabel = 'OK' } = {}) {
  return modal((close) => {
    const inp = h('input', { type: 'text', value, placeholder, autofocus: true, autocomplete: 'off',
      onkeydown: (e) => { if (e.key === 'Enter') close(inp.value.trim()); } });
    return [h('p', {}, message), inp,
      h('div', { class: 'row end' },
        h('button', { class: 'btn', onclick: () => close(null) }, 'Cancelar'),
        h('button', { class: 'btn primary', onclick: () => close(inp.value.trim()) }, confirmLabel))];
  });
}

function confirmBox(message, { danger = false, typeToConfirm = null, okLabel = 'Confirmar' } = {}) {
  return modal((close) => {
    const inp = typeToConfirm ? h('input', { type: 'text', autofocus: true, placeholder: typeToConfirm, autocomplete: 'off' }) : null;
    return [h('p', {}, message),
      typeToConfirm ? h('p', { class: 'muted' }, `Digite ${typeToConfirm} para confirmar:`) : null, inp,
      h('div', { class: 'row end' },
        h('button', { class: 'btn', onclick: () => close(false) }, 'Cancelar'),
        h('button', { class: 'btn ' + (danger ? 'danger' : 'primary'),
          onclick: () => close(!typeToConfirm || inp.value.trim().toUpperCase() === typeToConfirm) }, okLabel))];
  });
}

let clipT;
async function copy(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    toast(`${label} copiado. A área de transferência será limpa em 30 s.`);
    clearTimeout(clipT);
    clipT = setTimeout(() => navigator.clipboard.writeText('').catch(() => {}), 30_000);
  } catch {
    toast('Não foi possível copiar');
  }
}

function hostOf(u) {
  const s = safeUrl(u);
  return s ? new URL(s).hostname.replace(/^www\./, '') : '';
}

function safeUrl(u) {
  if (!u) return null;
  try {
    const url = new URL(/^[a-z][a-z0-9+.-]*:/i.test(u) ? u : 'https://' + u);
    return ['http:', 'https:'].includes(url.protocol) ? url.href : null;
  } catch { return null; }
}

const fold = (s) => String(s || '').toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '');
const fmtDate = (t) => t ? new Date(t).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' }) : '—';

function strengthMeter(pw) {
  const s = strength(pw);
  return h('div', { class: 'meter lvl' + (pw ? s.level : 'x') },
    h('div', { class: 'bar' }, h('span')),
    h('small', {}, pw ? `${s.label} (~${s.bits} bits)` : ''));
}

async function saveSettings() { await store.set('settings', S.settings); }

// Campos de senha mestra: a cada tecla, só um "pulso" nos asteriscos (sem revelar o tamanho).
document.addEventListener('input', (e) => {
  const t = e.target;
  if (!t.classList?.contains('hidelen')) return;
  t.classList.remove('tick'); void t.offsetWidth; t.classList.add('tick');
});

// ---------- navegação ----------

function go(view) {
  S.view = view;
  render();
  window.scrollTo(0, 0);
}

function back() {
  if (S.view === 'edit') return go(S.draft && S.draft._existing ? 'item' : 'list');
  if (S.view === 'gen' && S.genReturn) { S.genReturn = false; return go('edit'); }
  if (S.view === 'changepw') return go('settings');
  if (S.view === 'cats' && S.catsReturn) { S.catsReturn = null; return go('settings'); }
  go('list');
}

const TITLES = { item: 'Detalhes', edit: 'Editar', gen: 'Gerador de senhas', import: 'Importar', settings: 'Configurações', changepw: 'Alterar senha mestra', cats: 'Categorias' };

function render() {
  let content;
  if (!window.isSecureContext || !crypto.subtle) content = viewInsecure();
  else if (S.view === 'loading') content = h('div', { class: 'center muted' }, 'Carregando…');
  else if (S.view === 'setup') content = viewSetup();
  else if (S.view === 'unlock') content = viewUnlock();
  else content = viewShell();
  $app.replaceChildren(content);
  const af = $app.querySelector('[autofocus]');
  if (af && !matchMedia('(pointer: coarse)').matches) af.focus();
  tickTotp();
}

// ---------- telas de entrada ----------

function viewInsecure() {
  return h('div', { class: 'auth' }, h('h1', {}, 'Cofre'),
    h('p', {}, 'Por segurança, o cofre só funciona em uma conexão segura (https:// ou localhost).'));
}

function brand(subtitle) {
  return h('div', { class: 'brand' },
    h('img', { src: 'icons/icon.svg', alt: '', width: 72, height: 72 }),
    h('h1', {}, 'Cofre'),
    subtitle ? h('h2', {}, subtitle) : null);
}

function viewSetup() {
  const pw = h('input', { type: 'password', class: 'hidelen', autocomplete: 'new-password', autofocus: true, placeholder: 'Senha mestra' });
  const pw2 = h('input', { type: 'password', class: 'hidelen', autocomplete: 'new-password', placeholder: 'Repita a senha mestra' });
  const meter = h('div', {}, strengthMeter(''));
  const err = h('p', { class: 'error' });
  pw.addEventListener('input', () => meter.replaceChildren(strengthMeter(pw.value)));
  const btn = h('button', { class: 'btn primary block', onclick: async () => {
    err.textContent = '';
    if (pw.value.length < MIN_MASTER) return (err.textContent = `Use pelo menos ${MIN_MASTER} caracteres.`);
    if (pw.value !== pw2.value) return (err.textContent = 'As senhas não conferem.');
    if (strength(pw.value).level < 2 && !(await confirmBox('Essa senha mestra é fraca. Ela protege todas as outras. Usar mesmo assim?', { okLabel: 'Usar assim' }))) return;
    btn.disabled = true; btn.textContent = 'Criando…';
    S.kdf = newKdf();
    S.key = await deriveKey(pw.value, S.kdf);
    S.data = emptyData();
    await persist({ sync: false });
    unlocked();
  } }, 'Criar cofre');
  pw2.addEventListener('keydown', (e) => { if (e.key === 'Enter') btn.click(); });

  return h('div', { class: 'auth' }, brand('Criar seu cofre'),
    h('p', {}, 'Crie a senha mestra. Ela é a única que você vai precisar decorar.'),
    h('ul', { class: 'tips' },
      h('li', {}, 'Ela NÃO pode ser recuperada: se esquecer, o cofre fica ilegível.'),
      h('li', {}, 'Dica: use uma frase com 4 ou mais palavras, ex.: "cavalo-lâmpada-trigo-nuvem 42".')),
    pw, meter, pw2, err, btn,
    h('div', { class: 'divider' }, 'ou'),
    drive.configured() ? h('button', { class: 'btn block', onclick: openFromDrive }, 'Abrir meu cofre do Google Drive') : null,
    h('button', { class: 'btn block', onclick: () => pickFile(restoreBackupAtSetup) }, 'Restaurar de um backup (.json)'));
}

let failCount = 0;
function viewUnlock() {
  const pw = h('input', { type: 'password', class: 'hidelen', autocomplete: 'current-password', autofocus: true, placeholder: 'Senha mestra' });
  const err = h('p', { class: 'error' });
  const btn = h('button', { class: 'btn primary block', onclick: async () => {
    if (!pw.value) return;
    btn.disabled = true; btn.textContent = 'Abrindo…'; err.textContent = '';
    if (failCount > 2) await new Promise((r) => setTimeout(r, 1000 * Math.min(failCount, 10)));
    try {
      const file = await store.get('vault');
      const key = await deriveKey(pw.value, file.kdf);
      S.data = await decryptVault(key, file);
      S.key = key; S.kdf = file.kdf; failCount = 0;
      unlocked();
    } catch (e) {
      failCount++;
      err.textContent = e instanceof WrongPassword ? 'Senha incorreta.' : e.message;
      btn.disabled = false; btn.textContent = 'Desbloquear';
      pw.select();
    }
  } }, 'Desbloquear');
  pw.addEventListener('keydown', (e) => { if (e.key === 'Enter') btn.click(); });
  return h('div', { class: 'auth' }, brand('Cofre bloqueado'), pw, err, btn,
    h('button', { class: 'link', onclick: forgotPassword }, 'Esqueci a senha mestra'));
}

async function forgotPassword() {
  const ok = await confirmBox('A senha mestra não pode ser recuperada: sem ela, ninguém (nem você) consegue decifrar o cofre. A única saída é apagar o cofre deste aparelho e começar de novo. Isso NÃO apaga a cópia do Google Drive nem backups.', { danger: true, typeToConfirm: 'APAGAR', okLabel: 'Apagar deste aparelho' });
  if (!ok) return;
  await store.del('vault');
  S.settings = { ...DEFAULT_SETTINGS };
  await saveSettings();
  go('setup');
}

function unlocked() {
  S.view = 'list'; S.query = ''; S.cat = null;
  if (ensureCategories(S.data)) persist({ sync: false });
  markActivity();
  render();
  if (S.settings.driveConnected) {
    drive.preload().catch(() => {});
    if (drive.hasToken()) sync(false); else setSync('pending');
  }
}

async function openFromDrive() {
  try {
    await drive.getToken({ interactive: true });
    const meta = await drive.findFile();
    if (!meta) return toast('Nenhum cofre encontrado nesse Google Drive. Crie um cofre novo e conecte o Drive nas configurações.');
    const file = await drive.download(meta.id);
    for (;;) {
      const pw = await askPassword('Senha mestra do cofre que está no Google Drive:', { confirmLabel: 'Abrir' });
      if (pw == null) return;
      try {
        const key = await deriveKey(pw, file.kdf);
        S.data = await decryptVault(key, file);
        S.key = key; S.kdf = file.kdf;
        break;
      } catch (e) {
        toast(e instanceof WrongPassword ? 'Senha incorreta.' : e.message);
        if (!(e instanceof WrongPassword)) return;
      }
    }
    await store.set('vault', file);
    S.settings.driveConnected = true;
    S.settings.driveFileId = meta.id;
    S.settings.lastSync = Date.now();
    await saveSettings();
    S.syncState = 'ok';
    unlocked();
  } catch (e) {
    toast(e.message);
  }
}

function pickFile(onText, accept = '.json,application/json') {
  const inp = h('input', { type: 'file', accept, class: 'hidden' });
  inp.addEventListener('change', async () => {
    const f = inp.files[0];
    inp.remove();
    if (f) onText(await f.text(), f.name);
  });
  document.body.append(inp);
  inp.click();
}

async function readBackup(text) {
  let file;
  try { file = JSON.parse(text); } catch { throw new Error('Arquivo de backup inválido'); }
  for (;;) {
    const pw = await askPassword('Senha mestra deste backup:', { confirmLabel: 'Abrir' });
    if (pw == null) return null;
    try {
      const key = await deriveKey(pw, file.kdf);
      return { file, key, data: await decryptVault(key, file) };
    } catch (e) {
      if (!(e instanceof WrongPassword)) throw e;
      toast('Senha incorreta.');
    }
  }
}

async function restoreBackupAtSetup(text) {
  try {
    const b = await readBackup(text);
    if (!b) return;
    S.key = b.key; S.kdf = b.file.kdf; S.data = b.data;
    await store.set('vault', b.file);
    unlocked();
    toast('Backup restaurado.');
  } catch (e) { toast(e.message); }
}

// ---------- gravação e sincronização ----------

async function persist({ sync: doSync = true } = {}) {
  ensureCategories(S.data);
  S.data.updatedAt = Date.now();
  const file = await encryptVault(S.key, S.kdf, S.data);
  await store.set('vault', file);
  if (doSync) scheduleSync();
}

let syncTimer = null;
function scheduleSync() {
  if (!S.settings.driveConnected) return;
  if (!drive.hasToken()) return setSync('pending');
  clearTimeout(syncTimer);
  syncTimer = setTimeout(() => sync(false), 1200);
}

function setSync(state) {
  S.syncState = state;
  document.getElementById('syncbadge')?.replaceWith(syncBadge());
}

function syncBadge() {
  if (!S.settings.driveConnected) return h('span', { id: 'syncbadge' });
  const map = {
    idle: ['☁', 'Google Drive conectado'], ok: ['☁✓', 'Sincronizado'], syncing: ['☁…', 'Sincronizando…'],
    pending: ['☁↻', 'Toque para sincronizar'], error: ['☁!', 'Erro ao sincronizar — toque para tentar de novo'],
  };
  const [icon, label] = map[S.syncState] || map.idle;
  return h('button', { id: 'syncbadge', class: 'icon-btn sync ' + S.syncState, title: label, 'aria-label': label,
    onclick: () => sync(true) }, icon);
}

let syncing = false;
async function sync(interactive) {
  if (!S.settings.driveConnected || !S.key || syncing) return;
  syncing = true;
  setSync('syncing');
  try {
    await drive.getToken({ interactive });
    const meta = await drive.findFile();
    let fileId = meta?.id || S.settings.driveFileId;
    if (meta) {
      const remote = await drive.download(meta.id);
      if (sameKdf(remote.kdf, S.kdf)) {
        S.data = mergeData(S.data, await decryptVault(S.key, remote));
      } else if (S.prev && sameKdf(remote.kdf, S.prev.kdf)) {
        // Drive ainda está com a senha anterior, que acabou de ser trocada neste aparelho.
        S.data = mergeData(S.data, await decryptVault(S.prev.key, remote));
      } else {
        // O cofre do Drive foi cifrado com outra senha mestra (alterada em outro aparelho).
        // Vale a senha alterada por último.
        const remoteNewer = (remote.kdf.created || 0) > (S.kdf.created || 0);
        const msg = remoteNewer
          ? 'A senha mestra foi alterada em outro aparelho. Digite a senha mestra NOVA para sincronizar:'
          : 'O cofre do Google Drive ainda usa a senha mestra anterior. Digite essa senha antiga para juntar os dados:';
        let remoteKey, remoteData;
        for (;;) {
          const pw = await askPassword(msg);
          if (pw == null) throw new Error('Sincronização cancelada');
          try {
            remoteKey = await deriveKey(pw, remote.kdf);
            remoteData = await decryptVault(remoteKey, remote);
            break;
          } catch (e) { if (!(e instanceof WrongPassword)) throw e; toast('Senha incorreta.'); }
        }
        S.data = mergeData(S.data, remoteData);
        if (remoteNewer) {
          S.key = remoteKey; S.kdf = remote.kdf;
          toast('Senha mestra atualizada neste aparelho.');
        }
      }
    }
    const file = await encryptVault(S.key, S.kdf, S.data);
    await store.set('vault', file);
    S.settings.driveFileId = await drive.upload(file, fileId);
    S.settings.lastSync = Date.now();
    await saveSettings();
    setSync('ok');
    if (['list', 'item', 'settings'].includes(S.view)) render();
  } catch (e) {
    if (e instanceof drive.NeedsLogin) setSync('pending');
    else { setSync('error'); toast(e.message); }
  } finally {
    syncing = false;
  }
}

// ---------- bloqueio automático ----------

let lastActivity = Date.now();
function markActivity() { lastActivity = Date.now(); }
['pointerdown', 'keydown', 'touchstart', 'wheel'].forEach((ev) => addEventListener(ev, markActivity, { passive: true }));

function lock() {
  S.key = null; S.prev = null; S.data = null; S.draft = null; S.sel = null; S.genValue = '';
  S.importRows = null; S.query = '';
  clearTotpCache();
  document.querySelectorAll('.overlay').forEach((o) => o.remove());
  go('unlock');
}

function checkIdle() {
  if (S.key && Date.now() - lastActivity > S.settings.autoLockMin * 60_000) lock();
}
setInterval(checkIdle, 5000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) checkIdle(); });

// ---------- casca principal ----------

function viewShell() {
  const isList = S.view === 'list';
  return h('div', { class: 'shell' },
    h('header', { class: 'topbar' },
      isList ? h('img', { src: 'icons/icon.svg', alt: '', width: 28, height: 28 })
        : h('button', { class: 'icon-btn', onclick: back, 'aria-label': 'Voltar', title: 'Voltar' }, '←'),
      h('h1', {}, isList ? 'Cofre' : TITLES[S.view]),
      h('div', { class: 'spacer' }),
      syncBadge(),
      h('button', { class: 'icon-btn', onclick: () => go('settings'), 'aria-label': 'Configurações', title: 'Configurações' }, '⚙'),
      h('button', { class: 'icon-btn', onclick: lock, 'aria-label': 'Bloquear', title: 'Bloquear agora' }, '🔒')),
    h('main', { class: 'content' }, ({
      list: viewList, item: viewItem, edit: viewEdit, gen: viewGen,
      import: viewImport, settings: viewSettings, changepw: viewChangePw, cats: viewCats,
    }[S.view] || viewList)()));
}

// ---------- lista ----------

function filtered() {
  const q = fold(S.query).trim();
  return live(S.data)
    .filter((it) => !S.cat || (it.category || 'Sem categoria') === S.cat)
    .filter((it) => !q || [it.title, it.username, it.url, it.category, it.type === 'note' ? it.notes : '']
      .some((f) => fold(f).includes(q)))
    .sort((a, b) => (a.title || '').localeCompare(b.title || '', 'pt-BR', { sensitivity: 'base' }));
}

function listArea() {
  const all = live(S.data);
  const used = new Set(all.map((i) => i.category || 'Sem categoria'));
  const cats = [...liveCats(S.data).map((c) => c.name).filter((n) => used.has(n)), ...(used.has('Sem categoria') ? ['Sem categoria'] : [])];
  const items = filtered();
  const chip = (label, val) => h('button', { class: 'chip' + (S.cat === val ? ' on' : ''),
    onclick: () => { S.cat = S.cat === val ? null : val; refreshList(); } }, label);
  return [
    h('div', { class: 'chips' }, cats.length > 1 ? [chip('Todas', null), cats.map((c) => chip(c, c))] : null,
      h('button', { class: 'chip ghost', onclick: () => { S.catsReturn = null; go('cats'); } }, '✎ Categorias')),
    h('p', { class: 'muted small' }, all.length ? `${items.length} de ${all.length} itens` : ''),
    items.length ? h('ul', { class: 'items' }, items.map(card))
      : h('div', { class: 'empty' }, all.length ? 'Nada encontrado.' : 'Seu cofre está vazio. Adicione uma senha ou importe as do AppFlowy.'),
  ];
}

function refreshList() {
  document.getElementById('listarea')?.replaceChildren(...listArea().filter(Boolean));
  tickTotp();
}

function card(it) {
  const stop = (fn) => (e) => { e.stopPropagation(); fn(); };
  return h('li', { class: 'card', tabindex: '0', onclick: () => { S.sel = it.id; go('item'); },
    onkeydown: (e) => { if (e.key === 'Enter' && e.target === e.currentTarget) { S.sel = it.id; go('item'); } } },
    h('div', { class: 'avatar' + (it.type === 'note' ? ' note' : '') }, it.type === 'note' ? '📝' : (it.title || '?').trim().charAt(0).toUpperCase()),
    h('div', { class: 'card-main' },
      h('div', { class: 'card-title' }, it.title || '(sem título)'),
      h('div', { class: 'card-sub' }, [it.username || hostOf(it.url), it.category].filter(Boolean).join(' · '))),
    it.totp ? h('button', { class: 'otp', 'data-totp': it.id, title: 'Copiar código 2FA', onclick: stop(() => copyTotp(it)) }, '······') : null,
    it.type !== 'note' && safeUrl(it.url) ? h('a', { class: 'mini', href: safeUrl(it.url), target: '_blank', rel: 'noopener noreferrer', title: 'Abrir site', 'aria-label': 'Abrir site', onclick: (e) => e.stopPropagation() }, '↗') : null,
    it.type !== 'note' && it.username ? h('button', { class: 'mini', title: 'Copiar usuário', 'aria-label': 'Copiar usuário', onclick: stop(() => copy(it.username, 'Usuário')) }, '👤') : null,
    it.type !== 'note' && it.password ? h('button', { class: 'mini', title: 'Copiar senha', 'aria-label': 'Copiar senha', onclick: stop(() => copy(it.password, 'Senha')) }, '🔑') : null);
}

function viewList() {
  const search = h('input', { type: 'search', placeholder: 'Buscar…', value: S.query, autocomplete: 'off', 'aria-label': 'Buscar',
    oninput: (e) => { S.query = e.target.value; refreshList(); } });
  return [
    h('div', { class: 'searchrow' }, search),
    h('div', { class: 'actions' },
      h('button', { class: 'btn primary', onclick: () => startEdit(null, 'login') }, '+ Senha'),
      h('button', { class: 'btn', onclick: () => startEdit(null, 'note') }, '+ Nota'),
      h('button', { class: 'btn', onclick: () => { S.genReturn = false; go('gen'); } }, 'Gerador'),
      h('button', { class: 'btn', onclick: () => go('import') }, 'Importar')),
    h('div', { id: 'listarea' }, listArea()),
  ];
}

// ---------- TOTP ----------

const otpCfgCache = new Map();
function otpCfg(it) {
  const c = otpCfgCache.get(it.totp);
  if (c !== undefined) return c;
  let cfg = null;
  try { cfg = parseOtp(it.totp); } catch {}
  otpCfgCache.set(it.totp, cfg);
  return cfg;
}

async function copyTotp(it) {
  const cfg = otpCfg(it);
  if (!cfg) return toast('Segredo 2FA inválido');
  copy(await totp(cfg), 'Código 2FA');
}

async function tickTotp() {
  if (!S.data) return;
  const now = Date.now();
  for (const el of document.querySelectorAll('[data-totp]')) {
    const it = S.data.items.find((i) => i.id === el.dataset.totp);
    const cfg = it && otpCfg(it);
    if (!cfg) { el.textContent = '2FA ?'; continue; }
    const code = await totp(cfg, now);
    el.textContent = code.length === 6 ? code.slice(0, 3) + ' ' + code.slice(3) : code;
    const left = secondsLeft(cfg, now);
    el.classList.toggle('expiring', left <= 5);
    el.style.setProperty('--p', String(left / cfg.period));
  }
  for (const el of document.querySelectorAll('[data-totp-left]')) {
    const it = S.data.items.find((i) => i.id === el.dataset.totpLeft);
    const cfg = it && otpCfg(it);
    if (cfg) el.textContent = `${secondsLeft(cfg, now)} s`;
  }
}
setInterval(tickTotp, 1000);

// ---------- detalhes ----------

function fieldRow(label, value, { secret = false, link = false, multiline = false } = {}) {
  if (!value) return null;
  const mask = '•'.repeat(10);
  const url = link ? safeUrl(value) : null;
  const val = url
    ? h('a', { class: 'fval link', href: url, target: '_blank', rel: 'noopener noreferrer' }, value)
    : h('div', { class: 'fval' + (secret ? ' mono' : '') + (multiline ? ' pre' : '') }, secret ? mask : value);
  let shown = false;
  return h('div', { class: 'field' },
    h('div', { class: 'flabel' }, label),
    h('div', { class: 'frow' }, val,
      secret ? h('button', { class: 'mini', title: 'Mostrar/ocultar', 'aria-label': 'Mostrar ou ocultar',
        onclick: (e) => { shown = !shown; val.textContent = shown ? value : mask; e.currentTarget.textContent = shown ? '🙈' : '👁'; } }, '👁') : null,
      url ? h('a', { class: 'mini', href: url, target: '_blank', rel: 'noopener noreferrer', title: 'Abrir site' }, 'Abrir ↗') : null,
      h('button', { class: 'mini', onclick: () => copy(value, label) }, 'Copiar')));
}

function viewItem() {
  const it = live(S.data).find((i) => i.id === S.sel);
  if (!it) return h('div', { class: 'empty' }, 'Item não encontrado.');
  const reused = it.password ? live(S.data).filter((o) => o.id !== it.id && o.password === it.password).length : 0;
  const st = it.password ? strength(it.password) : null;
  return h('div', { class: 'detail' },
    h('h2', {}, it.type === 'note' ? '📝 ' : '', it.title || '(sem título)'),
    it.category ? h('span', { class: 'chip on static' }, it.category) : null,
    it.type !== 'note' ? [
      fieldRow('Site', it.url, { link: true }),
      fieldRow('Usuário / e-mail', it.username),
      fieldRow('Senha', it.password, { secret: true }),
      st && st.level < 2 ? h('p', { class: 'warn' }, `⚠ Senha ${st.label.toLowerCase()}. Considere trocá-la por uma gerada.`) : null,
      reused ? h('p', { class: 'warn' }, `⚠ Esta senha se repete em ${reused} outro(s) item(ns). Se um site vazar, os outros ficam expostos.`) : null,
      it.totp ? h('div', { class: 'field' }, h('div', { class: 'flabel' }, 'Código 2FA'),
        h('div', { class: 'frow' }, h('span', { class: 'otp big', 'data-totp': it.id }, '······'),
          h('span', { class: 'muted', 'data-totp-left': it.id }),
          h('div', { class: 'spacer' }),
          h('button', { class: 'mini', onclick: () => copyTotp(it) }, 'Copiar'))) : null,
    ] : null,
    fieldRow(it.type === 'note' ? 'Conteúdo' : 'Notas', it.notes, { multiline: true, secret: it.type === 'note' }),
    h('p', { class: 'muted small' }, `Atualizado em ${fmtDate(it.updatedAt)}`),
    h('div', { class: 'row' },
      h('button', { class: 'btn primary', onclick: () => startEdit(it) }, 'Editar'),
      h('button', { class: 'btn danger', onclick: async () => {
        if (!(await confirmBox(`Excluir "${it.title}"?`, { danger: true, okLabel: 'Excluir' }))) return;
        const idx = S.data.items.findIndex((i) => i.id === it.id);
        S.data.items[idx] = tombstone(it);
        await persist();
        toast('Item excluído.');
        go('list');
      } }, 'Excluir')));
}

// ---------- edição ----------

function startEdit(it, type = 'login') {
  S.draft = it ? { ...it, _existing: true } : { ...newItem(type, { category: S.cat && S.cat !== 'Sem categoria' ? S.cat : '' }), _existing: false };
  go('edit');
}

// Nota -> senha: separa usuário/senha/site que estavam soltos no texto.
function noteToLogin(d) {
  d.type = 'login';
  if (d.username || d.password || !d.notes) return;
  const g = guessCredentials(d.notes);
  d.username = g.username; d.password = g.password; d.url ||= g.url;
  d.notes = g.rest.join('\n');
  if (g.username || g.password) toast('Separei usuário e senha do texto. Confira antes de salvar.');
}

// Senha -> nota: leva usuário/senha/site para o texto, para nada se perder.
function loginToNote(d) {
  d.type = 'note';
  const lines = [d.url && `Site: ${d.url}`, d.username && `Usuário: ${d.username}`, d.password && `Senha: ${d.password}`, d.totp && `2FA: ${d.totp}`].filter(Boolean);
  if (lines.length) d.notes = [...lines, d.notes].filter(Boolean).join('\n');
  d.url = d.username = d.password = d.totp = '';
}

function viewEdit() {
  const d = S.draft;
  if (!d) { S.view = 'list'; return viewList(); }
  const bind = (k, extra = {}) => ({ value: d[k] || '', oninput: (e) => { d[k] = e.target.value; extra.after?.(); }, ...extra.attrs });
  const isNote = d.type === 'note';
  const NEW = '\u0000nova';
  const catSelect = h('select', { onchange: async (e) => {
    if (e.target.value !== NEW) { d.category = e.target.value; return; }
    const name = await askText('Nome da nova categoria:', { placeholder: 'Ex.: Bancos', confirmLabel: 'Criar' });
    if (name) {
      d.category = addCat(S.data, name).name;
      await persist();
    }
    render();
  } },
  h('option', { value: '' }, 'Sem categoria'),
  liveCats(S.data).map((c) => h('option', { value: c.name, selected: c.name === d.category }, c.name)),
  h('option', { value: NEW }, '+ Nova categoria…'));
  const meter = h('div', {}, strengthMeter(d.password));
  const pwInput = h('input', { type: 'password', autocomplete: 'new-password', class: 'mono',
    ...bind('password', { after: () => meter.replaceChildren(strengthMeter(d.password)) }) });
  const err = h('p', { class: 'error' });

  const save = async () => {
    err.textContent = '';
    d.title = (d.title || '').trim();
    if (!d.title) return (err.textContent = 'Dê um título ao item.');
    if (d.totp && d.totp.trim()) {
      try { parseOtp(d.totp); } catch (e) { return (err.textContent = e.message); }
    }
    if (d.type !== 'note' && d.url && d.url.trim() && !safeUrl(d.url.trim())) return (err.textContent = 'Endereço do site inválido. Use algo como gmail.com ou https://gmail.com.');
    const { _existing, ...item } = d;
    for (const k of ['url', 'username', 'category', 'totp']) item[k] = (item[k] || '').trim();
    item.updatedAt = Date.now();
    const idx = S.data.items.findIndex((i) => i.id === item.id);
    if (idx >= 0) S.data.items[idx] = item; else S.data.items.push(item);
    await persist();
    S.sel = item.id; S.draft = null;
    toast('Salvo.');
    go('item');
  };

  const label = (text, input, hint) => h('label', { class: 'field' }, h('span', { class: 'flabel' }, text), input, hint ? h('small', { class: 'muted' }, hint) : null);

  return h('div', { class: 'form' },
    h('div', { class: 'seg' },
      h('button', { class: !isNote ? 'on' : '', onclick: () => { if (isNote) { noteToLogin(d); render(); } } }, 'Senha'),
      h('button', { class: isNote ? 'on' : '', onclick: () => { if (!isNote) { loginToNote(d); render(); } } }, 'Nota segura')),
    label('Título *', h('input', { type: 'text', placeholder: isNote ? 'Ex.: Códigos de recuperação' : 'Ex.: Gmail pessoal', ...bind('title') })),
    !isNote ? [
      label('Site (opcional)', h('input', { type: 'text', inputmode: 'url', placeholder: 'Ex.: gmail.com', autocomplete: 'off', autocapitalize: 'off', ...bind('url') }),
        'Deixe em branco para senhas fora da internet: Wi-Fi, PIN de cartão, computador, alarme…'),
      label('Usuário / e-mail', h('input', { type: 'text', autocomplete: 'off', autocapitalize: 'off', ...bind('username') })),
      h('div', { class: 'field' }, h('span', { class: 'flabel' }, 'Senha'),
        h('div', { class: 'frow' }, pwInput,
          h('button', { class: 'mini', title: 'Mostrar/ocultar', 'aria-label': 'Mostrar ou ocultar senha',
            onclick: () => { pwInput.type = pwInput.type === 'password' ? 'text' : 'password'; } }, '👁'),
          h('button', { class: 'mini', onclick: () => { S.genReturn = true; S.genValue = ''; go('gen'); } }, 'Gerar')),
        meter),
      label('Segredo 2FA (opcional)', h('input', { type: 'text', autocomplete: 'off', autocapitalize: 'off', class: 'mono', placeholder: 'JBSWY3DP… ou otpauth://…', ...bind('totp') }),
        'Na tela de ativar o 2FA do site, escolha “não consigo ler o QR code” para ver a chave.'),
    ] : null,
    label('Categoria', catSelect),
    label(isNote ? 'Conteúdo' : 'Notas', h('textarea', { rows: isNote ? 10 : 4, ...bind('notes') })),
    err,
    h('div', { class: 'row' },
      h('button', { class: 'btn', onclick: back }, 'Cancelar'),
      h('button', { class: 'btn primary', onclick: save }, 'Salvar')));
}

// ---------- gerador ----------

function viewGen() {
  const o = { ...DEFAULT_GEN, ...S.settings.gen };
  if (!S.genValue) S.genValue = generatePassword(o);
  const out = h('div', { class: 'genout mono' }, S.genValue);
  const meter = h('div', {}, strengthMeter(S.genValue));
  const regen = () => {
    try {
      S.genValue = generatePassword(o);
      out.textContent = S.genValue;
      meter.replaceChildren(strengthMeter(S.genValue));
    } catch (e) { toast(e.message); }
  };
  const update = () => { S.settings.gen = o; saveSettings(); regen(); };
  const lenLabel = h('strong', {}, String(o.length));
  const check = (k, text) => h('label', { class: 'check' },
    h('input', { type: 'checkbox', checked: o[k], onchange: (e) => { o[k] = e.target.checked; update(); } }), text);

  return h('div', { class: 'form' },
    out, meter,
    h('div', { class: 'row' },
      h('button', { class: 'btn', onclick: regen }, '↻ Gerar outra'),
      h('button', { class: 'btn', onclick: () => copy(S.genValue, 'Senha') }, 'Copiar'),
      S.genReturn ? h('button', { class: 'btn primary', onclick: () => {
        S.draft.password = S.genValue; S.genReturn = false; S.genValue = ''; go('edit');
      } }, 'Usar esta senha') : null),
    h('label', { class: 'field' }, h('span', { class: 'flabel' }, 'Tamanho: ', lenLabel),
      h('input', { type: 'range', min: 8, max: 64, value: o.length,
        oninput: (e) => { o.length = +e.target.value; lenLabel.textContent = e.target.value; regen(); },
        onchange: update })),
    check('lower', 'Minúsculas (a-z)'), check('upper', 'Maiúsculas (A-Z)'),
    check('digits', 'Números (0-9)'), check('symbols', 'Símbolos (!@#…)'),
    check('avoidAmbiguous', 'Evitar caracteres parecidos (l, 1, O, 0)'));
}

// ---------- importação ----------

function viewImport() {
  const ta = h('textarea', { rows: 8, placeholder: 'Cole aqui o conteúdo da página do AppFlowy…', spellcheck: 'false', autocomplete: 'off' });
  const catInp = h('input', { type: 'text', value: 'Importado', placeholder: 'Categoria para itens sem categoria' });
  const preview = h('div');

  const analyze = (text) => {
    const { format, rows } = parseImport(text);
    S.importRows = rows; S.importFormat = format;
    showPreview();
  };

  const showPreview = () => {
    const rows = S.importRows || [];
    if (!S.importRows) return preview.replaceChildren();
    if (!rows.length) return preview.replaceChildren(h('p', { class: 'error' }, 'Não encontrei senhas nesse texto. Tente exportar a página como Markdown ou CSV.'));
    const existing = new Set(live(S.data).map((i) => [i.title, i.username, i.password].join('\u0000')));
    const dupes = rows.filter((r) => existing.has([r.title, r.username, r.password].join('\u0000'))).length;
    preview.replaceChildren(
      h('p', {}, `Formato: ${S.importFormat}. ${rows.length} item(ns) encontrados`, dupes ? ` (${dupes} já existem e serão ignorados)` : '', '. Confira:'),
      h('div', { class: 'tablewrap' }, h('table', {},
        h('thead', {}, h('tr', {}, ['Título', 'Usuário', 'Senha', 'Site', 'Categoria', 'Notas'].map((t) => h('th', {}, t)))),
        h('tbody', {}, rows.slice(0, 200).map((r) => h('tr', {},
          h('td', {}, r.title), h('td', {}, r.username), h('td', { class: 'mono' }, r.password ? r.password.slice(0, 2) + '•••' : ''),
          h('td', {}, r.url), h('td', {}, r.category), h('td', {}, r.notes ? r.notes.slice(0, 40) : '')))))),
      h('label', { class: 'field' }, h('span', { class: 'flabel' }, 'Categoria para itens sem categoria'), catInp),
      h('button', { class: 'btn primary block', onclick: async () => {
        let n = 0;
        for (const r of rows) {
          if (existing.has([r.title, r.username, r.password].join('\u0000'))) continue;
          let totpVal = r.totp;
          try { if (totpVal) parseOtp(totpVal); } catch { r.notes = [r.notes, '2FA: ' + totpVal].filter(Boolean).join('\n'); totpVal = ''; }
          const type = !r.password && !r.username && !r.url ? 'note' : 'login';
          S.data.items.push(newItem(type, { ...r, totp: totpVal, category: r.category || catInp.value.trim() }));
          n++;
        }
        await persist();
        S.importRows = null;
        toast(`${n} item(ns) importado(s).`);
        go('list');
        confirmBox('Importação concluída. Depois de conferir os itens, apague a página de senhas do AppFlowy (e da lixeira dele) e o arquivo exportado — senão as senhas continuam expostas lá.', { okLabel: 'Entendi' });
      } }, `Importar ${rows.length - dupes} item(ns)`));
  };

  showPreview();
  const convertible = live(S.data).filter((i) => i.type === 'note' && i.notes).map((i) => ({ it: i, g: guessCredentials(i.notes) }))
    .filter(({ g }) => g.password);
  const bulk = convertible.length ? h('section', { class: 'panel' },
    h('h3', {}, 'Ajustar itens já importados'),
    h('p', { class: 'small' }, `${convertible.length} nota(s) parecem conter usuário e senha soltos no texto. Elas podem virar senhas de verdade, com campos de usuário, senha e site:`),
    h('div', { class: 'tablewrap' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Título', 'Usuário', 'Senha', 'Fica nas notas'].map((t) => h('th', {}, t)))),
      h('tbody', {}, convertible.map(({ it, g }) => h('tr', {},
        h('td', {}, it.title), h('td', {}, g.username), h('td', { class: 'mono' }, g.password.slice(0, 2) + '•••'),
        h('td', {}, g.rest.join(' / ').slice(0, 40))))))),
    h('div', { class: 'row' }, h('button', { class: 'btn primary', onclick: async () => {
      if (!(await confirmBox(`Converter ${convertible.length} nota(s) em senhas? Confira a tabela antes: o que não for usuário ou senha continua nas notas do item.`, { okLabel: 'Converter' }))) return;
      const now = Date.now();
      for (const { it, g } of convertible) {
        Object.assign(it, { type: 'login', username: g.username, password: g.password, url: it.url || g.url, notes: g.rest.join('\n'), updatedAt: now });
      }
      await persist();
      toast(`${convertible.length} item(ns) convertido(s).`);
      go('list');
    } }, `Converter ${convertible.length} nota(s) em senhas`))) : null;

  return h('div', { class: 'form' },
    bulk,
    h('p', {}, 'No AppFlowy, abra a página das senhas e use “Exportar” como Markdown (ou CSV, se for uma grade/tabela). Depois escolha o arquivo ou cole o conteúdo aqui.'),
    h('p', { class: 'muted small' }, 'Aceita: tabelas Markdown, CSV/TSV com coluna “Senha”, ou blocos de texto como “Gmail / usuário: … / senha: …” separados por linha em branco. Tudo é processado só neste aparelho.'),
    h('div', { class: 'row' },
      h('button', { class: 'btn', onclick: () => pickFile((t) => { ta.value = t; analyze(t); }, '.md,.csv,.tsv,.txt,text/*') }, 'Escolher arquivo'),
      h('button', { class: 'btn primary', onclick: () => analyze(ta.value) }, 'Analisar texto colado')),
    ta, preview);
}

// ---------- configurações ----------

function viewSettings() {
  const st = S.settings;
  const section = (title, ...body) => h('section', { class: 'panel' }, h('h3', {}, title), body);

  let driveBody;
  if (!drive.configured()) {
    driveBody = [h('p', { class: 'muted' }, 'Para sincronizar entre aparelhos, coloque o Client ID do Google em js/config.js (passo 2 do LEIAME).')];
  } else if (!st.driveConnected) {
    driveBody = [
      h('p', {}, 'Guarda uma cópia CIFRADA numa pasta oculta do seu Drive. O app não tem acesso aos seus outros arquivos.'),
      h('button', { class: 'btn primary', onclick: async () => {
        try {
          await drive.getToken({ interactive: true });
          st.driveConnected = true;
          await saveSettings();
          await sync(true);
          render();
        } catch (e) { toast(e.message); }
      } }, 'Conectar Google Drive')];
  } else {
    driveBody = [
      h('p', {}, 'Conectado. Última sincronização: ', fmtDate(st.lastSync)),
      h('p', { class: 'muted small' }, 'O acesso do Google expira a cada 1 hora; quando o ícone ☁↻ aparecer no topo, toque nele para sincronizar.'),
      h('div', { class: 'row' },
        h('button', { class: 'btn primary', onclick: () => sync(true) }, 'Sincronizar agora'),
        h('button', { class: 'btn', onclick: async () => {
          if (!(await confirmBox('Desconectar o Google Drive deste aparelho? A cópia no Drive continua lá.'))) return;
          drive.signOut();
          st.driveConnected = false; st.driveFileId = null;
          await saveSettings();
          render();
        } }, 'Desconectar'))];
  }

  return h('div', { class: 'form' },
    section('Sincronização (Google Drive)', driveBody),
    section('Bloqueio automático',
      h('label', { class: 'field' }, h('span', { class: 'flabel' }, 'Bloquear depois de inativo por'),
        h('select', { onchange: async (e) => { st.autoLockMin = +e.target.value; await saveSettings(); toast('Salvo.'); } },
          [1, 2, 5, 10, 15, 30].map((m) => h('option', { value: m, selected: st.autoLockMin === m }, `${m} min`))))),
    section('Categorias',
      h('p', { class: 'muted small' }, `${liveCats(S.data).length} categoria(s) cadastrada(s).`),
      h('button', { class: 'btn', onclick: () => { S.catsReturn = 'settings'; go('cats'); } }, 'Gerenciar categorias')),
    section('Senha mestra',
      h('button', { class: 'btn', onclick: () => go('changepw') }, 'Alterar senha mestra')),
    section('Backup',
      h('p', { class: 'muted small' }, 'O backup é um arquivo cifrado com a sua senha mestra atual. Guarde-o num pendrive ou em outro lugar seguro.'),
      h('div', { class: 'row' },
        h('button', { class: 'btn', onclick: exportBackup }, 'Exportar backup cifrado'),
        h('button', { class: 'btn', onclick: () => pickFile(mergeBackup) }, 'Juntar dados de um backup'))),
    section('Zona de perigo',
      h('button', { class: 'btn danger', onclick: async () => {
        if (!(await confirmBox('Apagar o cofre DESTE aparelho? A cópia do Google Drive e os backups não são apagados.', { danger: true, typeToConfirm: 'APAGAR', okLabel: 'Apagar' }))) return;
        await store.del('vault');
        drive.signOut();
        S.settings = { ...DEFAULT_SETTINGS };
        await saveSettings();
        lock();
        go('setup');
      } }, 'Apagar cofre deste aparelho')),
    h('p', { class: 'muted small center' }, `${live(S.data).length} itens · cifrado com AES-256-GCM · chave PBKDF2-SHA256 (${S.kdf.iterations.toLocaleString('pt-BR')} iterações)`));
}

function viewCats() {
  const cats = liveCats(S.data);
  const count = (name) => live(S.data).filter((i) => i.category === name).length;

  const create = async () => {
    const name = await askText('Nome da nova categoria:', { placeholder: 'Ex.: Bancos, Trabalho, Redes sociais', confirmLabel: 'Criar' });
    if (!name) return;
    if (findCat(S.data, name)) return toast('Essa categoria já existe.');
    addCat(S.data, name);
    await persist();
    render();
  };

  const rename = async (c) => {
    const name = await askText(`Novo nome para "${c.name}":`, { value: c.name, confirmLabel: 'Renomear' });
    if (!name || name === c.name) return;
    const other = findCat(S.data, name);
    if (other && other.id !== c.id) return toast('Já existe uma categoria com esse nome.');
    const now = Date.now();
    for (const it of live(S.data)) if (it.category === c.name) Object.assign(it, { category: name, updatedAt: now });
    if (S.cat === c.name) S.cat = name;
    Object.assign(c, { name, updatedAt: now });
    await persist();
    render();
  };

  const remove = async (c) => {
    const n = count(c.name);
    const msg = n ? `Excluir a categoria "${c.name}"? Os ${n} item(ns) dela NÃO serão apagados: ficam em "Sem categoria".` : `Excluir a categoria "${c.name}"?`;
    if (!(await confirmBox(msg, { danger: true, okLabel: 'Excluir' }))) return;
    const now = Date.now();
    for (const it of live(S.data)) if (it.category === c.name) Object.assign(it, { category: '', updatedAt: now });
    if (S.cat === c.name) S.cat = null;
    Object.assign(c, { deleted: true, updatedAt: now });
    await persist();
    render();
  };

  return h('div', { class: 'form' },
    h('button', { class: 'btn primary', onclick: create }, '+ Nova categoria'),
    cats.length
      ? h('ul', { class: 'items catlist' }, cats.map((c) => h('li', { class: 'card static' },
          h('div', { class: 'card-main' },
            h('div', { class: 'card-title' }, c.name),
            h('div', { class: 'card-sub' }, `${count(c.name)} item(ns)`)),
          h('button', { class: 'mini', onclick: () => rename(c) }, 'Renomear'),
          h('button', { class: 'mini danger', onclick: () => remove(c) }, 'Excluir'))))
      : h('div', { class: 'empty' }, 'Nenhuma categoria ainda. Crie uma para organizar suas senhas.'));
}

async function exportBackup() {
  const file = await encryptVault(S.key, S.kdf, S.data);
  const blob = new Blob([JSON.stringify(file)], { type: 'application/json' });
  const a = h('a', { href: URL.createObjectURL(blob), download: `cofre-backup-${new Date().toISOString().slice(0, 10)}.json` });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

async function mergeBackup(text) {
  try {
    const b = await readBackup(text);
    if (!b) return;
    S.data = mergeData(S.data, b.data);
    await persist();
    toast('Dados do backup juntados ao cofre.');
    go('list');
  } catch (e) { toast(e.message); }
}

function viewChangePw() {
  const cur = h('input', { type: 'password', class: 'hidelen', autocomplete: 'current-password', placeholder: 'Senha mestra atual' });
  const pw = h('input', { type: 'password', class: 'hidelen', autocomplete: 'new-password', placeholder: 'Nova senha mestra' });
  const pw2 = h('input', { type: 'password', class: 'hidelen', autocomplete: 'new-password', placeholder: 'Repita a nova senha' });
  const meter = h('div', {}, strengthMeter(''));
  const err = h('p', { class: 'error' });
  pw.addEventListener('input', () => meter.replaceChildren(strengthMeter(pw.value)));
  const btn = h('button', { class: 'btn primary block', onclick: async () => {
    err.textContent = '';
    if (pw.value.length < MIN_MASTER) return (err.textContent = `Use pelo menos ${MIN_MASTER} caracteres.`);
    if (pw.value !== pw2.value) return (err.textContent = 'As senhas novas não conferem.');
    btn.disabled = true; btn.textContent = 'Alterando…';
    try {
      const file = await store.get('vault');
      await decryptVault(await deriveKey(cur.value, S.kdf), file); // confere a senha atual
      const kdf = newKdf();
      S.prev = { key: S.key, kdf: S.kdf }; // para juntar com o Drive sem pedir a senha antiga
      S.key = await deriveKey(pw.value, kdf);
      S.kdf = kdf;
      await persist();
      toast('Senha mestra alterada. Nos outros aparelhos, a nova senha será pedida na próxima sincronização.');
      go('settings');
    } catch (e) {
      err.textContent = e instanceof WrongPassword ? 'A senha atual está incorreta.' : e.message;
      btn.disabled = false; btn.textContent = 'Alterar';
    }
  } }, 'Alterar');
  return h('div', { class: 'form' },
    h('p', { class: 'muted' }, 'O cofre será cifrado de novo com a nova senha. Backups antigos continuam abrindo só com a senha antiga.'),
    cur, pw, meter, pw2, err, btn);
}

// ---------- início ----------

async function boot() {
  if (!window.isSecureContext || !crypto.subtle) return render();
  S.settings = { ...DEFAULT_SETTINGS, ...((await store.get('settings')) || {}) };
  const file = await store.get('vault');
  S.view = file ? 'unlock' : 'setup';
  render();
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
  if (S.settings.driveConnected && drive.configured()) drive.preload().catch(() => {});
}

boot().catch((e) => { $app.textContent = 'Erro ao iniciar: ' + e.message; });
