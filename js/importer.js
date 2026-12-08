// Importação de senhas a partir do que o AppFlowy exporta (ou de qualquer texto):
//  1. Tabela Markdown  (| Nome | Usuário | Senha |)
//  2. CSV / TSV        (Nome;Usuário;Senha)
//  3. Blocos de texto  separados por linha em branco, com "Campo: valor"

const FIELDS = {
  title: ['nome', 'titulo', 'servico', 'conta', 'name', 'title', 'service', 'aplicativo', 'app', 'plataforma', 'sistema'],
  url: ['url', 'link', 'endereco', 'website', 'loginuri', 'uri', 'pagina'],
  username: ['usuario', 'login', 'user', 'username', 'email', 'loginusername', 'cpf', 'acesso'],
  password: ['senha', 'password', 'pass', 'pwd', 'loginpassword', 'senhas'],
  notes: ['notas', 'nota', 'observacao', 'observacoes', 'obs', 'notes', 'note', 'comentario', 'comentarios', 'extra', 'descricao'],
  category: ['categoria', 'category', 'tipo', 'grupo', 'pasta', 'folder', 'tag', 'tags'],
  totp: ['2fa', 'totp', 'otp', 'autenticador', 'logintotp', 'mfa'],
};

const norm = (s) => String(s).toLowerCase().normalize('NFD')
  .replace(/[̀-ͯ]/g, '').replace(/[^a-z0-9]/g, '');

function fieldFor(header) {
  const n = norm(header);
  if (n === 'site') return 'site';
  for (const [f, names] of Object.entries(FIELDS)) if (names.includes(n)) return f;
  return null;
}

function mdUnescape(s) {
  return s.replace(/\\([\\`*_{}[\]()#+\-.!|<>~])/g, '$1').replace(/<br\s*\/?>/gi, '\n').trim();
}

function splitMdRow(line) {
  let s = line.trim();
  if (s.startsWith('|')) s = s.slice(1);
  if (s.endsWith('|') && !s.endsWith('\\|')) s = s.slice(0, -1);
  const cells = [];
  let cur = '';
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '\\' && s[i + 1] === '|') { cur += '\\|'; i++; continue; }
    if (s[i] === '|') { cells.push(cur); cur = ''; continue; }
    cur += s[i];
  }
  cells.push(cur);
  return cells.map(mdUnescape);
}

export function parseCsv(text, delim) {
  const rows = [];
  let row = [], cur = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"') { if (text[i + 1] === '"') { cur += '"'; i++; } else q = false; }
      else cur += c;
    } else if (c === '"' && cur === '') q = true;
    else if (c === delim) { row.push(cur); cur = ''; }
    else if (c === '\n') { row.push(cur); rows.push(row); row = []; cur = ''; }
    else cur += c;
  }
  row.push(cur);
  rows.push(row);
  return rows.filter((r) => r.some((c) => c.trim() !== ''));
}

function rowsFromTable(header, body) {
  const map = header.map(fieldFor);
  if (map.includes('site')) {
    const hasTitle = map.includes('title');
    const hasUrl = map.includes('url');
    map.forEach((f, i) => { if (f === 'site') map[i] = !hasTitle ? 'title' : (!hasUrl ? 'url' : null); });
  }
  return body.map((cells) => {
    const r = { title: '', url: '', username: '', password: '', notes: '', category: '', totp: '' };
    const extra = [];
    cells.forEach((v, i) => {
      v = (v ?? '').trim();
      if (!v) return;
      const f = map[i];
      if (f && !r[f]) r[f] = v;
      else extra.push(`${header[i] || 'Campo'}: ${v}`);
    });
    if (extra.length && !r.username && !r.password) {
      const g = guessCredentials(extra.join('\n'));
      r.username = g.username; r.password = g.password; r.url ||= g.url;
      extra.splice(0, extra.length, ...g.rest);
    }
    if (extra.length) r.notes = [r.notes, ...extra].filter(Boolean).join('\n');
    return r;
  });
}

const EMAILISH = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * Tenta separar usuário e senha de linhas soltas, como
 *   eu@gmail.com
 *   minhaSenha123
 * Linhas "Campo: valor" (usuário:, senha:, site:) também são reconhecidas.
 * Devolve { username, password, url, rest } — rest são as linhas que sobraram.
 */
export function guessCredentials(text) {
  const out = { username: '', password: '', url: '', rest: [] };
  const tokens = [];
  for (let line of String(text || '').split('\n')) {
    line = line.trim();
    if (!line) continue;
    if (/^https?:\/\/\S+$/i.test(line) && !out.url) { out.url = line; continue; }
    const m = /^([^:]{1,30}?)\s*[:=]\s*(.+)$/.exec(line);
    const f = m ? fieldFor(m[1]) : null;
    if (f === 'username' || f === 'password') {
      if (!out[f]) { out[f] = m[2].trim(); continue; }
    } else if ((f === 'url' || f === 'site') && !out.url) { out.url = m[2].trim(); continue; }
    if (!/\s/.test(line) && line.length >= 3 && line.length <= 128) tokens.push(line);
    else out.rest.push(line);
  }
  const take = (t) => tokens.splice(tokens.indexOf(t), 1)[0];
  if (!out.username) {
    const email = tokens.find((t) => EMAILISH.test(t));
    if (email) out.username = take(email);
    else if (tokens.length >= 2 && !out.password) out.username = tokens.shift();
  }
  if (!out.password && tokens.length) out.password = tokens.shift();
  out.rest.push(...tokens);
  return out;
}

function parseBlocks(text) {
  return text.split(/\n\s*\n/).map((block) => {
    const r = { title: '', url: '', username: '', password: '', notes: '', category: '', totp: '' };
    const extra = [];
    for (let line of block.split('\n')) {
      line = line.replace(/^\s*(?:[-*+]|\d+\.)\s+/, '').replace(/^#+\s*/, '').replace(/\*\*/g, '').trim();
      if (!line) continue;
      if (/^https?:\/\/\S+$/i.test(line)) { if (!r.url) r.url = line; else extra.push(line); continue; }
      const m = /^([^:]{1,30}?)\s*[:=]\s*(.*)$/.exec(line);
      const f = m ? fieldFor(m[1]) : null;
      if (m && f) {
        const field = f === 'site' ? (r.title ? 'url' : 'title') : f;
        if (!r[field]) r[field] = m[2].trim(); else extra.push(line);
      } else if (!r.title) r.title = line;
      else extra.push(line);
    }
    if (extra.length && !r.username && !r.password) {
      const g = guessCredentials(extra.join('\n'));
      r.username = g.username; r.password = g.password; r.url ||= g.url;
      extra.splice(0, extra.length, ...g.rest);
    }
    if (extra.length) r.notes = [r.notes, ...extra].filter(Boolean).join('\n');
    return r;
  });
}

/** Analisa o texto e devolve { format, rows }. */
export function parseImport(text) {
  text = String(text || '').replace(/^﻿/, '').replace(/\r\n?/g, '\n').trim();
  if (!text) return { format: null, rows: [] };
  const lines = text.split('\n');
  let format, rows;

  const tableLines = lines.filter((l) => /^\s*\|.*\|\s*$/.test(l));
  if (tableLines.length >= 2) {
    format = 'Tabela Markdown';
    const cells = tableLines.filter((l) => !/^\s*\|?[\s:|-]+\|?\s*$/.test(l) || !/-/.test(l)).map(splitMdRow);
    rows = rowsFromTable(cells[0], cells.slice(1));
  } else {
    const first = lines[0];
    const counts = [',', ';', '\t'].map((d) => [d, first.split(d).length - 1]).sort((a, b) => b[1] - a[1]);
    const [delim, n] = counts[0];
    const header = n > 0 ? parseCsv(first, delim)[0] : [];
    if (n > 0 && header.some((h) => fieldFor(h) === 'password')) {
      format = delim === '\t' ? 'TSV' : 'CSV';
      const all = parseCsv(text, delim);
      rows = rowsFromTable(all[0], all.slice(1));
    } else {
      format = 'Texto (blocos)';
      rows = parseBlocks(text);
    }
  }
  rows = rows.filter((r) => r.password || r.username || r.totp || r.notes)
    .map((r) => ({ ...r, title: r.title || r.url || r.username || 'Sem título' }));
  return { format, rows };
}
