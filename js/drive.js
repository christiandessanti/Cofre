// Sincronização com o Google Drive.
//
// Usa a pasta oculta "appDataFolder" (escopo drive.appdata): o app só enxerga
// o próprio arquivo, não tem acesso aos seus outros arquivos do Drive, e o
// arquivo não aparece na sua lista de arquivos. O que vai para o Drive já está
// cifrado — o Google só vê dados embaralhados.

import { GOOGLE_CLIENT_ID } from './config.js';

const SCOPE = 'https://www.googleapis.com/auth/drive.appdata';
const FILE_NAME = 'cofre.json';
const API = 'https://www.googleapis.com/drive/v3/files';
const UPLOAD = 'https://www.googleapis.com/upload/drive/v3/files';

let token = null, tokenExp = 0, gisPromise = null;

export class NeedsLogin extends Error {
  constructor() { super('É preciso entrar no Google para sincronizar'); }
}

export const configured = () => !!GOOGLE_CLIENT_ID;
export const hasToken = () => !!token && Date.now() < tokenExp - 60_000;

export function preload() {
  if (gisPromise) return gisPromise;
  gisPromise = new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = 'https://accounts.google.com/gsi/client';
    s.async = true;
    s.onload = resolve;
    s.onerror = () => { gisPromise = null; reject(new Error('Não foi possível carregar o login do Google (sem internet?)')); };
    document.head.appendChild(s);
  });
  return gisPromise;
}

/** interactive=true abre a janela do Google (precisa vir de um toque/clique). */
export async function getToken({ interactive = false } = {}) {
  if (hasToken()) return token;
  if (!interactive) throw new NeedsLogin();
  if (!configured()) throw new Error('Google Drive não configurado (falta o Client ID em js/config.js)');
  await preload();
  return new Promise((resolve, reject) => {
    const client = google.accounts.oauth2.initTokenClient({
      client_id: GOOGLE_CLIENT_ID,
      scope: SCOPE,
      callback: (r) => {
        if (r.error) return reject(new Error(r.error_description || r.error));
        if (!google.accounts.oauth2.hasGrantedAllScopes(r, SCOPE)) {
          return reject(new Error('Permissão do Drive não concedida'));
        }
        token = r.access_token;
        tokenExp = Date.now() + Number(r.expires_in || 3600) * 1000;
        resolve(token);
      },
      error_callback: (e) => reject(new Error(e?.type === 'popup_closed' ? 'Login do Google cancelado' : 'Falha no login do Google' + (e?.message ? ': ' + e.message : ''))),
    });
    client.requestAccessToken({ prompt: '' });
  });
}

async function api(url, opts = {}) {
  if (!hasToken()) throw new NeedsLogin();
  const r = await fetch(url, { ...opts, headers: { ...(opts.headers || {}), Authorization: 'Bearer ' + token } });
  if (r.status === 401) { token = null; throw new NeedsLogin(); }
  if (!r.ok) throw new Error('O Google Drive respondeu com erro ' + r.status);
  return r;
}

export async function findFile() {
  const q = encodeURIComponent(`name='${FILE_NAME}' and trashed=false`);
  const r = await api(`${API}?spaces=appDataFolder&q=${q}&orderBy=modifiedTime desc&fields=files(id,modifiedTime)`);
  const j = await r.json();
  return j.files?.[0] || null;
}

export async function download(id) {
  const r = await api(`${API}/${encodeURIComponent(id)}?alt=media`);
  return r.json();
}

export async function upload(content, id) {
  const body = JSON.stringify(content);
  if (id) {
    try {
      await api(`${UPLOAD}/${encodeURIComponent(id)}?uploadType=media`, {
        method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body,
      });
      return id;
    } catch (e) {
      if (e instanceof NeedsLogin) throw e; // senão, cria um arquivo novo abaixo
    }
  }
  const boundary = 'cofre' + Math.random().toString(36).slice(2);
  const meta = { name: FILE_NAME, parents: ['appDataFolder'], mimeType: 'application/json' };
  const multipart =
    `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(meta)}\r\n` +
    `--${boundary}\r\nContent-Type: application/json\r\n\r\n${body}\r\n--${boundary}--`;
  const r = await api(`${UPLOAD}?uploadType=multipart&fields=id`, {
    method: 'POST', headers: { 'Content-Type': `multipart/related; boundary=${boundary}` }, body: multipart,
  });
  return (await r.json()).id;
}

export function signOut() {
  try { if (token && window.google) google.accounts.oauth2.revoke(token, () => {}); } catch {}
  token = null; tokenExp = 0;
}
