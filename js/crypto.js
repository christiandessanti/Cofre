// Criptografia do cofre — usa apenas a Web Crypto API nativa do navegador.
//
// Senha mestra --PBKDF2-SHA256 (600.000 iterações, sal aleatório de 16 bytes)--> chave AES-256
// Dados do cofre (JSON) --AES-256-GCM (IV aleatório de 12 bytes a cada gravação)--> texto cifrado
//
// O cabeçalho (formato, versão, parâmetros do KDF) entra como "dados autenticados"
// do GCM: se alguém alterar o cabeçalho, a decifragem falha.

const enc = new TextEncoder();
const dec = new TextDecoder();

export const KDF_ITERATIONS = 600_000;
export const MIN_ITERATIONS = 100_000;

export function toB64(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i += 0x8000) {
    s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

export function fromB64(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Cria parâmetros novos de derivação de chave (sal novo). */
export function newKdf() {
  return {
    name: 'PBKDF2',
    hash: 'SHA-256',
    iterations: KDF_ITERATIONS,
    salt: toB64(crypto.getRandomValues(new Uint8Array(16))),
    created: Date.now(),
  };
}

export function sameKdf(a, b) {
  return !!a && !!b && a.salt === b.salt && a.iterations === b.iterations &&
    a.hash === b.hash && a.name === b.name;
}

function checkKdf(kdf) {
  if (!kdf || kdf.name !== 'PBKDF2' || kdf.hash !== 'SHA-256' ||
      !Number.isInteger(kdf.iterations) || kdf.iterations < MIN_ITERATIONS ||
      typeof kdf.salt !== 'string' || fromB64(kdf.salt).length < 16) {
    throw new Error('Parâmetros de criptografia inválidos ou inseguros');
  }
}

/** Deriva a chave AES (não exportável) a partir da senha mestra. */
export async function deriveKey(password, kdf) {
  checkKdf(kdf);
  const base = await crypto.subtle.importKey(
    'raw', enc.encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: kdf.hash, salt: fromB64(kdf.salt), iterations: kdf.iterations },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

function headerOf(file) {
  // Ordem das chaves fixa, para o "dado autenticado" ser sempre idêntico.
  const k = file.kdf;
  return JSON.stringify({
    format: file.format, v: file.v,
    kdf: { name: k.name, hash: k.hash, iterations: k.iterations, salt: k.salt, created: k.created },
  });
}

/** Cifra o conteúdo do cofre e devolve o "arquivo" (JSON serializável). */
export async function encryptVault(key, kdf, data) {
  const file = { format: 'cofre', v: 1, kdf };
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: enc.encode(headerOf(file)) },
    key, enc.encode(JSON.stringify(data)));
  return { ...file, iv: toB64(iv), ct: toB64(new Uint8Array(ct)) };
}

export class WrongPassword extends Error {
  constructor() { super('Senha incorreta (ou arquivo corrompido)'); }
}

/** Decifra o arquivo do cofre. Lança WrongPassword se a chave não confere. */
export async function decryptVault(key, file) {
  if (!file || file.format !== 'cofre' || file.v !== 1) throw new Error('Arquivo de cofre não reconhecido');
  checkKdf(file.kdf);
  let pt;
  try {
    pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromB64(file.iv), additionalData: enc.encode(headerOf(file)) },
      key, fromB64(file.ct));
  } catch {
    throw new WrongPassword();
  }
  const data = JSON.parse(dec.decode(pt));
  if (!data || !Array.isArray(data.items)) throw new Error('Conteúdo do cofre inválido');
  return data;
}
