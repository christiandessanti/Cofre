// Códigos 2FA (TOTP, RFC 6238) calculados localmente com HMAC da Web Crypto.

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const ALGS = { SHA1: 'SHA-1', 'SHA-1': 'SHA-1', SHA256: 'SHA-256', 'SHA-256': 'SHA-256', SHA512: 'SHA-512', 'SHA-512': 'SHA-512' };

export function base32Decode(input) {
  const clean = input.toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0, val = 0;
  const out = [];
  for (const ch of clean) {
    const i = B32.indexOf(ch);
    if (i < 0) throw new Error('Segredo 2FA inválido (use o código em Base32 ou o link otpauth://)');
    val = (val << 5) | i;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((val >>> bits) & 0xff);
      val &= (1 << bits) - 1;
    }
  }
  if (!out.length) throw new Error('Segredo 2FA vazio');
  return new Uint8Array(out);
}

/** Aceita "JBSWY3DPEHPK3PXP" ou "otpauth://totp/...?secret=...". */
export function parseOtp(input) {
  const s = String(input || '').trim();
  if (!s) return null;
  let cfg = { secret: s, digits: 6, period: 30, algorithm: 'SHA-1' };
  const m = /^otpauth:\/\/([^/]+)\/[^?]*\?(.*)$/i.exec(s);
  if (m) {
    if (m[1].toLowerCase() !== 'totp') throw new Error('Só códigos TOTP (baseados em tempo) são suportados');
    const q = new URLSearchParams(m[2]);
    cfg = {
      secret: q.get('secret') || '',
      digits: parseInt(q.get('digits') || '6', 10),
      period: parseInt(q.get('period') || '30', 10),
      algorithm: ALGS[(q.get('algorithm') || 'SHA1').toUpperCase()],
    };
  }
  if (!cfg.algorithm) throw new Error('Algoritmo 2FA não suportado');
  if (![6, 7, 8].includes(cfg.digits)) throw new Error('Número de dígitos 2FA inválido');
  if (!(cfg.period >= 10 && cfg.period <= 300)) throw new Error('Período 2FA inválido');
  base32Decode(cfg.secret); // valida
  return cfg;
}

const keyCache = new Map();

export async function totp(cfg, now = Date.now()) {
  const ck = cfg.algorithm + ':' + cfg.secret;
  let key = keyCache.get(ck);
  if (!key) {
    key = await crypto.subtle.importKey('raw', base32Decode(cfg.secret),
      { name: 'HMAC', hash: cfg.algorithm }, false, ['sign']);
    keyCache.set(ck, key);
  }
  const counter = Math.floor(now / 1000 / cfg.period);
  const buf = new ArrayBuffer(8);
  const dv = new DataView(buf);
  dv.setUint32(0, Math.floor(counter / 2 ** 32));
  dv.setUint32(4, counter >>> 0);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf));
  const off = mac[mac.length - 1] & 0x0f;
  const bin = ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
  return String(bin % 10 ** cfg.digits).padStart(cfg.digits, '0');
}

export function secondsLeft(cfg, now = Date.now()) {
  return cfg.period - (Math.floor(now / 1000) % cfg.period);
}

export function clearTotpCache() { keyCache.clear(); }
