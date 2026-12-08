// Gerador de senhas com aleatoriedade criptográfica (crypto.getRandomValues),
// sem viés de módulo (amostragem por rejeição).

export const SETS = {
  lower: 'abcdefghijklmnopqrstuvwxyz',
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!@#$%&*()-_=+[]{};:,.?/~^',
};
const AMBIGUOUS = new Set('Il1O0o|`\'"');

export function randInt(n) {
  if (!(n > 0 && n <= 0x100000000)) throw new RangeError('n inválido');
  const limit = Math.floor(0x100000000 / n) * n;
  const b = new Uint32Array(1);
  do crypto.getRandomValues(b); while (b[0] >= limit);
  return b[0] % n;
}

export const DEFAULT_GEN = { length: 20, lower: true, upper: true, digits: true, symbols: true, avoidAmbiguous: false };

export function generatePassword(opts = {}) {
  const o = { ...DEFAULT_GEN, ...opts };
  const sets = ['lower', 'upper', 'digits', 'symbols']
    .filter((k) => o[k])
    .map((k) => [...SETS[k]].filter((c) => !o.avoidAmbiguous || !AMBIGUOUS.has(c)).join(''));
  if (!sets.length) throw new Error('Escolha pelo menos um tipo de caractere');
  const length = Math.max(Math.min(o.length | 0, 128), sets.length, 4);
  const chars = sets.map((s) => s[randInt(s.length)]); // garante 1 de cada tipo
  const pool = sets.join('');
  while (chars.length < length) chars.push(pool[randInt(pool.length)]);
  for (let i = chars.length - 1; i > 0; i--) { // embaralha (Fisher–Yates)
    const j = randInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

/** Estimativa simples de entropia (bits) de uma senha. */
export function estimateBits(pw) {
  if (!pw) return 0;
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  const unique = new Set(pw).size;
  const effLen = Math.min(pw.length, unique * 2); // penaliza repetições tipo "aaaaaa"
  let bits = effLen * Math.log2(pool || 1);
  // Padrões previsíveis ("palavra" + números, só números, sequências) valem bem menos.
  if (/^[a-zA-Z]+[0-9!@#$.]*$/.test(pw) || /^[0-9]+$/.test(pw) || /(123|abc|qwe|senha|password)/i.test(pw)) bits *= 0.5;
  return Math.round(bits);
}

export function strength(pw) {
  const bits = estimateBits(pw);
  if (bits < 40) return { bits, label: 'Fraca', level: 0 };
  if (bits < 60) return { bits, label: 'Razoável', level: 1 };
  if (bits < 80) return { bits, label: 'Forte', level: 2 };
  return { bits, label: 'Muito forte', level: 3 };
}
