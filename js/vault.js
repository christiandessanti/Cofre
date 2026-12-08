// Modelo de dados do cofre e junção (merge) entre aparelhos.
//
// Cada item tem id e updatedAt. Ao sincronizar, para cada id vence a versão
// editada por último. Itens excluídos viram "lápides" (sem conteúdo) para que a
// exclusão também se propague aos outros aparelhos.

export function uid() {
  if (crypto.randomUUID) return crypto.randomUUID();
  return [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function emptyData() {
  return { items: [], categories: [], updatedAt: Date.now() };
}

export function newItem(type = 'login', fields = {}) {
  const now = Date.now();
  return {
    id: uid(), type, title: '', url: '', username: '', password: '', totp: '',
    notes: '', category: '', createdAt: now, updatedAt: now, ...fields,
  };
}

export function live(data) {
  return data.items.filter((i) => !i.deleted);
}

export function tombstone(item) {
  return { id: item.id, deleted: true, updatedAt: Date.now() };
}

function mergeList(a = [], b = []) {
  const m = new Map();
  for (const it of a) m.set(it.id, it);
  for (const it of b) {
    const cur = m.get(it.id);
    if (!cur || (it.updatedAt || 0) > (cur.updatedAt || 0)) m.set(it.id, it);
  }
  return [...m.values()];
}

export function mergeData(a, b) {
  return {
    items: mergeList(a.items, b.items),
    categories: mergeList(a.categories, b.categories),
    updatedAt: Math.max(a.updatedAt || 0, b.updatedAt || 0),
  };
}

// ---------- categorias ----------
// Guardadas cifradas junto com o cofre ({ id, name, createdAt, updatedAt }), sincronizam
// como os itens. Cada item guarda o NOME da categoria em item.category.

const foldName = (s) => String(s || '').trim().toLocaleLowerCase('pt-BR');

export function liveCats(data) {
  return (data.categories || []).filter((c) => !c.deleted)
    .sort((x, y) => x.name.localeCompare(y.name, 'pt-BR', { sensitivity: 'base' }));
}

export function findCat(data, name) {
  return liveCats(data).find((c) => foldName(c.name) === foldName(name));
}

export function addCat(data, name) {
  name = String(name || '').trim();
  if (!name) throw new Error('Digite o nome da categoria');
  const existing = findCat(data, name);
  if (existing) return existing;
  const now = Date.now();
  const cat = { id: uid(), name, createdAt: now, updatedAt: now };
  (data.categories ||= []).push(cat);
  return cat;
}

/**
 * Mantém a lista coerente: cria categorias usadas por itens mas ainda não cadastradas
 * (cofres antigos, importação) e remove nomes duplicados vindos de outro aparelho.
 * Devolve true se mudou algo.
 */
export function ensureCategories(data) {
  data.categories ||= [];
  let changed = false;
  const seen = new Map();
  for (const c of [...data.categories].filter((x) => !x.deleted).sort((x, y) => (x.createdAt || 0) - (y.createdAt || 0))) {
    const k = foldName(c.name);
    if (seen.has(k)) {
      Object.assign(c, { deleted: true, updatedAt: Date.now() });
      changed = true;
    } else seen.set(k, c);
  }
  for (const it of live(data)) {
    if (!it.category) continue;
    const k = foldName(it.category);
    if (!seen.has(k)) {
      seen.set(k, addCat(data, it.category));
      changed = true;
    }
    const canonical = seen.get(k).name; // "bancos" e "Bancos" viram a mesma categoria
    if (it.category !== canonical) { it.category = canonical; changed = true; }
  }
  return changed;
}
