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
  return { items: [], updatedAt: Date.now() };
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

export function mergeData(a, b) {
  const m = new Map();
  for (const it of a.items) m.set(it.id, it);
  for (const it of b.items) {
    const cur = m.get(it.id);
    if (!cur || (it.updatedAt || 0) > (cur.updatedAt || 0)) m.set(it.id, it);
  }
  return { items: [...m.values()], updatedAt: Math.max(a.updatedAt || 0, b.updatedAt || 0) };
}
