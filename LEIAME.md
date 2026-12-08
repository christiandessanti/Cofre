# Cofre de Senhas

Cofre de senhas pessoal: um app web instalável (PWA) que funciona no celular Android,
no navegador e no computador. Ele é cifrado no próprio aparelho e sincroniza pelo Google Drive.

## Como a segurança funciona

| O quê | Como |
|---|---|
| Chave | Derivada da senha mestra com **PBKDF2-SHA256, 600.000 iterações** e sal aleatório de 16 bytes |
| Cifra | **AES-256-GCM** com IV novo a cada gravação; o cabeçalho também é autenticado |
| Onde roda | Só no aparelho, com a Web Crypto API nativa do navegador e **nenhuma biblioteca de terceiros** |
| Senha mestra | Nunca é salva nem enviada. Fica só na memória enquanto o cofre está aberto |
| Armazenamento local | IndexedDB, **somente o arquivo já cifrado** |
| Google Drive | Pasta oculta `appDataFolder` (escopo `drive.appdata`). O app não enxerga seus outros arquivos e o Google só recebe dados cifrados |
| Proteções extras | Bloqueio automático por inatividade, limpeza da área de transferência após 30 s, CSP restritiva, aviso de senha fraca/repetida |

**Importante:** a senha mestra não pode ser recuperada. Se você esquecer, ninguém consegue abrir o cofre.
Use uma frase longa (ex.: `cavalo-lâmpada-trigo-nuvem 42`) e exporte um backup cifrado de vez em quando.

## Estrutura

```
index.html            página única
style.css             visual (claro/escuro automático)
manifest.webmanifest  instalação como app
sw.js                 funcionamento offline
icons/                ícones
js/app.js             interface
js/crypto.js          criptografia (PBKDF2 + AES-GCM)
js/totp.js            códigos 2FA (RFC 6238)
js/generator.js       gerador de senhas
js/importer.js        importação do AppFlowy (Markdown/CSV/texto)
js/vault.js           dados e junção entre aparelhos
js/store.js           IndexedDB
js/drive.js           sincronização com Google Drive
js/config.js          ← aqui vai o seu Client ID do Google
```

---

## Passo 1: publicar no GitHub Pages

1. Crie uma conta em github.com (se ainda não tiver).
2. Crie um repositório novo, por exemplo `cofre`. Pode ser **público**: o código não tem nenhum segredo. As senhas nunca vão para o GitHub.
   - Repositório privado com Pages só funciona em planos pagos.
3. Envie todos os arquivos desta pasta para o repositório, mantendo as pastas `js/` e `icons/`.
   - Pelo site: **Add file → Upload files** e arraste o conteúdo da pasta.
   - Ou pelo terminal do Zorin:
     ```bash
     cd cofre
     git init && git add . && git commit -m "Cofre de senhas"
     git branch -M main
     git remote add origin https://github.com/SEU-USUARIO/cofre.git
     git push -u origin main
     ```
4. No repositório: **Settings → Pages → Source: Deploy from a branch → main / (root) → Save**.
5. Em 1 ou 2 minutos o app estará em `https://SEU-USUARIO.github.io/cofre/`.

## Passo 2: liberar a sincronização com o Google Drive

Use sua **conta Google pessoal**. Contas do Google Workspace da empresa podem bloquear apps não verificados.

1. Acesse **console.cloud.google.com** e crie um projeto (ex.: "Cofre").
2. **APIs e serviços → Biblioteca** → procure **Google Drive API** → **Ativar**.
3. **APIs e serviços → Tela de permissão OAuth** (ou "Google Auth Platform"):
   - Tipo de usuário: **Externo**
   - Nome do app: "Cofre"; e-mail de suporte: o seu
   - Escopos: adicione `.../auth/drive.appdata`
   - Usuários de teste: **adicione o seu próprio e-mail**
   - Pode deixar em modo "Teste": como só você usa, não precisa publicar.
4. **APIs e serviços → Credenciais → Criar credenciais → ID do cliente OAuth**:
   - Tipo: **Aplicativo da Web**
   - Origens JavaScript autorizadas: `https://SEU-USUARIO.github.io` (sem `/cofre` no final)
   - Para testar no computador, adicione também `http://localhost:8000`
5. Copie o **ID do cliente** (termina em `.apps.googleusercontent.com`) e cole em `js/config.js`:
   ```js
   export const GOOGLE_CLIENT_ID = '1234567890-abc.apps.googleusercontent.com';
   ```
6. Envie o `config.js` atualizado para o GitHub. O ID do cliente **não é segredo**: ele identifica o app, mas não dá acesso a nada.

Na primeira conexão, o Google vai avisar que o "app não foi verificado". Como o app é seu, clique em **Avançado → Acessar Cofre**.

## Passo 3: usar nos aparelhos

**Computador (Zorin OS):** abra o endereço no Chrome, Chromium, Brave ou Edge e clique no ícone de instalar na barra de endereço. O Cofre vira um app no menu. No Firefox ele funciona como site, mas não instala.

**Celular (Android):** abra o endereço no Chrome → menu ⋮ → **Instalar app** (ou "Adicionar à tela inicial").

**Primeira vez:**
1. Em **um** aparelho, crie o cofre com a senha mestra e vá em ⚙ → **Conectar Google Drive**.
2. Nos outros aparelhos, toque em **Abrir meu cofre do Google Drive** e digite a mesma senha mestra.

**No dia a dia:**
- Tudo que você salva vai para o Drive sozinho enquanto o acesso do Google está válido.
- O acesso dura cerca de 1 hora. Quando aparecer **☁↻** no topo, toque nele para sincronizar.
- Funciona sem internet. A sincronização acontece quando a conexão voltar e você tocar em ☁↻.
- Se editar em dois aparelhos ao mesmo tempo, os dados se juntam: para cada item, vale a edição mais recente. Exclusões também se propagam.
- Se trocar a senha mestra num aparelho, os outros vão pedir a senha nova na próxima sincronização.

## Passo 4: migrar do AppFlowy

1. No AppFlowy, abra a página de senhas → menu **⋯ → Exportar** → **Markdown** (ou CSV, se for uma grade).
2. No Cofre: **Importar → Escolher arquivo** (ou cole o texto) → confira a prévia → **Importar**.
   - Formatos aceitos: tabela Markdown, CSV/TSV com uma coluna "Senha", ou blocos de texto assim:
     ```
     Gmail
     usuário: eu@gmail.com
     senha: minhaSenha
     ```
3. Confira alguns itens, principalmente senhas com caracteres especiais como `*`, `_` e `|`.
4. **Depois de conferir, apague a página do AppFlowy, esvazie a lixeira dele e apague o arquivo exportado.** Senão as senhas continuam expostas lá.
5. Aproveite e troque as senhas que o Cofre marcar como **fracas** ou **repetidas**.

## Testar no computador antes de publicar

```bash
cd cofre
python3 -m http.server 8000
# abra http://localhost:8000
```

## Atualizar o app

Ao mudar algum arquivo, aumente a versão em `sw.js` (`cofre-v1` → `cofre-v2`) e envie para o GitHub.
Os aparelhos pegam a versão nova na próxima vez que abrirem o app com internet.

## Limitações conhecidas

- Não preenche senhas automaticamente nos sites, porque isso exigiria uma extensão de navegador. Use os botões 👤 e 🔑 para copiar.
- Os códigos 2FA ficam no mesmo cofre das senhas. Isso é prático, mas quem tiver a senha mestra tem os dois fatores. Para contas muito críticas, como banco e e-mail principal, considere manter o 2FA num app separado.
- A segurança depende do aparelho: um celular ou PC com vírus pode capturar o que você digita, em qualquer gerenciador de senhas.
