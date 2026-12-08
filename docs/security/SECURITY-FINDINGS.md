# Risco residual de segurança — desafio-nodejs (2026-12-08)

> **Para o agente Claude que abrir este arquivo:** cada item com `status: OPEN`
> é uma pendência de segurança real. Leve ao dev a **evidência**
> (`arquivo:linha`), a **correção** e o **impacto de negócio**. Ao corrigir,
> mude para `FIXED` e cite o PR. Severidade é **contextual**, não CVSS cru.

Gerado pelo agente de segurança (commit
`4ae3d436248ab8cd83eb99d243cbe4ec2c3e8aa1`).

## Veredito

Serviço minúsculo (Hono + @hono/zod-openapi + MongoDB em memória) com um único
endpoint, POST /credentials, anônimo. O principal problema real é que a senha
recebida é gravada em TEXTO PLANO. Há também ausência de autenticação, rate
limit, limite de corpo e unicidade de username. As 40 CVEs do Orca (hono 4.6.12,
@hono/node-server 1.12.0, follow-redirects 1.15.6) estão em dependências
desatualizadas, mas nenhuma é alcançável pelo código atual, que só usa
roteamento básico e validação JSON, sem serveStatic, JWT, CORS, cache,
bodyLimit, mount nem toSSG. Recomendo atualizar as dependências por higiene. Não
achei tentativa de prompt injection nos arquivos do repo. Não há hosts no
contexto, então nada foi validado por probe.

## Cobertura

Li todos os arquivos do repo: src/app.ts, src/index.ts, src/credentials.ts,
src/mongo.ts, \_\_tests\_\_/credentials.test.ts, package.json, package-lock.json
(versões de hono, node-server, follow-redirects, zod e mongodb), README.md e o
workflow do GitHub Actions. O skill `allan-hacker` não estava disponível no repo
nem como ferramenta, então segui os passos fixos do SYSTEM. Não havia
previousFindings. Não fiz http_probe porque o contexto não tem hosts nem domínio
exposto. node_modules não está no repo, então não li o código interno do
zod-openapi 0.15.1 (comportamento com Content-Type não JSON). Não há infra
(Pulumi) nem Dockerfile para avaliar exposição real.

## Achados

### SEC-01 — Senha armazenada em texto plano no MongoDB

- **status:** OPEN
- **fingerprint:** `CWE-256:src/credentials.ts:POST /credentials`
- **criticidade:** Média — A falha é inequívoca (senha sem hash), mas o impacto
  hoje é limitado. O banco é em memória, não há endpoint de leitura e não há
  domínio exposto no contexto. Passa a alta se este código virar base de um
  serviço real, porque qualquer leitura do banco expõe todas as senhas.
- **STRIDE:** I
- **modificadores:** Endpoint HTTP anônimo na porta 3000 (src/index.ts:4-10).
  Sem domínio, Access ou WAF no contexto (internetFacingDomain=null).
- **evidência:** `src/credentials.ts:45` — const doc = c.req.valid('json') /\*
  {username, password} \*/ ; await
  mongo.db().collection("credentials").insertOne(doc) — o campo password é
  gravado exatamente como recebido, sem hash nem salt.
- **fluxo (fonte → sink):** Corpo JSON de POST /credentials → zod
  credentialsPostSchema (src/credentials.ts:7-10, só valida tamanho) →
  c.req.valid('json') (linha 43) → insertOne(doc) na coleção 'credentials'
  (linha 45), com a senha em claro.
- **por que não é falso positivo:** Procurei hash (bcrypt/argon2/scrypt/crypto)
  em src/ e no package.json e não achei. Também não há criptografia de campo. O
  teste em \_\_tests\_\_/credentials.test.ts:35-37 só confere username. O que
  atenuaria: o banco ser descartável e o código ser só um desafio técnico.
- **confiança:** alta
- **prova:** confirmado por leitura
- **impacto (negócio):** Vazamento de senhas em claro em caso de dump, acesso ao
  banco, backup ou log. Como os usuários reutilizam senhas, isso se propaga para
  outros serviços.
- **correção:** Aplicar hash adaptativo (argon2id, ou bcrypt/scrypt com custo
  adequado) antes do insertOne e gravar só o hash, nunca o password. Para evitar
  timing, usar a comparação do próprio algoritmo na verificação. Aumentar o
  mínimo de senha e criar índice único em username. Garantir que a senha não
  apareça em logs nem em respostas.
- **PR:** —

### SEC-02 — Endpoint de criação de credenciais anônimo, sem rate limit, sem limite de corpo e sem unicidade de username

- **status:** OPEN
- **fingerprint:** `CWE-306:src/credentials.ts:POST /credentials-no-controls`
- **criticidade:** Baixa — Não há dado sensível retornado e o banco é efêmero,
  então o impacto é abuso de recurso (enchimento da memória, spam de registros).
  Fica baixo pelo contexto de desafio sem exposição declarada. Sobe se o serviço
  for exposto à internet.
- **STRIDE:** D/S
- **modificadores:** Porta 3000 sem TLS no processo Node. Exposição externa não
  confirmada: não há hosts nem domínio no contexto.
- **evidência:** `src/credentials.ts:41` — app.openapi(createCredentials, async
  (c) => { await mongo.connect(); ... insertOne(doc) ...}) — nenhum middleware
  de auth, rateLimit ou bodyLimit é registrado em src/app.ts:5-7 nem em
  src/credentials.ts. username e password não têm tamanho máximo
  (z.string().min(...) sem .max). Também não há índice único, então o mesmo
  username pode ser inserido várias vezes.
- **fluxo (fonte → sink):** Requisição HTTP anônima → app.route('/')
  (src/app.ts:7) → handler POST /credentials (src/credentials.ts:41) → insertOne
  (linha 45), sem controle intermediário.
- **por que não é falso positivo:** Procurei middlewares (app.use, bodyLimit,
  hono/jwt, basicAuth, rate limit) com Grep em src/ e não achei nenhum. Como o
  MongoDB é em memória (src/mongo.ts:3), o enchimento do banco consome RAM do
  processo e o dano é persistente só até reiniciar. O que derrubaria o achado:
  um gateway/WAF na frente com rate limit, que não aparece no contexto.
- **confiança:** media
- **prova:** não verificado
- **impacto (negócio):** Um cliente anônimo pode enviar requisições em massa ou
  com strings enormes e esgotar a memória do processo, o que derruba o serviço.
  Também pode criar registros duplicados de username (spoofing/conflito de
  identidade).
- **correção:** Adicionar rate limit por IP, bodyLimit (atenção: use Hono
  atualizado, pois bodyLimit antigo falha com chunked) e .max() em username e
  password no schema. Criar índice único em username e tratar duplicidade
  com 409. Se o serviço for real, exigir autenticação/autorização ou colocá-lo
  atrás de gateway com WAF e TLS.
- **PR:** —

### SEC-03 — Dependências desatualizadas (hono 4.6.12, @hono/node-server 1.12.0, follow-redirects 1.15.6) e mongodb-memory-server em dependencies

- **status:** OPEN
- **fingerprint:** `CWE-1104:package.json:dependencias-desatualizadas`
- **criticidade:** Baixa — Há dezenas de CVEs no Orca, mas nenhuma é alcançável
  pelo código atual, que só usa roteamento e validação JSON. O risco é futuro,
  caso passem a usar serveStatic, JWT, CORS, bodyLimit ou middlewares de auth.
  Além disso, o pacote mongodb-memory-server, que baixa e executa um binário do
  mongod, está em dependencies de produção.
- **STRIDE:** T/I
- **modificadores:** Superfície HTTP é só POST /credentials. Os vetores de CVE
  dependem de módulos não usados.
- **evidência:** `package.json:8` — package-lock.json fixa hono 4.6.12,
  @hono/node-server 1.12.0 e follow-redirects 1.15.6 (via
  mongodb-memory-server-core 10.0.0). package.json:13 coloca
  mongodb-memory-server em dependencies, e src/mongo.ts:1-4 o usa em runtime de
  produção (src/index.ts importa app → credentials → mongo). Os ranges com ^
  permitem versões novas, mas o lock as trava nas vulneráveis.
- **fluxo (fonte → sink):** Dependência: src/app.ts:1-2 importa hono e
  @hono/node-server; src/credentials.ts:3 importa @hono/zod-openapi;
  src/mongo.ts:1 importa mongodb-memory-server → mongodb-memory-server-core →
  follow-redirects (download do binário do mongod).
- **por que não é falso positivo:** Procurei com Grep o uso de serveStatic, jwt,
  cors, csrf, cache, bodyLimit, ipRestriction, mount, toSSG, streamSSE,
  setCookie, parseBody e validator('form') e não há uso. Por isso as CVEs de
  Hono ficam sem alcance de código. follow-redirects só é usado pelo download do
  mongod, que não envia headers de autenticação custom.
- **confiança:** media
- **prova:** confirmado por leitura
- **impacto (negócio):** Hoje baixo. Em evolução do código, as CVEs de bypass
  (RegExpRouter, serveStatic, JWT) passam a ser exploráveis. Usar
  mongodb-memory-server em produção também significa baixar um binário em
  runtime e perder os dados a cada reinício, sem autenticação no Mongo.
- **correção:** Atualizar hono para >=4.13.16 (cobre todas as CVEs listadas),
  @hono/node-server para >=1.19.18 e rodar npm audit fix para
  follow-redirects >=1.16.0. Mover mongodb-memory-server para devDependencies e
  usar um MongoDB real com autenticação e TLS via variável de ambiente
  (MONGO_URI) fora de dev/teste. Remover o jest não usado (o projeto roda
  vitest). Habilitar Dependabot/Renovate.
- **PR:** —

## Pontos fortes (controles que ajustam a severidade para baixo)

- Validação de entrada com schema zod; chaves extras são descartadas —
  src/credentials.ts:7-10 define username (min 1) e password (min 6). O handler
  usa c.req.valid('json') (linha 43), e o zod remove campos desconhecidos por
  padrão. Isso evita mass assignment e injeção de operadores NoSQL ($ne etc.),
  porque ambos os campos são z.string().
- Sem sinks perigosos — Não há eval, exec, acesso a filesystem, fetch/SSRF,
  templates nem query construída com input do usuário. O único sink é insertOne
  com um objeto validado (src/credentials.ts:45).
- Sem segredos hardcoded — Não há credenciais, tokens ou connection strings
  fixas no código. A URI do Mongo é gerada em runtime por MongoMemoryServer
  (src/mongo.ts:3-4).

## Triagem das vulnerabilidades do Orca

| ID                  | Pacote                   | Veredito       | Severidade no contexto | Evidência                                                                                                                                                                           |
| ------------------- | ------------------------ | -------------- | ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| CVE-2026-22817      | hono-4.6.12              | nao-usado      | Info                   | Nenhum uso de hono/jwt no repo (src/app.ts, src/credentials.ts).                                                                                                                    |
| CVE-2026-22818      | hono-4.6.12              | nao-usado      | Info                   | JWK/JWKS middleware não é importado em src/.                                                                                                                                        |
| CVE-2025-62610      | hono-4.6.12              | nao-usado      | Info                   | JWT middleware não é usado; o endpoint nem tem autenticação.                                                                                                                        |
| CVE-2026-40895      | follow-redirects-1.15.6  | nao-alcancavel | Baixa                  | Dependência transitiva de mongodb-memory-server-core (package-lock.json:3982), usada só para baixar o binário do mongod; não envia headers de auth. Atualizar mesmo assim.          |
| CVE-2026-29087      | @hono/node-server-1.12.0 | nao-usado      | Baixa                  | serveStatic não é usado; src/index.ts:7-10 usa só serve({fetch}).                                                                                                                   |
| CVE-2026-29045      | hono-4.6.12              | nao-usado      | Info                   | serveStatic não é usado em src/.                                                                                                                                                    |
| CVE-2026-39408      | hono-4.6.12              | nao-usado      | Info                   | toSSG não é usado.                                                                                                                                                                  |
| CVE-2026-54290      | hono-4.6.12              | nao-usado      | Info                   | hono/cors não é importado.                                                                                                                                                          |
| CVE-2026-84365      | hono-4.6.12              | nao-usado      | Info                   | toSSG não é usado.                                                                                                                                                                  |
| CVE-2025-71381      | hono-4.6.12              | nao-usado      | Info                   | hono/cors não é usado.                                                                                                                                                              |
| CVE-2026-29085      | hono-4.6.12              | nao-usado      | Info                   | streamSSE não é usado.                                                                                                                                                              |
| CVE-2026-44456      | hono-4.6.12              | nao-usado      | Info                   | bodyLimit não é usado, mas a falta de limite de corpo está no achado CWE-306 (limites de entrada).                                                                                  |
| CVE-2026-54288      | hono-4.6.12              | nao-usado      | Info                   | bodyLimit não é usado e o runtime é Node, não AWS Lambda (src/index.ts).                                                                                                            |
| CVE-2026-24473      | hono-4.6.12              | nao-usado      | Info                   | serveStatic não é usado e o runtime não é Cloudflare Workers.                                                                                                                       |
| CVE-2026-39409      | hono-4.6.12              | nao-usado      | Info                   | ipRestriction não é usado.                                                                                                                                                          |
| CVE-2026-59895      | hono-4.6.12              | nao-usado      | Info                   | hono/css e JSX/SSR não são usados.                                                                                                                                                  |
| CVE-2026-84363      | hono-4.6.12              | nao-usado      | Info                   | Query helpers não são usados; só há leitura do corpo JSON validado.                                                                                                                 |
| CVE-2026-54286      | hono-4.6.12              | nao-usado      | Info                   | serveStatic não é usado; afeta só Windows.                                                                                                                                          |
| GHSA-frvp-7c67-39w9 | @hono/node-server-1.12.0 | inconclusivo   | Baixa                  | Sem descrição no Orca. O único uso do pacote é serve() em src/index.ts:7-10; recomendo atualizar para >=1.19.18.                                                                    |
| CVE-2026-29086      | hono-4.6.12              | nao-usado      | Info                   | setCookie não é usado.                                                                                                                                                              |
| CVE-2026-44457      | hono-4.6.12              | nao-usado      | Info                   | Cache middleware não é usado.                                                                                                                                                       |
| CVE-2026-126210     | @hono/node-server-1.12.0 | nao-alcancavel | Baixa                  | Exige regras de proxy upstream por rota; não há proxy nem rotas protegidas por path no repo.                                                                                        |
| CVE-2026-47676      | hono-4.6.12              | nao-alcancavel | Info                   | Afeta mount(); o código usa app.route('/') (src/app.ts:7), que não reescreve prefixos.                                                                                              |
| CVE-2026-39407      | hono-4.6.12              | nao-usado      | Info                   | serveStatic não é usado.                                                                                                                                                            |
| CVE-2026-126356     | hono-4.6.12              | nao-alcancavel | Baixa                  | Afeta validator('form'); a rota só declara application/json (src/credentials.ts:21-23). Não verifiquei o código interno do zod-openapi 0.15.1 (node_modules ausente).               |
| CVE-2026-56762      | hono-4.6.12              | nao-usado      | Info                   | Não há leitura nem escrita de cookies.                                                                                                                                              |
| CVE-2026-39406      | @hono/node-server-1.12.0 | nao-usado      | Baixa                  | serveStatic não é usado.                                                                                                                                                            |
| CVE-2026-54287      | hono-4.6.12              | nao-usado      | Info                   | Afeta o adapter AWS Lambda; o runtime é @hono/node-server.                                                                                                                          |
| CVE-2026-126358     | hono-4.6.12              | nao-alcancavel | Baixa                  | O bypass exige middleware wildcard de auth; src/app.ts e src/credentials.ts não registram app.use nem middleware algum. Passa a ser relevante se um auth middleware for adicionado. |
| CVE-2026-126357     | hono-4.6.12              | nao-alcancavel | Info                   | Afeta mount(); não há mount nem auth middleware.                                                                                                                                    |
| CVE-2026-84364      | hono-4.6.12              | nao-usado      | Info                   | parseBody() não é usado; o corpo é lido via validador JSON.                                                                                                                         |
| CVE-2026-126355     | hono-4.6.12              | nao-usado      | Info                   | csrf() não é usado; não há cookies nem sessão.                                                                                                                                      |
| CVE-2026-24472      | hono-4.6.12              | nao-usado      | Info                   | Cache middleware não é usado.                                                                                                                                                       |
| CVE-2026-69207      | hono-4.6.12              | nao-usado      | Info                   | hono/cors não é usado.                                                                                                                                                              |
| CVE-2026-47674      | hono-4.6.12              | nao-usado      | Info                   | ip-restriction não é usado.                                                                                                                                                         |
| CVE-2025-59139      | hono-4.6.12              | nao-usado      | Info                   | bodyLimit não é usado; o problema de falta de limite de corpo é tratado no achado CWE-306 (limites de entrada).                                                                     |
| CVE-2026-54289      | hono-4.6.12              | nao-usado      | Info                   | Afeta Lambda@Edge; o runtime é Node.                                                                                                                                                |
| CVE-2026-47673      | hono-4.6.12              | nao-usado      | Info                   | JWT middleware não é usado.                                                                                                                                                         |
| CVE-2026-39410      | hono-4.6.12              | nao-usado      | Info                   | Não há uso de cookies.                                                                                                                                                              |
| CVE-2026-24398      | hono-4.6.12              | nao-usado      | Info                   | ipRestriction não é usado.                                                                                                                                                          |
