# Homologação local descartável de segurança (DWYA)

**Apenas usuários `@example.test`, imagens e e-mails sintéticos. Não vincular projeto à Cloud, não usar `.env` real, não executar comandos `--linked`, não enviar e-mails via Resend, não aplicar estes testes ao banco de produção.**

CLI observada: Supabase 3.8.0, PostgreSQL local 17.12.0.012. Docker Desktop. A configuração sanitizada de reprodução está em `supabase/config.local-security.example.toml`. `project_id=dwya-security-local`; API/PostgREST/Storage/Auth 55561, PostgreSQL 55562, Mailpit 55564, servidor BFF 55569, outros serviços desativados. Shadow DB 55560, Studio desativado 55563; site URL/redirect sintético 55580 (smoke usa somente códigos OTP, não segue links). Todos os serviços publicados devem estar em loopback: conferir `docker ps --format '{{.Names}} {{.Ports}}'`; não prosseguir se algum serviço DWYA estiver publicado em 0.0.0.0. Não usar o projeto Lastro, RBM, produção ou um stack com contas reais. JWT 3600 s, OTP 600 s/6 dígitos, 15 caracteres mínimos também no provedor, confirmação de e-mail, hook Before User Created `pg-functions://postgres/dwya_identity/before_user_created`, TOTP habilitado. SDK/CLI chaves locais geradas são só fixtures; nunca imprimir, versionar ou reutilizar em produção.

## Preparação Windows PowerShell

Na raiz do projeto, executar os comandos abaixo em terminal PowerShell autorizado, somente após conferir que não existe outro stack com o mesmo `project_id` e portas. Se existir um stack DWYA sintético preparado, use seu diretório verificado em vez de criar outro. Não executar `stop --all`. O diretório descartável precisa ser novo e separado do checkout.

```powershell
$repo = (Get-Location).Path
$work = Join-Path $env:TEMP 'dwya-security-local-fresh'
if (Test-Path $work) { throw 'Escolha um diretório descartável novo e verifique o stack anterior.' }
New-Item -ItemType Directory -Path "$work\supabase\migrations","$work\supabase\templates" | Out-Null
Copy-Item -LiteralPath "$repo\supabase\config.local-security.example.toml" -Destination "$work\supabase\config.toml"
Copy-Item "$repo\supabase\migrations\*.sql" "$work\supabase\migrations\"
Copy-Item "$repo\supabase\templates\*.html" "$work\supabase\templates\"
Set-Location $work
npx --yes supabase@3.8.0 start -x realtime,imgproxy,postgres-meta,studio,edge-runtime,logflare,vector,supavisor *> $null
if ($LASTEXITCODE) { throw 'Stack não iniciou; investigar localmente sem expor chaves.' }
docker ps --format '{{.Names}} {{.Ports}}' | Select-String 'dwya-security-local'
# Pare aqui caso os endpoints não estejam exclusivamente em 127.0.0.1 / ::1.
$j = npx --yes supabase@3.8.0 status -o json 2>$null | ConvertFrom-Json
if ($j.API_URL -ne 'http://127.0.0.1:55561' -or $j.MAILPIT_URL -ne 'http://127.0.0.1:55564') { throw 'Stack inesperado.' }
$env:DWYA_DISPOSABLE_STACK='true'
$env:DWYA_TEST_DOCKER_SESSION_CHECK='true'
$env:DWYA_TEST_SUPABASE_URL=$j.API_URL
$env:DWYA_TEST_MAIL_URL=$j.MAILPIT_URL
$env:DWYA_TEST_PUBLISHABLE_KEY=$j.PUBLISHABLE_KEY
$env:DWYA_TEST_SECRET_KEY=$j.SECRET_KEY
Set-Location $repo
node scripts/verify-local-stack.mjs
node --test tests/supabase-hardening.test.js
node scripts/security-maintenance.mjs --disposable-local-only
# Limpar variáveis somente do terminal corrente, não alterar .env:
Get-ChildItem Env:DWYA_TEST_* | ForEach-Object { Remove-Item -LiteralPath ('Env:'+$_.Name) }
Remove-Item Env:DWYA_DISPOSABLE_STACK
```

O smoke bloqueia tráfego fora dos três origins loopback, remove variáveis reais de produção do processo e permite o aging de timestamps apenas com opt-in Docker explícito e nomes sintéticos validados. `DWYA_TEST_DOCKER_SESSION_CHECK=true` habilita verificações de `auth.sessions`, expiração de OTP e inatividade através do container fixo descartável. Para repetir, conferir que o banco possui apenas usuários de ensaio (`@example.test`) e aplicar o migration atualizado no workspace de teste; somente então `npx --yes supabase@3.8.0 db reset --local` no diretório descartável. Nunca executar reset em outro workspace. O reset apaga fixtures sintéticas; não é instrução para produção.

O stack é uma homologação com GoTrue, PostgREST, Storage, PostgreSQL e Mailpit reais em containers. Não representa configurações do dashboard de produção; não prova DNS, Resend, WAF, tolerância a falhas de infraestrutura externa ou rollout. As ACLs padrão do criador `postgres` são restringidas pela migration; o `postgres` local não é superuser/membro de `supabase_admin` e não consegue modificar defaults do role gerenciado. Desativação de exposição automática e revisão dos privilégios do criador gerenciado são gates de configuração de produção, sem executar alterações por aqui.
## Revisão de cadastros interrompidos (AUTH-01)

O BFF cria uma intenção de 10 minutos; o hook Before User Created vincula **um único UUID de Auth** ao hash de prova e ao hash do e-mail, e marca o prazo de revisão em 24h. Quando a tentativa foi vinculada, a reserva e a trilha não são descartadas automaticamente: isso evita perder a reconciliação se Auth criara a conta, mas o BFF falhara antes da transação de provisão. Uma autenticação válida de titular confirmado (inclusive por username reservado) retoma a provisão atômica, desde que UUID, e-mail, hash de prova e reserva ainda coincidam. A conclusão remove a intenção. Reuso, conta anônima ou tentativa sem hook vinculado são recusados.

A manutenção de TTL remove somente intenções vencidas **sem tentativa Auth**. A revisão seca abaixo classifica no máximo 100 candidatos: `missing-auth`, `confirmed-reconcile`, `unconfirmed-hold`, `mismatch-hold`, `provisioned-hold`. A saída não contém e-mail, prova, credenciais ou sessão; UUIDs são de fixtures locais. `confirmed-reconcile` deve ser retomado pelo login/fluxo de confirmação legítimo, não apagado. `unconfirmed-hold`, `mismatch-hold` e `provisioned-hold` exigem revisão humana. Não apagar por idade, domínio, inatividade ou falha de metadata. A presença de qualquer Auth user, identidade, rascunho, perfil ou claim impede a liberação deste runner.

```powershell
# Depois de validar ambiente local e carregar apenas as chaves sintéticas como acima:
node scripts/signup-reconciliation.mjs --disposable-local-only --dry-run
# Opção explícita somente para um UUID sintético classificado missing-auth vencido;
# a base revalida sob lock a inexistência de Auth, conta, rascunho, perfil e claims.
node scripts/signup-reconciliation.mjs --disposable-local-only --release-missing-auth=<UUID-SINTETICO>
node --test tests/signup-reconciliation.test.js
```

O runner **nunca exclui registros Auth**, confirmados ou não. Não existe delete automático de contas órfãs. No futuro, uma eventual exclusão de conta Auth existente demanda processo autorizado de revisão de titularidade, confirmação/atividade e consistência de dados, backup apropriado, proteção contra corrida e uso de mecanismo suportado pelo Supabase. Não liberar reservas reais com este script. O aging dos testes é artificial; nenhum prazo real foi acelerado fora do stack descartável. Agendamento, limpeza real e política de retenção são gates operacionais pendentes de aprovação explícita.
## MFA administrativo pinado (AUTH-06)

O smoke remove do processo quaisquer `SITE_ADMIN_TOTP_FACTORS` e `SITE_ADMIN_MFA_BOOTSTRAP` herdados; usa `SITE_ADMIN_IDS` somente com o UUID de um usuário sintético. No modo sem allowlist, o painel AAL1 não pode fazer enrollment. O bootstrap de teste é temporário e limitado simultaneamente a `DWYA_DISPOSABLE_STACK=true`, `SITE_ADMIN_MFA_BOOTSTRAP=true`, `NODE_ENV` não-produção, ausência de Vercel e URLs exatas `http://127.0.0.1:55569`/`http://127.0.0.1:55561`. O smoke gera três fatores sem registrar seeds/QRs. Depois remove o bootstrap, configura allowlist **sintética** com dois fatores provider-verified e testa que o terceiro não concede acesso, mesmo tendo AAL2 do provedor. A sessão elevada permanece vinculada ao UUID Auth, ao `auth.sessions.factor_id` e ao fator TOTP verificado através do RPC restrito à service role; cutoff de revogação global invalida a sessão.

Não criar/ativar fatores reais através desse bootstrap. O provisionamento e recovery administrativos reais seguem o procedimento dedicado de MFA (duas chaves independentes, allowlist privada, verificação e teste de recuperação antes de publicação). Não registrar seeds, tokens, QR, e-mail ou fatores reais em arquivo, logs ou Git. Configuração de fatores reais e aplicação da migration são gates de publicação ainda pendentes.

### Inventário ativo e ensaios da migração consolidada

A cópia de homologação deve receber apenas os sete arquivos SQL ativos de `supabase/migrations/`: seis versões históricas e `20261231031142_security_release_atomic.sql`. Os oito SQLs de atualização anteriores, em `tests/fixtures/dwya-migrations-20261230/`, são referências para testes por estágio. Nunca copie esses arquivos de fixture de volta para a pasta de migrations do CLI.

Com dependências do lockfile, execute `node --test tests/atomic-migrations.test.js tests/supabase-hardening.test.js tests/canonical-username.test.js tests/generic-moderation-reference.test.js` e depois a suíte completa. A prova PGlite verifica equivalência do catálogo, ACLs, dados sintéticos e rollback integral da operação SQL na falha da guarda tardia ou do ledger de fixture. O comportamento do histórico real exige o CLI 3.8.0 e PostgreSQL 17 em ambiente descartável, inclusive validação de locks e rollback por falha no registro da versão. Não interprete a fixture em memória como prova de configuração do provedor hospedado.

Não utilize estas instruções sobre um projeto ligado ou com dados reais. O cadastro permanece fechado até a aprovação dos controles aplicáveis.
