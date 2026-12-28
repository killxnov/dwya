# Plano de infraestrutura e publicação segura — DWYA

**Status:** alterações e validações no checkout local. Nenhuma configuração de Vercel, DNS, Resend, Supabase Cloud ou GitHub foi alterada. Nenhum commit, push ou deploy autorizado por este documento. Publicação bloqueada até aprovação expressa do proprietário e atendimento aos controles de lançamento, inclusive revisão dos documentos legais.

## 1. Arquitetura local

- Vercel permanece Vite estático + funções Node.js. Autenticação e autorização são decididas no backend e banco, nunca pela interface.
- CSP comum em vercel.json e Helmet (server/security-headers.js): scripts somente da própria origem e um hash SHA-256 exato do JSON-LD do index.html; sem unsafe-inline em scripts nem unsafe-eval. A exceção style-src-attr unsafe-inline se limita a atributos de estilo controlados pelo React (tema, efeitos e cores). Folhas e elementos de estilo ficam na mesma origem.
- vite.config.js verifica o hash do único JSON-LD inline após o build. Alterá-lo exige revisar hash explícito no helper e vercel.json, mantendo canonical, metadata, sitemap e robots. CSP restringe frames, objetos, base, formulários, conexões, fontes, imagens e workers. Não introduz fornecedor de CAPTCHA.
- Permissions-Policy restringe câmera, microfone, geolocalização, pagamento, USB, captura de tela e browsing-topics. Nosniff, DENY e HSTS HTTPS de dois anos; includeSubDomains/preload requerem inventário e validação de todos os hosts antes de adoção.
- Rotas privadas e auth, inclusive /recuperar-senha e /assets/auth-shell.html, usam noindex/no-store/no-referrer. /privacidade e /termos são rascunhos locais com os mesmos headers; revisar canonical/SEO após aprovação definitiva. Noindex não é autorização.
- Retirado rewrite de mídia para Storage fixo da produção. /media/{owner UUID}/{arquivo UUID}.webp preserva endereço publicado e reescreve para /api?route=media/:owner/:file. O gateway backend valida objeto efetivamente publicado e consulta exclusivamente o Storage configurado no ambiente. A API de rascunho exige sessão do dono. A segurança depende da migração do bucket e autorização SQL/BFF, não somente do rewrite. Respostas no-store impedem conservar mídia revogada no CDN; aceitar o custo de mais invocações neste estágio. Caminho inválido em /media retorna 404.
- server/index.js fica no loopback por padrão; eventual LAN exige HOST explícito e revisão de segurança/origin. JSON 120 KiB, sem inflação; arquivo 4 MiB, 25 MP, Sharp 5 s; headers HTTP 10 s, leitura 30 s, keep-alive 5 s, 100 headers. Erros não imprimem payload ou mensagem interna.
- vercel.json limita API a 30 s e funções página/admin/404 a 15 s. Limite oficial do corpo Vercel 4,5 MB, incluindo overhead multipart. Não tentar contornar limites físicos.
- Provas de autorização, revogação, mídia privada, contas e quota são necessárias em conjunto.

## 2. Vercel Hobby — WAF e prevenção de consumo (não aplicado)

Auditoria 26/12/2026: plano Hobby confirmado, deploy READY commit 579c0064e9ed270c12ec3b551a0e9527fb8a0d73. DDoS padrão ativo; projeto sem configuração custom WAF (configured:false). Vercel Authentication ativa para aliases não customizados.

Cotas oficiais Hobby consultadas: 3 regras WAF/projeto, uma delas de rate limiting (1M requisições permitidas incluídas, janela fixa 10 s–10 min, IP/JA4). 10 bloqueios IP, sem system bypass. DDoS e tráfego mitigado gratuitos; OWASP CRS gerenciado e log drains indisponíveis no Hobby. A contagem da regra é regional e não substitui limite global de aplicação. 1M CDN/invocações, 100 GB Fast Data Transfer, 10 GB Origin Transfer, 4 CPU-h, 360 GB-h memória, 100 deploys/dia; max duração Hobby 300 s (nosso limite local menor). Quota excedida pode indisponibilizar recursos por até 30 dias. Não comprar excedentes nem contornar quotas.

Após autorização:
1. Confirmar uso/proteções do projeto DWYA; preservar DNS/preview. Não alterar outros projetos.
2. Reservar a unica regra rate limit para metodos mutaveis no caminho /api EXATO e no prefixo /api/ (incluindo login, registro, OTP, recuperacao, MFA, upload, exclusao, publicacao e aliases). O acesso direto a /api?route=... percorre o mesmo backend e poderia escapar de uma regra limitada a /api/auth/*. Validar entradas com barra final e variantes aceitas pelo proxy, sem depender de query string como fronteira. Ajustar janela e limiar pelos dados de trafego legitimo, primeiro em modo log; revisar falsos positivos/NAT compartilhado e ativar mitigacao somente com aprovacao e possibilidade de rollback. Nao fazer stress test de producao. Considerar incluir GET de /media e /api se houver abuso demonstrado, medindo impacto sobre carregamento de perfis e crawlers; o backend continua responsavel pelas quotas especificas.
3. Reservar regras restantes somente para riscos demonstrados. Não bloquear genericamente perfis, crawlers legítimos ou NAT compartilhado.
4. Limites persistentes/atômicos backend + Auth do Supabase, limites de upload/storage/concurrency e orçamento de e-mail são necessários: WAF não cobre chamadas diretas ao Supabase. Attack Mode somente emergência autorizada. Não desabilitar proteção automática.
5. Monitorar quotas e alertar em 70%, 85%, 95%; reduzir cadastro ou operação cara antes de esgotamento, nunca reduzir segurança. Logs mínimos, redigidos, retenção limitada; não registrar PII e segredos.

Teste local de roteamento (26/12/2026): GET /api/auth/options e GET /api?route=auth/options devolveram 200 com registration=false, no-store e no-referrer; POST /api/auth/register e POST /api?route=auth/register devolveram 404 com cadastro desabilitado. Em mais 3 verificacoes, POST /api/login e seu alias recusaram Host/X-Forwarded-Host falsificados e Origin externo com 403; /api/me respondeu 401/no-store/noindex sob Host falso, com APP_ORIGIN sintetico fixo. Nenhuma credencial nem chamada externa. A equivalencia de regras no edge, a normalizacao do path e a substituicao do x-vercel-forwarded-for ainda exigem verificacao em preview isolado. A documentacao oficial declara que o header representa o IP real (como x-forwarded-for); nao confiar em proxies externos nao verificados. Fonte: https://vercel.com/docs/headers/request-headers

Fontes: https://vercel.com/docs/plans/hobby ; https://vercel.com/docs/vercel-firewall/vercel-waf/rate-limiting ; https://vercel.com/docs/vercel-firewall/vercel-waf/usage-and-pricing ; https://vercel.com/docs/deployment-protection ; https://vercel.com/docs/functions/limitations

**Elegibilidade:** Hobby destina-se a uso pessoal/não comercial. Pagamentos/assinaturas futuras não devem ser ativados sem reavaliar termos e hospedagem. Renovação do domínio é custo independente. https://vercel.com/legal/terms

## 3. Segregação de ambientes e segredos (plano)

Metadados observados na Vercel em 26/12/2026, sem descriptografar valores:
- SITE_ADMIN_IDS, SESSION_COOKIE_KEY e SUPABASE_SECRET_KEY sensíveis e exclusivamente produção; APP_ORIGIN e ENABLE_PUBLIC_SIGNUP produção.
- SUPABASE_URL e SUPABASE_PUBLISHABLE_KEY production, preview e development. Não foi comparado conteúdo; é preciso eliminar risco de apontamento de preview/dev para produção.
- DATA_DIR, ADMIN_EMAIL e ADMIN_PASSWORD ainda sensíveis nos alvos produção/preview. server/create-admin.js:14 já manda remover ADMIN_PASSWORD após criação legada. Functions não usam SQLite. Não apagar automaticamente nem expor valores.

Antes de publicar: identificar dependências reais; remover variáveis legadas somente depois de provar ausência de uso; rotacionar credenciais reutilizadas/expostas. Não ler/copiá-las em logs, Git, relatórios, assets, builds ou prefixo VITE_. MFA nas plataformas e permissões mínimas.

Development: Supabase local e dados sintéticos; Mailpit sem envio real. Preview: segundo projeto Free isolado se disponível e autorizado; sem projeto, funções que dependam de Cloud não podem operar, nunca fallback para produção. Validar origins/URLs e escopo de cada segredo/flag de cadastro, proteção Vercel Authentication e nenhum share link não autorizado.

## 4. DNS, HTTPS, Resend

Consulta pública 26/12/2026: apex e www verificados sem conflitos Vercel, DNS externo; HTTP→HTTPS e apex→www 308; certificados autoRenew com expiração registrada 17/03/2027. SPF apex -all; DMARC apex p=reject herdado pelo subdomínio auth. DKIM Resend presente; CNAME Return-Path send.auth.dwya.lat, SPF e MX coerentes com Forge. DNS não comprova a entrega correta de cada mensagem. DS e CAA não observados no apex; revisar suporte e inventário completo da zona, incluindo órfãos, preservando ACME/TLS/correio. Não alterar nameservers ou registros sem autorização. Relatório DMARC somente para caixa dedicada autorizada.

SMTP, controle de chaves e métricas atuais do Resend não revalidados em painel. Nenhum e-mail enviado nesta atualização. Free: 100 e-mails/dia, 3.000/mês, 3 domínios, 1 webhook, retenção 30 dias. Meta conservadora abaixo de 75–80/dia, reservando margem para recuperação. Ajustar limites Auth/backend conforme demanda real; não habilitar excedentes pagos nem contornar quota.
- Confirmar chave envio-only, domínio, MFA e rotação quando necessária.
- Desativar tracking de links de confirmação/recuperação onde aplicável. Nunca logar token, URL de confirmação, destinatário completo ou corpo de mensagem.
- Conferir allowlist exata de redirects/callback, domínio SMTP e ambientes. Mailpit local; uma validação de entrega autorizada em homologação testando Authentication-Results SPF/DKIM/DMARC e expiração/reuso do token.
- Avaliar CAPTCHA server-side gratuito compatível com Supabase só se necessário, com aprovação prévia de integração/privacidade. Reavaliar CSP para domínios exatos do fornecedor se adotado.

Fontes: https://resend.com/pricing ; https://resend.com/changelog/activate-forge-api ; https://resend.com/blog/how-dmarc-applies-to-subdomains ; https://supabase.com/docs/guides/auth/auth-smtp ; https://supabase.com/docs/guides/auth/rate-limits ; https://supabase.com/docs/guides/auth/auth-captcha

## 5. Supabase Free e recuperação

Quota: 500 MB DB, 1 GB Storage, 5 GB egress e 5 GB cached egress, 50 mil MAU, 2 projetos ativos; possível pausa por inatividade. Sem backup automático/PITR e retenção longa de logs. Backup externo cifrado de banco e objetos Storage, restauração periódica isolada e prova medida de RPO/RTO necessários. O plano de recuperação e seus testes são documentados separadamente; não afirmar metas atingidas sem ensaio.

Fontes: https://supabase.com/pricing ; https://supabase.com/docs/guides/platform/backups

## 6. Gate de publicação — BLOQUEADO

Esta documentação não autoriza publicação.
1. Aprovar relatório, termos reais, responsável/canal de privacidade, retenção e procedimentos de incidentes. Build Vercel chama verificador legal; não contorná-lo com flags ou variáveis artificiais.
2. Revisar diff, rodar suíte e build sem segredos; conferir CSP do JSON-LD e fluxos no navegador com CSP aplicada. Não usar Auth produção em ambiente local.
3. Testar banco/migração desde cópia ou dados sintéticos: perfis existentes, mídia de rascunho e publicada, owner e não-owner, revogação, exclusão, mídia legada, imagens sociais; nenhum rascunho diretamente público. Testar quotas e restauração antes da alteração real.
4. Release coordenado e somente em janela autorizada: bucket privado na migração e BFF de mídia dependem entre si. Preparar indisponibilidade breve planejada se necessária, preservando confidencialidade. NÃO reabrir bucket para solucionar rollback: restaurar aplicação compatível, dados/migração revisados e manter autorização. Backup cifrado restaurável antes da migração.
5. Testar primeiro ambiente protegido, depois smoke tests oficiais não destrutivos autorizados: HTTPS, CSP/headers, redirects, API sem sessão, 404 admin, sitemap, robots, canonical, mídia publicada/privada, Auth/SMTP. Não realizar carga ou envio indevidos.
6. WAF e configurações de plataforma somente após autorização e validação. Registrar versões/evidências/rollback/limitações; sem contratação ou gasto inesperado.

## 7. Evidência de validação da frente

Arquivos locais: server/security-headers.js, server/index.js, vite.config.js, vercel.json e tests/security-headers.test.js. 5/5 testes focados aprovados: equivalência CSP e Helmet em resposta HTTP real loopback; hash do JSON-LD e gate contra scripts inline extras; rotas/regras noindex/no-store/no-referrer; mídia sem hardcode de produção; limites das funções. Suíte e build finais são coordenados no conjunto; esta prova não comprova todos os fluxos Auth/mídia nem deployment real. Ciphers TLS detalhados, painel SMTP/Resend e igualdade de valores de preview não verificados. Não afirmar certificação ASVS/LGPD ou segurança absoluta.
