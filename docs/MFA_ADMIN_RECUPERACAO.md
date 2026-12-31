# DWYA | MFA administrativo e recuperação segura

## Estado e objetivo

A autenticação administrativa exige senha e TOTP, sessão BFF de no máximo uma hora, revogação e disponibilidade da auditoria. O painel não deve aceitar um fator que o proprietário não tenha aprovado. As orientações abaixo são um **gate de liberação e recuperação**, não autorização para alterar conta, fator, configuração ou segredo de produção.

TOTP é gratuito no Supabase Auth e múltiplos fatores podem ser cadastrados. Não confundir os códigos de recuperação da conta do painel Supabase (acesso ao serviço) com os usuários de Auth do projeto DWYA. Códigos de recuperação de usuário final não são oferecidos como recurso estável no SDK JavaScript atual; não inventar fallback ou assumir disponibilidade experimental. Um segundo autenticador independente é a alternativa recomendada.

## Bootstrap confiável

1. No ambiente isolado, use apenas conta, senha, e-mail e autenticação sintéticos. Confirme que o fator TOTP precisa ser verificado para que a sessão adquira AAL2.
2. Antes da liberação do painel real, Dan deve aprovar uma janela de configuração controlada e confirmar pessoalmente a identidade da conta administrativa. O cadastro dos fatores deve acontecer em dispositivo confiável e ambiente restrito; a pessoa que possui o dispositivo confirma o código, sem enviar a senha, seed, QR code, código temporário ou credencial ao Dot, chat, logs, Git ou relatório.
3. Configure pelo menos **dois fatores TOTP distintos** vinculados à conta administrativa: principal e reserva em outro dispositivo ou cofre seguro separado. Confirme o funcionamento de ambos antes de aprovar metadados/identificadores dos fatores. Não copiar a mesma seed para simular dois fatores independentes.
4. Gate técnico local: allowlist **server-side** `SITE_ADMIN_TOTP_FACTORS` (JSON estrito mapeando UUID de titular para pelo menos dois UUIDs de fatores aprovados por Dan), sem confiar em metadados editáveis do usuário. A RPC service-only `dwya_admin_factor_valid` compara titular, session ID nativo, AAL2, o fator realmente associado à sessão, status TOTP verificado, cutoff e prazo nativo; não lê seeds. O BFF aplica a allowlist e mantém o vínculo do fator no envelope. Fator autorizado precisa pertencer à conta, ser TOTP e estar verificado. O login/senha e o refresh não promovem implicitamente a sessão BFF para AAL2. Verificação de fator autorizado deve ser explícita e vinculada à sessão; a remoção ou revogação do fator bloqueia sua utilização. O JWT nativo informa AAL e métodos, não prova por si só o ID específico.
5. O bootstrap BFF fica desligado por padrão. O opt-in de testes `SITE_ADMIN_MFA_BOOTSTRAP=true` exige `DWYA_DISPOSABLE_STACK=true`, origem e Supabase de loopback e ambiente não produtivo/fora da Vercel. Não configure esses flags em produção. Uma flag do BFF não barra o cadastro nativo dos fatores do Supabase: o bloqueio dos fatores não aprovados é necessário no próprio BFF. Na produção, não liberar painel sem os fatores aprovados; não depender de uma inscrição iniciante feita apenas com senha.
6. Não enviar identificadores reais além do necessário à configuração autorizada. Um relatório ou teste usa somente UUIDs sintéticos. O código/configuração de exemplo não contém informação da conta real.

**Não há modificação real autorizada agora.** O bootstrap real, a confirmação dos fatores e a primeira configuração de produção são pendências de Dan. Validar implementação e contrato da configuração no candidato antes de executar a janela real, sem abrir exceção insegura.

## Perda, rotação e comprometimento

- Perda de um fator: manter o outro fator previamente aprovado. Autenticar com senha + fator de reserva, revogar sessões antigas, revisar a trilha de segurança e solicitar autorização para registrar um novo fator. A entrada nova precisa de aprovação e verificação explícitas antes de substituir/remover o fator perdido. Testar ambos e restaurar a redundância. A remoção de um fator verificado pelo usuário exige AAL2 no Supabase.
- Suspeita de comprometimento: impedir novas ações administrativas, preservar evidências mínimas, verificar a integridade do e-mail e das credenciais de plataforma, proteger a conta e revogar sessões. Não usar e-mail, senha, link, atendimento informal ou pergunta de segurança como bypass de TOTP.
- Perda de ambos os fatores: painel administrativo permanece bloqueado (fail closed). A recuperação é uma operação privilegiada, fora do fluxo público, com confirmação expressa de Dan, comprovação de controle da conta/serviços, revisão da operação planejada, revogação de sessões existentes e rebootstrap controlado com dois fatores. Se necessário, verificar procedimento administrativo documentado pelo provedor antes da ação. Não executar SQL de mutação direta nas tabelas gerenciadas de Auth; preferir API de administração oficialmente suportada. Não remover ou reativar fator real sem autorização específica.
- Contas operacionais da infraestrutura: MFA do GitHub, Vercel, Supabase Dashboard, e-mail/domínio e Resend deve ser validado separadamente. Custódia dos códigos de recuperação desses serviços permanece com Dan, em local privado; nunca registrar valores no projeto. MFA do usuário final e MFA organizacional do fornecedor são controles distintos.

## Controles nativos mínimos antes de publicar

No ambiente de homologação e, quando Dan autorizar, confirmar no painel real sem exibir valores de segredos: confirmação de e-mail, recuperação OTP com template/expiração coerentes, troca segura de senha, dupla confirmação na troca de e-mail, mínimo 15 caracteres, providers não utilizados, login anônimo, SMS e vinculação manual desabilitados, rotação de refresh, TTL JWT, limites nativos de requisições e envio, configurações SMTP e Before User Created hook. O hook impede criação sem intenção aprovada quando efetivamente ativado; configuração local não é prova do Cloud.

O provedor gratuito tem MFA TOTP e hooks Before User Created e Custom Access Token, mas hooks de tentativa de senha e MFA são de Team/Enterprise; proteção nativa contra senhas vazadas é Pro+. O aplicativo implementa limites e validação próprios, porém chamadas diretamente ao Auth do provedor não passam pelos limites e pela blocklist do BFF; os limites/configuração do provedor ainda precisam ser confirmados. Nunca alegar que o controle na aplicação protege todas as chamadas nativas. O backend deve continuar impedindo acesso a dados por chamadas nativas diretas mediante grants/RLS/RPC restritos. Não tentar inserir sessão nativa no BFF ou confiar em token de cliente fornecido arbitrariamente.

A opção de troca segura de senha no Supabase exige reautenticação de sessões não recentes, não equivale à reautenticação universal; manter a reautenticação no BFF e testes de revogação. O CAPTCHA nativo é uma possibilidade para abuso e requer configuração/provedor, decisão sobre UX e privacidade e homologação; não ativar sem autorização. Passkeys são um caminho futuro phishing-resistant, com cerimônias de WebAuthn, dependência do domínio RP ID e mudança substancial dos fluxos. Não prometer suporte estável/gratuito sem confirmar a versão e a oferta; não alterar os fatores administrativos atuais. MFA opcional dos demais usuários requer fluxo próprio completo, exigir AAL adequado no BFF após habilitação (não só um seletor visual), recuperação e testes.

## Teste obrigatório de liberação (sintético)

- Conta comum não entra na administração, mesmo AAL2.
- Admin sem fator aprovado não acessa o painel funcional nem consegue elevar AAL2 pela inscrição não autorizada.
- Fator de outro titular, fator não aprovado, fator unverified, tentativa de challenge/verify com IDs inconsistentes e OTP errado são rejeitados.
- Senha válida sem TOTP aprovado não entra no painel; TOTP aprovado eleva a sessão somente após auditoria e revogação da sessão anterior. Renovação de token não eleva automaticamente assurance; alteração/remoção do fator e revogação impedem acesso com sessão antiga.
- Simular perda do fator principal sem desativar o reserva; usar o reserva e validar fluxo de reposição controlada. Simular perda dos dois e provar bloqueio. Nenhum teste exige divulgar seeds/códigos reais.
- Testar endpoints nativos em isolamento: criação sem intenção bloqueada; acesso a dados via token nativo sem BFF negado. Senha alterada nativamente, MFA removido e sessão revogada precisam ter consequências coerentes verificadas com o Auth real local.
- A homologação não demonstra a configuração do projeto de produção. Registrar separadamente o que foi testado, as pendências e as autorizações.

## Fontes oficiais verificadas

- [TOTP gratuito e fluxo de verificação](https://supabase.com/docs/guides/auth/auth-mfa/totp)
- [MFA no SDK JavaScript e múltiplos fatores](https://supabase.com/docs/reference/javascript/auth-mfa)
- [AAL2 para remover fator verificado](https://supabase.com/docs/reference/javascript/auth-mfa-unenroll)
- [MFA e códigos da conta da plataforma Supabase](https://supabase.com/docs/guides/platform/multi-factor-authentication)
- [JWT claims](https://supabase.com/docs/guides/auth/jwt-fields)
- [Código upstream GoTrue: session e factor ID](https://github.com/supabase/auth/blob/master/internal/api/token.go)
- [Auth Hooks e plano](https://supabase.com/docs/guides/auth/auth-hooks)
- [Política de senhas e reautenticação](https://supabase.com/docs/guides/auth/password-security)
- [Sessões](https://supabase.com/docs/guides/auth/sessions)
- [Limites de Auth](https://supabase.com/docs/guides/auth/rate-limits)
- [CAPTCHA](https://supabase.com/docs/guides/auth/auth-captcha)
- [Passkeys](https://supabase.com/docs/guides/auth/passkeys)

## Utilitário local manual de pré-enrolamento (não executado na conta real)

Apenas Dan, no Windows Terminal aberto pessoalmente, em dispositivo confiável. Feche compartilhamento de tela, gravação, transcrição e sessões de automação. Não use terminal integrado do agente, redirecionamentos, pipes, argumentos, arquivo de credenciais ou variáveis para inserir dados. O programa não é uma interface pública. Não execute se sua sessão de terminal tiver logging/transcrição, ou se não puder garantir a privacidade da tela e do teclado. A função de tela alternativa reduz permanência da chave em scrollback, mas não protege de captura externa.

- Abra o diretório do projeto e execute `node scripts/admin-totp-enroll.mjs`. Nenhum outro argumento. O utilitário não lê .env e não grava dados. Confirme pessoalmente AUTORIZO; verificar um novo fator pode desconectar outras sessões.
- Confirme o UUID da conta real já aprovada em SITE_ADMIN_IDS, sem passá-lo ao agente. O utilitário usa exclusivamente o endpoint HTTPS fixo do projeto DWYA e chave publishable, nunca service-role/secret; pede e-mail, senha e códigos TOTP sem eco. A senha e os tokens não são persistidos; o SDK oficial já fixado controla sessão e MFA. Não copie chaves TOTP em arquivos ou mensagens.
- Se houver fatores verificados, selecione apenas os que você controla. Se houver fator não verificado ou de tipo não suportado, interrompa e revise antes de continuar; o utilitário nunca remove fatores. Para um novo fator, insira a chave manualmente no autenticador independente escolhido. Use dispositivos/cofres separados; não replique a mesma chave. Confirme SALVO e digite o código atual.
- Cada um dos dois fatores é validado em novo login separado, com código novo e AAL2 confirmado; as sessões próprias são encerradas com scope local. Se falhar, nenhum JSON é emitido; registro parcial pode existir no Supabase, preserve o autenticador e revise antes de repetir.
- Ao sucesso, somente o JSON de UUID do titular e UUIDs dos dois fatores é emitido. Copie pessoalmente para a variável SITE_ADMIN_TOTP_FACTORS como Sensitive e Production na Vercel, sem enviar em chat ou Git. Não faça deploy nesta etapa. O gate de release ainda exige teste de autorização/rollback e validação do candidato.

Testes mock locais: `node --test tests/admin-totp-enroll.test.js` (5/5 aprovados, 27/12/2026); validação do contrato, login independente, logout local, titular errado, falha de verificação, fator existente, chave privilegiada e destinos rejeitados. Nenhuma credencial ou fator real foi lido/criado. Limite: comportamento do terminal real e configuração do provedor precisam ser comprovados individualmente na janela autorizada. Fontes: https://supabase.com/docs/reference/javascript/auth-mfa-enroll, https://supabase.com/docs/reference/javascript/auth-mfa-challengeandverify, https://supabase.com/docs/reference/javascript/auth-signout.

## Proteção do perfil pessoal da conta administrativa

O AAL2 vinculado a um fator TOTP aprovado também é obrigatório para o perfil pessoal de um administrador: rascunho privado, publicação, uploads, mídia privada e exportação. AAL1 recebe 403 com código MFA_REQUIRED e sem conteúdo privado. O login, /api/me, logout e os endpoints administrativos de desafio/verificação continuam acessíveis conforme seus próprios controles, evitando um bloqueio circular. Usuários comuns não ganham uma exigência de MFA implícita. A exclusão da conta administradora permanece proibida mesmo após elevação.

O fluxo de interface deve pedir o desafio antes de carregar ou gravar o perfil, sem renderizar dados privados ou persistir senha/código. Após verificação, a API gira sessão e CSRF e continua com o perfil; se o fator for revogado, a sessão anterior recebe 401. O smoke local testa os seis endpoints AAL1 e o uso independente dos fatores aprovados após login, incluindo revogação global.
