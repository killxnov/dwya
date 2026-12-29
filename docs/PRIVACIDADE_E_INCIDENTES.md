# DWYA — Privacidade, segurança de dados e resposta a incidentes
**Rascunho técnico pendente de revisão do controlador.** Não é parecer jurídico nem certificação LGPD. Não publicar sem resolver campos faltantes e validação técnica.

## Registro simplificado de tratamento (confirmar)
| Categoria | Finalidade | Retenção proposta, validar | Responsável/observação |
|---|---|---|---|
| Cadastro (username, e-mail, hash de credencial), sessões e OTP | Prestação/autenticação e segurança | Conta ativa; pendências não confirmadas até prazo a definir/ideal 7 dias e depois remover com controle; tokens com expiração | Supabase Auth/backend; Resend para mensagens |
| Perfil/rastreamento de mídia (dados informados pelo membro) | Criar, editar e publicar perfil | Enquanto ativo; rascunhos/órfãos com TTL e coleta só após confirmar ausência de referência | PostgreSQL e Storage; Vercel publica HTML |
| Registro técnico minimizado | Segurança, funcionamento e resposta a abuso | Proposta 30 dias para eventos operacionais, 90 dias se risco exigir e legalmente justificável; limitar tamanho/TTL | Backend e dashboard provedor, acesso restrito |
| Backups cifrados/journal de exclusões | Continuidade e recuperação | 7 diários + 4 semanais propostos, conforme capacidade/necessidade; eliminação/tombstones no restore | Destino ainda não confirmado, operador autorizado |
| Incidentes com dados pessoais | Resposta, evidência, obrigação normativa | Pelo menos 5 anos a partir do registro, inclusive incidentes não comunicados, salvaguardas | Controlador deve aprovar responsável e acesso |
| Preferência de tema do editor, cookies essenciais | Experiência e autenticação | Preferência local e sessão conforme expiração | Navegador; documentar storage/cookies necessários |
| Pagamentos/assinaturas | Não aplicável hoje | N/A | Não habilitar cobranças no Hobby |

Bases legais individualizadas: prestação de serviço/execução do contrato conforme cabível para conta e perfil; segurança/interesse legítimo quando justificável e documentado, com avaliação de necessidade/proporcionalidade; obrigação legal para registros obrigatórios. Consentimento quando efetivamente exigido, livre/específico e revogável; não usar consentimento genérico como condição de tudo. Revisão legal pendente. Marco Civil art.15 pode exigir seis meses de logs de acesso para PJ com atividade organizada, profissional e econômica; aplicabilidade DWYA hoje não verificada, não registrar IP indefinidamente por precaução.

Controlador **[confirmar identidade oficial]**; canal de privacidade **[confirmar endereço e responsável]**; critérios de idade/grupos vulneráveis **[confirmar]**; papéis, contratos e transferências internacionais de Vercel/Supabase/Resend **[confirmar a partir de contratos/regiões reais]**; se aplicável, mecanismos previstos na LGPD/Res. ANPD 19/2024. Pequeno porte pode ter regime simplificado, não dispensa princípios, bases, segurança e canal de direitos.

## Atendimento ao titular
1. Disponibilizar aviso claro no cadastro/perfil e política acessível; destacar o que ficará público, limites da remoção de cópias externas e fornecedores.
2. Receber pedido por canal confirmado; número de protocolo sem PII no log. Verificar identidade proporcionalmente, preferindo sessão autenticada/reautenticação; não pedir senha/OTP por mensagem.
3. Identificar dados do titular, fornecer confirmação/acesso/correção/exportação/eliminar quando aplicável, explicar recusas legais. Solicitar ação a operadores quando necessário; não incluir dados de terceiros. Observar prazos legais atuais e documentar exceção/legal hold.
4. Exclusão: assegurar supressão de perfil e sessão, retirar objetos, retry idempotente quando falha, verificar órfãos e impedir novas alterações; não prometer apagar cópias externas/indexadores instantaneamente. Ao restaurar backup antigo, reaplicar journal de exclusões mais recente antes de acesso público. Autorizar apenas conta própria ou fluxo administrativo validado. Não remover sole admin pela UI.
5. Registrar resultado minimizado e fechar pedido; testar cenário sintético e canal real somente após aprovação. O mecanismo automático completo de atendimento e replay de exclusão continua gate, não declaração de conformidade.

## Monitoramento e auditoria mínimos
- Eventos recomendados: login/verification/register outcome, rate-limit, falha revogação, ações admin e reauth, publish, upload denial, início/fim/falha de exclusão, falha de backup. Campos: timestamp, request ID aleatório, categoria/rota-modelo, outcome/status, latência; pseudônimo do ator apenas se necessário, com chave separada e TTL. Nunca body/password/OTP/cookie/token, e-mail, URL privada, IP completo ou ID de pagamento sensível no log comum.
- Trilha de ação sensível acessível apenas ao operador, append-only com limite e expiração; confirmar implementação e RLS antes de marcar executado. Evitar registrar cada acesso público no DB (quota); agregados para 429, 5xx, falha auth e crescimento de egress. Alertas deduplicados; reservar cota de e-mails transacionais e não ativar SMTP/alerta externo sem autorização.
- Hobby Vercel retém logs runtime curtos (1 hora); Supabase Free, cerca de 1 dia. Revisar painéis e métricas do plano; logs e alertas persistentes ainda dependem de procedimento configurado e testado. Não substituir monitoração por alegação de proteção do provedor.
- Testes: tentativa de gravar PII sentinela deve ser redigida; falha de banco não deve transformar log em DoS; operações cujo log durável for obrigatório devem falhar fechadas. Revisar retenção, consumo e alerta crítico.

## Runbook de incidentes
1. **Detecção/triagem:** anotar data/hora da ciência, responsável, origem, sistemas, categorias de dados, severidade, possíveis afetados, ausência/presença de risco relevante. Não guardar segredo ou dados pessoais na descrição aberta.
2. **Contenção:** preservar evidências mínimas cifradas; interromper alterações suspeitas conforme autorização do controlador; considerar fechar cadastro, limitar rota abusada, revogar sessões e credenciais expostas, desabilitar recursos afetados. Não fazer mudanças em produção sem autorização no desenvolvimento atual.
3. **Erradicação:** determinar causa, corrigir em ambiente descartável, revisar privilégios e logs, testar rollback/restore e segurança de sessões. Não reutilizar credenciais comprometidas.
4. **Comunicação:** controlador avalia risco/dano relevante a titulares, requisitos ANPD e obrigações específicas. Resolução CD/ANPD 15/2024: comunicação à ANPD e afetados, quando aplicável, em 3 dias úteis (prazo em dobro somente se enquadramento pequeno porte confirmado, ressalvas legais); registro de incidente com dados pessoais por ao menos 5 anos inclusive não comunicado. Usar canal oficial CIS, contato com titulares aprovado; não enviar automaticamente. Documentar motivo e data de decisão.
5. **Recuperação:** restaurar versão conhecida em ambiente limpo, reaplicar exclusões e políticas, rotacionar chaves, invalidar tokens, testar autenticação/isolamento/objetos; monitorar sinais após recuperação.
6. **Pós-incidente:** registrar causa, impacto, evidências, decisões, correções e responsáveis; atualizar runbook e testes. Ensaiar tabletop com dados fictícios e sem envio real, registrar tempo/resposta. Pendência de responsável/canal ou ensaio = gate.
7. **Desastre:** seguir BACKUP_E_RECUPERACAO.md; alvos RPO 24h/RTO 4–8h propostos, ainda não medidos. Restaurar em stack local nunca em produção por este procedimento.

## Gate de publicação
As rotas /privacidade e /termos permanecem drafts da interface enquanto o controlador não aprovar os textos finais; a constante LEGAL_CONTENT_REVIEWED fica false. O verificador scripts/legal-release-check.mjs e a configuração Vite compartilham a validação estrita de scripts/legal-release-core.mjs. Em Vercel produção, a variável **DWYA_LEGAL_RELEASE_APPROVAL**, Sensitive e exclusivamente Production, deve conter o JSON correspondente ao modelo docs/legal-release.example.json. Não utilizar prefixo VITE_, não commitar o JSON, não incluir detalhes privados no bundle ou em logs. Não há fallback de arquivo na Vercel; preview/development rejeitam a presença dessa variável e exibem somente rascunho. Para checagem manual local `node scripts/legal-release-check.mjs --production`, a atestação real é lida exclusivamente de docs/legal-release.json, arquivo privado ignorado pelo Git; não compartilhar ou sincronizar.

São exigidos identidade/contato autorizados para publicação, vigência/revisão válidas, versão, SHA-256 exato do conteúdo final src/Legal.jsx, marcador de revisão concluída e todas as validações humanas e técnicas (retenção, operadores, direitos, incidentes, recuperação). O Vite projeta exclusivamente controller, contact, effectiveDate e policyVersion para a interface pública, todos da mesma atestação validada. Os demais campos ficam privados, não registrar o valor da variável. Não preencher flags fictícias. Qualquer mudança em Legal.jsx invalida o hash e exige revisão da mesma versão. Este gate prova validação técnica e a existência de atestação, não certificação jurídica. O conteúdo atual não foi aprovado; build de produção segue bloqueado.

Retenção atualmente implementada no candidato: eventos técnicos operacionais elegíveis a remoção após 30 dias, tombstones após 90 dias, intents de cadastro expiram por janela; o scheduler de manutenção ainda não está ativo. O fluxo de reconciliação não remove automaticamente contas Auth não confirmadas. Não prometer exclusão em sete dias nem prazo fixo de objetos órfãos; não confundir log operacional com o registro legal de incidente. O cadastro disponibiliza links de termos e privacidade, mas não registra aceite versionado nem verifica idade, portanto não alegar essas garantias.

## Fontes oficiais consultadas 26/12/2026
- LGPD: https://planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709compilado.htm
- Marco Civil: https://planalto.gov.br/ccivil_03/_ato2011-2014/2014/lei/l12965.htm
- Guia ANPD pequeno porte: https://www.gov.br/anpd/pt-br/centrais-de-conteudo/materiais-educativos-e-publicacoes/guia-orientativo-sobre-seguranca-da-informacao-para-agentes-de-tratamento-de-pequeno-porte
- Res. 2/2022: https://www.gov.br/anpd/pt-br/acesso-a-informacao/institucional/atos-normativos/regulamentacoes_anpd/resolucao-cd-anpd-no-2-de-27-de-janeiro-de-2022
- Incidentes: https://www.gov.br/anpd/pt-br/canais_atendimento/agente-de-tratamento/comunicado-de-incidente-de-seguranca-cis
- Res. 19/2024: https://www.gov.br/anpd/pt-br/acesso-a-informacao/institucional/atos-normativos/regulamentacoes_anpd/resolucao-cd-anpd-no-19-de-23-de-agosto-de-2024
- Logs: https://vercel.com/docs/logs/runtime e https://supabase.com/pricing
- Vercel Hobby pessoal/não comercial: https://vercel.com/legal/terms

## Rotina de manutenção e exclusão (a ativar somente após autorização)
A integração local prevê controles de reivindicação de coleta e expiração. A execução periódica ainda não está ativada. Em ambiente explicitamente isolado, as rotinas `dwya_claim_media_gc(p_limit)` e `dwya_release_media(p_owner,p_name)` (service-only) devem operar com lote pequeno, restrição de idade/ausência de referência e autorização antes de remover objetos. Após claim, remover somente o par owner/name confirmado em `profile-images` e `profile-images-staging` pelos métodos oficiais de Storage, confirmar ausência física antes de liberar a reserva, repetir em caso de falha e registrar resultado minimizado. Não executar por endpoint público, nem chamar sobre produção durante a auditoria. `dwya_prune_security_state` deve ser testada para retenção/caps e agendada somente com validação/opt-in do proprietário, sem apagar registros exigidos por obrigação legal. Teste de concorrência claim vs publish/upload, falha entre buckets, retries idempotentes e ausência de exclusão de mídia referenciada. A rotina global automática e replay dos tombstones no restore continuam pendências operacionais; não atribuir crédito a algo que não foi executado.

### Hash da versão final e escopo de build

Uma vez aprovado o texto final e criado o commit de release autorizado, calcule o SHA-256 diretamente dos bytes do blob Git, sem redirecionamento ou reencodificação PowerShell:

```powershell
node -e "const {execFileSync}=require('node:child_process'); const {createHash}=require('node:crypto'); console.log(createHash('sha256').update(execFileSync('git',['show','HEAD:src/Legal.jsx'])).digest('hex'))"
```

Confirme o HEAD final antes da operação. O verificador compara bytes exatos; conversão CRLF/LF, alteração de texto ou reencodificação invalidam a atestação. Use checkout LF correspondente ao blob para checagem local, não normalize o hash após aprovar. A variável sensível é exclusiva do Production; Vercel sem VERCEL_ENV conhecido, ou com ambiente inesperado, falha fechada. Preview e Development não aceitam atestação mesmo válida. O teste Vite real verifica as cinco combinações negativas e ausência de sentinela privada nos logs; o bundle sintético positivo comprova somente a projeção pública.
