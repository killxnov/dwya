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
As rotas /privacidade e /termos são drafts da interface. O verificador scripts/legal-release-check.mjs exige em build de produção a variável DWYA_LEGAL_RELEASE_APPROVAL exclusivamente em produção hospedada, ou o arquivo local ignorado docs/legal-release.json para ensaio explicitamente local (modelo docs/legal-release.example.json desligado), identidade, contato, vigência, versão/revisão, hash SHA-256 da versão final de src/Legal.jsx, confirmação de retenção, operadores, canal de direitos, incidentes, esquemas e recuperação testada. O código atual contém marcações de rascunho e LEGAL_CONTENT_REVIEWED=false; **não é elegível**. Não copiar a aprovação de outra revisão, não habilitar a política etária neste pacote e não inventar evidência de recuperação. Não liberar apenas preenchendo flags: verificar evidências/controle humano antes. Nenhum publish foi iniciado. O gate verifica evidência técnica, não valida parecer legal.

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
