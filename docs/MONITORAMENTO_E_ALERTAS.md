# DWYA - Monitoramento de seguranca (local, sintetico)

**Estado:** avaliador offline implementado e testado; coleta real, agendamento, canal de alerta e observabilidade externa ainda nao habilitados. Nenhum deploy, acesso a logs reais, exportacao de PII ou envio de mensagem. Nao considerar a operacao em producao comprovada.

## Fluxo e fronteiras

1. Uma fonte autorizada futura extrai somente agregados de janelas UTC de 15 minutos. Nunca exportar email, cookie, OTP, senha, IP, UUID, owner_hash, URL privada, mensagem ou body. O sistema de seguranca registra audit_events com outcome e categoria, TTL de 30 dias e teto de 100 mil linhas; rate_windows tem teto de 50 mil entradas e expira por janela. Retencao final depende da revisao legal.
2. O avaliador local scripts/security-monitor.mjs recebe **apenas fixture sintetica explicita** via stdin: JSON fechado de ate 16 KiB, schemaVersion=1, source='synthetic', datas UTC canonicas e contagens numericas. Recusa campos extras, fontes reais/URL/credenciais, timestamps futuros/atrasados, contagens impossiveis, config ausente e estados invalidos. Nao usa .env, fs, network, fornecedor, webhooks ou SMTP. Nao basta marcar dados reais como sinteticos. Nenhum exportador real foi implementado.
3. Entrada: {snapshot, state}; snapshot contem schemaVersion, source, windowStart, windowEnd, lastVerifiedBackupAt (null ou timestamp) e metrics. Use tests/security-monitor.test.js como exemplo executavel. Estado inicial null; persistir somente o state produzido, em local privado e controlado pelo operador se uma operacao futura for autorizada. Nenhum identificador individual. Repeticao identica da janela e deduplicada; repeticao com contagens alteradas e recusada. Lacuna cronologica indica status gap. Captura com mais de 30 min de atraso e rejeitada. O hash serve para detectar replay conflitante de fixtures, **nao** assinatura/autenticacao contra operador malicioso.
4. Alertas possuem apenas codigo fixo, severidade, tipo (opened/escalated/reminder/recovered) e timestamp da janela. Sem cardinalidade de identificador. Uma condicao abre uma vez, sobe de nivel imediatamente, repete apos 60 min e emite uma recuperacao quando cessa. Nao suprimir nova escalada. Operador valida risco; nao pausar cadastro/rotacionar segredos automatico. A CLI retorna 0 para avaliacao/replay sem critical/gap, 2 para critical ou gap (estado valido), 1 para entrada recusada (erro generico). Exit 0 nao significa ausencia de warning/high: interpretar JSON e encaminhar esses alertas tambem. Falha/ausencia do processo deve disparar verificacao de disponibilidade do coletor, nao uma mensagem falsa de normalidade.

## Regras iniciais (ajustar somente com evidencias)

| Codigo | Gatilho | Acao humana sugerida |
| --- | --- | --- |
| AUTH_ABUSE | high: >=20 logins negados, ou >=5 negados e 40% de negacao com >=10 tentativas; critical: >=50, ou >=20 e 80% | Validar volume legitimo, verificar MFA, revisar quota/WAF e sinais de comprometimento. Nao concluir invasao pelo alerta. |
| RATE_LIMIT | high: >=10 status 429; critical: >=50 | Revisar NAT, rotas e abuso/cota; calibrar WAF sem enfraquecer rate limit server-side. |
| HTTP_5XX | high: >=3 erros e >=5%; critical: >=10, ou >=5 e >=20% | Triagem de incidentes e disponibilidade; analisar dependencia, falhas de seguranca e release. |
| AUDIT_FAILURE / DELETION_FAILURE / REVOCATION_UNCONFIRMED / BACKUP_FAILURE | >=1 critical | Verificar operacao incompleta/retry idempotente, preservar evidencia; nao declarar sucesso sem confirmacao. |
| BACKUP_STALE | high: ultimo backup verificado >=24h; critical: >=48h ou desconhecido | Inspecionar copia cifrada/manifesto; nao substituir ultimo backup bom, revisar restore. |
| CAP_emailBudgetUsed | 70/85/95% de 75 tentativas de envio/dia | Preservar reserva para recuperacao. Nao representa consumo real Resend e nao autoriza envio adicional. |
| CAP_dbBytes / CAP_storageBytes / CAP_egressBytes | 70/85/95% dos limites conservadores (500 MB/1 GB/5 GB decimais) | Conferir painel oficial, janela de faturamento, quotas reais e egress cached separado. |
| CAP_auditRows / CAP_rateWindowRows | 70/85/95% de 100 mil / 50 mil linhas | Confirmar TTL e manutencao bounded; nunca apagar logs obrigatorios. |

Amostra minima 15 min; nenhuma rajada de teste em producao. Alertas high/critical devem ser triados assim que vistos. Metas propostas: verificacao 15 min, operador inicia triagem de critical em 15 min de ciencia e high em 1h, campos de responsavel/canal abaixo devem ser definidos pelo controlador. Sem SLA prometido.

## Mapa de integracao futura (nao executado em producao)

- audit_events tem eventos login, email-verification, signup, password-recovery, logout, MFA, account-deletion, profile-publish e own-data-export de codigo fixo. O logger em cloud.js usa mensagens fixas de falha, incluindo security_event:audit_unavailable, recovery_provider_signout_unconfirmed, logout_provider_revocation_unconfirmed, account_deletion_pending e api_failure. A auditoria duravel ja existente nao captura todos os 429/5xx, recusas antes do provedor nem falhas de login, portanto complementar com contadores agregados de status do edge/runtime. Sem extrair logs pessoais. MFA requer trilha de auditoria fail-closed; logout e exclusao podem precisar concluir contencao mesmo com audit indisponivel. O coletor deve representar a ausencia de metricas como falha, jamais inferir zero.
- Exemplos de consulta read-only a preparar como RPC/role estreita autorizada, **sem executar em producao**. Parametros $1/$2 correspondem ao inicio/fim UTC validados; somente contagens, nunca owner_hash/key_hash. Nao conceder SELECT generico nas tabelas privadas ao service_role ou frontend. O acesso futuro deve ter teto, timeout, allowlist de valores e teste de ACL:

    select count(*) filter (where event='login' and outcome='success') as login_success,
           count(*) filter (where event='login' and outcome='denied') as login_denied,
           count(*) filter (where event='account-deletion' and outcome='failure') as deletion_failures,
           count(*) filter (where event='logout' and outcome='failure') as revocation_unconfirmed
      from dwya_identity.audit_events where created_at >= $1 and created_at < $2;

    select count(*) from dwya_identity.audit_events;
    select count(*) from dwya_identity.rate_windows;
    select coalesce(sum(attempts),0) from dwya_identity.rate_windows
      where scope='email-send:global' and expires_at>now();

- O valor de email-send:global mede consumo da cota de tentativa interna, nao confirmacao SMTP. Se houver multiplas janelas ou rotacao de chave, reconciliar contagens. Dados de egress, requests, 429/5xx e storage real exigem fonte oficial e unidade correta; confirmar granularidade do plano Free/Hobby e autenticacao da coleta. Backup verificado exige manifesto/copia e restore testado, nao mera data de arquivo. O coletor verdadeiro fica **pendente** de autorizacao, credencial minima, teste isolado e destino privado. Nao habilitar API publica ou novo fornecedor pago.

## Tabletop local - ensaio executado

- Janela inicial saudavel seguida de abuso: fixture 5 logins validos, 25 negados, 50 status 429, 10 status 5xx em 100 requests e 1 falha em cada evento critico. Foram produzidos AUTH_ABUSE, RATE_LIMIT, HTTP_5XX, AUDIT_FAILURE, DELETION_FAILURE, REVOCATION_UNCONFIRMED como critical. Acao simulada: operador verifica a origem do alerta, identifica tentativa suspeita sem concluir vazamento, revisa MFA/WAF/quota, preserva evidencia minima, avalia revogacao ou bloqueio com autorizacao.
- Orcamento interno de email sobe: 53/75 warning, repeticao suprimida, 64/75 high, 72/75 critical, repeticoes suprimidas e lembrete apos 60 min, retorno a 1/75 recovered uma vez. Acao simulada: postergar cadastro se necessario, manter recuperacao, conferir painel Resend e cotas reais. Nenhum email enviado.
- Backup desconhecido + quotas 95%: alerta critical em sete regras, incluindo falha e atraso de backup. Acao simulada: preservar ultimo backup valido, consultar runbook de recuperacao; nao restaurar base real. Lacuna cronologica reportada como gap; schema adulterado, campo sentinela, timestamps invalidos e stdin >16 KiB tiveram erro generico sem eco do dado.
- Testes executados: node --test tests/security-monitor.test.js; 8/8 passaram, incluindo consulta PGlite em memoria: quatro contagens corretas, limite temporal inclusivo/exclusivo, cota global 7 excluindo janela expirada e scope IP, sem owner_hash/key_hash no retorno. Ensaio sintetico comprova logica de regra, minimizacao, escalada, deduplicacao e recovery. Nao comprova tempo humano, entrega de alerta, coleta, disponibilidade ou retencao de producao.

Gate operacional: controlador confirma responsavel, canal privado, janela de monitoramento e retencao; coletor com privilegio minimo e metrica de cobertura, scheduler e alerta externo somente se autorizado; medir carga/consumo e verificar ausencia de PII. Execucao isolada e teste de perda de coletor/reinicio, retencao e entrega antes de publicar. Usar docs/PRIVACIDADE_E_INCIDENTES.md e docs/BACKUP_E_RECUPERACAO.md. A retencao legal e os procedimentos de comunicacao a titulares/ANPD devem ser avaliados pelo controlador; nao enviar comunicacao automatica.
