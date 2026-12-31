# DWYA — Arquitetura de cobrança futura (N/A no estado atual)
Sem gateway, cobrança ou assinatura ativados. Não usar dados de cartão na aplicação, não iniciar pagamento real e não criar conta em gateway. O Vercel Hobby permite uso pessoal/não comercial; monetizar exige plataforma que permita finalidade comercial e validação do orçamento, não um upgrade automático hoje. Nenhuma mensalidade adicional proposta nesta fase.

Se o proprietário decidir comercializar:
- Usar gateway PCI-compliant com Checkout hospedado/redirect HTTPS; não coletar PAN/CVV, boleto ou detalhes de cartão em formulário próprio. Não assumir que SAQ A dispensa obrigações: confirmar escopo/ASV/adquirente e custos.
- Produto/plano/moeda/preço definidos exclusivamente no backend; sessão autenticada e CSRF; cliente recebe apenas URL autorizada. Idempotência por operação e limites de requisição; chaves segregadas de teste e live.
- Assinatura/entitlement em schema privado; validar autorizações em todas as rotas premium. Nunca ativar premium pelo redirect ou claim frontend. Gateway é fonte do estado de pagamento, app é fonte de acesso autorizada e consistente.
- Webhook HTTPS isolado, raw bytes antes de parser JSON, limite de tamanho, verificação de assinatura e timestamp via SDK, ambiente/conta e tipos esperados. Armazenar ID único em ledger e atualizar entitlement na mesma transação; retry idempotente sem duplicidade; consultar estado canônico em eventos fora de ordem. Confirmar 2xx somente depois de commit durável.
- Reconciliar periodicamente; tratamento de falha, cancelamento, estorno, chargeback, renovação e proration; portal hospedado; reautenticação/MFA em operações críticas e trilha minimizada. Proteger dados de cobrança conforme LGPD e obrigações fiscais.
- Testes em sandbox exclusivamente: alterações de preço rejeitadas; assinatura inválida/corpo mutado; replay, concorrência, falha antes/depois do commit, eventos fora de ordem; falhas/estornos/cancelamentos não mantêm acesso indevido; reconciliação.
- Custos são variáveis conforme gateway/taxa/volume; nenhuma tarifa incorrida hoje. Referência oficial Stripe BR consultada 26/12/2026: cartão nacional 3,99%+R$0,39/transação, Billing 0,7% do volume de assinaturas e Pix 1,19% avulso, sujeitos a alterações e condições; não prometer Pix recorrente. PCI/ASV, impostos e requisitos comerciais devem ser orçados separadamente.

Fontes oficiais consultadas 26/12/2026:
- https://vercel.com/legal/terms
- https://stripe.com/br/pricing
- https://docs.stripe.com/webhooks
- https://docs.stripe.com/api/idempotent_requests
- https://docs.stripe.com/billing/subscriptions/webhooks
- https://www.pcisecuritystandards.org/faqs/1439/
- https://www.pcisecuritystandards.org/faqs/1604/
