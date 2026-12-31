# Pré-validação de migração de segurança (somente leitura)

O arquivo scripts/security-preflight.sql é um inventário agregado do schema anterior a atualização. Só pode ser executado na cópia local descartável ou, após aprovação específica de Dan, em sessão read-only sobre o projeto certo. Não executar automaticamente em produção. A consulta usa transaction read only, timeouts e rollback e retorna somente contagens, sem IDs, usernames, e-mails, referências ou conteúdo privado.

Qualquer contador blocking_ diferente de zero impede a migração até resolver a inconsistência com revisão humana. Contadores review_ indicam necessidade de validação de compatibilidade e limpeza segura; não autorizam exclusão de objetos, renomeação ou alteração de contas. O inventário não substitui a validação integral de JSON/RPC nem prova que todos os objetos estejam no provedor.

Primeiro rode os testes sintéticos: node --test tests/security-preflight.test.js. Depois, se aprovado, rode no schema anterior em ambiente identificado e confirme que o banco não registrou mudanças. O migration existente já possui guardas transacionais próprias; esta consulta antecipa problemas sem iniciar o rollout.

### Guarda da migração consolidada

O preflight legado permanece exclusivamente read-only e agregado. A atualização candidata é um único SQL ativo, `20261231031142_security_release_atomic.sql`, com seis migrations históricas anteriores preservadas; os oito stages originais são fixtures de teste e não devem ser enviados como migrations.

A guarda final de reconciliação de username executa dentro da transação e mantém os locks das relações envolvidas enquanto valida os vínculos/claims e rejeita inconsistências. O preflight legado não enxerga integralmente as estruturas criadas pela atualização, portanto um resultado agregado zero não certifica a guarda final. Simule a migration completa em cópia restaurada e verifique a equivalência de dados, schema, ACL e histórico antes de decidir o cutover. Não publique se houver inconsistência ou resultado de restauração desconhecido.

Sem recuperação protegida comprovada, reconciliação das escritas externas e aprovação específica, não execute migrations em produção. Após uma falha, compare estado e histórico somente leitura antes de decidir qualquer continuidade; jamais altere manualmente o histórico para ocultar divergência.
