# Pré-validação de migração de segurança (somente leitura)

O arquivo scripts/security-preflight.sql é um inventário agregado do schema anterior a atualização. Só pode ser executado na cópia local descartável ou, após aprovação específica de Dan, em sessão read-only sobre o projeto certo. Não executar automaticamente em produção. A consulta usa transaction read only, timeouts e rollback e retorna somente contagens, sem IDs, usernames, e-mails, referências ou conteúdo privado.

Qualquer contador blocking_ diferente de zero impede a migração até resolver a inconsistência com revisão humana. Contadores review_ indicam necessidade de validação de compatibilidade e limpeza segura; não autorizam exclusão de objetos, renomeação ou alteração de contas. O inventário não substitui a validação integral de JSON/RPC nem prova que todos os objetos estejam no provedor.

Primeiro rode os testes sintéticos: node --test tests/security-preflight.test.js. Depois, se aprovado, rode no schema anterior em ambiente identificado e confirme que o banco não registrou mudanças. O migration existente já possui guardas transacionais próprias; esta consulta antecipa problemas sem iniciar o rollout.