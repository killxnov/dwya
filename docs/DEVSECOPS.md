# DevSecOps — DWYA

Esta política vale para desenvolvimento e revisão de código. Não modifica o ambiente de produção, não habilita integrações remotas e não solicita tokens reais.

## Fluxo obrigatório antes de publicar

1. Use uma branch de trabalho. Revise o diff, testes e migrações. Nunca inclua dumps, credenciais, relatórios de segurança detalhados ou dados pessoais em commits. Preserve relatórios de auditoria em armazenamento privado.
2. Durante desenvolvimento, execute `node scripts/ci-gate.mjs --working-tree`. A cópia descartável exclui arquivos ignorados e bloqueia caminhos privados, symlinks e arquivos não apropriados. Este modo não certifica um commit.
3. Após commit e com a árvore limpa, execute `node scripts/ci-gate.mjs` para validar aquela revisão. A validação usa snapshot local temporário, não lê o conteúdo de .env e não repassa segredo de produção aos subprocessos. Nenhuma dependência é instalada no checkout ativo. Scripts de instalação npm são desabilitados na cópia descartável; se uma dependência futura exigir script de instalação, trate como revisão de supply chain em vez de habilitar todos indiscriminadamente.
4. Revise a CI em `Security CI / Security gate`, confirme que a execução corresponde ao SHA a ser publicado e preserve uma referência do último deploy aprovado. A execução de Actions não é um deploy nem substitui os testes de homologação.
5. O responsável deve aprovar a publicação explicitamente, verificar o ambiente de destino, migrações revisadas e plano de restauração. Quando habilitada a publicação por Git, confirme no Vercel o comportamento da integração. Um workflow que apenas reage a push **não impede** que um deploy paralelo comece antes de terminar: a proteção real exige uma gate de promoção/deploy configurada ou publicar manualmente depois da aprovação. Não ative publicação automática como parte desta etapa.

O gate é fail-closed: erro de download, checksum, falha do scanner, falha de testes/build, erro de consulta npm ou achado de alta/crítica impedem aprovação. Achados baixos/médios devem ser registrados e triados; a ausência de alertas não prova ausência de vulnerabilidades desconhecidas. O gate não usa tokens ou chaves reais do Supabase/Resend/Vercel. A suíte deve usar SQLite temporário e mocks/instância Supabase de teste, nunca a produção.

### Checks implementados

- Dependências: lockfile v3 com tarballs HTTPS do registry npm e hash de integridade, `npm ci --ignore-scripts --include=dev`, testes e build.
- Segredos: Gitleaks CLI 8.30.1 (release oficial, SHA-256 fixado para Linux x64 e Windows x64), histórico Git e snapshot de trabalho. O scanner não usa o .env real, usa dados temporários, não publica seus achados e não grava o relatório na árvore do projeto. Sem allowlist global ou baseline automático.
- SCA: `npm audit` no registry oficial, incluindo dependências de desenvolvimento; gate alta/crítica e validação explícita da resposta do registry.
- SBOM: CycloneDX gerado a partir do lockfile e validado (inventário de dependências, não relatório de exploração ou segredos).
- GitHub Actions em ubuntu-latest, permissions contents:read, actions fixadas por SHA oficial, credenciais de checkout não persistidas, sem ambientes/segredos de produção, sem pull_request_target, sem cache persistente no runner e com cancelamento de execuções redundantes. Timeout de 12 minutos.
- Dependabot npm e Actions semanal, com limite de PRs abertas. Faça revisão antes de atualizar bibliotecas e referências do workflow.
- `.ci-artifacts/` é ignorado em Git/Docker. `--sbom` grava somente o SBOM nesse diretório. O workflow retém esse inventário por três dias; nenhuma base, log com credencial ou relatório de secret scanning é enviado como artefato.
- Para verificar apenas secret scanning, `node scripts/ci-gate.mjs --working-tree --scanner-only`; este modo **não** executa testes, build, SCA ou SBOM e não serve como aprovação de publicação.
- `scripts/ci-pre-push.sh` é a fonte de um hook local opcional para bloquear push sem o gate de release. **Não foi instalado.** Se optar por adotá-lo, preserve hooks existentes, confirme o script e instale-o somente com aprovação do proprietário. Hooks não são barreira remota: podem ser ignorados pelo cliente, portanto não substituem ruleset ou aprovação manual.

### Controles integrados e validação futura

| Controle | Ferramenta/execução | Estado |
| --- | --- | --- |
| SAST | Semgrep CE 1.188.0, imagem Docker por digest e cinco rule packs fixados por SHA-256; container sem rede e sem dados reais | Integrado ao gate; falha em achado, erro do scanner ou cobertura obrigatória ausente |
| Análise de IaC/containers | Trivy FS/config e imagem Docker apenas se o modo Docker estiver em uso; fixar digest e revisar base | A integrar em etapa própria |
| DAST | Smoke HTTP local controlado com 11 cenários em SQLite descartável, porta loopback exclusiva, modo produção simulado e credenciais aleatórias | Integrado ao gate após build; ZAP/GoTrue/CDN não substituídos |
| Alertas nativos | Dependabot Alerts, secret scanning/push protection e CodeQL quando disponíveis | Confirmar no painel, não presumir habilitação |
| Bloqueio de branch | Ruleset/main com PR + checks obrigatórios, sem force push/delete, e política de bypass excepcional | Confirmar/ativar só após aprovação de configuração remota |
| Rollback | Ensaios locais de artefatos e snapshot PGlite com baseline imutável 579c006, sem deploy | Reproduzível em fixture; rollback real Vercel/Cloud depende de aprovação e compatibilidade de schema |

Semgrep CE usa uma imagem Docker descartável; não exige instalação de ferramentas no host nem conta externa. Não coloque resultados de segurança detalhados de repositório público em issues, PRs ou logs públicos. Binários temporários são verificados pelo hash da release oficial; atualizações futuras devem verificar novamente tag, assinatura quando disponível, origem e SHA-256.

## Orçamento R$ 0

Em repositório público, runners GitHub-hosted padrão e recursos nativos como rulesets, code scanning e secret scanning estão disponíveis gratuitamente, sujeitos aos termos e limites do plano. **Repositório privado no GitHub Free pessoal:** a partir da documentação corrente consultada em 26/12/2026, há US$ 12 mensais de compute incluído, equivalente a aproximadamente 2.000 minutos do runner Linux padrão à tarifa US$ 0,006/min, 500 MB de armazenamento de artefatos compartilhado com Packages e 10 GB de cache por repositório. Não use larger runners. Limites/billing podem mudar: acompanhe o painel, alertas 90%/100% e confirme orçamento sem cobrança adicional/stop on limit antes de habilitar execução. O workflow usa somente runner padrão, sem cache persistente, uma job curta e SBOM pequeno; ainda assim configuração de cobrança não é automatizada por este arquivo.

No privado gratuito, proteção de branch/rulesets e CodeQL/secret scanning nativos não têm as mesmas capacidades do público. O gate local, Gitleaks e SCA continuam válidos, mas não são uma garantia remota contra alguém com write access. Controle de colaboradores e MFA/passkeys, revisão manual e prevenção de deploy automático permanecem essenciais. Mantenha os limites e termos dos demais serviços; não use GitHub Actions para hospedar o site ou rodar serviços de forma contínua.

### Referências oficiais

- https://docs.github.com/en/billing/concepts/product-billing/github-actions
- https://docs.github.com/en/get-started/learning-about-github/githubs-plans
- https://docs.github.com/en/actions/reference/security/secure-use
- https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets
- https://github.com/actions/checkout/releases/tag/v7.0.1
- https://github.com/actions/setup-node/releases/tag/v7.2.0
- https://github.com/actions/upload-artifact/releases/tag/v7.0.2
- https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1
- https://docs.semgrep.dev/deployment/oss-deployment
- https://trivy.dev/
- https://www.zaproxy.org/docs/docker/baseline-scan/

### SAST local e CI

O gate exige Docker disponível para executar Semgrep CE; em caso de falha de download, digest, hash de regras, erro do scanner, cobertura obrigatória ausente ou achado, o gate bloqueia. As regras públicas de JavaScript, React, Dockerfile, Compose e GitHub Actions são baixadas separadamente, validadas por SHA-256 e executadas offline em container com rede desabilitada, mount somente leitura e sem .env, .git, dados, dependências instaladas ou relatórios. Nenhuma saída de código ou detalhes de achados é publicada no CI. Resultado zero não é cobertura completa: linguagens/arquivos não suportados e falhas lógicas exigem revisão e testes. Se as regras oficiais mudarem, revise o diff da regra publicamente disponível antes de atualizar seus hashes no script. O modo --scanner-only continua exclusivo de Gitleaks.

### DAST HTTP controlado

Depois do build, o gate inicia uma instância SQLite descartável em uma porta loopback atribuída pelo sistema, sem .env, chaves de produção ou acesso Supabase. O teste usa um proprietário sintético e apenas URLs do seu processo, sem seguir redirects, valida CSP/cabeçalhos, cache/noindex, autorização anônima, arquivos privados, origem/CORS, cookies de produção simulados, CSRF, limites de corpo, rejeição de framing HTTP ambíguo (duas mensagens únicas malformadas e fechamento no parser Node, não no CDN), métodos e replay após logout. O processo é encerrado e a base temporária descartada. São onze checks HTTP dirigidos; não é teste real TLS, GoTrue, CDN, carga, pentest ou OWASP ZAP completo.

### Ensaio de rollback desta atualização

- Do diretório raiz, executar `node scripts/rollback-schema-smoke.mjs --run-synthetic-rehearsal` para verificar as seis migrations imutáveis de 579c006 e o hardening candidato em PGlite sintético. O teste faz duas restaurações físicas em memória separadas, preserva integridade por SHA-256, verifica RLS/ACL e comprova que restauração pré-migration perde a escrita pós-upgrade, enquanto restauração hardened da mesma versão preserva a escrita e as restrições. Não é backup lógico do Supabase Cloud, não restaura Auth/Storage reais e não toca o banco original.
- Executar `node scripts/rollback-build-smoke.mjs --run-synthetic-rehearsal` para construir a revisão antiga imutável e o snapshot atual com lockfiles em cópias descartáveis, sem .env real. Serve exclusivamente os artefatos em loopback, troca o ponteiro de release local, verifica checksums no navegador HTTP e rejeita artefato adulterado. Não é promoção/rollback Vercel.
- **Bloqueio de compatibilidade:** o backend legado lê tabelas diretamente e executa `publish_profile()`; a migration hardened revoga essas permissões. Voltar apenas o app de 579c006 sobre o banco hardened não funciona. Não reabilitar permissões antigas para contornar a falha.
- Antes da implantação, registrar SHA/manifesto/backup verificável; congelar escrita ou janela de manutenção quando houver alteração incompatível, testar app+migrations juntos e ter um artefato anterior **compatível com o schema atual** ou correção roll-forward. Se houver necessidade real de restaurar snapshot anterior, exigir aprovação explícita, destino isolado, reconciliação de escrita pós-snapshot e tombstones, validação antes de qualquer promoção; RPO pode perder alterações. Nunca executar downgrade destrutivo ou reabrir acesso público apenas para recuperar disponibilidade.

### Identidade do snapshot local sem commit

O gate imprime SHA-256 determinístico dos caminhos e bytes copiados (ordem canônica, comprimento de caminho/conteúdo explícito, sem .env real, Git, dados ou artefatos ignorados). No desenvolvimento, compara os mesmos caminhos/bytes da árvore local antes e após todas as verificações, sem recopiar alterações intermediárias; qualquer drift, alteração de HEAD ou inventário durante a leitura bloqueia o resultado. Preserve o hash no relatório privado e repita a gate se houver edição posterior. O SHA não é certificação de deploy nem substitui o SHA Git de uma release commitada.

#### Representação alternativa do pack Dockerfile

Em 26/12/2026, o endpoint oficial do pack Dockerfile retornou YAML no lugar do JSON pinado; o gate bloqueou por integridade. Foi confirmada a fonte oficial, os sete IDs, severidades, linguagens e semântica de detecção comparando cada regra com seu endpoint oficial individual (7/7), além dos avisos de origem e licença. O SHA-256 original do JSON foi preservado; a representação YAML possui SHA-256 exato adicional e validação dos sete IDs e avisos de licença/origem, mantendo 99 regras únicas. O YAML é analisado por loader seguro na imagem CE pinada, sem rede ou mount de fontes, e consumido em bytes originais. Qualquer outra alteração de hash/ID bloqueia. As regras regidas pela Semgrep Rules License v1.0 (https://semgrep.dev/legal/rules-license/) ficam apenas em cópia temporária para uso interno; não são commitadas, distribuídas nem anexadas como artefato.

#### Representação YAML equivalente do registry (27/12/2026)

O pack docker-compose passou a retornar YAML (SHA-256 8dc7566bedd17683aca81eb5047b016375a24fbbd9fe59d38555afc8747433d1) em vez do JSON aprovado; as seis regras foram comparadas, campo por campo, com os seis endpoints oficiais individuais, com igualdade integral, IDs, linguagens, severidade, origem e licença preservados. O pack JavaScript também alternou para YAML (SHA-256 745b13761f38588a36695be1da76b251369d4f6f61c22122a21e4386eae46b90). A reconstrução compacta exata do JSON original, adicionando somente o campo informativo de nível superior missed previamente verificado nos documentos JSON, reproduziu os hashes já fixados dos dois packs (respectivamente 0 e 242). Os demais valores verificados nos originais foram React 1, Dockerfile 20 e GitHub Actions 0. Nenhum pin SHA original foi alterado.

A variante genérica aceita somente MIME YAML, documento contendo exclusivamente rules, parser seguro em imagem pinada isolada sem rede e sem montagem do projeto, limites de bytes/eventos/profundidade/memória/tempo, rejeição de aliases, anchors, tags explícitas e chaves duplicadas. A representação compacta reconstruída precisa coincidir byte a byte (SHA-256) com o JSON aprovado, incluindo todos os campos de todas as regras e avisos de licença. A alteração de um byte semântico ou qualquer metadado inesperado é bloqueada. A exceção de bytes YAML Dockerfile previamente inspecionada continua restrita ao hash antigo, sete IDs e origem/licença; não se amplia para outros hashes. As regras permanecem temporárias, privadas e fora do repositório, sem alterar a cobertura obrigatória de 99 regras.

### Validação da migração consolidada

A versão candidata contém seis migrations históricas imutáveis e uma única migration de atualização em `supabase/migrations/20261231031142_security_release_atomic.sql`. Os oito SQLs que compunham a atualização permanecem, byte a byte, em `tests/fixtures/dwya-migrations-20261230/` para reproduzir os testes por estágio; **não** são migrations ativas e não devem ser aplicados separadamente.

O helper dos testes verifica o inventário, os hashes dos originais e a recomposição da migration consolidada. A consolidação remove somente delimitadores transacionais externos redundantes e coloca o lock de reconciliação canonical dentro do bloco que valida e atualiza os registros. Os testes sintéticos de equivalência, guarda tardia e falha do histórico não substituem a prova com o CLI e PostgreSQL reais, nem a revisão do SHA que será publicado.

Antes de qualquer rollout, compare histórico remoto e seis versões anteriores, confirme o SQL exato, execute dry-run e valide a cópia restaurada. Se houver falha ou resultado de commit desconhecido, mantenha a manutenção e confira schema, dados e histórico sem mutação antes de decidir. Não reexecute a migration às cegas, não ajuste o ledger manualmente e nunca volte o backend legado sobre um schema incompatível.
