# dwya.lat

Plataforma autoral de identidade digital desenvolvida por Daniel Batista dos Santos, estudante de Análise e Desenvolvimento de Sistemas (ADS) pela PUCRS Online.

[Site oficial](https://dwya.lat) · [Case no portfólio](https://dwyaport.vercel.app/insights/dwya) · [LinkedIn](https://www.linkedin.com/in/bdans/)

![Prévia da página inicial da plataforma](docs/home.png)

## Demonstração de uso

![Fluxo de acesso, edição e publicação em um perfil de exemplo](docs/demonstracao.gif)

Capturas reais do modo local isolado, com perfil de demonstração. A gravação mostra a edição e a publicação do nome, confirmadas no perfil público. A autenticação de produção utiliza Supabase.

## Objetivo

O dwya concentra a apresentação pessoal, a biografia e os principais links de uma pessoa em uma página pública com endereço próprio. A interface editorial permite organizar informações, personalizar a aparência e atualizar o perfil de maneira responsiva.

O desafio de desenvolvimento envolve coordenar a experiência pública com a área autenticada, publicar alterações de forma consistente e manter os dados privados isolados dos perfis publicados.

## Funcionalidades

- Cadastro por username, e-mail e senha quando habilitado, com confirmação de e-mail.
- Login por username ou e-mail.
- Perfil público com identidade, avatar, links, biografia, disponibilidade, metadados de compartilhamento e tema personalizável.
- Editor privado para organizar links, imagens, cores, efeitos e informações de perfil.
- Barra de salvamento exibida quando há alterações pendentes. Ao salvar, o editor persiste o rascunho e solicita a publicação; a confirmação indica que as alterações foram aplicadas.
- Prévia privada e rotas públicas geradas por username.
- Validação de entradas e tratamento de arquivos de imagem com conversão para WebP.

## Arquitetura

| Camada | Tecnologia e responsabilidade |
| --- | --- |
| Interface | React 19, Vite 6, CSS e WebGL para componentes, temas, edição e animações. |
| API | Node.js e Express 5, com endpoints HTTP e adaptação para Vercel Functions. |
| Autenticação | Supabase Auth, cookies HTTP-only, JWS/JWE via jose e proteção contra CSRF. |
| Persistência | PostgreSQL no Supabase, migrações SQL e políticas Row Level Security por proprietário. |
| Mídia | Supabase Storage e Sharp para validação e conversão de arquivos. |
| Validação | Zod e testes automatizados de autenticação, publicação, sessão, regras de username e aparência. |
| Desenvolvimento local | SQLite em modo legado de proprietário único, útil para testes isolados. |

Fluxo de edição:

1. A pessoa autentica-se pelo formulário de login.
2. A API carrega os dados do próprio perfil e verifica as permissões.
3. O editor identifica alterações e valida os campos.
4. O salvamento envia o rascunho e, após confirmação, solicita a publicação.
5. A API pública consulta o perfil publicado por username.

## Executar localmente

Requisitos: Node.js 22.13 ou superior e npm.

```bash
npm ci
npm test
npm run build
```

Para iniciar o servidor de desenvolvimento no modo isolado, copie o arquivo .env.example para .env e preencha apenas as configurações necessárias ao modo local descrito ao final deste documento.

```bash
npm run dev
```

O endereço local padrão é http://localhost:3000. Para desenvolver integrado ao Supabase, utilize um ambiente de teste independente.

## Configuração da produção

A aplicação é preparada para Vercel Functions com Supabase Auth, PostgreSQL e Storage. Aplique as migrações de supabase/migrations no ambiente correspondente e configure as variáveis necessárias no painel de hospedagem.

| Variável | Finalidade |
| --- | --- |
| SUPABASE_URL | Endereço do projeto Supabase. |
| SUPABASE_PUBLISHABLE_KEY | Chave publicável usada pelas operações com RLS. |
| SUPABASE_SECRET_KEY | Credencial privilegiada usada exclusivamente no servidor em operações que exigem esse acesso. |
| SESSION_COOKIE_KEY | Segredo independente por ambiente para assinatura, criptografia e proteção da sessão. |
| APP_ORIGIN | Origem HTTPS exata da aplicação. |
| ENABLE_PUBLIC_SIGNUP | Habilita o cadastro público quando a configuração necessária está disponível. |
| SITE_ADMIN_IDS | Configuração privada do servidor para administradores autorizados. |

O arquivo .env.example serve como modelo de configuração. Preencha segredos apenas no ambiente local ignorado pelo Git ou no painel de variáveis protegidas. A chave de sessão deve ter 32 bytes aleatórios em base64url.

Para habilitar cadastro, configure a confirmação de e-mail por código com o modelo em supabase/templates/confirmation.html e valide o fluxo em ambiente de teste antes de permitir novos usuários.

## Segurança e privacidade

As APIs de escrita verificam autenticação, origem e token CSRF. A sessão do Supabase é encapsulada com assinatura JWS (HS256) e criptografia JWE (AES-256-GCM), com chaves derivadas separadamente. As migrações incluem políticas RLS para rascunhos e perfis, e a publicação é tratada por uma operação transacional do banco.

Uploads são limitados, validados e convertidos para WebP. Os arquivos de mídia publicados no Storage podem ser acessados por URL. Use apenas imagens destinadas a divulgação em perfis públicos.

A suíte de testes inclui contas, autenticação, sessão, username, compatibilidade dos ícones, aparência, rascunho e servidor local.

## Organização do código

- src/ — interface React e editor de perfis.
- server/ — API, autenticação, validação, sessão e integração Supabase/SQLite.
- api/ — funções e renderização server-side em Vercel.
- supabase/ — migrações e modelo de confirmação de cadastro.
- tests/ — testes automatizados.

## Desenvolvimento e ferramentas

O projeto é mantido com Git e GitHub. Vercel e Supabase integram o ambiente de produção. ChatGPT e Codex são ferramentas de apoio à pesquisa, documentação e revisão técnica.

Autor: [Daniel Batista dos Santos](https://github.com/killxnov) · [Portfólio](https://dwyaport.vercel.app/).

---

## Documentação do modo local legado

### Primordial (modo local legado)

Perfil pessoal e central de links com estética monocromática, liquid glass e painel privado. A proposta segue o formato de páginas de perfil como [zyo.se](https://zyo.se) e [guns.lol](https://guns.lol): uma identidade pessoal, com fundo imersivo e todos os seus links em um lugar.

Aplicação de proprietário único, construída com React, Vite, Express e SQLite real. Imagens e fontes são locais; o perfil não depende de serviços externos para carregar. Não há cadastro público, senha padrão ou botão de administração no perfil.

### Executar localmente

Requer Node.js **22.13 ou superior**; recomendamos Node.js 24 LTS. No Node 22, `node:sqlite` pode exibir um aviso de API experimental.

```powershell
npm ci
Copy-Item .env.example .env
```

Preencha `ADMIN_EMAIL` e `ADMIN_PASSWORD` no `.env`. A senha deve ter pelo menos 14 caracteres; use uma senha longa e exclusiva gerada por um gerenciador de senhas. O `.env` é ignorado pelo Git e não é incluído no build nem no Docker.

```powershell
npm run admin:create
npm run dev
```

Abra o perfil em **http://localhost:3000** e o painel em **http://localhost:3000/perfil**. Depois de criar a conta, apague o valor de `ADMIN_PASSWORD` do `.env`. O servidor usa o hash persistido no banco, não a senha do ambiente.

O primeiro acesso cria automaticamente `data/profile.sqlite` e o diretório `data/uploads`. O conteúdo inicial é um perfil fictício; substitua nome, biografia, foto e links pelo painel. As redes iniciais apontam para as páginas gerais dos serviços, e o e-mail é `hello@example.com`.

## Usar o painel

- **Meu perfil:** nome, usuário, descrição, biografia, localização, foto e disponibilidade.
- **Redes e links:** adicionar, excluir, editar, ocultar e reordenar com os botões de seta, utilizáveis pelo teclado. Escolha entre ícones de biblioteca ou envie uma imagem. Links podem ser destacados em um cartão maior.
- **Aparência:** tema padrão, cor de fundo de cada tema, cor dos detalhes, banner, enquadramentos verticais independentes para computador e celular, gradiente, opacidade e desfoque do vidro. Remova o banner para usar apenas cor sólida.
- **Efeitos:** nenhum, chuva, neve ou esferas; quantidade, velocidade, tamanho e opacidade.
- **Compartilhamento:** título, descrição e imagem Open Graph. Use uma imagem de 1200 × 630 px para uma prévia convencional.

**Salvar rascunho** grava as mudanças no servidor sem alterar o perfil público. **Prévia** mostra o estado atual do editor, inclusive alterações ainda não salvas. **Publicar** salva e publica o conteúdo após a confirmação no painel. O rascunho salvo também pode ser visto em `/admin/preview`, com autenticação.

O navegador avisa ao sair com alterações não salvas. A preferência de tema do visitante fica no `localStorage`; todo o conteúdo do perfil, rascunhos, credenciais e sessões fica no servidor. A preferência do visitante prevalece sobre o tema padrão definido pelo proprietário.

## Variáveis de ambiente

| Variável | Uso |
| --- | --- |
| `PORT` | Porta HTTP interna; padrão `3000`. |
| `DATA_DIR` | Diretório persistente do SQLite e uploads; padrão `./data`. |
| `APP_ORIGIN` | URL pública exata, sem barra final, por exemplo `https://perfil.exemplo.com`. Obrigatória com HTTPS em produção; usada para proteger as requisições e gerar URLs de compartilhamento. Em desenvolvimento, deixe vazia para usar a origem local. |
| `TRUST_PROXY` | Quantidade exata de proxies confiáveis entre o visitante e o app. Use `1` com o Caddy fornecido. Não habilite com o servidor diretamente exposto sem proxy. |
| `DOMAIN` | Apenas no Docker Compose/Caddy: domínio sem protocolo, por exemplo `perfil.exemplo.com`. |
| `ADMIN_EMAIL` | E-mail para o comando de criação ou recuperação da conta. |
| `ADMIN_PASSWORD` | Senha para esse comando; remova após o uso. Não é necessária durante a execução do servidor. |
| `NODE_ENV` | `production` em produção. `npm start` também ativa o modo de produção. |

Não há segredos em variáveis `VITE_*`, senha fixa no código ou chave de sessão que precise ser enviada ao cliente. As sessões usam tokens aleatórios fortes; apenas seus hashes ficam no SQLite.

### Publicar com domínio próprio — Docker + HTTPS

Requer uma máquina com Docker Compose, volume persistente e portas 80/443 disponíveis. Aponte o registro DNS A (e AAAA, se aplicável) do domínio para essa máquina.

1. Configure no `.env`:

   ```dotenv
   APP_ORIGIN=https://perfil.seudominio.com
   DOMAIN=perfil.seudominio.com
   ADMIN_EMAIL=seu-email@seudominio.com
   ADMIN_PASSWORD="SUBSTITUA_POR_UMA_SENHA_LONGA_E_EXCLUSIVA"
   ```

2. Construa o app e crie o proprietário no volume de produção:

   ```sh
   docker compose build profile
   docker compose --profile tools run --rm admin
   ```

3. Remova `ADMIN_PASSWORD` do `.env` e inicie:

   ```sh
   docker compose up -d profile caddy
   ```

O Caddy faz o proxy e obtém o certificado HTTPS. O app roda como usuário sem privilégios; o SQLite e os uploads ficam no volume `profile-data`. O perfil abre no domínio raiz e o editor pessoal em `/perfil`. A emissão do certificado exige DNS correto e acesso às portas 80/443. O serviço auxiliar `admin` só roda explicitamente com o perfil `tools`.

O arquivo Compose está preparado para hospedagem, mas a imagem Docker e a emissão de certificados não foram executadas no ambiente de desenvolvimento desta entrega.

### Hospedagem Node.js sem Docker

```sh
npm ci
npm run build
npm run admin:create
npm start
```

Configure `APP_ORIGIN`, um disco persistente para `DATA_DIR` e um proxy HTTPS. O servidor recusa iniciar em produção sem uma origem HTTPS. Ajuste `TRUST_PROXY` para a topologia real da hospedagem. Mantenha somente o proxy exposto à internet. Use um gerenciador de processos da plataforma para reinícios automáticos.

Este projeto precisa de um processo Node.js persistente e disco gravável. Hospedagem puramente estática ou funções com disco efêmero não preservam o SQLite e os uploads. Para várias réplicas, seria necessário migrar banco, sessões e imagens para serviços compartilhados; a configuração fornecida usa uma instância.

## Segurança e manutenção

- Senhas derivadas com `scrypt`, sal individual e comparação em tempo constante.
- Sessões de 12 horas, revogadas no logout, em cookies `HttpOnly` e `SameSite=Strict`. Produção usa `Secure` e prefixo `__Host-`.
- Rotas administrativas protegidas no servidor; mutações exigem a origem correta e token CSRF.
- Limite de tentativas por IP e por e-mail. Contadores por e-mail persistem no SQLite.
- Validação de conteúdo com Zod; links aceitam somente HTTP, HTTPS e `mailto`. Links públicos abrem com `noopener noreferrer`.
- Uploads autenticados, até 8 MB e 40 megapixels. Aceita JPG, PNG, WebP e AVIF; valida a decodificação e reprocessa com Sharp para WebP, retirando metadados. SVG, GIF e imagens animadas não são aceitos. Ícones personalizados usam os mesmos formatos raster seguros.
- Arquivos enviados recebem nomes aleatórios e ficam públicos somente em `/uploads`. **Não envie imagens confidenciais:** rascunhos são privados, mas quem já conhece a URL de uma imagem pode acessá-la.
- Remover ou substituir uma imagem desassocia o arquivo do perfil; não apaga o arquivo físico, preservando possíveis referências do perfil publicado. Para limpeza, remova somente arquivos sem referência no rascunho e na publicação, após backup.
- Helmet, política de conteúdo em produção, bloqueio de frames e ausência de cache nas APIs.
- Metadados renderizados no servidor para prévias de compartilhamento; URLs absolutas vêm de `APP_ORIGIN`.

Para redefinir o acesso, configure temporariamente `ADMIN_EMAIL` e `ADMIN_PASSWORD` no ambiente e execute:

```sh
npm run admin:create -- --reset
```

Isso substitui a conta do proprietário e revoga todas as sessões. No Docker, depois de atualizar temporariamente o `.env`:

```sh
docker compose --profile tools run --rm admin node server/create-admin.js --reset
```

Remova a senha do `.env` após a recuperação.

### Backup

Preserve **o diretório inteiro de dados**, incluindo banco e uploads. Para uma cópia simples e consistente, pare o processo antes de copiar `DATA_DIR`. Com Docker:

```sh
docker compose stop profile
docker compose cp profile:/app/data ./backup-primordial
docker compose start profile
```

Guarde backups fora da máquina e restrinja acesso: o banco contém hashes de senha e sessões. Para restaurar, pare o app e devolva o conteúdo ao diretório/volume, mantendo permissão de escrita do usuário `node` (UID 1000 no container). Não execute `docker compose down -v` se quiser preservar seus dados.

## Verificações

```sh
npm test
npm run build
npm audit
```

A suíte inicia um servidor e banco temporários separados na porta 3197 e cobre autenticação, autorização, origem/CSRF, persistência de rascunhos, publicação, metadados, validação de links e imagens, logout e limitação de login. Ela não modifica o perfil de desenvolvimento.

Também foram verificados no navegador: perfil em desktop e celular, tema claro/escuro, ausência de rolagem horizontal a 390 px, login, edição, rascunho, prévia, publicação, reordenação/ocultação de links, upload e persistência após recarregar.

## Acessibilidade e desempenho

Foco visível, rótulos nos controles, link para pular ao conteúdo, modais com contenção e restauração de foco, avisos acessíveis de sucesso/erro e navegação por teclado. Partículas não capturam cliques, têm quantidade reduzida em telas pequenas, pausam com a aba oculta e são desativadas por `prefers-reduced-motion`. Navegadores sem `backdrop-filter` recebem cartões opacos.

O painel é carregado separadamente da página pública. Fontes Inter WOFF2 são locais e as imagens são otimizadas em WebP. O canvas limita a densidade de pixels em dispositivos móveis. Não há analytics ou rastreamento de terceiros.

## Arquivos principais

```text
src/Profile.jsx       Perfil público
src/Admin.jsx         Painel e login
src/Particles.jsx     Efeitos em canvas
src/styles.css        Temas e layouts responsivos
server/index.js       HTTP, autenticação, APIs, uploads e SEO
server/db.js          SQLite e inicialização
server/schema.js      Validação e conteúdo inicial
server/create-admin.js Criação/recuperação do proprietário
tests/server.test.js  Testes de integração
public/               Imagens e fontes locais
```

## Créditos

Paisagem e retrato de exemplo: [Unsplash — paisagem](https://images.unsplash.com/photo-1464822759023-fed622ff2c3b) e [Unsplash — retrato](https://images.unsplash.com/photo-1472099645785-5658abf4ff4e), distribuídos conforme a [licença Unsplash](https://unsplash.com/license). Substitua-os pelo painel. Fonte [Inter](https://rsms.me/inter/), licença SIL OFL incluída em `public/fonts/OFL.txt`. Ícones [Lucide](https://lucide.dev/), ISC; o símbolo X é desenhado em SVG. As marcas das redes sociais pertencem aos seus respectivos titulares.

Referências de implementação: [segurança em produção no Express](https://expressjs.com/en/advanced/best-practice-security/) e [SQLite no Node.js](https://nodejs.org/api/sqlite.html).
