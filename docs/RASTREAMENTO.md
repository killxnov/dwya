# Rastreamento e indexação do dwya

- `/robots.txt`: permite rastreadores legítimos, recursos públicos (CSS, JS, fotos, fontes) e `/api/profiles/` necessário à renderização; evita o restante da API.
- `/sitemap.xml`: gerado a cada requisição, inclui a home canônica e, somente se a consulta pública autoritativa permitir, o perfil configurado em `DEFAULT_PROFILE_USERNAME` (padrão `/dan`). Não enumera contas de terceiros, rascunhos ou informações privadas. Se o perfil não estiver disponível, retorna apenas a home; se a consulta falhar temporariamente, retorna 503 sem cache. Atualizar a configuração se o proprietário renomear seu perfil.
- Login, cadastro, logout, editor, prévia e administração continuam com noindex e autenticação quando aplicável. Não bloquear essas páginas pelo robots.txt, pois o crawler precisa conseguir ler o noindex; robots.txt não é um mecanismo de segurança.
- A API recebe X-Robots-Tag noindex, nofollow; o HTML dos perfis públicos permanece indexável.
- robots.txt e sitemap.xml são nomes reservados na aplicação e na migration `20261223160213_reserve_crawler_routes.sql`. A migration deve ser aplicada somente após preflight sem conflitos nas três tabelas. Não renomeia contas nem modifica permissões.

Após publicação, enviar `https://www.dwya.lat/sitemap.xml` no Google Search Console.

Publicação: preflight confirmou zero conflitos nas três tabelas; migration aplicada no projeto dwya e três constraints validadas. O histórico inicial profile_pages tem um timestamp legado divergente entre Git/Cloud; nenhuma correção ou reaplicação foi feita. A versão nova foi alinhada ao timestamp emitido pelo Supabase.
