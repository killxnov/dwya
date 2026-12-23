# SEO da marca dwya — 23/12/2026

Objetivo: melhorar a relevância para a consulta pela marca "dwya", não prometer posição ou prazo. A consulta pública também encontra resultados antigos com a mesma sigla, e a nova propriedade ainda está consolidando a indexação.

## Alterações locais

- Home com título e descrição específicos, canonical HTTPS www, Open Graph/Twitter, JSON-LD WebSite com nome dwya e domínio alternativo dwya.lat.
- HTML de fallback antes do JavaScript, preservando somente a marca e o login; sem legenda visível, conforme aprovado pelo Dan. Fundo animado mantido. O HTML dos perfis e áreas privadas remove completamente esse fallback e os metadados da home.
- Favicon monocromático e imagem social própria 1200 × 630.
- Shell de autenticação gerado no build em assets/auth-shell.html, com meta noindex e sem canonical da home. As proteções existentes permanecem.
- Links de usuários marcados UGC/nofollow, sem mudar aparência ou destino.
- robots.txt, sitemap.xml e verificação Google preservados; não enumeratei dados de terceiros.

## Search Console

Propriedade https://www.dwya.lat/ acessível. O envio de /dan como sitemap tinha erro porque era HTML. Submeti sitemap.xml: sucesso e 2 páginas descobertas. Descoberta não equivale a indexação.

## Evidências e próximo passo

62/62 testes locais e build; shell privado validado e visual desktop em prévia loopback. A prévia isolada não usa o Cloud. Depois de aprovação e deploy, solicitar uma indexação da home pela inspeção de URL, sem repetição desnecessária. Acompanhar cobertura, consulta dwya, impressões, cliques e posição média. Nenhum link comprado, tráfego artificial ou garantia de posição.

Fontes: [Nomes de sites](https://developers.google.com/search/docs/appearance/site-names?hl=pt-BR), [Guia SEO](https://developers.google.com/search/docs/fundamentals/seo-starter-guide), [Solicitar novo rastreamento](https://developers.google.com/search/docs/crawling-indexing/ask-google-to-recrawl).
