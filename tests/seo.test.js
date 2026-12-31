import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { privateDocument, notFoundDocument, profileDocument, adminDocument } from '../server/page-shell.js';

const html = await readFile('index.html', 'utf8');
const canonicals = value => [...value.matchAll(/<link rel="canonical" href="([^"]+)"/g)].map(match=>match[1]);

test('home has one canonical, brand schema and meaningful server-readable content', () => {
  assert.deepEqual(canonicals(html), ['https://www.dwya.lat/']);
  const schema=JSON.parse(html.match(/<script type="application\/ld\+json">([^<]+)<\/script>/)[1]);
  assert.equal(schema['@type'],'WebSite');
  assert.equal(schema.name,'dwya');
  assert.equal(schema.url,'https://www.dwya.lat/');
  assert.match(html,/<h1>dwya<\/h1>/);
  assert.match(html,/<meta name="description"/); assert.doesNotMatch(html.match(/<body>[\s\S]*<\/body>/)[0],/Seu perfil, todos os seus links/);
});
test('auth, administration and missing profiles strip home metadata and fallback content', () => {
  for(const page of [privateDocument(html),adminDocument(html),notFoundDocument(html)]) {
    assert.match(page,/name="robots" content="noindex, nofollow"/);
    assert.deepEqual(canonicals(page),[]);
    assert.doesNotMatch(page,/application\/ld\+json|data-dwya-fallback|og:type" content="website"/);
  }
});
test('public profile maintains its own canonical and title, without home metadata', () => {
  const page=profileDocument(html,{name:'Demo',seo:{title:'Demo',description:'Public profile'}},'demo','https://www.dwya.lat');
  assert.deepEqual(canonicals(page), ['https://www.dwya.lat/demo']);
  assert.match(page,/<title>Demo<\/title>/);
  assert.equal([...page.matchAll(/name="description"/g)].length,1);
  assert.doesNotMatch(page,/application\/ld\+json|data-dwya-fallback|name="robots" content="noindex/);
});


test('published fallback exposes useful content, never hidden links or drafts, and encodes all untrusted text', () => {
  const name = 'Demo </title><script>alert(1)</script>';
  const profile = {
    name, username:'demo', role:'Designer', bio:'<img src=x onerror=alert(1)>', avatar:'/images/avatar.webp',
    appearance:{defaultTheme:'dark', accent:'red; background:url(https://evil.example)'},
    seo:{title:'SEO "onload="alert(1)',description:'',image:'/api/profile-settings/media/11111111-1111-1111-1111-111111111111/22222222-2222-2222-2222-222222222222.webp'},
    links:[
      {title:'Visible link <svg>',subtitle:'Visible',url:'https://example.com/?q=hello&x=world',visible:true,icon:'link'},
      {title:'private marker',url:'https://PRIVATE.example/',visible:false},
      {title:'unsafe marker',url:'javascript:alert(1)',visible:true},
      {title:'unsafe creds',url:'https://name:pass@example.com',visible:true},
    ],
  };
  const page = profileDocument(html,profile,'demo','https://www.dwya.lat');
  assert.match(page,/<div id="root" data-dwya-ssr-profile>/);
  assert.match(page,/<main[^>]+itemtype="https:\/\/schema.org\/ProfilePage"/);
  assert.match(page,/<section[^>]+itemprop="mainEntity"[^>]+itemtype="https:\/\/schema.org\/Person"/);
  assert.match(page,/<span itemprop="name">Demo &lt;\/title&gt;&lt;script&gt;alert\(1\)&lt;\/script&gt;<\/span>/);
  assert.match(page,/name="description" content="&lt;img src=x onerror=alert\(1\)&gt;"/);
  assert.match(page,/href="https:\/\/example.com\/\?q=hello&amp;x=world"/);
  assert.match(page,/rel="noopener noreferrer ugc nofollow"/);
  assert.match(page,/property="og:image" content="https:\/\/www.dwya.lat\/images\/avatar.webp"/);
  assert.match(page,/name="twitter:title"/);
  assert.match(page,/href="\/ajuda\/denunciar\?perfil=demo"/);
  assert.doesNotMatch(page,/private marker|unsafe marker|unsafe creds|PRIVATE\.example|javascript:|\/api\/profile-settings\/media|onerror=alert\(1\)>|<script>alert|https:\/\/evil\.example/);
});

test('invalid canonical origin never inserts an external URL, and missing descriptions are meaningful', () => {
  const page = profileDocument(html,{name:'Demo',seo:{title:'',description:''}},'demo','https://bad.example/path');
  assert.equal(canonicals(page).length,0);
  assert.match(page,/name="description" content="Conheça o perfil de Demo \(@demo\) no dwya\."/);
  assert.doesNotMatch(page,/bad\.example/);
});

test('long malformed shells fail closed, with bounded linear delimiter scans', () => {
  const malformed = [
    '<!--site-meta-->'.repeat(80_000),
    '<!--site-meta--><!--/site-meta-->' + '<!--home-fallback-->'.repeat(80_000),
    '<!--site-meta--><!--/site-meta--><!--home-fallback--><!--/home-fallback-->' + '<title>'.repeat(80_000),
  ];
  for (const input of malformed) {
    const start = performance.now();
    assert.throws(() => privateDocument(input), /Invalid page shell/);
    assert.ok(performance.now()-start < 2_000, 'malformed delimiter scan must not backtrack');
  }
  const long = html.replace('<!--site-meta-->', '<!--site-meta-->' + 'x'.repeat(2_000_000));
  assert.doesNotMatch(privateDocument(long), /x{100}/);
});
