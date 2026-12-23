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
