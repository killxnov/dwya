import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import express from 'express';
import helmet from 'helmet';
import { once } from 'node:events';
import { CSP, JSON_LD_HASH, HSTS_VALUE, PERMISSIONS_POLICY, helmetSecurityOptions, assertJsonLdHash } from '../server/security-headers.js';

const config=JSON.parse(await readFile(new URL('../vercel.json',import.meta.url),'utf8'));
const html=await readFile(new URL('../index.html',import.meta.url),'utf8');
const headers=(route)=>new Map(config.headers.find(rule=>rule.source===route)?.headers.map(h=>[h.key.toLowerCase(),h.value]));
const parseCsp=(value)=>Object.fromEntries(value.split(';').map(x=>x.trim()).filter(Boolean).map(x=>{const [key,...values]=x.split(/\s+/);return [key,values];}));

test('static Vercel headers equal the canonical policy; executable inline scripts are forbidden',()=>{
  const global=headers('/(.*)');
  assert.equal(global.get('content-security-policy'),CSP);
  assert.equal(global.get('permissions-policy'),PERMISSIONS_POLICY);
  assert.equal(global.get('strict-transport-security'),HSTS_VALUE);
  assert.equal(global.get('x-content-type-options'),'nosniff');
  assert.equal(global.get('x-frame-options'),'DENY');
  const csp=parseCsp(CSP);
  assert.deepEqual(csp['script-src'],["'self'",JSON_LD_HASH]);
  assert.deepEqual(csp['script-src-attr'],["'none'"]);
  assert.deepEqual(csp['style-src-attr'],["'unsafe-inline'"]);
  assert.deepEqual(csp['style-src-elem'],["'self'"]);
  assert.deepEqual(csp['object-src'],["'none'"]);
  assert.deepEqual(csp['frame-ancestors'],["'none'"]);
  assert.deepEqual(csp['connect-src'],["'self'"]);
});

test('intentional JSON-LD hash remains valid; build gate catches unintended inline-script edits',()=>{
  assert.doesNotThrow(()=>assertJsonLdHash(html));
  assert.throws(()=>assertJsonLdHash(html.replace('"alternateName":"dwya.lat"','"alternateName":"changed"')),/JSON-LD changed/);
  assert.throws(()=>assertJsonLdHash(html.replace('</body>','<script type="application/ld+json">{}</script></body>')),/exactly one/);
});

test('new legal and recovery pages resolve ahead of username routing and stay noindex until approval',()=>{
  const end=config.rewrites.findIndex(r=>r.source==='/:username');
  for(const route of ['/recuperar-senha','/privacidade','/termos']){
    const index=config.rewrites.findIndex(r=>r.source===route);
    assert.ok(index>=0 && index<end);
    assert.equal(config.rewrites[index].destination,'/assets/auth-shell.html');
  }
  for(const route of ['/admin/:path*','/login','/signin','/logout','/perfil/:path*','/signup','/gerenciar-site','/recuperar-senha','/privacidade','/termos','/assets/auth-shell.html']){
    const h=headers(route);
    assert.equal(h.get('cache-control'),'private, no-store',route);
    assert.equal(h.get('x-robots-tag'),'noindex, nofollow',route);
    assert.equal(h.get('referrer-policy'),'no-referrer',route);
  }
});

test('published media retains URL via same-origin gateway and preview cannot reference hardcoded production Storage',()=>{
  const media=config.rewrites.findIndex(x=>x.source==='/media/:owner/:file');
  assert.ok(media>=0);
  assert.equal(config.rewrites[media].destination,'/api?route=media/:owner/:file');
  assert.equal(config.rewrites[media+1].source,'/media/:path*');
  assert.equal(config.rewrites[media+1].destination,'/api/not-found');
  assert.ok(config.rewrites.every(x=>x.destination.startsWith('/')&&!x.destination.startsWith('//')));
  assert.equal(headers('/media/:path*').get('cache-control'),'no-store');
  assert.equal(headers('/media/:path*').get('x-robots-tag'),undefined);
  assert.equal(config.functions['api/index.js'].maxDuration,30);
  for(const file of ['api/page.js','api/admin-page.js','api/not-found.js'])assert.equal(config.functions[file].maxDuration,15);
});

test('Helmet production response agrees with Vercel policy; development has no HSTS/CSP for Vite HMR',async()=>{
  const app=express();
  app.use('/secure',helmet(helmetSecurityOptions(true)));
  app.use('/development',helmet(helmetSecurityOptions(false)));
  app.use((_req,res,next)=>{res.set('Permissions-Policy',PERMISSIONS_POLICY);next();});
  app.get(['/secure','/development'],(_req,res)=>res.type('html').send('<h1>Fixture</h1>'));
  const server=app.listen(0,'127.0.0.1');
  await once(server,'listening');
  try {
    const base='http://127.0.0.1:'+server.address().port;
    const secure=await fetch(base+'/secure');
    assert.equal(secure.status,200);
    assert.deepEqual(parseCsp(secure.headers.get('content-security-policy')),parseCsp(CSP));
    assert.equal(secure.headers.get('strict-transport-security'),HSTS_VALUE);
    assert.equal(secure.headers.get('permissions-policy'),PERMISSIONS_POLICY);
    assert.equal(secure.headers.get('x-frame-options'),'DENY');
    await secure.text();
    const dev=await fetch(base+'/development');
    assert.equal(dev.headers.get('content-security-policy'),null);
    assert.equal(dev.headers.get('strict-transport-security'),null);
    assert.equal(dev.headers.get('permissions-policy'),PERMISSIONS_POLICY);
    await dev.text();
  } finally { await new Promise((resolve,reject)=>server.close(err=>err?reject(err):resolve())); }
});
