import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {assertJsonLdHash} from '../scripts/assert-json-ld-hash.mjs';
import express from 'express';
import {rateLimit} from 'express-rate-limit';
import {requestAddress,requestRateLimitOptions} from '../server/request-rate-limits.js';
import {CSP,HSTS_VALUE,PERMISSIONS_POLICY} from '../server/security-headers.js';
import {sanitizePublishedProfile,initialProfile} from '../server/schema.js';
import {safeLinkUrl} from '../src/profile-safety.js';
import {profileDocument,notFoundDocument} from '../server/page-shell.js';

test('CSP pins exact baseline inline JSON-LD hash; Vercel config preserves blocked CI branches',async()=>{
 const html=await readFile('index.html','utf8');
 assert.doesNotThrow(()=>assertJsonLdHash(html));
 const v=JSON.parse(await readFile('vercel.json','utf8')),headers=Object.fromEntries(v.headers.find(h=>h.source==='/(.*)').headers.map(h=>[h.key,h.value]));
 assert.equal(headers['Content-Security-Policy'],CSP);assert.equal(headers['Strict-Transport-Security'],HSTS_VALUE);assert.equal(headers['Permissions-Policy'],PERMISSIONS_POLICY);
 assert.equal(v.git.deploymentEnabled['ci/security-hotfix'],false);assert.equal(v.git.deploymentEnabled['ci/security-validation'],false);
 assert.doesNotMatch(CSP,/script-src[^;]*unsafe-inline/);assert.match(CSP,/object-src 'none'/);
});
test('published projection strips hidden/private/unsafe data and escapes SSR without requiring migration',async()=>{
 const p=structuredClone(initialProfile);p.username='demo';p.name='<script>sentinel</script>';p.bio='Public <b>text</b>';p.seo.description='';p.avatar='//evil.invalid/a';p.extra='PRIVATE_SENTINEL';
 p.links[0].visible=false;p.links[0].title='PRIVATE_SENTINEL';p.links[1].url='javascript:alert(1)';p.links[2].url='https://user:pass@evil.invalid/';
 p.links[3].url='http://example.test/legacy';p.links[3].title='Legacy visible';
 const projected=sanitizePublishedProfile(p,'demo');assert.ok(projected);assert.equal(projected.avatar,'');assert.ok(!JSON.stringify(projected).includes('PRIVATE_SENTINEL'));assert.ok(!JSON.stringify(projected).includes('evil.invalid'));
 const html=profileDocument(await readFile('index.html','utf8'),projected,'demo','https://www.dwya.lat');
 assert.match(html,/data-dwya-ssr-profile/);assert.match(html,/&lt;script&gt;sentinel/);assert.match(html,/http:\/\/example.test\/legacy/);assert.doesNotMatch(html,/PRIVATE_SENTINEL|javascript:alert|evil\.invalid/);
 assert.match(html,/name="description" content="Public &lt;b&gt;text&lt;\/b&gt;"/);
 assert.equal(sanitizePublishedProfile(p,'someone-else'),null);
 assert.equal(safeLinkUrl('mailto:user@example.test?subject=x'),'');assert.equal(safeLinkUrl('mailto:user@example.test'),'mailto:user@example.test');
 assert.equal(safeLinkUrl('https://example.test/'+ 'é'.repeat(1000)),'');
});
test('literal shell replacement fails closed on malformed delimiter storms',()=>{
 const before=performance.now();assert.throws(()=>notFoundDocument('<!--site-meta-->'.repeat(80000)),/Invalid page shell/);assert.ok(performance.now()-before<1000);
});
test('trusted IP normalization ignores local forwarded spoofing and groups IPv6 /64',()=>{
 const req=(ip,header)=>({socket:{remoteAddress:ip},get:()=>header});
 assert.equal(requestAddress(req('127.0.0.1','192.0.2.4'),false),'127.0.0.1');
 assert.equal(requestAddress(req('::ffff:192.0.2.7',''),false),'192.0.2.7');
 assert.equal(requestAddress(req('::1','2001:db8::1'),true),requestAddress(req('::1','2001:db8::2'),true));
 assert.equal(requestAddress(req('::1','bad, 192.0.2.1'),true),'unidentified');
});
test('process and client limit before JSON parsing; rejected entries cannot consume CPU/provider calls',async()=>{
 const app=express();let reached=0;
 app.use(rateLimit(requestRateLimitOptions({scope:'process',limit:3,isVercel:false,privateResponse:true})));
 app.use(rateLimit(requestRateLimitOptions({scope:'client',limit:1,isVercel:false,privateResponse:true})));
 app.use(express.json({limit:'120kb',strict:true,inflate:false}));
 app.post('/',(_req,res)=>{reached++;res.json({ok:true});});
 const s=app.listen(0,'127.0.0.1');await new Promise(r=>s.once('listening',r));
 try{
  const base='http://127.0.0.1:'+s.address().port;
  assert.equal((await fetch(base,{method:'POST',headers:{'content-type':'application/json'},body:'{}'})).status,200);
  const r=await fetch(base,{method:'POST',headers:{'content-type':'application/json','x-forwarded-for':'192.0.2.2'},body:'{broken'});
  assert.equal(r.status,429);assert.match(r.headers.get('cache-control'),/no-store/);assert.ok(r.headers.get('retry-after'));assert.equal(reached,1);
 }finally{await new Promise(r=>s.close(r));}
});

test('HTML-aware CSP assertion handles whitespace closings and rejects additional inline or malformed scripts',async()=>{
 const html=await readFile('index.html','utf8');
 assert.doesNotThrow(()=>assertJsonLdHash(html.replace('</script>','</script >')));
 assert.doesNotThrow(()=>assertJsonLdHash(html.replace('</script>','</ScRiPt >')));
 const inserts=[
  '<script>globalThis.fixture=1</script >',
  '<script data-src="/not-an-external.js">globalThis.fixture=1</script >',
  '<script src="/fixture.js">globalThis.fixture=1</script >',
  '<template><script>globalThis.fixture=1</script ></template>',
  '<svg><script>globalThis.fixture=1</script ></svg>',
  '<script>unterminated'
 ];
 for(const insertion of inserts)assert.throws(()=>assertJsonLdHash(html.replace('</head>',insertion+'</head>')));
 assert.throws(()=>assertJsonLdHash(html.replace('"name":"dwya"','"name":"different"')));
 assert.throws(()=>assertJsonLdHash(html.replace('</script>','')));
});