import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import express from 'express';
import { createRequestBudget, REQUEST_RATE_POLICY } from '../server/request-rate-limits.js';
import { createAdminPageHandler } from '../api/admin-page.js';
import { createPageHandler } from '../api/page.js';

async function withFixture(app, fn){
  const server=app.listen(0,'127.0.0.1');
  await once(server,'listening');
  try { await fn('http://127.0.0.1:'+server.address().port); }
  finally { await new Promise((resolve,reject)=>server.close(err=>err?reject(err):resolve())); }
}
function assertLimited(response, {privateResponse=true}={}){
  assert.equal(response.status,429);
  assert.equal(response.headers.get('cache-control'),'private, no-store');
  assert.ok(Number(response.headers.get('retry-after'))>=1);
  assert.ok(Number(response.headers.get('retry-after'))<=60);
  if(privateResponse)assert.equal(response.headers.get('x-robots-tag'),'noindex, nofollow');
  else assert.equal(response.headers.get('x-robots-tag'),null);
}
const fixtureShell='<html><head><!--site-meta--><!--/site-meta--><title>dwya</title></head><body><div id="root"><!--home-fallback--><!--/home-fallback--></div></body></html>';

test('API limit uses the direct connection and blocks before parsing or handler work',async()=>{
  const app=express();
  let work=0;
  app.use('/api',...createRequestBudget({clientLimit:2,processLimit:8,isVercel:false,privateResponse:true}),express.json());
  app.get('/api/profile',(_req,res)=>{work++;res.json({ok:true});});
  app.post('/api/login',(_req,res)=>{work++;res.json({ok:true});});
  await withFixture(app,async base=>{
    const first=await fetch(base+'/api/profile',{headers:{'X-Forwarded-For':'192.0.2.100'}});
    assert.equal(first.status,200); await first.text();
    const second=await fetch(base+'/api/profile',{method:'HEAD',headers:{'X-Forwarded-For':'192.0.2.101'}});
    assert.equal(second.status,200);
    const denied=await fetch(base+'/api/login',{method:'POST',headers:{'Content-Type':'application/json','X-Forwarded-For':'192.0.2.102','x-vercel-forwarded-for':'198.51.100.9'},body:'{malformed-json'});
    assertLimited(denied);
    assert.equal((await denied.json()).code,'RATE_LIMITED');
    assert.equal(work,2);
  });
});

test('simulated trusted Vercel addresses share their normalized per-IP bucket and finite process budget',async()=>{
  const app=express();
  let work=0;
  app.use(...createRequestBudget({clientLimit:2,processLimit:4,isVercel:true,privateResponse:true}));
  app.get('/api/profile',(_req,res)=>{work++;res.send('ok');});
  await withFixture(app,async base=>{
    const request=ip=>fetch(base+'/api/profile',{headers:{'x-vercel-forwarded-for':ip}});
    for(const ip of ['192.0.2.1','::ffff:c000:201']){
      const response=await request(ip);assert.equal(response.status,200);await response.text();
    }
    const ipDenied=await request('::ffff:192.0.2.1');assertLimited(ipDenied);await ipDenied.text();
    const different=await request('192.0.2.2');assert.equal(different.status,200);await different.text();
    const globallyDenied=await request('192.0.2.3');assertLimited(globallyDenied);await globallyDenied.text();
    assert.equal(work,3);
  });
});

test('standalone admin and profile pages keep separate limits and stop before shell rendering',async()=>{
  const app=express();
  let adminReads=0, publicReads=0;
  const opts={clientLimit:1,processLimit:2,isVercel:false};
  app.use('/admin',createAdminPageHandler(async()=>{adminReads++;return fixtureShell;},createRequestBudget({...opts,privateResponse:true})));
  // No username is supplied: the existing validation rejects before any RPC.
  app.use('/page',createPageHandler(async()=>{publicReads++;return fixtureShell;},createRequestBudget(opts)));
  await withFixture(app,async base=>{
    const adminFirst=await fetch(base+'/admin');assert.equal(adminFirst.status,404);await adminFirst.text();
    const publicFirst=await fetch(base+'/page');assert.equal(publicFirst.status,404);await publicFirst.text();
    const adminDenied=await fetch(base+'/admin');assertLimited(adminDenied);await adminDenied.text();
    const publicDenied=await fetch(base+'/page');assertLimited(publicDenied,{privateResponse:false});await publicDenied.text();
    assert.equal(adminReads,1);assert.equal(publicReads,1);
  });
});

test('production process budgets preserve normal profile/media traffic and reject invalid configuration',()=>{
  assert.ok(REQUEST_RATE_POLICY.api.clientLimit>=300);
  assert.ok(REQUEST_RATE_POLICY.publicPage.clientLimit>=60);
  assert.ok(REQUEST_RATE_POLICY.admin.clientLimit>=30);
  assert.throws(()=>createRequestBudget({clientLimit:0,processLimit:1}),TypeError);
  assert.throws(()=>createRequestBudget({clientLimit:3,processLimit:1}),TypeError);
  assert.throws(()=>createRequestBudget({clientLimit:1,processLimit:2,windowMs:0}),TypeError);
});

test('budget renews locally after a short test-only window',async()=>{
  const app=express();
  app.use(...createRequestBudget({clientLimit:1,processLimit:1,isVercel:false,windowMs:1000,privateResponse:true}));
  app.get('/',(_req,res)=>res.send('ok'));
  await withFixture(app,async base=>{
    const first=await fetch(base);assert.equal(first.status,200);await first.text();
    const denied=await fetch(base);assertLimited(denied);await denied.text();
    await new Promise(resolve=>setTimeout(resolve,1100));
    const again=await fetch(base);assert.equal(again.status,200);await again.text();
  });
});
