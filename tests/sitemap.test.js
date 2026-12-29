import test from 'node:test';
import assert from 'node:assert/strict';
import { createSitemapHandler } from '../server/sitemap.js';

async function fixture(handler,run){
 const server=handler.listen(0,'127.0.0.1');
 await new Promise(resolve=>server.once('listening',resolve));
 const request=(url='',options)=>fetch('http://127.0.0.1:'+server.address().port+'/sitemap.xml'+url,options);
 try{await run(request);}finally{await new Promise(resolve=>server.close(resolve));}
}
const urls=xml=>[...xml.matchAll(/<loc>(.*?)<\/loc>/g)].map(x=>x[1]);
test('sitemap uses canonical host and configured public projection only; suspension removes it without stale cache',async()=>{
 let visible=true;const calls=[];
 const handler=createSitemapHandler(async username=>{calls.push(username);return visible?{published:{username,secret:'PRIVATE-SENTINEL'}}:null;},{username:'dan',isVercel:false});
 await fixture(handler,async request=>{
  const first=await request('?username=other',{headers:{host:'evil.example'}});
  assert.equal(first.status,200);assert.match(first.headers.get('content-type'),/application\/xml/);assert.match(first.headers.get('cache-control'),/no-store/);
  const text=await first.text();assert.deepEqual(urls(text),['https://www.dwya.lat/','https://www.dwya.lat/dan']);
  assert.ok(!text.includes('PRIVATE-SENTINEL'));
  visible=false;
  const second=await request();assert.equal(second.status,200);assert.deepEqual(urls(await second.text()),['https://www.dwya.lat/']);assert.match(second.headers.get('cache-control'),/no-store/);
  assert.deepEqual(calls,['dan','dan']);
  const head=await request('',{method:'HEAD'});assert.equal(head.status,200);assert.equal(await head.text(),'');
  const post=await request('',{method:'POST'});assert.equal(post.status,405);assert.equal(post.headers.get('allow'),'GET, HEAD');
 });
});
test('sitemap fails closed on unavailable projection, wrong owner and invalid configured username',async()=>{
 await fixture(createSitemapHandler(async()=>{throw new Error('PRIVATE-PROVIDER-SENTINEL');},{username:'dan',isVercel:false}),async request=>{
  const r=await request();assert.equal(r.status,503);assert.match(r.headers.get('cache-control'),/no-store/);assert.ok(!(await r.text()).includes('PRIVATE-PROVIDER-SENTINEL'));
 });
 await fixture(createSitemapHandler(async()=>({published:{username:'other'}}),{username:'dan',isVercel:false}),async request=>assert.deepEqual(urls(await (await request()).text()),['https://www.dwya.lat/']));
 let calls=0;
 await fixture(createSitemapHandler(async()=>{calls++;},{username:'https://evil.example',isVercel:false}),async request=>{
  assert.deepEqual(urls(await(await request()).text()),['https://www.dwya.lat/']);assert.equal(calls,0);
 });
});
test('sitemap has bounded per-client and process ingress before projector',async()=>{
 let calls=0;
 await fixture(createSitemapHandler(async()=>{calls++;return null;},{username:'dan',isVercel:false,clientLimit:1,processLimit:3}),async request=>{
  assert.equal((await request()).status,200);const denied=await request('',{headers:{'x-vercel-forwarded-for':'192.0.2.15','x-forwarded-for':'192.0.2.16'}});
  assert.equal(denied.status,429);assert.match(denied.headers.get('cache-control'),/no-store/);assert.ok(denied.headers.get('retry-after'));assert.equal(calls,1);
 });
});
