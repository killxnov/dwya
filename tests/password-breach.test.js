import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {createPasswordBreachChecker} from '../server/password-breach.js';

const sample='Synthetic-only password fixture for test';
const hash=createHash('sha1').update(sample,'utf8').digest('hex').toUpperCase();
const other='A'.repeat(35)===hash.slice(5)?'B'.repeat(35):'A'.repeat(35);
const response=body=>new Response(body,{status:200,headers:{'Content-Type':'text/plain; charset=utf-8'}});

test('HIBP is disabled by default and never contacts a service without explicit boolean opt-in',async()=>{
 let calls=0;
 const never=()=>{calls++;throw new Error('must not call');};
 assert.equal(await createPasswordBreachChecker({fetchImpl:never})(sample),'disabled');
 assert.equal(await createPasswordBreachChecker({enabled:'true',fetchImpl:never})(sample),'disabled');
 assert.equal(calls,0);
});

test('only the exact 5-hex prefix is transmitted with padding, no identity, no body, and no redirects',async()=>{
 let calls=0;
 const check=createPasswordBreachChecker({enabled:true,fetchImpl:async(url,init)=>{
  calls++;
  assert.equal(url,'https://api.pwnedpasswords.com/range/'+hash.slice(0,5));
  assert.equal(init.method,'GET');assert.equal(init.body,undefined);
  assert.equal(init.redirect,'error');assert.equal(init.cache,'no-store');
  assert.equal(init.headers['Add-Padding'],'true');
  assert.equal(init.headers['User-Agent'],'DWYA-Password-Security/1.0');
  assert(init.signal instanceof AbortSignal);
  assert(!JSON.stringify([url,init]).includes(sample));
  assert(!JSON.stringify([url,init]).includes(hash));
  return response(other+':123\r\n'+hash.slice(5)+':17\r\n');
 }});
 assert.equal(await check(sample),'compromised');
 assert.equal(calls,1);
});

test('nonmatching hashes and zero-count padded matches do not block a password',async()=>{
 const check=createPasswordBreachChecker({enabled:true,fetchImpl:async()=>response(other+':17\n'+hash.slice(5)+':0\n')});
 assert.equal(await check(sample),'safe');
});

test('provider errors, blank or malformed data, invalid response types, and oversized responses fail closed',async()=>{
 for(const get of [
  ()=>new Response('service down',{status:503}),()=>new Response('bad',{status:200}),
  ()=>response(''),()=>response(other+':invalid'),()=>response(other+':1\nmalformed'),
  ()=>response(other+':1\n\n'),()=>{throw new Error('secret fixture error');}
 ]){
  assert.equal(await createPasswordBreachChecker({enabled:true,fetchImpl:async()=>get()})(sample),'unavailable');
 }
 assert.equal(await createPasswordBreachChecker({enabled:true,maxBytes:20,fetchImpl:async()=>response(other+':1')})(sample),'unavailable');
 assert.equal(await createPasswordBreachChecker({enabled:true,fetchImpl:async()=>response(other+':1')})(''),'unavailable');
});

test('timeout signal aborts the provider request and fails closed',async()=>{
 const check=createPasswordBreachChecker({enabled:true,timeoutMs:5,fetchImpl:async(_url,{signal})=>new Promise((resolve,reject)=>{
  const timer=setTimeout(()=>resolve(response(other+':0')),100);
  signal.addEventListener('abort',()=>{clearTimeout(timer);reject(signal.reason);},{once:true});
 })});
 assert.equal(await check(sample),'unavailable');
});
