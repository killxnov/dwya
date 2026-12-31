import test, {before,after} from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {createHash} from 'node:crypto';

const origin='https://dwya-fixture.invalid';
const provider='https://auth-fixture.invalid';
const password='Synthetic unique password phrase for route test';
const hash=createHash('sha1').update(password,'utf8').digest('hex').toUpperCase();
const realFetch=globalThis.fetch;
const env={APP_ORIGIN:origin,NODE_ENV:'production',SUPABASE_URL:provider,SUPABASE_PUBLISHABLE_KEY:'synthetic-test-publishable',SUPABASE_SECRET_KEY:'synthetic-test-service',SESSION_COOKIE_KEY:Buffer.alloc(32,73).toString('base64url'),ENABLE_PUBLIC_SIGNUP:'true',ENABLE_PWNED_PASSWORDS_CHECK:'true'};
const previous=Object.fromEntries(Object.keys(env).map(key=>[key,process.env[key]]));
let server,url,allowQuota=true,breachStatus=200,calls=[];
before(async()=>{
 Object.assign(process.env,env);
 globalThis.fetch=async(input,init)=>{
  const target=new URL(typeof input==='string'||input instanceof URL?input:input.url);
  if(target.origin==='https://api.pwnedpasswords.com'){
   calls.push('hibp');assert.equal(target.pathname,'/range/'+hash.slice(0,5));
   assert.equal(init.body,undefined);assert.equal(init.headers['Add-Padding'],'true');
   return new Response(hash.slice(5)+':3',{status:breachStatus,headers:{'Content-Type':'text/plain'}});
  }
  assert.equal(target.origin,provider,'no real external network');
  const operation=target.pathname.split('/').at(-1);calls.push(operation);
  if(operation==='dwya_signup_terms')return Response.json(null);
  if(operation==='dwya_consume_quota')return Response.json(allowQuota);
  if(operation==='dwya_audit_event')return Response.json(true);
  if(operation==='token')return Response.json({code:'invalid_credentials',message:'synthetic'},{status:400});
  throw Error('Unexpected synthetic provider call');
 };
 const {default:app}=await import('../server/cloud.js');
 server=app.listen(0,'127.0.0.1');await once(server,'listening');
 url='http://127.0.0.1:'+server.address().port;
});
after(async()=>{
 if(server)await new Promise(resolve=>server.close(resolve));
 globalThis.fetch=realFetch;
 for(const [key,value] of Object.entries(previous)){if(value===undefined)delete process.env[key];else process.env[key]=value;}
});
async function call(path,body){
 return realFetch(url+path,{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},body:JSON.stringify(body)});
}
test('closed signup never queries breach service; reset still checks after persistent quotas before OTP consumption',async()=>{
 calls=[];const signup=await call('/api/auth/register',{username:'fixture',email:'fixture@example.test',password,passwordConfirmation:password,termsAccepted:true,termsVersion:'synthetic-v1'});
 assert.equal(signup.status,503);assert.equal((await signup.json()).code,'REGISTRATION_CLOSED');assert.deepEqual(calls,[]);
 for(const [path,body] of [
  ['/api/auth/recovery/reset',{email:'fixture@example.test',code:'012345',password}]
 ]){
  calls=[];allowQuota=true;breachStatus=200;
  const result=await call(path,body);assert.equal(result.status,400);assert.equal((await result.json()).code,'PASSWORD_COMPROMISED');
  assert(calls.length>1);assert.equal(calls.at(-1),'hibp');
  assert(calls.slice(0,-1).every(operation=>operation==='dwya_consume_quota'));
 }
});
test('provider failure blocks new password without consuming OTP or signup',async()=>{
 calls=[];breachStatus=503;
 const result=await call('/api/auth/recovery/reset',{email:'fixture@example.test',code:'012345',password});
 assert.equal(result.status,503);assert.equal((await result.json()).code,'PASSWORD_CHECK_UNAVAILABLE');
 assert.equal(calls.at(-1),'hibp');assert(calls.slice(0,-1).every(operation=>operation==='dwya_consume_quota'));
});
test('quota rejection does not call breach service; login never sends a prefix',async()=>{
 calls=[];allowQuota=false;
 const limited=await call('/api/auth/recovery/reset',{email:'fixture@example.test',code:'012345',password});
 assert.equal(limited.status,429);assert(!calls.includes('hibp'));
 calls=[];allowQuota=true;
 const login=await call('/api/login',{email:'fixture@example.test',password});
 assert.equal(login.status,401);assert(calls.includes('token'));assert(!calls.includes('hibp'));
});
