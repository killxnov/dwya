import {test} from 'node:test';
import assert from 'node:assert/strict';
import {enrollAdmin,guardedFetch,newClient} from '../scripts/admin-totp-enroll.mjs';
const OWNER='11111111-1111-1111-1111-111111111111';
const A='22222222-2222-2222-2222-222222222222',B='33333333-3333-3333-3333-333333333333';
const fixture=({wrongOwner=false,rejectVerify=false,initial=[]}={})=>{
 const state={list:[...initial],session:false,aal:'aal1',calls:[],serial:0};
 const ok=data=>({data,error:null});
 const auth={
  signInWithPassword:async()=>{state.session=true;state.serial++;state.aal='aal1';state.calls.push('login');return ok({session:{}});},
  getUser:async()=>ok({user:{id:wrongOwner?B:OWNER}}),
  signOut:async({scope})=>{assert.equal(scope,'local');state.session=false;state.calls.push('logout');return {error:null};},
  mfa:{
   listFactors:async()=>ok({all:state.list}),
   enroll:async()=>{const id=state.list.length?B:A;state.calls.push('enroll:'+id);state.list.push({id,status:'unverified',factor_type:'totp'});return ok({id,totp:{secret:'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'}});},
   challengeAndVerify:async({factorId,code})=>{assert.ok(state.session);assert.equal(code,'123456');state.calls.push('verify:'+factorId+':'+state.serial);
    if(rejectVerify)return {error:{message:'sensitive sentinel'},data:null};
    state.list.find(f=>f.id===factorId).status='verified';state.aal='aal2';return ok({});},
   getAuthenticatorAssuranceLevel:async()=>ok({currentLevel:state.aal})
  }
 };
 const io={
  ask:async p=>p.includes('E-mail')?'synthetic@example.test':p.includes('Senha')?'synthetic passphrase':p.includes('CADASTRAR')?'CADASTRAR':p.includes('SALVO')?'SALVO':p.includes('Número')?'1':'123456',
  info:()=>{},secret:()=>state.calls.push('secret'),clearSecret:()=>state.calls.push('clear')
 };
 return {client:{auth},io,state};
};
test('two factors plus independent login per factor and local signout',async()=>{
 const {client,io,state}=fixture();assert.deepEqual(JSON.parse(await enrollAdmin({client,owner:OWNER,io})),{[OWNER]:[A,B]});
 assert.equal(state.calls.filter(c=>c==='login').length,3);
 assert.equal(state.calls.filter(c=>c==='logout').length,3);
 assert.ok(state.calls.includes('verify:'+A+':2'));assert.ok(state.calls.includes('verify:'+B+':3'));
 assert.equal(state.session,false);
});
test('wrong owner aborts before enrollment and logs out',async()=>{
 const {client,io,state}=fixture({wrongOwner:true});
 await assert.rejects(enrollAdmin({client,owner:OWNER,io}),/WRONG_ACCOUNT/);
 assert.deepEqual(state.calls,['login','logout']);
});
test('failed code never returns allowlist and local logout occurs',async()=>{
 const {client,io,state}=fixture({rejectVerify:true});
 await assert.rejects(enrollAdmin({client,owner:OWNER,io}),/OPERATION_FAILED/);
 assert.ok(state.calls.includes('clear'));assert.equal(state.session,false);
});
test('one verified factor gets AAL2 before adding missing second',async()=>{
 const {client,io,state}=fixture({initial:[{id:A,status:'verified',factor_type:'totp'}]});
 assert.deepEqual(JSON.parse(await enrollAdmin({client,owner:OWNER,io})),{[OWNER]:[A,B]});
 assert.ok(state.calls.indexOf('verify:'+A+':1')<state.calls.indexOf('enroll:'+B));
});
test('unexpected factor, privileged key and non-Auth network targets fail closed',async()=>{
 const {client,io,state}=fixture({initial:[{id:A,status:'unverified',factor_type:'totp'}]});
 await assert.rejects(enrollAdmin({client,owner:OWNER,io}),/EXISTING_FACTOR_REQUIRES_REVIEW/);
 assert.deepEqual(state.calls,['login','logout']);
 assert.throws(()=>newClient('sb_secret_synthetic_test'),/PUBLISHABLE_KEY_REQUIRED/);
 assert.throws(()=>guardedFetch('https://example.test/auth/v1/token'),/TARGET_REJECTED/);
 assert.throws(()=>guardedFetch('https://mznuvsjpvhulomhzzeog.supabase.co/rest/v1/users'),/TARGET_REJECTED/);
});
