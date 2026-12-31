import test from 'node:test';
import assert from 'node:assert/strict';
import {reviewSignupCandidates,releaseMissingSignup} from '../scripts/signup-reconciliation.mjs';
const id='11111111-1111-4111-8111-111111111111';
const client=(response,calls=[])=>({rpc:async(name,args)=>{calls.push([name,args]);return response;}});
test('candidate review returns only explicit pseudonymous fields',async()=>{
 const calls=[];const rows=await reviewSignupCandidates(client({data:[{owner_id:id,state:'confirmed-reconcile',expired:true,email:'do not expose'}]},calls));
 assert.deepEqual(rows,[{owner_id:id,state:'confirmed-reconcile',expired:true}]);assert.deepEqual(calls,[['dwya_review_signup_candidates',{p_limit:100}]]);
});
test('review rejects invalid, duplicate, overlimit and unrecognized responses',async()=>{
 for(const data of [null,[{owner_id:id,state:'unknown',expired:true}],[{owner_id:id,state:'missing-auth',expired:true},{owner_id:id,state:'missing-auth',expired:true}]])await assert.rejects(()=>reviewSignupCandidates(client({data})));
 await assert.rejects(()=>reviewSignupCandidates(client({data:[]}),101));
});
test('release only invokes bounded RPC with explicit UUID; never Auth deletion',async()=>{
 const calls=[];assert.equal(await releaseMissingSignup(client({data:false},calls),id),false);assert.deepEqual(calls,[['dwya_release_missing_signup',{p_owner:id}]]);
 await assert.rejects(()=>releaseMissingSignup(client({data:true}),''));await assert.rejects(()=>releaseMissingSignup(client({data:'true'}),id));
});