import test from 'node:test';
import assert from 'node:assert/strict';
import { runMaintenance } from '../scripts/security-maintenance.mjs';
const id='a1111111-1111-4111-8111-111111111111', file='b2222222-2222-4222-8222-222222222222.webp';
const row={owner_id:id,name:id+'/'+file};
function fixture(rows=[row], failure='') {
 const calls=[];
 const client={
  rpc:async(name,args)=>{
   calls.push([name,args]);
   if(name==='dwya_claim_media_gc') return {data:rows};
   if(name==='dwya_release_media')return {data:failure!=='release'};
   if(name==='dwya_prune_security_state')return {data:{intents:0,sessions:1,windows:2,logs:0,tombstones:0}};
   throw Error('unexpected');
  },
  storage:{from:bucket=>({remove:async paths=>{calls.push([bucket,paths]);return failure===bucket?{error:true}:{data:[]};}})}
 };
 return {client,calls};
}
test('maintenance only removes claimed media from both owned buckets and confirms release',async()=>{
 const {client,calls}=fixture();
 assert.deepEqual(await runMaintenance(client,{limit:1,prune:true}),{claimed:1,released:1,retry:0,pruned:{intents:0,sessions:1,windows:2,logs:0,tombstones:0}});
 assert.deepEqual(calls,[['dwya_claim_media_gc',{p_limit:1}],['profile-images-staging',[row.name]],['profile-images',[row.name]],['dwya_release_media',{p_owner:id,p_name:row.name}],['dwya_prune_security_state',{}]]);
});
test('maintenance rejects unexpected claims before deleting anything',async()=>{
 for(const rows of [[{owner_id:id,name:'../other.webp'}],[row,row],[{owner_id:id,name:'c3333333-3333-4333-8333-333333333333/'+file}]]){
  const {client,calls}=fixture(rows);
  await assert.rejects(runMaintenance(client),/Invalid maintenance claims/);
  assert.equal(calls.length,1);
 }
});
test('storage failures keep ledger pending; release false is reported as retry',async()=>{
 for(const failure of ['profile-images-staging','profile-images','release']){
  const {client,calls}=fixture([row],failure);
  assert.deepEqual(await runMaintenance(client),{claimed:1,released:0,retry:1,pruned:null});
  assert.equal(calls.some(([name])=>name==='dwya_release_media'),failure==='release');
 }
});
test('invalid limits rejected without network and pruning is opt-in',async()=>{
 const {client,calls}=fixture([]);
 await assert.rejects(runMaintenance(client,{limit:101}),/Invalid maintenance options/);
 assert.equal(calls.length,0);
 assert.deepEqual(await runMaintenance(client),{claimed:0,released:0,retry:0,pruned:null});
 assert.equal(calls.length,1);
});
