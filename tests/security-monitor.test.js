import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {evaluateMonitor} from '../scripts/security-monitor.mjs';
import {PGlite} from '@electric-sql/pglite';
const W=900_000,T=Date.parse('2026-12-26T12:00:00.000Z');
function fixture(end=T,overrides={}){
 const m={loginSuccess:12,loginDenied:0,rateLimited:0,httpRequests:100,http5xx:0,auditFailures:0,deletionFailures:0,revocationUnconfirmed:0,backupFailures:0,emailBudgetUsed:0,dbBytes:0,storageBytes:0,egressBytes:0,auditRows:0,rateWindowRows:0};
 return {schemaVersion:1,source:'synthetic',windowStart:new Date(end-W).toISOString(),windowEnd:new Date(end).toISOString(),lastVerifiedBackupAt:new Date(end-3600000).toISOString(),metrics:{...m,...overrides}};
}
const evalAt=(end,metrics,state=null)=>evaluateMonitor({snapshot:fixture(end,metrics),state},{now:end});
const alerts=result=>result.alerts.map(x=>[x.id,x.type,x.level]);
test('healthy snapshot, exact repeat deduplicated and conflicting observation rejected',()=>{
 const one=evalAt(T,{});assert.equal(one.status,'evaluated');assert.deepEqual(one.alerts,[]);
 assert.deepEqual(alerts(evalAt(T,{},one.state)),[]);assert.equal(evalAt(T,{},one.state).status,'replay');
 assert.throws(()=>evalAt(T,{loginDenied:1},one.state),/MONITOR_INPUT_REJECTED/);
});
test('auth abuse, rate limit, 5xx and critical audit/deletion/revocation failures alert',()=>{
 const r=evalAt(T,{loginSuccess:5,loginDenied:25,rateLimited:50,http5xx:10,auditFailures:1,deletionFailures:1,revocationUnconfirmed:1});
 for(const key of ['AUTH_ABUSE','RATE_LIMIT','HTTP_5XX','AUDIT_FAILURE','DELETION_FAILURE','REVOCATION_UNCONFIRMED'])assert.ok(alerts(r).some(([id,type,level])=>id===key&&type==='opened'&&level==='critical'));
});
test('70, 85, 95 percent levels; repeat suppression, escalation, reminder, recovery',()=>{
 const warn=evalAt(T,{emailBudgetUsed:53});assert.deepEqual(alerts(warn),[['CAP_emailBudgetUsed','opened','warning']]);
 const silent=evalAt(T+W,{emailBudgetUsed:54},warn.state);assert.deepEqual(alerts(silent),[]);
 const high=evalAt(T+2*W,{emailBudgetUsed:64},silent.state);assert.deepEqual(alerts(high),[['CAP_emailBudgetUsed','escalated','high']]);
 const critical=evalAt(T+3*W,{emailBudgetUsed:72},high.state);assert.deepEqual(alerts(critical),[['CAP_emailBudgetUsed','escalated','critical']]);
 let r=critical;for(let n=4;n<7;n++){r=evalAt(T+n*W,{emailBudgetUsed:72},r.state);assert.deepEqual(alerts(r),[]);}
 r=evalAt(T+7*W,{emailBudgetUsed:72},r.state);assert.deepEqual(alerts(r),[['CAP_emailBudgetUsed','reminder','critical']]);
 r=evalAt(T+8*W,{emailBudgetUsed:1},r.state);assert.deepEqual(alerts(r),[['CAP_emailBudgetUsed','recovered','critical']]);
 assert.deepEqual(alerts(evalAt(T+9*W,{emailBudgetUsed:1},r.state)),[]);
});
test('backup absent or stale, plus all local quotas, fail conservatively',()=>{
 const s=fixture(T,{backupFailures:1,dbBytes:475_000_000,storageBytes:950_000_000,egressBytes:4_750_000_000,auditRows:95_000,rateWindowRows:47_500});s.lastVerifiedBackupAt=null;
 const r=evaluateMonitor({snapshot:s,state:null},{now:T});assert.equal(r.alerts.length,7);assert.ok(r.alerts.every(x=>x.level==='critical'));
 const old=fixture();old.lastVerifiedBackupAt=new Date(T-24*3600000).toISOString();assert.deepEqual(alerts(evaluateMonitor({snapshot:old,state:null},{now:T})),[['BACKUP_STALE','opened','high']]);
});
test('invalid schema, stale/future windows, extraneous identifiers and impossible counts are rejected without echo',()=>{
 const cases=[s=>s.source='production',s=>s.source='http://127.0.0.1:1',s=>s.metrics.email='SYNTHETIC_SECRET',s=>s.metrics.http5xx=101,s=>s.metrics.loginSuccess=101,s=>s.metrics.httpRequests=-1,s=>s.metrics.loginDenied=1.1,s=>s.windowEnd=new Date(T+W).toISOString(),s=>s.lastVerifiedBackupAt=new Date(T+W).toISOString(),s=>delete s.metrics.deletionFailures];
 for(const mutate of cases){const s=fixture();mutate(s);assert.throws(()=>evaluateMonitor({snapshot:s,state:null},{now:T}),error=>error.message==='MONITOR_INPUT_REJECTED');}
 assert.throws(()=>evaluateMonitor({snapshot:fixture(),state:null},{now:T+3*W}),/MONITOR_INPUT_REJECTED/);
});
test('missing monitoring intervals and invalid state never report healthy history',()=>{
 const first=evalAt(T,{});assert.equal(evalAt(T+2*W,{},first.state).status,'gap');
 const bad=structuredClone(first.state);bad.active.untrusted={level:'critical',lastSentAt:new Date(T).toISOString()};assert.throws(()=>evalAt(T+W,{},bad),/MONITOR_INPUT_REJECTED/);
 assert.throws(()=>evalAt(T-W,{},first.state),/MONITOR_INPUT_REJECTED/);
});
test('CLI reads only bounded stdin in explicit synthetic mode and emits generic failure, never data',()=>{
 const end=Math.floor(Date.now()/W)*W;const valid={snapshot:fixture(end),state:null};
 const run=(args,input)=>spawnSync(process.execPath,['scripts/security-monitor.mjs',...args],{input,encoding:'utf8',timeout:5000});
 let r=run(['--synthetic'],JSON.stringify(valid));assert.equal(r.status,0);assert.equal(JSON.parse(r.stdout).status,'evaluated');
 valid.snapshot.metrics.auditFailures=1;r=run(['--synthetic'],JSON.stringify(valid));assert.equal(r.status,2);assert.ok(r.stdout.includes('AUDIT_FAILURE'));
 valid.snapshot.metrics.email='SYNTHETIC_SECRET';r=run(['--synthetic'],JSON.stringify(valid));assert.equal(r.status,1);assert.equal(r.stdout,'');assert.equal(r.stderr.trim(),'MONITOR_INPUT_REJECTED');
 r=run(['--synthetic'],'X'.repeat(17000));assert.equal(r.status,1);assert.ok(!r.stderr.includes('XXXX'));
 r=run([],JSON.stringify(valid));assert.equal(r.status,1);
});

test('PGlite synthetic audit/quota aggregate projection contains counts only, respects UTC window',async()=>{
 const db=new PGlite();try{
  await db.exec("create schema dwya_identity;create table dwya_identity.audit_events(owner_hash text,event text,outcome text,created_at timestamptz);create table dwya_identity.rate_windows(scope text,key_hash text,attempts int,expires_at timestamptz)");
  const start=new Date(T-W).toISOString(),end=new Date(T).toISOString(),inside=new Date(T-W+1000).toISOString(),outside=new Date(T-W-1000).toISOString();
  for(const [owner,event,outcome,at] of [['SYNTHETIC_OWNER_ONE','login','success',inside],['SYNTHETIC_OWNER_TWO','login','denied',inside],['SYNTHETIC_OWNER_THREE','account-deletion','failure',inside],['SYNTHETIC_OWNER_ONE','logout','failure',inside],['SYNTHETIC_OWNER_TWO','login','denied',outside],['SYNTHETIC_OWNER_ONE','login','denied',end]])await db.query('insert into dwya_identity.audit_events values($1,$2,$3,$4)',[owner,event,outcome,at]);
  await db.query("insert into dwya_identity.rate_windows values('email-send:global','SYNTHETIC_KEY_A',5,now()+interval '1 hour'),('email-send:global','SYNTHETIC_KEY_B',2,now()+interval '1 hour'),('email-send:ip','SYNTHETIC_KEY_C',100,now()+interval '1 hour'),('email-send:global','SYNTHETIC_KEY_D',100,now()-interval '1 hour')");
  const result=await db.query("select count(*) filter (where event='login' and outcome='success') as login_success,count(*) filter (where event='login' and outcome='denied') as login_denied,count(*) filter (where event='account-deletion' and outcome='failure') as deletion_failures,count(*) filter (where event='logout' and outcome='failure') as revocation_unconfirmed from dwya_identity.audit_events where created_at >= $1 and created_at < $2",[start,end]);
  assert.deepEqual(Object.keys(result.rows[0]).sort(),['deletion_failures','login_denied','login_success','revocation_unconfirmed']);assert.ok(Object.values(result.rows[0]).every(x=>Number(x)===1));
  const q=await db.query("select coalesce(sum(attempts),0) as consumed from dwya_identity.rate_windows where scope='email-send:global' and expires_at>now()");assert.equal(Number(q.rows[0].consumed),7);
  assert.ok(!JSON.stringify([result.rows,q.rows]).includes('SYNTHETIC_'));
 }finally{await db.close();}
});
