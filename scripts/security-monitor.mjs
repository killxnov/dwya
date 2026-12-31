// Local, synthetic-only alert evaluator. No network, data export, env, or secrets.
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
const WINDOW=15*60*1000, MAX_INPUT=16*1024, REMINDER=4*WINDOW;
const caps=Object.freeze({emailBudgetUsed:75,dbBytes:500_000_000,storageBytes:1_000_000_000,egressBytes:5_000_000_000,auditRows:100_000,rateWindowRows:50_000});
const metrics=Object.freeze(['loginSuccess','loginDenied','rateLimited','httpRequests','http5xx','auditFailures','deletionFailures','revocationUnconfirmed','backupFailures',...Object.keys(caps)]);
const priority=Object.freeze({warning:1,high:2,critical:3});
const ids=Object.freeze(['AUTH_ABUSE','RATE_LIMIT','HTTP_5XX','AUDIT_FAILURE','DELETION_FAILURE','REVOCATION_UNCONFIRMED','BACKUP_FAILURE','BACKUP_STALE',...Object.keys(caps).map(key=>'CAP_'+key)]);
const own=(value,key)=>Object.hasOwn(value,key);
const object=value=>value!==null&&typeof value==='object'&&!Array.isArray(value)&&[Object.prototype,null].includes(Object.getPrototypeOf(value));
function reject(){throw Error('MONITOR_INPUT_REJECTED');}
function exact(value,keys){if(!object(value)||Object.keys(value).length!==keys.length||!keys.every(k=>own(value,k)))reject();}
function date(value){if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value))reject();const t=Date.parse(value);if(!Number.isFinite(t)||new Date(t).toISOString()!==value)reject();return t;}
function natural(value){if(!Number.isSafeInteger(value)||value<0||value>100_000_000_000)reject();return value;}
function snapshot(input,now){
 exact(input,['schemaVersion','source','windowStart','windowEnd','lastVerifiedBackupAt','metrics']);
 if(input.schemaVersion!==1||input.source!=='synthetic')reject();
 const begin=date(input.windowStart),end=date(input.windowEnd);
 if(end-begin!==WINDOW||begin%WINDOW!==0||end>now||now-end>2*WINDOW)reject();
 const backup=input.lastVerifiedBackupAt===null?null:date(input.lastVerifiedBackupAt);if(backup!==null&&backup>end)reject();
 exact(input.metrics,metrics);for(const key of metrics)natural(input.metrics[key]);
 const m=input.metrics;
 if(m.http5xx>m.httpRequests||m.rateLimited>m.httpRequests||m.http5xx+m.rateLimited>m.httpRequests||m.loginDenied+m.loginSuccess>m.httpRequests)reject();
 // Canonical hash includes only validated fixed fields and numeric metrics.
 const fingerprint=createHash('sha256').update(JSON.stringify([input.schemaVersion,input.source,begin,end,backup,...metrics.map(k=>m[k])])).digest('hex');
 return {begin,end,backup,m,fingerprint};
}
function readState(state,end){
 if(state===null)return {previousEnd:null,previousHash:null,active:{}};
 exact(state,['schemaVersion','previousEnd','previousHash','active']);if(state.schemaVersion!==1)reject();
 const prev=date(state.previousEnd);if(prev%WINDOW!==0||prev>end||typeof state.previousHash!=='string'||!/^[a-f0-9]{64}$/.test(state.previousHash)||!object(state.active))reject();
 for(const id of Object.keys(state.active)){
  if(!ids.includes(id))reject();const entry=state.active[id];exact(entry,['level','lastSentAt']);
  if(!own(priority,entry.level))reject();const sent=date(entry.lastSentAt);if(sent>prev||sent%WINDOW!==0)reject();
 }
 return {previousEnd:prev,previousHash:state.previousHash,active:state.active};
}
function conditions({end,backup,m}){
 const results={};const put=(id,level)=>{results[id]=level;};
 const auth=m.loginDenied+m.loginSuccess;
 if(m.loginDenied>=50||(m.loginDenied>=20&&m.loginDenied*100>=auth*80))put('AUTH_ABUSE','critical');
 else if(m.loginDenied>=20||(auth>=10&&m.loginDenied>=5&&m.loginDenied*100>=auth*40))put('AUTH_ABUSE','high');
 if(m.rateLimited>=50)put('RATE_LIMIT','critical');else if(m.rateLimited>=10)put('RATE_LIMIT','high');
 if(m.http5xx>=10||(m.http5xx>=5&&m.http5xx*100>=m.httpRequests*20))put('HTTP_5XX','critical');
 else if(m.http5xx>=3&&m.http5xx*100>=m.httpRequests*5)put('HTTP_5XX','high');
 for(const [field,id] of [['auditFailures','AUDIT_FAILURE'],['deletionFailures','DELETION_FAILURE'],['revocationUnconfirmed','REVOCATION_UNCONFIRMED'],['backupFailures','BACKUP_FAILURE']])if(m[field]>0)put(id,'critical');
 if(backup===null||end-backup>=48*60*60*1000)put('BACKUP_STALE','critical');else if(end-backup>=24*60*60*1000)put('BACKUP_STALE','high');
 for(const [key,cap] of Object.entries(caps)){
  if(m[key]*100>=cap*95)put('CAP_'+key,'critical');else if(m[key]*100>=cap*85)put('CAP_'+key,'high');else if(m[key]*100>=cap*70)put('CAP_'+key,'warning');
 }
 return results;
}
export function evaluateMonitor(input,{now=Date.now()}={}){
 if(!Number.isSafeInteger(now))reject();exact(input,['snapshot','state']);const s=snapshot(input.snapshot,now),prev=readState(input.state,s.end);
 if(prev.previousEnd===s.end){if(prev.previousHash!==s.fingerprint)reject();return {status:'replay',alerts:[],state:input.state};}
 const active=conditions(s),alerts=[],next={};const endIso=new Date(s.end).toISOString();
 // Missing chronological observations are surfaced as incomplete, not a clean history.
 const status=prev.previousEnd!==null&&s.end-prev.previousEnd>WINDOW?'gap':'evaluated';
 for(const id of ids){const level=active[id],old=prev.active[id];if(!level){if(old)alerts.push({id,type:'recovered',level:old.level,at:endIso});continue;}
  if(!old||priority[level]>priority[old.level]||s.end-date(old.lastSentAt)>=REMINDER){alerts.push({id,type:!old?'opened':priority[level]>priority[old.level]?'escalated':'reminder',level,at:endIso});next[id]={level,lastSentAt:endIso};}
  else{next[id]={level,lastSentAt:old.lastSentAt};}
 }
 return {status,alerts,state:{schemaVersion:1,previousEnd:endIso,previousHash:s.fingerprint,active:next}};
}
async function cli(){
 if(process.argv.length!==3||process.argv[2]!=='--synthetic')reject();
 let length=0;const chunks=[];for await(const chunk of process.stdin){const data=Buffer.from(chunk);length+=data.length;if(length>MAX_INPUT)reject();chunks.push(data);}
 let input;try{input=JSON.parse(Buffer.concat(chunks).toString('utf8'));}catch{reject();}
 const result=evaluateMonitor(input);console.log(JSON.stringify(result));
 // Exit nonzero for a monitoring gap or currently critical condition, never signal health on failure.
 if(result.status==='gap'||Object.values(result.state.active).some(x=>x.level==='critical'))process.exitCode=2;
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)cli().catch(()=>{console.error('MONITOR_INPUT_REJECTED');process.exitCode=1;});
