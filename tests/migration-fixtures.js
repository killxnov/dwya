import {readFileSync,readdirSync} from 'node:fs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const active=new URL('../supabase/migrations/',import.meta.url);
const fixture=new URL('./fixtures/dwya-migrations-20261230/',import.meta.url);
const m=JSON.parse(readFileSync(new URL('manifest.json',fixture),'utf8'));
const sha=b=>createHash('sha256').update(b).digest('hex');
assert.equal(m.sourceCommit,'27fe0a18c77b2b4f27d8ee3e840bbfdd5a0f7a5b');
assert.equal(m.sourceTree,'c0f94a78ff4f97eacf3b4cf451f99e68dcccb9f1');
const checksumMap=entries=>{
 assert.ok(Array.isArray(entries));const result=new Map();
 for(const {filename,sha256} of entries){
  assert.match(filename,/^\d{14}_[a-z0-9_]+\.sql$/);assert.match(sha256,/^[0-9a-f]{64}$/);
  assert.ok(!result.has(filename),'duplicate migration checksum');result.set(filename,sha256);
 }
 return result;
};
const historical=checksumMap(m.historical),staged=checksumMap(m.stages);
const history=[...historical.keys()].sort(),stages=[...staged.keys()].sort();
assert.equal(history.length,6);assert.equal(stages.length,8);
assert.deepEqual(readdirSync(active).filter(f=>f.endsWith('.sql')).sort(),[...history,m.combined.filename].sort());
assert.deepEqual(readdirSync(fixture).sort(),[...stages,'manifest.json'].sort());
const originals=new Map();
const verify=(base,f,expected)=>{
 const b=readFileSync(new URL(f,base));assert.equal(sha(b),expected);return b.toString('utf8');
};
for(const f of history)originals.set(f,verify(active,f,historical.get(f)));
for(const f of stages)originals.set(f,verify(fixture,f,staged.get(f)));
export const stagedNames=Object.freeze([...history,...stages].sort());
export function readStagedSql(f){assert.ok(originals.has(f),'unknown staged migration');return originals.get(f);}
let removed=0;
const derived=stages.map((f,i)=>{
 const source=readStagedSql(f);assert.ok(!source.includes('\r'));const lines=source.split('\n');
 const first=lines.findIndex(s=>s.trim()&&!s.trimStart().startsWith('--'));
 let last=lines.length-1;while(!lines[last].trim())last--;
 if(i!==1){assert.equal(lines[first].trim(),'begin;');assert.equal(lines[last].trim(),'commit;');lines[first]='';lines[last]='';removed+=2;}
 return '-- '+f+' sha256 '+staged.get(f)+'\n'+lines.join('\n');
}).join('\n');
assert.equal(removed,14);
assert.equal(sha(Buffer.from(derived)),'ab8278b8d9746fcaefa1c3b6c32ca66a5bf7f069437fb001076c297b3395d202');
assert.equal(m.combined.baseSha256,'ab8278b8d9746fcaefa1c3b6c32ca66a5bf7f069437fb001076c297b3395d202');
assert.equal(m.combined.transformation,'move_canonical_lock_into_guard_do_v1');
const lockSource="lock table dwya_identity.accounts,public.profiles,dwya_identity.name_claims,\n dwya_identity.signup_intents in share row exclusive mode;\ndo $$\ndeclare blocked bigint;\nbegin\n";
const lockTarget="do $$\ndeclare blocked bigint;\nbegin\n lock table dwya_identity.accounts,public.profiles,dwya_identity.name_claims,\n  dwya_identity.signup_intents in share row exclusive mode;\n";
assert.equal(derived.split(lockSource).length,2);
const corrected=derived.replace(lockSource,()=>lockTarget);
assert.equal(sha(Buffer.from(corrected)),'c1e3d8d9b02bae976b651b6b17ca8d33a5467e851a0e9c75d2e7241cb8e64552');
export const atomicSql=verify(active,m.combined.filename,m.combined.sha256);
assert.equal(atomicSql,corrected);
export const historicalNames=Object.freeze(history),stageNames=Object.freeze(stages),atomicSha256=m.combined.sha256;
