import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFile,mkdtemp,mkdir,writeFile,rm} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {syntheticModerationOperations} from './fixtures/moderation-operations-evidence.js';
import {fileURLToPath} from 'node:url';
import os from 'node:os';
import path from 'node:path';
import {build} from 'vite';
import {validateLegalRelease,loadLegalRelease,legalBuildContext} from '../scripts/legal-release-core.mjs';
const gate=fileURLToPath(new URL('../scripts/legal-release-check.mjs',import.meta.url));
const env={...process.env};delete env.VERCEL;delete env.VERCEL_ENV;delete env.DWYA_LEGAL_RELEASE_APPROVAL;
const source='const LEGAL_CONTENT_REVIEWED = true;\n// Synthetic legal copy only';
const valid={
 approved:true,controller:'Synthetic Controller',contact:'privacy@example.test',effectiveDate:'2026-01-01',reviewedAt:'2026-01-01',policyVersion:'synthetic-v1',
 sourceSha256:createHash('sha256').update(source).digest('hex'),retentionReviewed:true,processorsReviewed:true,rightsChannelTested:true,incidentRunbookApproved:true,backupRestoreTested:true,moderationOperations:syntheticModerationOperations
};
test('development build allowed and unfinished legal release blocks production',async()=>{
 assert.equal(spawnSync(process.execPath,[gate],{env}).status,0);
 assert.equal(spawnSync(process.execPath,[gate,'--production'],{env}).status,1);
 assert.equal(spawnSync(process.execPath,[gate],{env:{...env,VERCEL:'1',VERCEL_ENV:'production'}}).status,1);
 assert.equal(spawnSync(process.execPath,[gate],{env:{...env,VERCEL:'1'}}).status,1);
 assert.equal(spawnSync(process.execPath,[gate],{env:{...env,VERCEL:'1',VERCEL_ENV:'preview'}}).status,0);
 const example=JSON.parse(await readFile(new URL('../docs/legal-release.example.json',import.meta.url),'utf8'));
 assert.equal(example.approved,false);
 assert.equal(example.moderationOperations.approved,false);
 assert.equal(example.moderationOperations.ordinaryTriageTargetMinutes,null);
 assert.equal(example.moderationOperations.coverageConfirmed,false);
 for(const key of ['retentionReviewed','processorsReviewed','rightsChannelTested','incidentRunbookApproved','backupRestoreTested'])assert.equal(example[key],false);
});
test('strict approval and exact source hash produce only explicitly public projection',()=>{
 const projection=validateLegalRelease(JSON.stringify(valid),source);
 assert.deepEqual(projection,{controller:valid.controller,contact:valid.contact,effectiveDate:valid.effectiveDate,policyVersion:valid.policyVersion});
 for(const value of [valid.sourceSha256,'rightsChannelTested','reviewedAt','backupRestoreTested','moderationOperations',valid.moderationOperations.evidenceSha256])assert.ok(!JSON.stringify(projection).includes(value));
 const invalid=[{...valid,approved:false},{...valid,contact:'https://user:password@example.test'},{...valid,effectiveDate:'2026-02-31'},{...valid,sourceSha256:'0'.repeat(64)},{...valid,controller:'Pendente'},{...valid,privateNote:'PRIVATE_SENTINEL'}];
 for(const value of invalid)assert.throws(()=>validateLegalRelease(JSON.stringify(value),source),/LEGAL_RELEASE_NOT_APPROVED/);
 assert.throws(()=>validateLegalRelease(JSON.stringify(valid),source+' change'),/LEGAL_RELEASE_NOT_APPROVED/);
 assert.deepEqual(validateLegalRelease(JSON.stringify(valid),Buffer.from(source)),projection);
 assert.throws(()=>validateLegalRelease(JSON.stringify(valid),Buffer.from(source.replaceAll('\n','\r\n'))),/LEGAL_RELEASE_NOT_APPROVED/);
 assert.throws(()=>validateLegalRelease(JSON.stringify({...valid,sourceSha256:createHash('sha256').update(source+'\nPendente de confirmação').digest('hex')}),source+'\nPendente de confirmação'),/LEGAL_RELEASE_NOT_APPROVED/);
});
test('moderation approval is required even when signup readiness is absent',()=>{
 const closed={...valid};
 delete closed.signupReadiness;
 assert.equal(validateLegalRelease(JSON.stringify(closed),source,{includeSignupBinding:true}),null);
 assert.equal(validateLegalRelease(JSON.stringify(closed),source).policyVersion,valid.policyVersion);
 const missing={...closed};delete missing.moderationOperations;
 assert.throws(()=>validateLegalRelease(JSON.stringify(missing),source),/LEGAL_RELEASE_NOT_APPROVED/);
 for(const field of ['approved','urgentEscalationImmediate','coverageConfirmed',
 'formalIdentityReviewTested','technicalReferenceTested','noticeDeliveryTested','authorityWorkflowTested',
 'appealWorkflowTested','abusePolicyReviewed','retentionPolicyReviewed']){
  const disabled={...closed,moderationOperations:{...syntheticModerationOperations,[field]:false}};
  assert.throws(()=>validateLegalRelease(JSON.stringify(disabled),source),/LEGAL_RELEASE_NOT_APPROVED/);
 }
 for(const change of [{ordinaryTriageTargetMinutes:0},{appealFilingWindowDays:null},
 {appealResponseTargetDays:366},{reviewedAt:'2999-01-01'},{reviewedAt:'2026-02-30'},
 {evidenceSha256:'0'.repeat(64)},{evidenceSha256:'invalid'},{unknownEvidenceField:true}]){
  assert.throws(()=>validateLegalRelease(JSON.stringify({...closed,moderationOperations:{...syntheticModerationOperations,...change}}),source),/LEGAL_RELEASE_NOT_APPROVED/);
 }
});
test('hosted production ignores local file and preview rejects even valid approval env',async t=>{
 const root=await mkdtemp(path.join(os.tmpdir(),'dwya-legal-synthetic-'));t.after(()=>rm(root,{recursive:true,force:true}));
 await mkdir(path.join(root,'src'));await mkdir(path.join(root,'docs'));
 await writeFile(path.join(root,'src','Legal.jsx'),source);await writeFile(path.join(root,'docs','legal-release.json'),JSON.stringify(valid));
 assert.equal(await loadLegalRelease({env:{},root}),null);
 assert.equal((await loadLegalRelease({env:{},root,explicitProduction:true})).controller,valid.controller);
 await assert.rejects(loadLegalRelease({env:{VERCEL:'1',VERCEL_ENV:'production'},root}),/LEGAL_RELEASE_NOT_APPROVED/);
 assert.equal((await loadLegalRelease({env:{VERCEL:'1',VERCEL_ENV:'production',DWYA_LEGAL_RELEASE_APPROVAL:JSON.stringify(valid)},root})).contact,valid.contact);
 const oldApproval={...valid};delete oldApproval.moderationOperations;
 await assert.rejects(loadLegalRelease({env:{VERCEL:'1',VERCEL_ENV:'production',DWYA_LEGAL_RELEASE_APPROVAL:JSON.stringify(oldApproval)},root}),/LEGAL_RELEASE_NOT_APPROVED/);
 assert.throws(()=>legalBuildContext({VERCEL:'1',VERCEL_ENV:'preview',DWYA_LEGAL_RELEASE_APPROVAL:JSON.stringify(valid)}),/LEGAL_RELEASE_NOT_APPROVED/);
 assert.throws(()=>legalBuildContext({DWYA_LEGAL_RELEASE_APPROVAL:JSON.stringify(valid)}),/LEGAL_RELEASE_NOT_APPROVED/);
 for(const badEnv of [{VERCEL:'1'},{VERCEL_ENV:'custom'},{VERCEL:'1',VERCEL_ENV:'custom'},{VERCEL_ENV:''}])assert.throws(()=>legalBuildContext(badEnv),/LEGAL_RELEASE_NOT_APPROVED/);
});
test('synthetic Vite bundle contains public projection only, no attestation or unrelated private sentinel',async t=>{
 const root=await mkdtemp(path.join(os.tmpdir(),'dwya-legal-bundle-'));t.after(()=>rm(root,{recursive:true,force:true}));
 await writeFile(path.join(root,'index.html'),'<script type="module" src="/main.js"></script>');
 await writeFile(path.join(root,'main.js'),'document.body.textContent=JSON.stringify(__DWYA_LEGAL_PUBLIC__);');
 const projection=validateLegalRelease(JSON.stringify(valid),source);
 const privateSentinel='PRIVATE_SENTINEL_NOT_FOR_CLIENT';
 const old=process.env.DWYA_PRIVATE_SENTINEL;
 process.env.DWYA_PRIVATE_SENTINEL=privateSentinel;
 try {
  const result=await build({root,configFile:false,logLevel:'silent',define:{__DWYA_LEGAL_PUBLIC__:JSON.stringify(projection)},build:{write:false,minify:false}});
  const code=result.output.filter(o=>o.type==='chunk').map(o=>o.code).join('\n');
  assert.ok(code.includes(valid.contact));assert.ok(code.includes(valid.controller));
  for(const forbidden of [privateSentinel,'backupRestoreTested','retentionReviewed','sourceSha256',valid.sourceSha256,'moderationOperations',valid.moderationOperations.evidenceSha256])assert.ok(!code.includes(forbidden));
 }finally{if(old===undefined)delete process.env.DWYA_PRIVATE_SENTINEL;else process.env.DWYA_PRIVATE_SENTINEL=old;}
});

test('actual project Vite config rejects ambiguous, unapproved or improperly scoped hosted builds',async t=>{
 const root=await mkdtemp(path.join(os.tmpdir(),'dwya-legal-config-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const cli=fileURLToPath(new URL('../node_modules/vite/bin/vite.js',import.meta.url));
 const sentinel=JSON.stringify({...valid,privateNote:'PRIVATE_SENTINEL_CONFIG_REJECT'});
 const variants=[
  {VERCEL:'1',VERCEL_ENV:'preview',DWYA_LEGAL_RELEASE_APPROVAL:sentinel},
  {VERCEL:'1',VERCEL_ENV:'development',DWYA_LEGAL_RELEASE_APPROVAL:sentinel},
  {VERCEL:'1',VERCEL_ENV:'production'},
  {VERCEL:'1',VERCEL_ENV:'unexpected'},
  {VERCEL_ENV:'unexpected'}
 ];
 for(const variant of variants){
  const result=spawnSync(process.execPath,[cli,'build','--outDir',root],{env:{...env,...variant},encoding:'utf8',timeout:20000});
  assert.equal(result.status,1);
  assert.ok(result.stderr.includes('LEGAL_RELEASE_NOT_APPROVED'));
  assert.ok(!(result.stdout+result.stderr).includes('PRIVATE_SENTINEL_CONFIG_REJECT'));
 }
});
