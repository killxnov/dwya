import test from 'node:test';
import assert from 'node:assert/strict';
import {activeSignupTerms,termsInputError} from '../server/signup-terms.js';
import {validateLegalRelease} from '../scripts/legal-release-core.mjs';
import {createHash} from 'node:crypto';
import {syntheticModerationOperations} from './fixtures/moderation-operations-evidence.js';
const policy={version:'synthetic-v1',sourceHash:'a'.repeat(64)};
test('disabled, absent, malformed, stale or unavailable legal and DB config fails closed',async()=>{
 const open={enabled:true,rpc:async()=>policy,loadLegalBinding:async()=>policy};
 assert.deepEqual(await activeSignupTerms(open),policy);
 for(const opts of [{enabled:false},{rpc:async()=>null},{rpc:async()=>{throw Error('fixture');}},{loadLegalBinding:async()=>null},{loadLegalBinding:async()=>({...policy,version:'stale'})},{loadLegalBinding:async()=>({...policy,sourceHash:'b'.repeat(64)})},{rpc:async()=>({...policy,claimsVerified:true})}])assert.equal(await activeSignupTerms({...open,...opts}),null);
});
test('explicit current version; no checkbox or stale terms are not acceptance',()=>{
 assert.equal(termsInputError({termsAccepted:true,termsVersion:policy.version},policy),null);
 assert.equal(termsInputError({termsAccepted:false,termsVersion:policy.version},policy).code,'TERMS_REQUIRED');
 assert.equal(termsInputError({termsAccepted:true,termsVersion:'old'},policy).code,'TERMS_VERSION_STALE');
});
test('legal approval of document alone is not admission readiness',()=>{
 const source='const LEGAL_CONTENT_REVIEWED = true; // synthetic';
 const approved={approved:true,controller:'Synthetic Controller',contact:'fixture@example.test',effectiveDate:'2026-01-01',reviewedAt:'2026-01-01',policyVersion:'synthetic-v1',sourceSha256:createHash('sha256').update(source).digest('hex'),retentionReviewed:true,processorsReviewed:true,rightsChannelTested:true,incidentRunbookApproved:true,backupRestoreTested:true,moderationOperations:syntheticModerationOperations};
 assert.equal(validateLegalRelease(JSON.stringify(approved),source,{includeSignupBinding:true}),null);
 const readiness={allAgesRiskReviewed:true,ageProtectionAdequacyReviewed:true,under16AuthorityWorkflowTested:true,under18SupervisionTested:true,moderationOperationsTested:true};
 assert.deepEqual(validateLegalRelease(JSON.stringify({...approved,signupReadiness:readiness}),source,{includeSignupBinding:true}),{version:approved.policyVersion,sourceHash:approved.sourceSha256});
 assert.throws(()=>validateLegalRelease(JSON.stringify({...approved,signupReadiness:{...readiness,under16AuthorityWorkflowTested:false}}),source,{includeSignupBinding:true}));
});

test('unapproved or missing legal release stops before the provider, not just before signup',async()=>{
 let requests=0;const rpc=async()=>{requests++;return policy;};
 for(const loadLegalBinding of [async()=>null,async()=>{throw Error('fixture');},async()=>({version:'synthetic-v1'})]){
  assert.equal(await activeSignupTerms({enabled:true,rpc,loadLegalBinding}),null);
 }
 assert.equal(requests,0);
 assert.deepEqual(await activeSignupTerms({enabled:true,rpc,loadLegalBinding:async()=>policy}),policy);
 assert.equal(requests,1);
});
