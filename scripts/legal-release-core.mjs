import {lstat,readFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {z} from 'zod';
import {moderationOperationsApprovalSchema} from '../server/moderation-operations-policy.js';

const ROOT=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const ENV_NAME='DWYA_LEGAL_RELEASE_APPROVAL';
const MAX_BYTES=8192;
const safeText=z.string().trim().min(1).max(256).refine(v=>!/[\x00-\x1f\x7f]|pending|pendente|placeholder|preencher|confirmar|rascunho/i.test(v));
const date=z.string().regex(/^\d{4}-\d{2}-\d{2}$/).refine(v=>{
 const instant=Date.parse(v+'T00:00:00Z');
 return Number.isFinite(instant)&&new Date(instant).toISOString().slice(0,10)===v;
});
const contact=safeText.refine(value=>{
 if(z.email().safeParse(value).success)return true;
 try {const u=new URL(value);return u.protocol==='https:'&&Boolean(u.hostname)&&!u.username&&!u.password&&!u.hash&&!u.search;}
 catch{return false;}
});
const signupReadiness=z.strictObject({allAgesRiskReviewed:z.literal(true),ageProtectionAdequacyReviewed:z.literal(true),under16AuthorityWorkflowTested:z.literal(true),under18SupervisionTested:z.literal(true),moderationOperationsTested:z.literal(true)});
// Mandatory for all hosted production releases, including when public signup is closed.
// This checks a human-approved evidence attestation, not operational performance.
const moderationOperations=moderationOperationsApprovalSchema.extend({
 reviewedAt:date,evidenceSha256:z.string().regex(/^[0-9a-f]{64}$/).refine(value=>value!=='0'.repeat(64))
});
const approvalSchema=z.strictObject({
 approved:z.literal(true),controller:safeText,contact,effectiveDate:date,reviewedAt:date,
 policyVersion:safeText,sourceSha256:z.string().regex(/^[0-9a-f]{64}$/),
 retentionReviewed:z.literal(true),processorsReviewed:z.literal(true),rightsChannelTested:z.literal(true),
 incidentRunbookApproved:z.literal(true),backupRestoreTested:z.literal(true),
 moderationOperations,signupReadiness:signupReadiness.optional()
});
const rejection=()=>new Error('LEGAL_RELEASE_NOT_APPROVED');
export function validateLegalRelease(raw,source,{now=new Date(),includeSignupBinding=false}={}){
 if(typeof raw!=='string'||Buffer.byteLength(raw,'utf8')>MAX_BYTES||(!Buffer.isBuffer(source)&&typeof source!=='string'))throw rejection();
 const bytes=Buffer.isBuffer(source)?source:Buffer.from(source,'utf8');
 const text=bytes.toString('utf8');
 let approval;
 try{approval=approvalSchema.parse(JSON.parse(raw));}catch{throw rejection();}
 const today=now.toISOString().slice(0,10);
 if(approval.reviewedAt>today||approval.effectiveDate>today||approval.moderationOperations.reviewedAt>today||
    createHash('sha256').update(bytes).digest('hex')!==approval.sourceSha256||
    !/const LEGAL_CONTENT_REVIEWED = true;/.test(text)||
    /Rascunho para revisão local|Pendente de confirmação|versão de rascunho/i.test(text))throw rejection();
 if(includeSignupBinding)return approval.signupReadiness?Object.freeze({version:approval.policyVersion,sourceHash:approval.sourceSha256}):null;
 // Only fields intentionally made public by approval. Never expose the full attestation.
 return Object.freeze({controller:approval.controller,contact:approval.contact,effectiveDate:approval.effectiveDate,policyVersion:approval.policyVersion});
}
export function legalBuildContext(env=process.env,explicitProduction=false){
 const hosted=env.VERCEL==='1'||typeof env.VERCEL_ENV==='string';
 if(hosted){
  if(!['production','preview','development'].includes(env.VERCEL_ENV))throw rejection();
  const production=env.VERCEL_ENV==='production';
  if(explicitProduction&&!production)throw rejection();
  if(!production&&env[ENV_NAME]!==undefined)throw rejection();
  return production?'hosted-production':'draft';
 }
 if(env[ENV_NAME]!==undefined)throw rejection(); // local reviews use only an ignored file
 return explicitProduction?'local-review':'draft';
}
export async function loadLegalRelease({env=process.env,explicitProduction=false,root=ROOT,includeSignupBinding=false}={}){
 const context=legalBuildContext(env,explicitProduction);
 if(context==='draft')return null;
 let raw;
 if(context==='hosted-production'){
  raw=env[ENV_NAME];
  if(typeof raw!=='string'||!raw)throw rejection();
 }else{
  const file=path.join(root,'docs','legal-release.json');
  const stat=await lstat(file);
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>MAX_BYTES)throw rejection();
  raw=await readFile(file,'utf8');
 }
 const source=await readFile(path.join(root,'src','Legal.jsx'));
 return validateLegalRelease(raw,source,{includeSignupBinding});
}
