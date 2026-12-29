import { z } from 'zod';
import { existingUsernameSchema } from './schema.js';
import { verifyDeletionPassword } from './account-deletion.js';
import { SecurityError } from './security-controls.js';

const id = z.string().regex(/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i);
const category = z.enum(['child_safety','harassment','privacy','impersonation','illegal_content','other']);
const kind = z.enum(['signal','formal']);
const state = z.enum(['open','dismissed','restricted','restored','sustained']);
const appealState = z.enum(['none','pending','restored','sustained']).nullable();
const shortText = (max,min=0) => z.string().trim().min(min).max(max).refine(
 value => !/[\u0000-\u0008\u000b-\u001f\u007f]/u.test(value)
);
const reason = shortText(800,1);
const reportBase = {username:existingUsernameSchema,category,description:shortText(800).optional()};
const reportInput = z.discriminatedUnion('kind',[
 z.strictObject({...reportBase,kind:z.literal('signal')}),
 z.strictObject({...reportBase,kind:z.literal('formal'),reporterName:shortText(120,1),reporterEmail:z.string().trim().toLowerCase().max(254).pipe(z.email())})
]);
const password = z.string().min(1).max(256);
const listInput = z.strictObject({limit:z.string().regex(/^(?:[1-9]|[1-4][0-9]|50)$/).transform(Number).optional(),cursor:id.optional()});
const date = z.string().max(64);
const nullableText = (max) => z.string().max(max).nullable().optional();
const rowMeta={id,createdAt:date,kind,category,state,appealState,decisionAt:date.nullable().optional()};
const listOutput=z.object({reports:z.array(z.object(rowMeta)).max(50),nextCursor:id.nullable()});
const detailOutput=z.object({...rowMeta,username:z.string().max(40),description:nullableText(800),reporterName:nullableText(120),reporterEmail:nullableText(254),reason:nullableText(800),appealReason:nullableText(800),appealDecisionReason:nullableText(800)});
const noticeOutput=z.object({notices:z.array(z.object({id,state,appealState,decisionAt:date.nullable().optional(),reason:nullableText(800),appealReason:nullableText(800),appealDecisionReason:nullableText(800)})).max(50)});
const invalid=res=>res.status(400).json({error:'Dados invalidos.'});
const conflict=res=>res.status(409).json({error:'Solicitacao indisponivel ou estado alterado. Atualize a pagina.'});
const unavailable=()=>new SecurityError(503,'Moderacao temporariamente indisponivel.','MODERATION_UNAVAILABLE');
function output(res,schema,value){
 const decoded=schema.safeParse(value);
 if(!decoded.success)throw unavailable();
 return res.json(decoded.data);
}

// Only mount on the authenticated cloud BFF. Public submission intentionally gives no
// report ID, target existence, reporter details, or notification status to callers.
export function mountModerationRoutes(app,{origin,json,auth,csrf,requireSiteAdmin,requireAdminMfa,requireAdminProfileMfa,quota,rpc,client,nativeSessionId,serviceError}){
 function adminArgs(req){
  const owner=id.safeParse(req.user?.id), native=id.safeParse(nativeSessionId(req.dwyaSession?.access,req.user?.id)), factor=id.safeParse(req.dwyaSession?.factor);
  if(!owner.success||!native.success||!factor.success)throw new SecurityError(403,'Confirme a autenticacao de dois fatores.','MFA_REQUIRED');
  return {p_actor:owner.data,p_native_sid:native.data,p_factor_id:factor.data};
 }
 async function reauthenticate(req,res,raw){
  await quota(req,'moderation-reauth',req.user.id,{ip:12,identity:8,window:900,global:30});
  const status=await verifyDeletionPassword(client(),req.user,{password:raw});
  if(!status)return true;
  if(status===400||status===401)res.status(status).json({error:'Confirme sua senha atual.'});
  else serviceError(res,status);
  return false;
 }
 app.post('/api/reports',origin,json,async(req,res)=>{
  const parsed=reportInput.safeParse(req.body);
  if(!parsed.success)return invalid(res);
  const value=parsed.data,target=value.username.toLowerCase();
  // Separate budgets reserve capacity for formal notices. Bound attempts against
  // the normalized input before any target lookup, regardless of its existence.
  // Short per-target windows limit distributed bursts; durable queue saturation
  // can still cause availability differences, and must not be reported as accepted.
  await quota(req,'moderation-report-'+value.kind,value.kind==='formal'?value.reporterEmail:null,{ip:8,identity:5,window:3600,global:150,globalWindow:86400});
  await quota(req,'moderation-target-'+value.kind,target,{ip:null,identity:value.kind==='formal'?10:5,window:300,global:null});
  let result;
  try{
   result=await rpc('dwya_report_profile',{
    p_username:target,p_kind:value.kind,p_category:value.category,
    p_description:value.description||'',p_reporter_name:value.kind==='formal'?value.reporterName:null,
    p_reporter_email:value.kind==='formal'?value.reporterEmail:null
   });
  }catch{
   // Capacity or unavailable provider: never return a false success or reveal
   // the failed constraint, profile existence, or private report information.
   return res.status(503).json({error:'Nao foi possivel registrar a solicitacao agora. Tente novamente mais tarde ou consulte as orientacoes de contato na Politica de Privacidade.',code:'MODERATION_UNAVAILABLE'});
  }
  if(typeof result!=='boolean')throw unavailable();
  return res.status(202).json({ok:true});
 });
 app.get('/api/admin/reports',auth,requireSiteAdmin,requireAdminMfa,async(req,res)=>{
  const parsed=listInput.safeParse(req.query);if(!parsed.success)return invalid(res);
  const args=adminArgs(req);
  await quota(req,'moderation-queue',req.user.id,{ip:40,identity:30,window:300,global:100});
  const data=await rpc('dwya_admin_reports',{...args,p_limit:parsed.data.limit??20,p_cursor:parsed.data.cursor??null});
  return output(res,listOutput,data);
 });
 app.post('/api/admin/reports/:id/detail',origin,json,auth,requireSiteAdmin,requireAdminMfa,csrf,async(req,res)=>{
  const target=id.safeParse(req.params.id),body=z.strictObject({password}).safeParse(req.body);
  if(!target.success||!body.success)return invalid(res);
  const args=adminArgs(req);
  if(!await reauthenticate(req,res,body.data.password))return;
  const detail=await rpc('dwya_admin_report_detail',{...args,p_report:target.data});
  if(detail===null)return res.status(404).json({error:'Solicitacao indisponivel.'});
  if(typeof detail?.id!=='string'||detail.id.toLowerCase()!==target.data.toLowerCase())throw unavailable();
  return output(res,detailOutput,detail);
 });
 const decide=(operation,action)=>{
  const schema=z.strictObject({action,reason,password});
  return async(req,res)=>{
   const target=id.safeParse(req.params.id),body=schema.safeParse(req.body);
   if(!target.success||!body.success)return invalid(res);
   const args=adminArgs(req);
   if(!await reauthenticate(req,res,body.data.password))return;
   const ok=await rpc(operation,{...args,p_report:target.data,p_action:body.data.action,p_reason:body.data.reason});
   if(ok!==true)return conflict(res);
   return res.json({ok:true});
  };
 };
 app.post('/api/admin/reports/:id/decision',origin,json,auth,requireSiteAdmin,requireAdminMfa,csrf,
  decide('dwya_admin_resolve_report',z.enum(['dismiss','restrict','restore'])));
 app.post('/api/admin/reports/:id/appeal-decision',origin,json,auth,requireSiteAdmin,requireAdminMfa,csrf,
  decide('dwya_admin_resolve_appeal',z.enum(['restore','sustain'])));
 app.get('/api/profile-settings/moderation',auth,requireAdminProfileMfa,async(req,res)=>{
  await quota(req,'moderation-notices',req.user.id,{ip:40,identity:20,window:300,global:300});
  return output(res,noticeOutput,await rpc('dwya_owner_moderation',{p_owner:req.user.id}));
 });
 app.post('/api/profile-settings/moderation/:id/appeal',origin,json,auth,csrf,requireAdminProfileMfa,async(req,res)=>{
  const target=id.safeParse(req.params.id),body=z.strictObject({reason}).safeParse(req.body);
  if(!target.success||!body.success)return invalid(res);
  await quota(req,'moderation-appeal',req.user.id,{ip:8,identity:5,window:3600,global:100});
  const ok=await rpc('dwya_submit_appeal',{p_owner:req.user.id,p_report:target.data,p_reason:body.data.reason});
  if(ok!==true)return conflict(res);
  return res.json({ok:true});
 });
}
