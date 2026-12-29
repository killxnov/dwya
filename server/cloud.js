import express from 'express';
import helmet from 'helmet';
import multer from 'multer';
import { optimizeUploadedImage } from './image-optimizer.js';
import { randomBytes, randomUUID } from 'node:crypto';
import { decodeJwt } from 'jose';
import { createClient } from '@supabase/supabase-js';
import { existingUsernameSchema, profileWriteSchema, sanitizePublishedProfile, validateOwnedImages } from './schema.js';
import { isLegacyUsername, usernameError } from '../src/username-rules.js';
import { accountDraft, parseConfirmation, parseSignup, parseEmailRequest, parseRecoveryReset, passwordBlocklistReady, parseAgeDeclaration, AGE_POLICY_VERSION } from './accounts.js';
import { authServiceStatus, configuredOrigin, loginCredentials, matchesCsrfToken, sessionCookieAttributes } from './auth.js';
import { createSessionCodec } from './session-envelope.js';
import { deleteAccountData, verifyDeletionPassword } from './account-deletion.js';
import { ownAccountExport } from './profile-export.js';
import { adminDocument, notFoundDocument } from './page-shell.js';
import { SecurityError, trustedRpc, quotaGuard } from './security-controls.js';
import { helmetSecurityOptions, PERMISSIONS_POLICY } from './security-headers.js';
import { securityRequestLog } from './security-logging.js';
import { rateLimit } from 'express-rate-limit';
import { REQUEST_RATE_POLICY, requestRateLimitOptions } from './request-rate-limits.js';
import { adminMfaPolicy } from './admin-mfa-policy.js';
import { mountModerationRoutes } from './moderation.js';
import { createPasswordBreachChecker } from './password-breach.js';

const app = express();
const secure = process.env.NODE_ENV==='production'||Boolean(process.env.VERCEL);
const legacyPrefix = secure?'__Host-dwya-':'dwya-';
const prefix = legacyPrefix+'v3-';
const codec = createSessionCodec(process.env.SESSION_COOKIE_KEY);
const kinds = ['access','refresh'];
const cookieAttributes = sessionCookieAttributes(secure);
const appOrigin = configuredOrigin(process.env.APP_ORIGIN,secure);
const clientOptions = {auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false},
  global:{fetch:(input,init={})=>globalThis.fetch(input,{...init,signal:init.signal?AbortSignal.any([init.signal,AbortSignal.timeout(8000)]):AbortSignal.timeout(8000)})}};
const client = ()=>createClient(process.env.SUPABASE_URL,process.env.SUPABASE_PUBLISHABLE_KEY,clientOptions);
const serviceKey = process.env.SUPABASE_SECRET_KEY;
const service = ()=>createClient(process.env.SUPABASE_URL,serviceKey,clientOptions);
const rpc = (name,args)=>trustedRpc(service,name,args);
async function audit(owner,event,outcome){try{if(!await rpc('dwya_audit_event',{p_owner:owner||null,p_event:event,p_outcome:outcome}))console.warn('security_event:audit_unavailable');}catch{console.warn('security_event:audit_unavailable');}}
async function requireAudit(owner,event,outcome){
 if(!await rpc('dwya_audit_event',{p_owner:owner,p_event:event,p_outcome:outcome}))throw new SecurityError(503,'Auditoria de seguranca temporariamente indisponivel.','AUDIT_UNAVAILABLE');
}
async function reconcile(owner){const pending=await rpc('dwya_pending_signup',{p_owner:owner});if(!pending)return false;const {username,email,proof}=pending;return rpc('dwya_initialize_account',{p_owner:owner,p_username:username,p_email:email,p_proof:proof,p_draft:accountDraft(username)});}
const quota = quotaGuard(rpc,process.env.SESSION_COOKIE_KEY,Boolean(process.env.VERCEL));
// Disabled unless a future release explicitly approves this third-party data flow.
const checkPasswordBreach=createPasswordBreachChecker({enabled:process.env.ENABLE_PWNED_PASSWORDS_CHECK==='true'});
async function requireUncompromisedPassword(password){
 const status=await checkPasswordBreach(password);
 if(status==='compromised')throw new SecurityError(400,'Escolha uma senha que nao tenha sido comprometida.','PASSWORD_COMPROMISED');
 if(status==='unavailable')throw new SecurityError(503,'Verificacao de seguranca temporariamente indisponivel. Tente novamente.','PASSWORD_CHECK_UNAVAILABLE');
}
const uuidPattern = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const siteAdminIds = new Set((process.env.SITE_ADMIN_IDS||'').split(',').map(v=>v.trim().toLowerCase()).filter(v=>uuidPattern.test(v)));
const isSiteAdmin = user=>Boolean(user?.id&&siteAdminIds.has(user.id.toLowerCase()));
const mfaPolicy=adminMfaPolicy({raw:process.env.SITE_ADMIN_TOTP_FACTORS,siteAdminIds});
const registrationEnabled = Boolean(process.env.ENABLE_PUBLIC_SIGNUP==='true'&&serviceKey&&codec&&appOrigin);
const ageAdmissionEnabled=process.env.ENABLE_AGE_ADMISSION==='true';
async function ageGateOpen(){return ageAdmissionEnabled&&await rpc('dwya_age_admission_enabled',{})===true;}
async function ageStatus(owner){const data=await rpc('dwya_get_age_status',{p_owner:owner});if(!data||!['unknown','age16','age17','adult'].includes(data.ageBand)||typeof data.publicationAllowed!=='boolean')throw new SecurityError(503,'Politica etaria indisponivel.','AGE_POLICY_UNAVAILABLE');const declarationEnabled=await ageGateOpen();return {ageBand:data.ageBand,declarationVersion:typeof data.declarationVersion==='string'?data.declarationVersion:null,publicationAllowed:declarationEnabled&&data.ageBand==='adult'&&data.reviewNeeded===false&&data.safetyReviewRequired!==true&&data.publicationAllowed,reviewNeeded:data.reviewNeeded!==false,safetyReviewRequired:data.safetyReviewRequired===true,declarationEnabled};}
const authEnabled = Boolean(serviceKey&&codec);
const emailLimits = {ip:5,identity:2,window:3600,global:75,globalWindow:86400};
const mediaNamePattern = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\.webp$/;
app.disable('x-powered-by');
app.use(helmet(helmetSecurityOptions(secure)));
app.use((_req,res,next)=>{res.set({'Cache-Control':'no-store','X-Robots-Tag':'noindex, nofollow','Referrer-Policy':'no-referrer','Permissions-Policy':PERMISSIONS_POLICY});next();});
app.use(securityRequestLog());
/* Process-wide ingress first bounds the number of per-IP keys and protects
 * JSON parsing and upstream provider calls. Existing persistent action/owner
 * quotas remain independent and enforce tighter limits across worker instances. */
app.use(rateLimit(requestRateLimitOptions({scope:'process',limit:REQUEST_RATE_POLICY.api.processLimit,privateResponse:true})));
app.use(rateLimit(requestRateLimitOptions({scope:'client',limit:REQUEST_RATE_POLICY.api.clientLimit,privateResponse:true})));
app.use(express.json({limit:'120kb',strict:true,inflate:false}));
const cookies = req=>Object.fromEntries((req.headers.cookie||'').split(';').map(v=>v.trim().split('=')));
function origin(req,res,next){const expected=appOrigin||(!secure&&!process.env.APP_ORIGIN?`${req.protocol}://${req.get('host')}`:null);if(!expected||req.get('origin')!==expected)return res.status(403).json({error:'Origem não permitida.'});next();}
function json(req,res,next){if(!req.is('application/json'))return res.status(415).json({error:'Envie dados JSON.'});next();}
function serviceError(res,status){if(status===429)res.set('Retry-After','60');return res.status(status).json({error:status===429?'Muitas tentativas. Aguarde antes de tentar novamente.':'Autenticação temporariamente indisponível. Tente novamente.'});}
function checkedProvider(error){const status=authServiceStatus(error);if(status)throw new SecurityError(status,status===429?'Muitas tentativas. Aguarde antes de tentar novamente.':'Autenticação temporariamente indisponível. Tente novamente.');}
function clearLegacy(res,c){for(const p of [legacyPrefix,legacyPrefix+'v2-'])for(const kind of [...kinds,'csrf'])if(c[p+kind])res.clearCookie(p+kind,cookieAttributes);}
function clearCurrent(res){for(const kind of kinds)res.clearCookie(prefix+kind,cookieAttributes);}
function writeCookies(res,sealed){for(const [i,kind] of kinds.entries())res.cookie(prefix+kind,sealed.cookies[i],{...cookieAttributes,maxAge:sealed.maxAge});}
async function setSession(res,session,userId,previous,{rotateSid=false,factorId=null}={}){
 const providerSid=nativeSessionId(session.access_token,userId);
 if(!providerSid)throw new SecurityError(401,'Sessao de autenticacao invalida.');
 // Password login and a normal refresh can never create administrative AAL2.
 const assurance=rotateSid&&factorId&&authenticatedAal(session.access_token,userId)==='aal2'?'aal2':'aal1';
 const sealed=await codec.seal(session,userId,previous,{rotateSid,assurance,factorId});
 if((!previous||rotateSid) && !await rpc('dwya_create_session',{p_owner:userId,p_sid:sealed.sid,p_exp:new Date(sealed.exp*1000).toISOString(),p_provider_sid:providerSid}))throw new SecurityError(403,'Esta conta não possui um perfil autorizado.');
 writeCookies(res,sealed);return sealed;
}
function nativeSessionId(accessToken,userId){
 // Claims are used only for a signed provider response or previously sealed provider token.
 try{const claims=decodeJwt(accessToken);return claims.sub===userId&&factorId(claims.session_id)?claims.session_id:null;}catch{return null;}
}
function authenticatedAal(accessToken,userId){
 // Read claims only after the provider authenticated this exact token via getUser().
 try {const claims=decodeJwt(accessToken);return claims.sub===userId&&claims.aal==='aal2'?'aal2':'aal1';}catch{return 'aal1';}
}
async function verifySession(req,res,allow,deny){
 const c=cookies(req);clearLegacy(res,c);
 if(!kinds.every(kind=>c[prefix+kind]))return deny(401,'Entre com sua conta para continuar.');
 if(!authEnabled)return serviceError(res,503);
 const previous=await codec.open(kinds.map(kind=>c[prefix+kind]));
 if(!previous||!nativeSessionId(previous.access,previous.sub)){clearCurrent(res);return deny(401,'Sua sessão expirou. Entre novamente.');}
 // Background identity polls and private image fetches must not prolong idle sessions.
 const touch=!['/api/me','/api/profile-settings/media/:owner/:file'].includes(req.route?.path);
 if(!await rpc('dwya_session_valid',{p_owner:previous.sub,p_sid:previous.sid,p_touch:touch})){clearCurrent(res);return deny(401,'Sua sessão expirou. Entre novamente.');}
 await quota(req,'session-request',previous.sub,{identity:120,window:60,ip:null,global:null});
 const supabase=client();const {data,error}=await supabase.auth.setSession({access_token:previous.access,refresh_token:previous.refresh});
 checkedProvider(error);
 if(error||!data?.session){clearCurrent(res);return deny(401,'Sua sessão expirou. Entre novamente.');}
 const verified=await supabase.auth.getUser(data.session.access_token);
 checkedProvider(verified.error);
 if(verified.error||verified.data?.user?.id!==previous.sub||!verified.data.user.email_confirmed_at||nativeSessionId(data.session.access_token,previous.sub)!==nativeSessionId(previous.access,previous.sub)){clearCurrent(res);return deny(401,'Sessão inválida.');}
 if(previous.assurance==='aal2'){
  const valid=isSiteAdmin(verified.data.user)&&mfaPolicy.approved(previous.sub,previous.factor)&&authenticatedAal(data.session.access_token,previous.sub)==='aal2'&&await rpc('dwya_admin_factor_valid',{p_owner:previous.sub,p_native_sid:nativeSessionId(data.session.access_token,previous.sub),p_factor_id:previous.factor});
  if(!valid){await rpc('dwya_revoke_session',{p_owner:previous.sub,p_sid:previous.sid});clearCurrent(res);return deny(401,'A autorizacao de dois fatores mudou. Entre novamente.');}
 }
 if(data.session.access_token!==previous.access||data.session.refresh_token!==previous.refresh)await setSession(res,data.session,previous.sub,previous);
 req.supabase=supabase;req.user=verified.data.user;req.csrf=previous.csrf;req.dwyaSession=previous;
 req.aal=previous.assurance==='aal2'&&authenticatedAal(data.session.access_token,req.user.id)==='aal2'?'aal2':'aal1';
 return allow();
}
function auth(req,res,next){return verifySession(req,res,next,(status,error)=>res.status(status).json({error}));}
function csrf(req,res,next){if(!matchesCsrfToken(req.csrf,req.get('x-csrf-token')))return res.status(403).json({error:'Sessão de segurança inválida. Entre novamente.'});next();}
function requireSiteAdmin(req,res,next){if(!isSiteAdmin(req.user))return res.status(403).json({error:'Acesso restrito à administração do site.'});return next();}
function requireAdminMfa(req,res,next){if(req.aal!=='aal2')return res.status(403).json({error:'Confirme a autenticação de dois fatores.',code:'MFA_REQUIRED'});return next();}
// Protect an administrator's personal data and published identity as well as site-wide privileges.
function requireAdminProfileMfa(req,res,next){return isSiteAdmin(req.user)?requireAdminMfa(req,res,next):next();}
export async function serveSiteAdminDocument(req,res,readShell){
 res.set({'Cache-Control':'private, no-store','X-Robots-Tag':'noindex, nofollow'});
 const missing=async()=>res.status(404).type('html').send(notFoundDocument(await readShell()));
 // AAL1 admins may receive only the shell needed to enroll/verify MFA; the overview API is still gated.
 return verifySession(req,res,async()=>isSiteAdmin(req.user)?res.type('html').send(adminDocument(await readShell())):missing(),missing);
}
export async function loadPublicProfile(username){
 if(!existingUsernameSchema.safeParse(username).success)return null;
 const data=await rpc('dwya_get_public_profile',{p_username:username});
 if(!data)return null;
 const published=sanitizePublishedProfile(data.published,username);
 return published?{published,updated_at:data.updated_at,mediaVariants:data.media_variants??{}}:null;
}
app.get('/api/profiles/:username',async(req,res)=>{
 const data=await loadPublicProfile(req.params.username.toLowerCase());
 if(!data)return res.status(404).json({error:'Perfil não encontrado.'});
 res.json({profile:data.published,updatedAt:data.updated_at,mediaVariants:data.mediaVariants});
});
app.get('/api/profile',async(_req,res)=>{
 const data=await loadPublicProfile(process.env.DEFAULT_PROFILE_USERNAME||'bmw');
 if(!data)return res.status(404).json({error:'Perfil não encontrado.'});res.json({profile:data.published,updatedAt:data.updated_at,mediaVariants:data.mediaVariants});
});
app.get('/api/auth/options',async(_req,res)=>res.json({registration:registrationEnabled&&passwordBlocklistReady&&await ageGateOpen()}));

app.post('/api/auth/register',origin,json,async(req,res)=>{
 if(!passwordBlocklistReady)return serviceError(res,503);
 if(!registrationEnabled)return res.status(404).json({error:'Cadastro indisponível.'});
 const declaration=parseAgeDeclaration({ageBand:req.body?.ageBand});
 if(!declaration.success)return res.status(400).json({error:'Informe sua faixa etaria.',code:'AGE_BAND_REQUIRED'});
 if(declaration.data.ageBand==='under16')return res.status(403).json({error:'O cadastro ainda nao esta disponivel para esta faixa etaria.',code:'AGE_NOT_ELIGIBLE'});
 const parsed=parseSignup(req.body);
 if(!parsed.success){const issue=parsed.error.issues.find(i=>i.path[0]==='username');return res.status(400).json({error:issue?.message||'Informe um e-mail válido e uma senha de ao menos 15 caracteres, até 72 bytes UTF-8, que não seja comum.',...(issue?{field:'username'}:{})});}
 if(!await ageGateOpen())return res.status(503).json({error:'Cadastro temporariamente indisponivel.',code:'AGE_POLICY_UNAVAILABLE'});
 const {username,email,password,ageBand}=parsed.data;
 await quota(req,'email-send',email,emailLimits);
 await quota(req,'signup',username,{ip:6,identity:3,window:3600,global:75,globalWindow:86400});
 await requireUncompromisedPassword(password);
 if(!await rpc('dwya_username_available',{p_username:username}))return res.status(409).json({error:'Este nome de usuário já está em uso.'});
 const proof=randomBytes(32).toString('hex');
 if(!await rpc('dwya_create_signup_intent',{p_email:email,p_username:username,p_proof:proof,p_age_band:ageBand,p_policy_version:AGE_POLICY_VERSION}))return res.status(409).json({error:'Este nome de usuário já está em uso ou reservado.'});
 const supabase=client();
 const {data,error}=await supabase.auth.signUp({email,password,options:{data:{dwya_signup_proof:proof}}});
 checkedProvider(error);
 if(data?.session){await supabase.auth.signOut({scope:'local'}).catch(()=>{});return serviceError(res,503);}
 if(error){if(['user_already_exists','email_exists'].includes(error.code))return res.status(202).json({ok:true});if(error.code==='weak_password')return res.status(400).json({error:'Use uma senha mais forte.'});return serviceError(res,503);}
 if(data?.user?.id){
   // A false result can indicate an intentionally obfuscated duplicate email. Never reveal email existence.
   const initialized=await rpc('dwya_initialize_account',{p_owner:data.user.id,p_username:username,p_email:email,p_proof:proof,p_draft:accountDraft(username)});
   await audit(initialized?data.user.id:null,'signup',initialized?'success':'denied');
 }
 return res.status(202).json({ok:true});
});
app.post('/api/auth/verify',origin,json,async(req,res)=>{
 if(!registrationEnabled)return res.status(404).json({error:'Cadastro indisponível.'});
 const parsed=parseConfirmation(req.body);if(!parsed.success)return res.status(400).json({error:'Informe o e-mail e o código de confirmação.'});
 if(!await ageGateOpen())return res.status(503).json({error:'Cadastro temporariamente indisponivel.',code:'AGE_POLICY_UNAVAILABLE'});
 await quota(req,'otp-verify',parsed.data.email,{ip:15,identity:6,window:900,global:200});
 const supabase=client();const {data,error}=await supabase.auth.verifyOtp({email:parsed.data.email,token:parsed.data.code,type:'email'});
 checkedProvider(error);if(error){await audit(null,'email-verification','denied');return res.status(400).json({error:'Código inválido ou expirado.'});}
 try{if(data?.user?.id){await reconcile(data.user.id);await audit(data.user.id,'email-verification','success');}return res.json({ok:true});}
 finally{await supabase.auth.signOut({scope:'local'}).catch(()=>{});}
});
app.post('/api/auth/resend',origin,json,async(req,res)=>{
 if(!registrationEnabled)return res.status(404).json({error:'Cadastro indisponível.'});
 const parsed=parseEmailRequest(req.body);if(!parsed.success)return res.status(400).json({error:'Informe um e-mail válido.'});
 if(!await ageGateOpen())return res.status(503).json({error:'Cadastro temporariamente indisponivel.',code:'AGE_POLICY_UNAVAILABLE'});
 await quota(req,'email-send',parsed.data.email,emailLimits);
 const {error}=await client().auth.resend({type:'signup',email:parsed.data.email});
 checkedProvider(error);
 return res.status(202).json({ok:true});
});
app.post('/api/auth/recovery/request',origin,json,async(req,res)=>{
 if(!passwordBlocklistReady)return serviceError(res,503);
 if(!authEnabled)return serviceError(res,503);
 const parsed=parseEmailRequest(req.body);if(!parsed.success)return res.status(400).json({error:'Informe um e-mail válido.'});
 await quota(req,'email-send',parsed.data.email,emailLimits);
 // The configured recovery template must contain {{ .Token }} rather than a bearer link.
 const {error}=await client().auth.resetPasswordForEmail(parsed.data.email);
 checkedProvider(error);
 return res.status(202).json({ok:true});
});
app.post('/api/auth/recovery/reset',origin,json,async(req,res)=>{
 if(!passwordBlocklistReady)return serviceError(res,503);
 if(!authEnabled)return serviceError(res,503);
 const parsed=parseRecoveryReset(req.body);if(!parsed.success)return res.status(400).json({error:'Informe um código válido e uma senha de ao menos 15 caracteres, até 72 bytes UTF-8, que não seja comum.'});
 const {email,code,password}=parsed.data;
 await quota(req,'otp-recovery',email,{ip:15,identity:6,window:900,global:200});
 await requireUncompromisedPassword(password);
 const supabase=client();const {data,error}=await supabase.auth.verifyOtp({email,token:code,type:'recovery'});
 checkedProvider(error);if(error||!data?.session||!data?.user?.id)return res.status(400).json({error:'Código inválido ou expirado.'});
 try{
  // A recovery session is never emitted as a browser session.
  const draft=await rpc('dwya_get_draft',{p_owner:data.user.id});if(!draft)return res.status(400).json({error:'Código inválido ou expirado.'});
  if(!await rpc('dwya_revoke_all_sessions',{p_owner:data.user.id}))throw new SecurityError(503,'Não foi possível confirmar segurança da conta. Solicite outro código.');
  const updated=await supabase.auth.updateUser({password});
  checkedProvider(updated.error);if(updated.error)return res.status(400).json({error:'Não foi possível alterar a senha. Solicite outro código.'});

  // Close the race with a password login concurrent with the reset. Global native logout is still attempted.
  const closed=await supabase.auth.signOut({scope:'global'});if(closed.error)console.warn('security_event:recovery_provider_signout_unconfirmed');
  if(!await rpc('dwya_revoke_all_sessions',{p_owner:data.user.id}))throw new SecurityError(503,'Senha alterada, mas não foi possível confirmar revogação. Entre em contato com o suporte.');
  await audit(data.user.id,'password-recovery','success');clearCurrent(res);return res.json({ok:true});
 }finally{await supabase.auth.signOut({scope:'local'}).catch(()=>{});}
});

app.post('/api/login',origin,json,async(req,res)=>{
 const credentials=loginCredentials(req.body);if(!credentials)return res.status(400).json({error:'Informe usuário ou e-mail e senha válidos.'});
 const c=cookies(req);clearLegacy(res,c);
 if(!authEnabled)return serviceError(res,503);
 // Apply username/IP limits before private database lookup and normalized account limits after resolution.
 await quota(req,'login-identifier',credentials.email);
 if(!credentials.email.includes('@')){
  const username=existingUsernameSchema.safeParse(credentials.email);
  if(!username.success)return res.status(401).json({error:'Usuário, e-mail ou senha incorretos.'});
  const target=await rpc('dwya_login_email',{p_username:username.data});
  credentials.email=target||'nonexistent-username@dwya.invalid';
 }
 await quota(req,'login-account',credentials.email);
 const supabase=client();const {data,error}=await supabase.auth.signInWithPassword(credentials);
 checkedProvider(error);if(error||!data?.session||!data.user){await audit(null,'login','denied');return res.status(401).json({error:'Usuário, e-mail ou senha incorretos.'});}
 if(!data.user.email_confirmed_at){await supabase.auth.signOut({scope:'local'}).catch(()=>{});return res.status(401).json({error:'Usuário, e-mail ou senha incorretos.'});}
 try{
  if(!await rpc('dwya_get_draft',{p_owner:data.user.id})&&!await reconcile(data.user.id))throw new SecurityError(403,'Esta conta não possui um perfil autorizado.');
  const old=await codec.open(kinds.map(kind=>c[prefix+kind]));
  if(old)await rpc('dwya_revoke_session',{p_owner:old.sub,p_sid:old.sid});
  await setSession(res,data.session,data.user.id);await audit(data.user.id,'login','success');
 }catch(err){await supabase.auth.signOut({scope:'local'}).catch(()=>{});throw err;}
 res.json({ok:true});
});
app.get('/api/me',auth,(req,res)=>res.json({csrf:req.csrf}));
app.get('/api/auth/age',auth,requireAdminProfileMfa,async(req,res)=>res.json(await ageStatus(req.user.id)));
app.post('/api/auth/age',origin,json,auth,csrf,requireAdminProfileMfa,async(req,res)=>{
 const parsed=parseAgeDeclaration(req.body);
 if(!parsed.success)return res.status(400).json({error:'Informe sua faixa etaria.',code:'AGE_BAND_REQUIRED'});
 const before=await ageStatus(req.user.id);
 if(before.safetyReviewRequired)return res.status(409).json({error:'Esta conta requer revisao de seguranca. Entre em contato com o suporte.',code:'AGE_SAFETY_REVIEW_REQUIRED'});
 if(before.ageBand!=='unknown')return res.status(409).json({error:'A faixa etaria ja foi declarada. Para corrigir, entre em contato com o suporte.',code:'AGE_ALREADY_DECLARED'});
 if(parsed.data.ageBand==='under16'){
  await quota(req,'age-declaration',req.user.id,{ip:10,identity:3,window:3600,global:100});
  if(!await rpc('dwya_flag_safety_review',{p_owner:req.user.id,p_policy_version:AGE_POLICY_VERSION}))throw new SecurityError(503,'Nao foi possivel registrar a revisao de seguranca.','AGE_POLICY_UNAVAILABLE');
  return res.status(403).json({error:'Esta conta requer revisao de seguranca. Entre em contato com o suporte.',code:'AGE_SAFETY_REVIEW_REQUIRED'});
 }
 if(!before.declarationEnabled)return res.status(503).json({error:'Politica etaria indisponivel.',code:'AGE_POLICY_UNAVAILABLE'});
 await quota(req,'age-declaration',req.user.id,{ip:10,identity:3,window:3600,global:100});
 if(!await rpc('dwya_classify_age',{p_owner:req.user.id,p_age_band:parsed.data.ageBand,p_policy_version:AGE_POLICY_VERSION}))return res.status(409).json({error:'Nao foi possivel registrar a declaracao.',code:'AGE_ALREADY_DECLARED'});
 return res.json(await ageStatus(req.user.id));
});
app.post('/api/logout',origin,auth,csrf,async(req,res)=>{
 if(!await rpc('dwya_revoke_session',{p_owner:req.user.id,p_sid:req.dwyaSession.sid}))return serviceError(res,503);
 let providerRevocationConfirmed=false;
 try{const result=await req.supabase.auth.signOut({scope:'local'});providerRevocationConfirmed=!result.error;}catch{}
 clearCurrent(res);await audit(req.user.id,'logout',providerRevocationConfirmed?'success':'failure');
 if(!providerRevocationConfirmed){console.warn('security_event:logout_provider_revocation_unconfirmed');return res.status(202).json({ok:true,providerRevocationConfirmed:false});}
 return res.json({ok:true});
});
app.get('/api/admin/overview',auth,requireSiteAdmin,requireAdminMfa,async(_req,res)=>res.json({registrationEnabled:registrationEnabled&&passwordBlocklistReady&&await ageGateOpen(),projectMode:'cloud'}));
app.get('/api/admin/age-reviews',auth,requireSiteAdmin,requireAdminMfa,async(req,res)=>{
 if(Object.keys(req.query).some(k=>!['limit','cursor'].includes(k)))return res.status(400).json({error:'Consulta invalida.'});
 const {limit='20',cursor}=req.query;
 if(typeof limit!=='string'||!/^(?:[1-9]|[1-4][0-9]|50)$/.test(limit)||(cursor!==undefined&&!factorId(cursor)))return res.status(400).json({error:'Consulta invalida.'});
 await quota(req,'age-review-list',req.user.id,{ip:30,identity:20,window:300,global:100});
 await requireAudit(req.user.id,'age-review-list','ok');
 const result=await rpc('dwya_admin_age_reviews',{p_actor:req.user.id,p_native_sid:nativeSessionId(req.dwyaSession.access,req.user.id),p_factor_id:req.dwyaSession.factor,p_limit:Number(limit),p_cursor:cursor??null});
 if(!result)return res.status(403).json({error:'Acesso restrito a revisao.',code:'MFA_REQUIRED'});
 if(!Array.isArray(result.reviews)||result.reviews.length>Number(limit)||(result.nextCursor!==null&&!factorId(result.nextCursor)))throw new SecurityError(503,'Revisao temporariamente indisponivel.');
 const approvalEnabled=ageAdmissionEnabled&&result.approvalEnabled===true;
 const reviews=result.reviews.map(item=>{
  if(!item||!factorId(item.ownerId)||typeof item.username!=='string'||!existingUsernameSchema.safeParse(item.username).success||typeof item.reviewNeeded!=='boolean'||typeof item.safetyReviewRequired!=='boolean'||typeof item.hasPublished!=='boolean')throw new SecurityError(503,'Revisao temporariamente indisponivel.');
  return {ownerId:item.ownerId,username:item.username,reviewNeeded:item.reviewNeeded,safetyReviewRequired:item.safetyReviewRequired,hasPublished:item.hasPublished,canApprove:approvalEnabled&&item.canApprove===true&&!item.safetyReviewRequired,canDeny:item.canDeny===true};
 });
 res.json({reviews,nextCursor:result.nextCursor,approvalEnabled});
});

app.post('/api/admin/age-reviews/:ownerId/decision',origin,json,auth,csrf,requireSiteAdmin,requireAdminMfa,async(req,res)=>{
 const {action,reasonCode,password}=req.body||{};
 const validReason=action==='approve'?reasonCode==='low_risk_self_declaration_accepted':action==='deny'&&['insufficient_assurance','legal_review_required','safety_concern','moderation_restricted'].includes(reasonCode);
 if(!factorId(req.params.ownerId)||Object.keys(req.body||{}).length!==3||!validReason||typeof password!=='string'||!password||password.length>256)return res.status(400).json({error:'Dados invalidos.'});
 await quota(req,'age-review-decision',req.user.id,{ip:10,identity:6,window:3600,global:30});
 const status=await verifyDeletionPassword(client(),req.user,{password});
 if(status===400||status===401)return res.status(status).json({error:'Confirme sua senha atual.'});
 if(status)return serviceError(res,status);
 if(action==='approve'&&!await ageGateOpen())return res.status(409).json({error:'Revisao indisponivel ou estado alterado.'});
 const accepted=await rpc('dwya_admin_resolve_age_review',{p_actor:req.user.id,p_native_sid:nativeSessionId(req.dwyaSession.access,req.user.id),p_factor_id:req.dwyaSession.factor,p_owner:req.params.ownerId,p_policy_version:AGE_POLICY_VERSION,p_action:action,p_reason_code:reasonCode});
 if(accepted!==true)return res.status(409).json({error:'Revisao indisponivel ou estado alterado.'});
 return res.json({ok:true});
});
app.get('/api/admin/mfa/status',auth,requireSiteAdmin,async(req,res)=>{
 const {data,error}=await req.supabase.auth.mfa.listFactors();checkedProvider(error);if(error)return serviceError(res,503);
 const factors=(data?.all||[]).filter(f=>f.factor_type==='totp'&&mfaPolicy.approved(req.user.id,f.id)&&(mfaPolicy.bootstrap||f.status==='verified')).map(f=>({id:f.id,status:f.status,friendlyName:f.friendly_name||'Autenticador'}));
 res.json({aal:req.aal,factors,canEnroll:mfaPolicy.bootstrap,configurationRequired:!mfaPolicy.bootstrap&&(!mfaPolicy.hasOwner(req.user.id)||factors.length===0)});
});
app.post('/api/admin/mfa/enroll',origin,json,auth,csrf,requireSiteAdmin,async(req,res)=>{
 if(!mfaPolicy.bootstrap)return res.status(403).json({error:'A configuracao administrativa requer provisionamento seguro pelo proprietario.',code:'MFA_ENROLLMENT_MANAGED'});
 await quota(req,'mfa-enroll',req.user.id,{ip:5,identity:3,window:3600,global:20});
 const existing=await req.supabase.auth.mfa.listFactors();checkedProvider(existing.error);if(existing.error)return serviceError(res,503);
 if((existing.data?.all||[]).some(f=>f.status==='verified')&&req.aal!=='aal2')return res.status(403).json({error:'Confirme primeiro o autenticador já cadastrado.'});
 const status=await verifyDeletionPassword(client(),req.user,req.body);
 if(status)return res.status(status).json({error:'Não foi possível confirmar a senha atual.'});
 await requireAudit(req.user.id,'mfa-enroll-attempt','ok');
 for(const f of (existing.data?.all||[]).filter(f=>f.factor_type==='totp'&&f.status==='unverified')){const removed=await req.supabase.auth.mfa.unenroll({factorId:f.id});checkedProvider(removed.error);if(removed.error)return serviceError(res,503);}
 const {data,error}=await req.supabase.auth.mfa.enroll({factorType:'totp',friendlyName:'DWYA '+Date.now()});
 checkedProvider(error);if(error||!data?.totp)return res.status(400).json({error:'Não foi possível configurar o autenticador.'});
 try{await requireAudit(req.user.id,'mfa-enroll','success');}catch(err){await req.supabase.auth.mfa.unenroll({factorId:data.id}).catch(()=>{});throw err;}
 return res.json({id:data.id,qrCode:data.totp.qr_code,secret:data.totp.secret});
});
function factorId(value){return typeof value==='string'&&uuidPattern.test(value);}
async function ownFactor(req,id){
 if(!factorId(id)||!mfaPolicy.approved(req.user.id,id))return false;
 const {data,error}=await req.supabase.auth.mfa.listFactors();checkedProvider(error);if(error)return false;
 return (data?.all||[]).some(f=>f.id===id&&f.factor_type==='totp'&&(mfaPolicy.bootstrap||f.status==='verified'));
}
app.post('/api/admin/mfa/challenge',origin,json,auth,csrf,requireSiteAdmin,async(req,res)=>{
 await quota(req,'mfa-challenge',req.user.id,{ip:10,identity:8,window:900,global:60});
 const id=req.body?.factorId;if(Object.keys(req.body||{}).length!==1||!await ownFactor(req,id))return res.status(400).json({error:'Autenticador inválido.'});
 const {data,error}=await req.supabase.auth.mfa.challenge({factorId:id});checkedProvider(error);
 if(error||!data?.id)return res.status(400).json({error:'Não foi possível iniciar a verificação.'});
 res.json({challengeId:data.id});
});
app.post('/api/admin/mfa/verify',origin,json,auth,csrf,requireSiteAdmin,async(req,res)=>{
 await quota(req,'mfa-verify',req.user.id,{ip:10,identity:6,window:900,global:60});
 const {factorId:id,challengeId,code}=req.body||{};
 if(Object.keys(req.body||{}).length!==3||!factorId(challengeId)||typeof code!=='string'||!/^\d{6}$/.test(code)||!await ownFactor(req,id))return res.status(400).json({error:'Código ou autenticador inválido.'});
 await requireAudit(req.user.id,'mfa-verify-attempt','ok');
 const {data,error}=await req.supabase.auth.mfa.verify({factorId:id,challengeId,code});checkedProvider(error);
 if(error||!data?.access_token||!data.refresh_token)return res.status(400).json({error:'Código inválido ou expirado.'});
 const verified=await req.supabase.auth.getUser(data.access_token);checkedProvider(verified.error);
 if(verified.error||verified.data?.user?.id!==req.user.id||authenticatedAal(data.access_token,req.user.id)!=='aal2')return serviceError(res,503);
 try{
  if(!await rpc('dwya_revoke_session',{p_owner:req.user.id,p_sid:req.dwyaSession.sid}))throw new SecurityError(503,'Nao foi possivel proteger a sessao.','SECURITY_UNAVAILABLE');
  if(!await rpc('dwya_admin_factor_valid',{p_owner:req.user.id,p_native_sid:nativeSessionId(data.access_token,req.user.id),p_factor_id:id}))throw new SecurityError(403,'Nao foi possivel confirmar o autenticador administrativo.','MFA_REQUIRED');
  await requireAudit(req.user.id,'mfa-verify','success');
  const sealed=await setSession(res,data,req.user.id,req.dwyaSession,{rotateSid:true,factorId:id});
  return res.json({ok:true,csrf:sealed.csrf});
 }catch(err){clearCurrent(res);await req.supabase.auth.signOut({scope:'local'}).catch(()=>{});throw err;}
});

app.delete('/api/profile-settings/account',origin,json,auth,csrf,async(req,res)=>{
 if(isSiteAdmin(req.user))return res.status(403).json({error:'Uma conta administradora não pode ser apagada por aqui.'});
 await quota(req,'deletion',req.user.id,{ip:5,identity:3,window:3600,global:40});
 const status=await verifyDeletionPassword(client(),req.user,req.body);
 if(status===400)return res.status(400).json({error:'Informe sua senha atual para confirmar.'});
 if(status===401)return res.status(401).json({error:'Não foi possível confirmar a senha atual.'});
 if(status)return serviceError(res,status);
 if(!await rpc('dwya_mark_deletion',{p_owner:req.user.id}))return serviceError(res,503);
 clearCurrent(res);await audit(req.user.id,'account-deletion-start','success');
 try{await deleteAccountData(service(),req.user.id);}catch{await audit(req.user.id,'account-deletion','failure');console.error('security_event:account_deletion_pending');return res.status(503).json({error:'Exclusão iniciada mas ainda não concluída. Retome com suas credenciais.',code:'DELETION_PENDING'});}
 await audit(req.user.id,'account-deletion','success');return res.json({ok:true});
});
app.post('/api/auth/deletion/retry',origin,json,async(req,res)=>{
 if(!authEnabled)return serviceError(res,503);
 const credentials=loginCredentials(req.body);if(!credentials||!credentials.email.includes('@'))return res.status(400).json({error:'Informe o e-mail e sua senha.'});
 await quota(req,'deletion-retry',credentials.email,{ip:5,identity:3,window:3600,global:40});
 const supabase=client();const {data,error}=await supabase.auth.signInWithPassword(credentials);checkedProvider(error);
 if(error||!data?.user?.email_confirmed_at||!data?.session)return res.status(401).json({error:'Não foi possível confirmar a conta.'});
 try{
  if(isSiteAdmin(data.user)||!await rpc('dwya_deletion_pending',{p_owner:data.user.id}))return res.status(401).json({error:'Não foi possível confirmar a exclusão pendente.'});
  await deleteAccountData(service(),data.user.id);await audit(data.user.id,'account-deletion-retry','success');clearCurrent(res);return res.json({ok:true});
 }finally{await supabase.auth.signOut({scope:'local'}).catch(()=>{});}
});

app.post('/api/profile-settings/export',origin,json,auth,csrf,requireAdminProfileMfa,async(req,res)=>{
 await quota(req,'own-data-export',req.user.id,{ip:5,identity:3,window:3600,global:30});
 const status=await verifyDeletionPassword(client(),req.user,req.body);
 if(status===400||status===401)return res.status(status).json({error:'Confirme sua senha atual.'});
 if(status)return serviceError(res,status);
 const record=await rpc('dwya_get_draft',{p_owner:req.user.id});
 if(!record)return res.status(403).json({error:'Perfil indisponivel.'});
 let output;try{output=ownAccountExport(req.user,record);}catch{return res.status(409).json({error:'Solicite uma copia assistida dos dados da conta.'});}
 await audit(req.user.id,'own-data-export','success');
 return res.set({'Content-Disposition':'attachment; filename="dwya-dados.json"','Cache-Control':'private, no-store'}).type('application/json').send(output);
});
app.get('/api/profile-settings',auth,requireAdminProfileMfa,async(req,res)=>{
 const record=await rpc('dwya_get_draft',{p_owner:req.user.id});if(!record)return res.status(403).json({error:'Perfil não disponível.'});
 res.json({profile:record.draft,revision:record.draft_revision,updatedAt:record.updated_at,publishedAt:record.published_at??null,publishedUsername:record.published_username??null,canDeleteAccount:!isSiteAdmin(req.user),canAdministerSite:isSiteAdmin(req.user),canExportAccount:true});
});
app.put('/api/profile-settings',origin,json,auth,csrf,requireAdminProfileMfa,async(req,res)=>{
 await quota(req,'draft-write',req.user.id,{ip:60,identity:30,window:300,global:600});
 let parsed=profileWriteSchema().safeParse(req.body);
 if(!parsed.success&&usernameError(req.body?.username)&&isLegacyUsername(req.body?.username)){
  const data=await rpc('dwya_get_draft',{p_owner:req.user.id});if(!data)return res.status(403).json({error:'Perfil não disponível.'});
  parsed=profileWriteSchema(data.draft.username).safeParse(req.body);
 }
 if(!parsed.success||!validateOwnedImages(parsed.success?parsed.data:null,req.user.id))return res.status(400).json({error:'Dados do perfil inválidos. Confira os campos e as imagens.'});
 const revision=await rpc('dwya_save_draft',{p_owner:req.user.id,p_draft:parsed.data});
 if(!revision)return res.status(403).json({error:'Não foi possível atualizar este perfil.'});
 if(!factorId(revision))return serviceError(res,503);
 res.json({ok:true,revision});
});
app.post('/api/profile-settings/publish',origin,auth,csrf,requireAdminProfileMfa,json,async(req,res)=>{
 if(!(await ageStatus(req.user.id)).publicationAllowed)return res.status(403).json({error:'A publicacao ainda nao esta disponivel para esta conta.',code:'AGE_PUBLICATION_RESTRICTED'});
 const body=req.body;
 if(!body||typeof body!=='object'||Array.isArray(body)||Object.keys(body).length!==1||!factorId(body.revision))return res.status(400).json({error:'Confirme a versao do rascunho antes de publicar.'});
 const revision=body.revision;
 await quota(req,'publish',req.user.id,{ip:30,identity:10,window:300,global:300});
 const names=await rpc('dwya_media_to_publish',{p_owner:req.user.id,p_revision:revision});
 if(!Array.isArray(names)||names.length>64)return serviceError(res,503);
 const admin=service();const staged=admin.storage.from('profile-images-staging');const publicBucket=admin.storage.from('profile-images');
 for(const name of names){
  if(typeof name!=='string'||!mediaNamePattern.test(name)||!name.startsWith(req.user.id+'/'))return serviceError(res,503);
  const {data,error}=await staged.download(name);if(error||!data||data.size>4*1024*1024)return serviceError(res,503);
  const result=await publicBucket.upload(name,data,{contentType:'image/webp',cacheControl:'300',upsert:false});
  // Immutable same-name retry: verify the stored object matches before accepting a duplicate.
  if(result.error){
    const old=await publicBucket.download(name);
    if(old.error||!old.data||old.data.size!==data.size||!Buffer.from(await old.data.arrayBuffer()).equals(Buffer.from(await data.arrayBuffer())))return serviceError(res,503);
  }
  if(!await rpc('dwya_promote_media',{p_owner:req.user.id,p_name:name,p_revision:revision}))return serviceError(res,503);
 }
 const updatedAt=await rpc('dwya_publish_profile',{p_owner:req.user.id,p_revision:revision});if(!updatedAt)return serviceError(res,503);
 await audit(req.user.id,'profile-publish','success');res.json({ok:true,updatedAt});
});
const upload=multer({storage:multer.memoryStorage(),limits:{fileSize:4*1024*1024,files:1,fields:0,parts:1},fileFilter:(_req,file,cb)=>cb(null,['image/jpeg','image/png','image/webp','image/avif'].includes(file.mimetype))});
app.post('/api/profile-settings/upload',origin,auth,csrf,requireAdminProfileMfa,async(req,res,next)=>{
 if(!req.is('multipart/form-data'))return res.status(415).json({error:'Envie uma imagem em formulário multipart.'});
 await quota(req,'upload',req.user.id,{ip:20,identity:12,window:3600,global:150});
 return next();
},upload.single('image'),async(req,res)=>{
 if(!req.file)return res.status(400).json({error:'Envie uma imagem JPG, PNG, WebP ou AVIF de até 4 MB.'});
 if(!['icon','avatar','banner','seo'].includes(req.query.kind))return res.status(400).json({error:'Tipo de imagem inválido.'});
 let optimized;
 try{optimized=await optimizeUploadedImage(req.file.buffer,req.query.kind,{variants:true});}
 catch{return res.status(400).json({error:'Imagem invalida ou animada.'});}
 const rootName=`${req.user.id}/${randomUUID()}.webp`;
 const make=(part,name)=>({name,bytes:part.bytes,width:part.width});
 let parts=[make(optimized.original,rootName),...optimized.alternatives.map(part=>make(part,`${req.user.id}/${randomUUID()}.webp`))];
 const reserve=items=>rpc('dwya_reserve_media_set',{p_owner:req.user.id,p_entries:items.map(item=>({name:item.name,bytes:item.bytes.length,width:item.width}))});
 if(!await reserve(parts)){
  // Storage pressure: allow the already optimized original if the optional
  // complete variant group does not fit. No partial group survives SQL rollback.
  if(parts.length===1||!await reserve(parts.slice(0,1)))return res.status(429).json({error:'Limite de armazenamento atingido. Remova imagens nao utilizadas.'});
  parts=parts.slice(0,1);
 }
 const bucket=service().storage.from('profile-images-staging');
 try{
  for(const part of parts){
   const {error}=await bucket.upload(part.name,part.bytes,{contentType:'image/webp',cacheControl:'0',upsert:false});
   if(error)throw Error('staging_upload_failed');
  }
  if(!await rpc('dwya_finalize_media_set',{p_owner:req.user.id,p_name:rootName}))throw Error('staging_finalize_failed');
 }catch{
  // Storage may have created an object even if upload returned an error.
  // Remove every reserved name, then release children before their parent.
  const cleanup=await bucket.remove(parts.map(part=>part.name));
  if(cleanup.error)throw new SecurityError(503,'Upload incompleto. Tente novamente mais tarde.');
  for(const part of [...parts].reverse())await rpc('dwya_release_media',{p_owner:req.user.id,p_name:part.name}).catch(()=>{});
  return serviceError(res,503);
 }
 res.json({url:`/api/profile-settings/media/${rootName}`});
});
app.get('/api/profile-settings/media/:owner/:file',auth,requireAdminProfileMfa,async(req,res)=>{
 const name=req.params.owner+'/'+req.params.file;
 if(req.params.owner!==req.user.id||!mediaNamePattern.test(name)||!await rpc('dwya_private_media_ready',{p_owner:req.user.id,p_name:name}))return res.status(404).json({error:'Imagem não encontrada.'});
 const {data,error}=await service().storage.from('profile-images-staging').download(name);
 if(error||!data||data.size>4*1024*1024)return res.status(404).json({error:'Imagem não encontrada.'});
 res.type('image/webp').set('Cache-Control','private, no-store').send(Buffer.from(await data.arrayBuffer()));
});
app.get('/api/media/:owner/:file',async(req,res)=>{
 const name=req.params.owner+'/'+req.params.file;
 const width=req.query.w;
 if(width!==undefined&&(typeof width!=='string'||!['192','256','640','1024'].includes(width)))return res.status(404).json({error:'Imagem nao encontrada.'});
 const resolved=mediaNamePattern.test(name)?await rpc('dwya_resolve_public_media',{p_owner:req.params.owner,p_name:name,p_width:width===undefined?null:Number(width)}):null;
 if(typeof resolved!=='string'||!mediaNamePattern.test(resolved)||!resolved.startsWith(req.params.owner+'/'))return res.status(404).json({error:'Imagem não encontrada.'});
 const {data,error}=await service().storage.from('profile-images').download(resolved);
 if(error||!data||data.size>4*1024*1024)return res.status(404).json({error:'Imagem não encontrada.'});
 res.removeHeader('X-Robots-Tag');
 res.type('image/webp').set('Cache-Control','no-store').send(Buffer.from(await data.arrayBuffer()));
});
mountModerationRoutes(app,{origin,json,auth,csrf,requireSiteAdmin,requireAdminMfa,requireAdminProfileMfa,quota,rpc,client,nativeSessionId,serviceError});
app.use((_req,res)=>res.status(404).json({error:'Rota não encontrada.'}));
app.use((err,_req,res,_next)=>{
 if(err instanceof SecurityError){if(err.status===429)res.set('Retry-After','60');return res.status(err.status).json({error:err.message,code:err.code});}
 const status=err instanceof multer.MulterError&&err.code==='LIMIT_FILE_SIZE'?413:err instanceof multer.MulterError?400:err?.type==='entity.too.large'?413:err?.type==='entity.parse.failed'?400:err?.type==='encoding.unsupported'?415:500;
 if(status===500)console.error('security_event:api_failure');
 return res.status(status).json({error:status===413?'O arquivo ou corpo excede o tamanho permitido.':status===400?'Dados inválidos.':status===415?'Codificação de corpo não permitida.':'Não foi possível concluir a solicitação.'});
});
export default app;
