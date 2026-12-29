import express from 'express';
import helmet from 'helmet';
import { rateLimit } from 'express-rate-limit';
import { requestRateLimitOptions, REQUEST_RATE_POLICY } from './request-rate-limits.js';
import { helmetSecurityOptions, PERMISSIONS_POLICY } from './security-headers.js';
import { decodeJwt } from 'jose';
import multer from 'multer';
import sharp from 'sharp';
import { randomBytes, randomUUID } from 'node:crypto';
import { createClient } from '@supabase/supabase-js';
import { existingUsernameSchema, profileWriteSchema, sanitizePublishedProfile } from './schema.js';
import { isLegacyUsername, usernameError } from '../src/username-rules.js';
import { accountDraft, parseConfirmation, parseSignup } from './accounts.js';
import { authServiceStatus, configuredOrigin, loginCredentials, matchesCsrfToken, sessionCookieAttributes } from './auth.js';

import { createSessionCodec } from './session-envelope.js';
import { deleteAccountData, verifyDeletionPassword } from './account-deletion.js';
import { adminDocument, notFoundDocument } from './page-shell.js';

const app=express();
const secure=process.env.NODE_ENV==='production'||Boolean(process.env.VERCEL);
const legacyPrefix=secure?'__Host-dwya-':'dwya-';
const prefix=legacyPrefix+'v2-';
const codec=createSessionCodec(process.env.SESSION_COOKIE_KEY);
const kinds=['access','refresh'];
const cookieAttributes=sessionCookieAttributes(secure);
const appOrigin=configuredOrigin(process.env.APP_ORIGIN,secure);
const clientOptions={auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false},
 global:{fetch:(input,init={})=>globalThis.fetch(input,{...init,signal:init.signal?AbortSignal.any([init.signal,AbortSignal.timeout(8000)]):AbortSignal.timeout(8000)})}};
const client=()=>createClient(process.env.SUPABASE_URL,process.env.SUPABASE_PUBLISHABLE_KEY,clientOptions);
const serviceKey=process.env.SUPABASE_SECRET_KEY;
const service=()=>createClient(process.env.SUPABASE_URL,serviceKey,clientOptions);
const siteAdminIds=new Set((process.env.SITE_ADMIN_IDS||'').split(',').map(value=>value.trim().toLowerCase()).filter(value=>/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value)));
const isSiteAdmin=user=>siteAdminIds.has(user.id.toLowerCase());
const registrationEnabled=Boolean(process.env.ENABLE_PUBLIC_SIGNUP==='true'&&serviceKey&&codec&&appOrigin);
app.disable('x-powered-by');
app.use(helmet(helmetSecurityOptions(secure)));
app.use((_req,res,next)=>{res.set({'Cache-Control':'no-store','X-Robots-Tag':'noindex, nofollow','Referrer-Policy':'no-referrer','Permissions-Policy':PERMISSIONS_POLICY});next();});
app.use(rateLimit(requestRateLimitOptions({scope:'process',limit:REQUEST_RATE_POLICY.api.processLimit,privateResponse:true})));
app.use(rateLimit(requestRateLimitOptions({scope:'client',limit:REQUEST_RATE_POLICY.api.clientLimit,privateResponse:true})));
app.use(express.json({limit:'120kb',strict:true,inflate:false}));
const loginBudget=rateLimit(requestRateLimitOptions({scope:'client',limit:20,windowMs:900000,privateResponse:true}));
const signupBudget=rateLimit(requestRateLimitOptions({scope:'client',limit:5,windowMs:3600000,privateResponse:true}));
const verifyBudget=rateLimit(requestRateLimitOptions({scope:'client',limit:15,windowMs:900000,privateResponse:true}));
const uploadProcessBudget=rateLimit(requestRateLimitOptions({scope:'process',limit:150,windowMs:3600000,privateResponse:true}));
const uploadOwnerBudget=rateLimit({...requestRateLimitOptions({scope:'client',limit:12,windowMs:3600000,privateResponse:true}),keyGenerator:req=>req.user.id});
function providerSessionId(token,owner){
 try{const claims=decodeJwt(token);if(claims.sub!==owner)return false;
 return claims.session_id===undefined?null:typeof claims.session_id==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(claims.session_id)?claims.session_id:false;
 }catch{return false;}
}
const cookies=req=>Object.fromEntries((req.headers.cookie||'').split(';').map(v=>v.trim().split('=')));
function origin(req,res,next){const expected=appOrigin||(!secure&&!process.env.APP_ORIGIN?`${req.protocol}://${req.get('host')}`:null);if(!expected||req.get('origin')!==expected)return res.status(403).json({error:'Origem não permitida.'});next();}
function serviceError(res,status){return res.status(status).json({error:status===429?'Muitas tentativas. Aguarde antes de tentar novamente.':'Autenticação temporariamente indisponível. Tente novamente.'});}
function clearLegacy(res,c){
 for(const kind of [...kinds,'csrf'])if(c[legacyPrefix+kind])res.clearCookie(legacyPrefix+kind,cookieAttributes);
}
async function setSession(res,session,userId,previous){
 const sealed=await codec.seal(session,userId,previous);
 for(const [index,kind] of kinds.entries())res.cookie(prefix+kind,sealed.cookies[index],{...cookieAttributes,maxAge:sealed.maxAge});
}
async function verifySession(req,res,allow,deny){
 const c=cookies(req);clearLegacy(res,c);
 if(!kinds.every(kind=>c[prefix+kind]))return deny(401,'Entre com sua conta para continuar.');
 if(!codec)return serviceError(res,503);
 const previous=await codec.open(kinds.map(kind=>c[prefix+kind]));
 if(!previous)return deny(401,'Sua sessão expirou. Entre novamente.');
 const supabase=client();const {data,error}=await supabase.auth.setSession({access_token:previous.access,refresh_token:previous.refresh});
 const sessionStatus=authServiceStatus(error);
 if(sessionStatus)return serviceError(res,sessionStatus);
 if(error||!data?.session)return deny(401,'Sua sessão expirou. Entre novamente.');
 const verified=await supabase.auth.getUser(data.session.access_token);
 const verifyStatus=authServiceStatus(verified.error);
 if(verifyStatus)return serviceError(res,verifyStatus);
 if(verified.error||verified.data?.user?.id!==previous.sub||!verified.data.user.email_confirmed_at||providerSessionId(previous.access,previous.sub)===false||providerSessionId(previous.access,previous.sub)!==providerSessionId(data.session.access_token,previous.sub))return deny(401,'Sessão inválida.');
 const {data:owned,error:dbError}=await supabase.from('profile_drafts').select('owner_id').eq('owner_id',verified.data.user.id).maybeSingle();
 if(dbError)throw dbError;if(!owned)return deny(403,'Esta conta não possui um perfil autorizado.');
 if(data.session.access_token!==previous.access||data.session.refresh_token!==previous.refresh){
  try{await setSession(res,data.session,previous.sub,previous);}catch{return serviceError(res,503);}
 }
 req.supabase=supabase;req.user=verified.data.user;req.csrf=previous.csrf;return allow();
}

function auth(req,res,next) {
 return verifySession(req,res,next,(status,error)=>res.status(status).json({error}));
}
function requireSiteAdmin(req,res,next) {
 if(!isSiteAdmin(req.user))return res.status(403).json({error:'Acesso restrito à administração do site.'});
 return next();
}
export async function serveSiteAdminDocument(req,res,readShell) {
 res.set({'Cache-Control':'private, no-store','X-Robots-Tag':'noindex, nofollow','Referrer-Policy':'no-referrer','Permissions-Policy':PERMISSIONS_POLICY});
 const missing=async()=>res.status(404).type('html').send(notFoundDocument(await readShell()));
 return verifySession(req,res,async()=>{
  if(!isSiteAdmin(req.user))return missing();
  return res.type('html').send(adminDocument(await readShell()));
 },missing);
}
export async function loadPublicProfile(username) {
 if(!existingUsernameSchema.safeParse(username).success)return null;
 const {data,error}=await client().from('profiles').select('published,updated_at').eq('username',username).maybeSingle();
 if(error)throw error;
 const published=sanitizePublishedProfile(data?.published,username);
 return published?{published,updated_at:data.updated_at}:null;
}
function csrf(req,res,next){if(!matchesCsrfToken(req.csrf,req.get('x-csrf-token')))return res.status(403).json({error:'Sessão de segurança inválida. Entre novamente.'});next();}
app.get('/api/profiles/:username',async(req,res)=>{
 const data=await loadPublicProfile(req.params.username.toLowerCase());
 if(!data)return res.status(404).json({error:'Perfil não encontrado.'});
 res.json({profile:data.published,updatedAt:data.updated_at});
});
app.get('/api/profile',async(_req,res)=>{const data=await loadPublicProfile(process.env.DEFAULT_PROFILE_USERNAME||'bmw');if(!data)return res.status(404).json({error:'Perfil não encontrado.'});res.json({profile:data.published,updatedAt:data.updated_at});});
app.get('/api/auth/options',(_req,res)=>res.json({registration:registrationEnabled}));

app.post('/api/auth/register',signupBudget,origin,async(req,res)=>{
 if(!registrationEnabled)return res.status(404).json({error:'Cadastro indisponível.'});
 const parsed=parseSignup(req.body);
 if(!parsed.success){const issue=parsed.error.issues.find(i=>i.path[0]==='username');return res.status(400).json({error:issue?.message||'Informe um e-mail válido e uma senha de pelo menos 8 caracteres.',...(issue?{field:'username'}:{})});}
 const {username,email,password}=parsed.data;
 const admin=service();
 const {data:available,error:lookup}=await admin.rpc('dwya_username_available',{p_username:username});
 if(lookup)return serviceError(res,503);
 if(!available)return res.status(409).json({error:'Este nome de usuário já está em uso.'});
 const proof=randomBytes(32).toString('hex');
 const supabase=client();
 const {data,error}=await supabase.auth.signUp({email,password,options:{data:{dwya_signup_proof:proof}}});
 const status=authServiceStatus(error);
 if(status)return serviceError(res,status);
 // If the provider does not require email confirmation, do not provision an account.
 if(data?.session){
  await supabase.auth.signOut({scope:'local'}).catch(()=>{});
  return serviceError(res,503);
 }
 if(error){
  if(['user_already_exists','email_exists'].includes(error.code))return res.status(202).json({ok:true});
  if(error.code==='weak_password')return res.status(400).json({error:'Use uma senha mais forte.'});
  return serviceError(res,503);
 }
 if(data?.user?.id){
  const {error:provision}=await admin.rpc('dwya_initialize_account',{
   p_owner:data.user.id,p_username:username,p_email:email,p_proof:proof,p_draft:accountDraft(username),
  });
  if(provision?.code==='23505')return res.status(409).json({error:'Este nome de usuário já está em uso.'});
  if(provision)return serviceError(res,503);
 }
 // Supabase may return an obfuscated user for an already registered email.
 return res.status(202).json({ok:true});
});

app.post('/api/auth/verify',verifyBudget,origin,async(req,res)=>{
 if(!registrationEnabled)return res.status(404).json({error:'Cadastro indisponível.'});
 const parsed=parseConfirmation(req.body);
 if(!parsed.success)return res.status(400).json({error:'Informe o e-mail e o código de confirmação.'});
 const supabase=client();
 const {error}=await supabase.auth.verifyOtp({email:parsed.data.email,token:parsed.data.code,type:'email'});
 const status=authServiceStatus(error);
 if(status)return serviceError(res,status);
 if(error)return res.status(400).json({error:'Código inválido ou expirado.'});
 await supabase.auth.signOut({scope:'local'}).catch(()=>{});
 return res.json({ok:true});
});

app.post('/api/login',loginBudget,origin,async(req,res)=>{
 const credentials=loginCredentials(req.body);if(!credentials)return res.status(400).json({error:'Informe usuário ou e-mail e senha válidos.'});
 clearLegacy(res,cookies(req));
 if(!codec)return serviceError(res,503);
 if(!credentials.email.includes('@')){
  const username=existingUsernameSchema.safeParse(credentials.email);
  if(!username.success)return res.status(401).json({error:'Usuário, e-mail ou senha incorretos.'});
  if(!serviceKey)return serviceError(res,503);
  const lookup=await service().rpc('dwya_login_email',{p_username:username.data});
  if(lookup.error)return serviceError(res,503);
  credentials.email=lookup.data||'nonexistent-username@dwya.invalid';
 }
 const supabase=client();const {data,error}=await supabase.auth.signInWithPassword(credentials);
 const authStatus=authServiceStatus(error);
 if(authStatus)return serviceError(res,authStatus);
 if(error||!data?.session||!data.user)return res.status(401).json({error:'Usuário, e-mail ou senha incorretos.'});
 if(!data.user.email_confirmed_at){await supabase.auth.signOut({scope:'local'}).catch(()=>{});return res.status(401).json({error:'Usuário, e-mail ou senha incorretos.'});}
 const {data:owned,error:lookup}=await supabase.from('profile_drafts').select('owner_id').eq('owner_id',data.user.id).maybeSingle();if(lookup)throw lookup;if(!owned){await supabase.auth.signOut({scope:'local'});return res.status(403).json({error:'Esta conta não possui um perfil autorizado.'});}
 try{
  await setSession(res,data.session,data.user.id);
 }catch{
  try{await supabase.auth.signOut({scope:'local'});}catch{ /* No session cookie was issued. */ }
  return serviceError(res,503);
 }
 res.json({ok:true});
});
app.get('/api/me',auth,(req,res)=>res.json({csrf:req.csrf}));
app.post('/api/logout',origin,auth,csrf,async(req,res)=>{
 try {
   const {error}=await req.supabase.auth.signOut({scope:'local'});
   if(error) console.warn('Session logout: provider revocation not confirmed.');
 } catch {
   console.warn('Session logout: provider revocation not confirmed.');
 } finally {
   for(const kind of kinds)res.clearCookie(prefix+kind,cookieAttributes);
 }
 res.json({ok:true});
});
app.get('/api/admin/overview',auth,requireSiteAdmin,(_req,res)=>{
 return res.json({registrationEnabled,projectMode:'cloud'});
});
app.delete('/api/profile-settings/account',origin,auth,csrf,async(req,res)=>{
 if(isSiteAdmin(req.user))return res.status(403).json({error:'Uma conta administradora não pode ser apagada por aqui.'});
 if(!serviceKey)return serviceError(res,503);
 const status=await verifyDeletionPassword(client(),req.user,req.body);
 if(status===400)return res.status(400).json({error:'Informe sua senha atual para confirmar.'});
 if(status===401)return res.status(401).json({error:'Não foi possível confirmar a senha atual.'});
 if(status)return serviceError(res,status);
 try{await deleteAccountData(service(),req.user.id);}
 catch{console.error('Account deletion did not complete.');return res.status(503).json({error:'Não foi possível concluir a exclusão. Tente novamente.'});}
 for(const kind of kinds)res.clearCookie(prefix+kind,cookieAttributes);
 return res.json({ok:true});
});
app.get('/api/profile-settings',auth,async(req,res)=>{
 const [draft,published]=await Promise.all([
  req.supabase.from('profile_drafts').select('draft,updated_at').eq('owner_id',req.user.id).single(),
  req.supabase.from('profiles').select('username,updated_at').eq('owner_id',req.user.id).maybeSingle()
 ]);
 if(draft.error)throw draft.error;
 if(published.error)throw published.error;
 res.json({profile:draft.data.draft,updatedAt:draft.data.updated_at,publishedAt:published.data?.updated_at??null,publishedUsername:published.data?.username??null,canDeleteAccount:Boolean(serviceKey&&!isSiteAdmin(req.user)),canAdministerSite:isSiteAdmin(req.user)});
});
app.put('/api/profile-settings',origin,auth,csrf,async(req,res)=>{let parsed=profileWriteSchema().safeParse(req.body);if(!parsed.success&&usernameError(req.body?.username)&&isLegacyUsername(req.body?.username)){
 const {data,error}=await req.supabase.from('profile_drafts').select('draft').eq('owner_id',req.user.id).single();
 if(error)throw error;
 parsed=profileWriteSchema(data.draft.username).safeParse(req.body);
 }if(!parsed.success)return res.status(400).json({error:parsed.error.issues.map(i=>`${i.path.join('.')}: ${i.message}`).join(' • ')});const {error}=await req.supabase.from('profile_drafts').update({draft:parsed.data}).eq('owner_id',req.user.id);if(error)throw error;res.json({ok:true});});
app.post('/api/profile-settings/publish',origin,auth,csrf,async(req,res)=>{const {data,error}=await req.supabase.rpc('publish_profile');if(error){if(error.code==='23505')return res.status(409).json({error:'Este nome de usuário já está em uso.'});throw error;}res.json({ok:true,updatedAt:data});});
const upload=multer({storage:multer.memoryStorage(),limits:{fileSize:4*1024*1024,files:1,fields:0},fileFilter:(_req,file,cb)=>cb(null,['image/jpeg','image/png','image/webp','image/avif'].includes(file.mimetype))});
app.post('/api/profile-settings/upload',origin,auth,csrf,uploadProcessBudget,uploadOwnerBudget,upload.single('image'),async(req,res)=>{
 if(!req.file)return res.status(400).json({error:'Envie uma imagem JPG, PNG, WebP ou AVIF de até 4 MB.'});
 let buffer;try{const input=sharp(req.file.buffer,{limitInputPixels:40_000_000,animated:false});const meta=await input.metadata();if(!['jpeg','png','webp','heif','avif'].includes(meta.format)||(meta.pages||1)>1)throw Error();const max=req.query.kind==='icon'?128:req.query.kind==='avatar'?480:1920;buffer=await input.rotate().resize(max,max,{fit:'inside',withoutEnlargement:true}).webp({quality:84}).toBuffer();}catch{return res.status(400).json({error:'Imagem inválida ou animada.'});}
 const name=`${req.user.id}/${randomUUID()}.webp`;const {error}=await req.supabase.storage.from('profile-images').upload(name,buffer,{contentType:'image/webp',cacheControl:'300',upsert:false});if(error)throw error;res.json({url:`/media/${name}`});
});
app.use((_req,res)=>res.status(404).json({error:'Rota não encontrada.'}));
app.use((err,_req,res,_next)=>{
 const status=err instanceof multer.MulterError&&err.code==='LIMIT_FILE_SIZE'?413:err instanceof multer.MulterError?400:err?.type==='entity.too.large'?413:err?.type==='entity.parse.failed'?400:err?.type==='encoding.unsupported'?415:500;
 if(status===500)console.error('security_event:api_failure');
 return res.status(status).json({error:status===413?'O arquivo ou corpo excede o tamanho permitido.':status===400?'Dados inválidos.':status===415?'Codificação de corpo não permitida.':'Não foi possível concluir a solicitação.'});
});
export default app;