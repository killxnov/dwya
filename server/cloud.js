import express from 'express';
import helmet from 'helmet';
import multer from 'multer';
import sharp from 'sharp';
import { randomUUID } from 'node:crypto';
import { createClient } from '@supabase/supabase-js';
import { profileSchema } from './schema.js';
import { authServiceStatus, configuredOrigin, loginCredentials, matchesCsrfToken, sessionCookieAttributes } from './auth.js';

import { createSessionCodec } from './session-envelope.js';

const app=express();
const secure=process.env.NODE_ENV==='production'||Boolean(process.env.VERCEL);
const legacyPrefix=secure?'__Host-dwya-':'dwya-';
const prefix=legacyPrefix+'v2-';
const codec=createSessionCodec(process.env.SESSION_COOKIE_KEY);
const kinds=['access','refresh'];
const cookieAttributes=sessionCookieAttributes(secure);
const appOrigin=configuredOrigin(process.env.APP_ORIGIN,secure);
const client=()=>createClient(process.env.SUPABASE_URL,process.env.SUPABASE_PUBLISHABLE_KEY,{auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false}});
app.disable('x-powered-by');
app.use(helmet({contentSecurityPolicy:false}));
app.use((_req,res,next)=>{res.set('Cache-Control','no-store');next();});
app.use(express.json({limit:'120kb'}));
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
async function auth(req,res,next){
 const c=cookies(req);clearLegacy(res,c);
 if(!kinds.every(kind=>c[prefix+kind]))return res.status(401).json({error:'Entre com sua conta para continuar.'});
 if(!codec)return serviceError(res,503);
 const previous=await codec.open(kinds.map(kind=>c[prefix+kind]));
 if(!previous)return res.status(401).json({error:'Sua sessão expirou. Entre novamente.'});
 const supabase=client();const {data,error}=await supabase.auth.setSession({access_token:previous.access,refresh_token:previous.refresh});
 const sessionStatus=authServiceStatus(error);
 if(sessionStatus)return serviceError(res,sessionStatus);
 if(error||!data?.session)return res.status(401).json({error:'Sua sessão expirou. Entre novamente.'});
 const verified=await supabase.auth.getUser();
 const verifyStatus=authServiceStatus(verified.error);
 if(verifyStatus)return serviceError(res,verifyStatus);
 if(verified.error||verified.data?.user?.id!==previous.sub)return res.status(401).json({error:'Sessão inválida.'});
 const {data:owned,error:dbError}=await supabase.from('profile_drafts').select('owner_id').eq('owner_id',verified.data.user.id).maybeSingle();
 if(dbError)throw dbError;if(!owned)return res.status(403).json({error:'Esta conta não possui um perfil autorizado.'});
 if(data.session.access_token!==previous.access||data.session.refresh_token!==previous.refresh){
  try{await setSession(res,data.session,previous.sub,previous);}catch{return serviceError(res,503);}
 }
 req.supabase=supabase;req.user=verified.data.user;req.csrf=previous.csrf;next();
}
function csrf(req,res,next){if(!matchesCsrfToken(req.csrf,req.get('x-csrf-token')))return res.status(403).json({error:'Sessão de segurança inválida. Entre novamente.'});next();}
app.get('/api/profiles/:username',async(req,res)=>{const {data,error}=await client().from('profiles').select('published,updated_at').eq('username',req.params.username.toLowerCase()).maybeSingle();if(error)throw error;if(!data)return res.status(404).json({error:'Perfil não encontrado.'});res.json({profile:data.published,updatedAt:data.updated_at});});
app.get('/api/profile',async(req,res)=>{const {data,error}=await client().from('profiles').select('published,updated_at').eq('username',process.env.DEFAULT_PROFILE_USERNAME||'bmw').maybeSingle();if(error)throw error;if(!data)return res.status(404).json({error:'Perfil não encontrado.'});res.json({profile:data.published,updatedAt:data.updated_at});});
app.post('/api/login',origin,async(req,res)=>{
 const credentials=loginCredentials(req.body);if(!credentials)return res.status(400).json({error:'Informe e-mail e senha válidos.'});
 clearLegacy(res,cookies(req));
 if(!codec)return serviceError(res,503);
 const supabase=client();const {data,error}=await supabase.auth.signInWithPassword(credentials);
 const authStatus=authServiceStatus(error);
 if(authStatus)return serviceError(res,authStatus);
 if(error||!data?.session||!data.user)return res.status(401).json({error:'E-mail ou senha incorretos.'});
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
app.get('/api/admin/profile',auth,async(req,res)=>{const {data,error}=await req.supabase.from('profile_drafts').select('draft,updated_at').eq('owner_id',req.user.id).single();if(error)throw error;res.json({profile:data.draft,updatedAt:data.updated_at});});
app.put('/api/admin/profile',origin,auth,csrf,async(req,res)=>{const parsed=profileSchema.safeParse(req.body);if(!parsed.success)return res.status(400).json({error:parsed.error.issues.map(i=>`${i.path.join('.')}: ${i.message}`).join(' • ')});const {error}=await req.supabase.from('profile_drafts').update({draft:parsed.data}).eq('owner_id',req.user.id);if(error)throw error;res.json({ok:true});});
app.post('/api/admin/publish',origin,auth,csrf,async(req,res)=>{const {data,error}=await req.supabase.rpc('publish_profile');if(error){if(error.code==='23505')return res.status(409).json({error:'Este nome de usuário já está em uso.'});throw error;}res.json({ok:true,updatedAt:data});});
const upload=multer({storage:multer.memoryStorage(),limits:{fileSize:4*1024*1024,files:1,fields:0},fileFilter:(_req,file,cb)=>cb(null,['image/jpeg','image/png','image/webp','image/avif'].includes(file.mimetype))});
app.post('/api/admin/upload',origin,auth,csrf,upload.single('image'),async(req,res)=>{
 if(!req.file)return res.status(400).json({error:'Envie uma imagem JPG, PNG, WebP ou AVIF de até 4 MB.'});
 let buffer;try{const input=sharp(req.file.buffer,{limitInputPixels:40_000_000,animated:false});const meta=await input.metadata();if(!['jpeg','png','webp','heif','avif'].includes(meta.format)||(meta.pages||1)>1)throw Error();const max=req.query.kind==='icon'?128:req.query.kind==='avatar'?480:1920;buffer=await input.rotate().resize(max,max,{fit:'inside',withoutEnlargement:true}).webp({quality:84}).toBuffer();}catch{return res.status(400).json({error:'Imagem inválida ou animada.'});}
 const name=`${req.user.id}/${randomUUID()}.webp`;const {error}=await req.supabase.storage.from('profile-images').upload(name,buffer,{contentType:'image/webp',cacheControl:'31536000',upsert:false});if(error)throw error;res.json({url:`/media/${name}`});
});
app.use((_req,res)=>res.status(404).json({error:'Rota não encontrada.'}));
app.use((err,_req,res,_next)=>{console.error('API failure:',err.code||err.name);res.status(err instanceof multer.MulterError?400:500).json({error:err instanceof multer.MulterError?'A imagem deve ter até 4 MB.':'Não foi possível concluir a solicitação.'});});
export default app;
