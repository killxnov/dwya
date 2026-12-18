import express from 'express';
import helmet from 'helmet';
import multer from 'multer';
import sharp from 'sharp';
import { randomBytes, randomUUID } from 'node:crypto';
import { createClient } from '@supabase/supabase-js';
import { profileSchema } from './schema.js';

const app=express();
const secure=process.env.NODE_ENV==='production'||Boolean(process.env.VERCEL);
const prefix=secure?'__Host-dwya-':'dwya-';
const options={httpOnly:true,secure,sameSite:'strict',path:'/',maxAge:12*60*60*1000};
const client=()=>createClient(process.env.SUPABASE_URL,process.env.SUPABASE_PUBLISHABLE_KEY,{auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false}});
app.disable('x-powered-by');
app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:'120kb'}));
app.use((_req,res,next)=>{res.set('Cache-Control','no-store');next();});
const cookies=req=>Object.fromEntries((req.headers.cookie||'').split(';').map(v=>v.trim().split('=')));
function origin(req,res,next){const expected=process.env.APP_ORIGIN||`${req.protocol}://${req.get('host')}`;if(req.get('origin')!==expected)return res.status(403).json({error:'Origem não permitida.'});next();}
function setSession(res,session){res.cookie(prefix+'access',session.access_token,options);res.cookie(prefix+'refresh',session.refresh_token,options);}
async function auth(req,res,next){
 const c=cookies(req);if(!c[prefix+'access']||!c[prefix+'refresh'])return res.status(401).json({error:'Entre com sua conta para continuar.'});
 const supabase=client();const {data,error}=await supabase.auth.setSession({access_token:c[prefix+'access'],refresh_token:c[prefix+'refresh']});
 if(error||!data.session)return res.status(401).json({error:'Sua sessão expirou. Entre novamente.'});
 const verified=await supabase.auth.getUser();if(verified.error||!verified.data.user)return res.status(401).json({error:'Sessão inválida.'});
 const {data:owned,error:dbError}=await supabase.from('profile_drafts').select('owner_id').eq('owner_id',verified.data.user.id).maybeSingle();
 if(dbError)throw dbError;if(!owned)return res.status(403).json({error:'Esta conta não possui um perfil autorizado.'});
 if(data.session.access_token!==c[prefix+'access'])setSession(res,data.session);
 req.supabase=supabase;req.user=verified.data.user;req.csrf=c[prefix+'csrf'];next();
}
function csrf(req,res,next){if(!req.csrf||req.csrf!==req.get('x-csrf-token'))return res.status(403).json({error:'Sessão de segurança inválida. Entre novamente.'});next();}
app.get('/api/profiles/:username',async(req,res)=>{const {data,error}=await client().from('profiles').select('published,updated_at').eq('username',req.params.username.toLowerCase()).maybeSingle();if(error)throw error;if(!data)return res.status(404).json({error:'Perfil não encontrado.'});res.json({profile:data.published,updatedAt:data.updated_at});});
app.get('/api/profile',async(req,res)=>{const {data,error}=await client().from('profiles').select('published,updated_at').eq('username',process.env.DEFAULT_PROFILE_USERNAME||'bmw').maybeSingle();if(error)throw error;if(!data)return res.status(404).json({error:'Perfil não encontrado.'});res.json({profile:data.published,updatedAt:data.updated_at});});
app.post('/api/login',origin,async(req,res)=>{
 const {email,password}=req.body||{};if(typeof email!=='string'||typeof password!=='string'||email.length>254||password.length>256)return res.status(400).json({error:'Informe e-mail e senha válidos.'});
 const supabase=client();const {data,error}=await supabase.auth.signInWithPassword({email,password});
 if(error)return res.status(error.status===429?429:401).json({error:error.status===429?'Muitas tentativas. Aguarde antes de tentar novamente.':'E-mail ou senha incorretos.'});
 const {data:owned,error:lookup}=await supabase.from('profile_drafts').select('owner_id').eq('owner_id',data.user.id).maybeSingle();if(lookup)throw lookup;if(!owned){await supabase.auth.signOut();return res.status(403).json({error:'Esta conta não possui um perfil autorizado.'});}
 const token=randomBytes(32).toString('hex');setSession(res,data.session);res.cookie(prefix+'csrf',token,options).json({csrf:token});
});
app.get('/api/me',auth,(req,res)=>res.json({csrf:req.csrf}));
app.post('/api/logout',auth,origin,csrf,async(req,res)=>{await req.supabase.auth.signOut();for(const key of ['access','refresh','csrf'])res.clearCookie(prefix+key,options);res.json({ok:true});});
app.get('/api/admin/profile',auth,async(req,res)=>{const {data,error}=await req.supabase.from('profile_drafts').select('draft,updated_at').eq('owner_id',req.user.id).single();if(error)throw error;res.json({profile:data.draft,updatedAt:data.updated_at});});
app.put('/api/admin/profile',auth,origin,csrf,async(req,res)=>{const parsed=profileSchema.safeParse(req.body);if(!parsed.success)return res.status(400).json({error:parsed.error.issues.map(i=>`${i.path.join('.')}: ${i.message}`).join(' • ')});const {error}=await req.supabase.from('profile_drafts').update({draft:parsed.data}).eq('owner_id',req.user.id);if(error)throw error;res.json({ok:true});});
app.post('/api/admin/publish',auth,origin,csrf,async(req,res)=>{const {data,error}=await req.supabase.rpc('publish_profile');if(error){if(error.code==='23505')return res.status(409).json({error:'Este nome de usuário já está em uso.'});throw error;}res.json({ok:true,updatedAt:data});});
const upload=multer({storage:multer.memoryStorage(),limits:{fileSize:4*1024*1024,files:1,fields:0},fileFilter:(_req,file,cb)=>cb(null,['image/jpeg','image/png','image/webp','image/avif'].includes(file.mimetype))});
app.post('/api/admin/upload',auth,origin,csrf,upload.single('image'),async(req,res)=>{
 if(!req.file)return res.status(400).json({error:'Envie uma imagem JPG, PNG, WebP ou AVIF de até 4 MB.'});
 let buffer;try{const input=sharp(req.file.buffer,{limitInputPixels:40_000_000,animated:false});const meta=await input.metadata();if(!['jpeg','png','webp','heif','avif'].includes(meta.format)||(meta.pages||1)>1)throw Error();const max=req.query.kind==='icon'?128:req.query.kind==='avatar'?480:1920;buffer=await input.rotate().resize(max,max,{fit:'inside',withoutEnlargement:true}).webp({quality:84}).toBuffer();}catch{return res.status(400).json({error:'Imagem inválida ou animada.'});}
 const name=`${req.user.id}/${randomUUID()}.webp`;const {error}=await req.supabase.storage.from('profile-images').upload(name,buffer,{contentType:'image/webp',cacheControl:'31536000',upsert:false});if(error)throw error;res.json({url:`/media/${name}`});
});
app.use((_req,res)=>res.status(404).json({error:'Rota não encontrada.'}));
app.use((err,_req,res,_next)=>{console.error('API failure:',err.code||err.name);res.status(err instanceof multer.MulterError?400:500).json({error:err instanceof multer.MulterError?'A imagem deve ter até 4 MB.':'Não foi possível concluir a solicitação.'});});
export default app;
