import express from 'express';
import { createSitemapHandler } from './sitemap.js';
import helmet from 'helmet';
import { helmetSecurityOptions, PERMISSIONS_POLICY } from './security-headers.js';
import { rateLimit } from 'express-rate-limit';
import { requestRateLimitOptions, REQUEST_RATE_POLICY, createPublicPageBudget } from './request-rate-limits.js';
import multer from 'multer';
import { optimizeUploadedImage } from './image-optimizer.js';
import { randomBytes, randomUUID } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { db, dataDir, readProfile } from './db.js';
import { configuredOrigin, digest, hashPassword, loginCredentials, matchesCsrfToken, needsPasswordRehash, sessionCookieAttributes, verifyPassword } from './auth.js';
import { profileWriteSchema } from './schema.js';
import { SITE_ADMIN_PATH, adminDocument, notFoundDocument, privateDocument, profileDocument } from './page-shell.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const production = process.argv.includes('--production') || process.env.NODE_ENV === 'production';
const appOrigin = configuredOrigin(process.env.APP_ORIGIN, production);
if ((production || process.env.APP_ORIGIN) && !appOrigin) throw new Error('Configure APP_ORIGIN com seu domínio HTTPS para produção.');
const app = express();
app.disable('x-powered-by');
if (process.env.TRUST_PROXY) app.set('trust proxy', Number(process.env.TRUST_PROXY));
app.use(helmet(helmetSecurityOptions(production)));
app.use((req,res,next)=>{
 res.set('Permissions-Policy',PERMISSIONS_POLICY);
 const route=req.path.toLowerCase().replace(/\/+$/, '')||'/';
 if(privatePages.includes(route)||route==='/profile'||route==='/assets/auth-shell.html'||route===SITE_ADMIN_PATH||route==='/admin'||route.startsWith('/admin/'))privatePageHeaders(res);
 next();
});
app.use('/api', (_req,res,next) => { res.set({'Cache-Control':'no-store','X-Robots-Tag':'noindex, nofollow','Referrer-Policy':'no-referrer'}); next(); });
if(!process.env.SUPABASE_URL){
app.use('/api',
 rateLimit(requestRateLimitOptions({scope:'process',limit:REQUEST_RATE_POLICY.api.processLimit,privateResponse:true,isVercel:false})),
 rateLimit(requestRateLimitOptions({scope:'client',limit:REQUEST_RATE_POLICY.api.clientLimit,privateResponse:true,isVercel:false})));
app.use(express.json({ limit: '120kb', strict:true, inflate:false }));
}
const cookieName = production ? '__Host-profile' : 'profile_session';
const cookieAttributes = sessionCookieAttributes(production);
const cookieOptions = { ...cookieAttributes, maxAge: 12 * 3600000 };
const dummyHash = await hashPassword(randomBytes(32).toString('hex'));
function session(req) { const cookies = Object.fromEntries((req.headers.cookie || '').split(';').map(c => c.trim().split('='))); const token = cookies[cookieName]; if (!token) return null; return db.prepare('SELECT * FROM sessions WHERE token=? AND expires>?').get(digest(token), Date.now()); }
function auth(req,res,next) { req.session = session(req); if (!req.session) return res.status(401).json({ error: 'Entre com sua conta para continuar.' }); next(); }
function sameOrigin(req,res,next) { const expected = appOrigin || `${req.protocol}://${req.get('host')}`; if (req.get('origin') !== expected) return res.status(403).json({ error: 'Origem da solicitação não permitida.' }); next(); }
function csrf(req,res,next) { if (!matchesCsrfToken(req.session.csrf, req.get('x-csrf-token'))) return res.status(403).json({ error: 'Sessão de segurança inválida. Entre novamente.' }); next(); }
const cloudModule=process.env.SUPABASE_URL ? await import('./cloud.js') : null;
if(cloudModule){
 const {default:cloud}=cloudModule;
 app.use('/api',(req,res,next)=>{req.url='/api'+req.url;return cloud(req,res,next);});
 app.get('/media/:owner/:file',(req,res,next)=>{
  const search=new URL(req.url,'http://localhost').search;
  req.url='/api/media/'+encodeURIComponent(req.params.owner)+'/'+encodeURIComponent(req.params.file)+search;
  return cloud(req,res,next);
 });
}
app.get('/api/auth/options', (_req,res) => res.json({registration:false}));
app.get('/api/profile', (_req,res) => { const result=readProfile(); result.profile.links=result.profile.links.filter(link=>link.visible); res.json(result); });
app.get('/api/profiles/:username', (req,res) => {const result=readProfile();if(result.profile.username.toLowerCase()!==req.params.username.toLowerCase())return res.status(404).json({error:'Perfil não encontrado.'});result.profile.links=result.profile.links.filter(l=>l.visible);res.json(result);});
app.post('/api/login', rateLimit({ windowMs: 15 * 60000, limit: 20, standardHeaders: 'draft-8', legacyHeaders: false, message: { error: 'Muitas tentativas. Aguarde 15 minutos.' } }), sameOrigin, async (req,res) => {
  const credentials = loginCredentials(req.body);
  if (!credentials) return res.status(400).json({ error: 'Informe e-mail e senha válidos.' });
  const { email, password } = credentials;
  const key = digest(email);
  db.prepare('DELETE FROM login_attempts WHERE expires<?').run(Date.now());
  const attempts = db.prepare('SELECT attempts FROM login_attempts WHERE key=?').get(key);
  if (attempts?.attempts >= 10) return res.status(429).json({ error: 'Muitas tentativas. Aguarde 15 minutos.' });
  const admin = db.prepare('SELECT * FROM admins WHERE email=?').get(email);
  const valid = await verifyPassword(password, admin?.password || dummyHash);
  if (!admin || !valid) { db.prepare('INSERT INTO login_attempts VALUES (?,1,?) ON CONFLICT(key) DO UPDATE SET attempts=attempts+1').run(key, Date.now()+15*60000); return res.status(401).json({ error: 'E-mail ou senha incorretos.' }); }
  db.prepare('DELETE FROM login_attempts WHERE key=?').run(key);
  if(needsPasswordRehash(admin.password)){
   const upgraded=await hashPassword(password);
   db.prepare('UPDATE admins SET password=? WHERE id=? AND password=?').run(upgraded,admin.id,admin.password);
  }
  const token = randomBytes(32).toString('hex'); const csrfToken = randomBytes(32).toString('hex');
  db.prepare('DELETE FROM sessions WHERE expires<?').run(Date.now());
  db.prepare('INSERT INTO sessions VALUES (?,?,?)').run(digest(token), csrfToken, Date.now()+cookieOptions.maxAge);
  res.cookie(cookieName,token,cookieOptions).json({ ok:true });
});
app.get('/api/me', auth, (req,res) => res.json({ csrf: req.session.csrf }));
app.post('/api/logout', auth, sameOrigin, csrf, (req,res) => { db.prepare('DELETE FROM sessions WHERE token=?').run(req.session.token); res.clearCookie(cookieName,cookieAttributes).json({ ok:true }); });
app.get('/api/admin/overview', auth, (_req,res) => res.json({registrationEnabled:false,projectMode:'local'}));
app.get('/api/profile-settings', auth, (_req,res) => {
  const draft=readProfile(true),published=readProfile();
  res.json({...draft,hasPendingDraft:Date.parse(draft.updatedAt)>Date.parse(published.updatedAt),publishedAt:published.updatedAt,publishedUsername:published.profile.username,canDeleteAccount:false,canAdministerSite:true,publicationAllowed:true});
});
app.put('/api/profile-settings', auth, sameOrigin, csrf, (req,res) => {
  const parsed = profileWriteSchema(readProfile(true).profile.username).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map(i => `${i.path.join('.')}: ${i.message}`).join(' • ') });
  const revision=randomUUID();
  db.prepare('UPDATE profiles SET draft=?,draft_revision=? WHERE id=1').run(JSON.stringify(parsed.data),revision);
  res.json({ ok: true,revision });
});
app.post('/api/profile-settings/publish', auth, sameOrigin, csrf, (req,res) => {
 const body=req.body;
 if(!body||typeof body!=='object'||Array.isArray(body)||Object.keys(body).length!==1||typeof body.revision!=='string'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(body.revision))return res.status(400).json({error:'Confirme a versao do rascunho antes de publicar.'});
 const time=new Date().toISOString();
 const result=db.prepare('UPDATE profiles SET published=draft,updated_at=? WHERE id=1 AND draft_revision=?').run(time,body.revision);
 if(!result.changes)return res.status(409).json({error:'O rascunho mudou em outra aba. Revise antes de publicar.',code:'DRAFT_CHANGED'});
 return res.json({ok:true,updatedAt:time});
});
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 4*1024*1024, files:1, fields:0, parts:2 }, fileFilter: (_req,file,cb) => cb(null,['image/jpeg','image/png','image/webp','image/avif'].includes(file.mimetype)) });
// SQLite has exactly one owner (admins.id=1). Count this authenticated action across all its sessions/IPs.
const localUploadBudget=rateLimit(requestRateLimitOptions({scope:'process',limit:12,windowMs:3_600_000,isVercel:false,privateResponse:true}));
app.post('/api/profile-settings/upload', auth, sameOrigin, csrf, localUploadBudget, upload.single('image'), async(req,res) => {
  if (!req.file) return res.status(400).json({ error:'Envie uma imagem JPG, PNG, WebP ou AVIF de até 4 MB.' });
  try {
    const kind=req.query.kind===undefined?'banner':req.query.kind;
    const {original}=await optimizeUploadedImage(req.file.buffer,kind);
    const filename = randomUUID()+'.webp';
    await writeFile(path.join(dataDir,'uploads',filename),original.bytes,{flag:'wx'});
    res.json({ url:`/uploads/${filename}` });
  } catch { res.status(400).json({ error:'Não foi possível validar a imagem. Use JPG, PNG, WebP ou AVIF sem animação, até 25 megapixels.' }); }
});
app.use('/uploads', express.static(path.join(dataDir,'uploads'), { maxAge:0, dotfiles:'deny', index:false, setHeaders:res=>res.setHeader('Cache-Control','no-store') }));
app.use('/api', (_req,res) => res.status(404).json({error:'Rota não encontrada.'}));
const privatePages = ['/login', '/signin', '/logout', '/signup', '/perfil', '/perfil/preview','/recuperar-senha','/privacidade','/termos','/ajuda/denunciar'];
app.get('/profile', (_req,res)=>res.set('Cache-Control','no-store').redirect(302,'/perfil'));
function metadata(html, req) {
  const route=req.path.toLowerCase().replace(/\/+$/, '');
  if(privatePages.includes(route)){
    const title=({'/recuperar-senha':'Recuperar senha','/ajuda/denunciar':'Denunciar perfil','/privacidade':'Privacidade','/termos':'Termos de uso','/logout':'Sair da conta','/signup':'Criar conta','/admin':'Administração','/perfil':'Meu perfil','/perfil/preview':'Prévia do perfil'}[route]||'Entrar')+' | dwya';
    return privateDocument(html,title);
  }
  if(req.path==='/')return html;
  return html;
}

// Match the crawler resource before static/Vite middleware.
app.all('/sitemap.xml',createSitemapHandler(cloudModule?cloudModule.loadPublicProfile:async username=>{
 const profile=readProfile().profile;
 return profile?.username?.toLowerCase()===username?{published:profile}:null;
},{isVercel:false}));
let vite;
if(production) {
 app.use(express.static(path.join(root,'dist'),{index:false,maxAge:'1h'}));
} else {
 const {createServer}=await import('vite');
 vite=await createServer({server:{host:process.env.HOST || undefined,middlewareMode:true,hmr:{host:process.env.HOST || undefined,port:Number(process.env.PORT||3000)+21678}},appType:'custom'});
 app.use(vite.middlewares);
}
async function readShell(req) {
 const html=await readFile(path.join(root,production?'dist/index.html':'index.html'),'utf8');
 return vite ? vite.transformIndexHtml(req.originalUrl,html) : html;
}
function privatePageHeaders(res){
 res.set({'X-Robots-Tag':'noindex, nofollow','Cache-Control':'private, no-store','Referrer-Policy':'no-referrer'});
}
async function missingPage(req,res) {
 privatePageHeaders(res);
 return res.status(404).type('html').send(notFoundDocument(await readShell(req)));
}
const adminPageProcessBudget=rateLimit(requestRateLimitOptions({scope:'process',limit:REQUEST_RATE_POLICY.admin.processLimit,privateResponse:true,isVercel:false}));
const adminPageClientBudget=rateLimit(requestRateLimitOptions({scope:'client',limit:REQUEST_RATE_POLICY.admin.clientLimit,privateResponse:true,isVercel:false}));
const publicPageBudget=createPublicPageBudget(false);
app.get(['/admin','/admin/*rest'],adminPageProcessBudget,adminPageClientBudget,missingPage);
app.get(SITE_ADMIN_PATH,adminPageProcessBudget,adminPageClientBudget,async(req,res)=>{
 if(cloudModule)return cloudModule.serveSiteAdminDocument(req,res,()=>readShell(req));
 if(!session(req))return missingPage(req,res);
 // SQLite mode only issues sessions to the configured, single site owner.
 privatePageHeaders(res);
 return res.type('html').send(adminDocument(await readShell(req)));
});
app.get('/recuperar-senha',async(req,res,next)=>{if(req.query.exclusao==='1')return missingPage(req,res);next();});
app.get(['/',...privatePages],async(req,res)=>{
 if(req.path!=='/')privatePageHeaders(res);
 return res.type('html').send(metadata(await readShell(req),req));
});
app.get('/:username',...publicPageBudget,async(req,res)=>{
 res.set('Cache-Control','private, no-store');
 const username=req.params.username.toLowerCase();
 const row=cloudModule ? await cloudModule.loadPublicProfile(username) : null;
 const profile=cloudModule ? row?.published : readProfile().profile;
 if(!profile || (!cloudModule && profile.username.toLowerCase()!==username))return missingPage(req,res);
 return res.type('html').send(profileDocument(await readShell(req),profile,username,appOrigin,row?.mediaVariants));
});
app.get('/{*rest}',...publicPageBudget,missingPage);
app.use((_req,res)=>res.status(404).type('text').send('Página não encontrada.'));
app.use((err,_req,res,next)=>{
 if(res.headersSent)return next(err);
 const multerError=err instanceof multer.MulterError;
 const status=multerError?(err.code==='LIMIT_FILE_SIZE'?413:400):(Number.isInteger(err.status)&&err.status>=400&&err.status<500?err.status:500);
 if(status>=500)console.error('security_event:api_failure',{status});
 res.status(status).set('Cache-Control','no-store').json({error:status===413?'Arquivo ou requisicao excede o limite permitido.':multerError?'Arquivo invalido ou nao permitido.':'Nao foi possivel concluir a solicitacao.'});
});
const port = Number(process.env.PORT || 3000);
const server=app.listen(port,process.env.HOST || '127.0.0.1',()=>console.log(`Primordial em http://localhost:${port}`));
server.requestTimeout=30_000;
server.headersTimeout=10_000;
server.keepAliveTimeout=5_000;
server.maxHeadersCount=100;
server.setTimeout(30_000,socket=>socket.destroy());
