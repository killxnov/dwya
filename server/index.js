import express from 'express';
import helmet from 'helmet';
import { helmetSecurityOptions, PERMISSIONS_POLICY } from './security-headers.js';
import { requestRateLimitOptions, REQUEST_RATE_POLICY } from './request-rate-limits.js';
import { rateLimit } from 'express-rate-limit';
import multer from 'multer';
import sharp from 'sharp';
import { randomBytes, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { db, dataDir, readProfile } from './db.js';
import { configuredOrigin, digest, hashPassword, loginCredentials, matchesCsrfToken, sessionCookieAttributes, verifyPassword } from './auth.js';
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
 const route=req.path.toLowerCase().replace(/\/+$/,'')||'/';
 if(['/login','/signin','/logout','/signup','/perfil','/perfil/preview','/profile','/assets/auth-shell.html','/gerenciar-site','/admin'].includes(route)||route.startsWith('/admin/'))privatePageHeaders(res);
 next();
});
app.use('/api', (_req,res,next) => { res.set({'Cache-Control':'no-store','X-Robots-Tag':'noindex, nofollow','Referrer-Policy':'no-referrer'}); next(); });
if(!process.env.SUPABASE_URL){
 app.use('/api',rateLimit(requestRateLimitOptions({scope:'process',limit:REQUEST_RATE_POLICY.api.processLimit,privateResponse:true,isVercel:false})),rateLimit(requestRateLimitOptions({scope:'client',limit:REQUEST_RATE_POLICY.api.clientLimit,privateResponse:true,isVercel:false})));
 app.use(express.json({ limit: '120kb',strict:true,inflate:false }));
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
if(cloudModule){const {default:cloud}=cloudModule;app.use('/api',(req,res,next)=>{req.url='/api'+req.url;return cloud(req,res,next);});app.get('/media/:owner/:file',(req,res)=>res.redirect(302,process.env.SUPABASE_URL+'/storage/v1/object/public/profile-images/'+encodeURIComponent(req.params.owner)+'/'+encodeURIComponent(req.params.file)));}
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
  res.json({...draft,publishedAt:published.updatedAt,publishedUsername:published.profile.username,canDeleteAccount:false,canAdministerSite:true});
});
app.put('/api/profile-settings', auth, sameOrigin, csrf, (req,res) => {
  const parsed = profileWriteSchema(readProfile(true).profile.username).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map(i => `${i.path.join('.')}: ${i.message}`).join(' • ') });
  db.prepare('UPDATE profiles SET draft=? WHERE id=1').run(JSON.stringify(parsed.data));
  res.json({ ok: true });
});
app.post('/api/profile-settings/publish', auth, sameOrigin, csrf, (_req,res) => { const time = new Date().toISOString(); db.prepare('UPDATE profiles SET published=draft,updated_at=? WHERE id=1').run(time); res.json({ ok:true, updatedAt:time }); });
const uploadBudget=rateLimit(requestRateLimitOptions({scope:'process',limit:12,windowMs:3600000,privateResponse:true,isVercel:false}));
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 8*1024*1024, files:1, fields:0 }, fileFilter: (_req,file,cb) => cb(null,['image/jpeg','image/png','image/webp','image/avif'].includes(file.mimetype)) });
app.post('/api/profile-settings/upload', auth, sameOrigin, csrf, uploadBudget, upload.single('image'), async(req,res) => {
  if (!req.file) return res.status(400).json({ error:'Envie uma imagem JPG, PNG, WebP ou AVIF de até 8 MB.' });
  try {
    const input = sharp(req.file.buffer, { limitInputPixels: 40_000_000, animated: false });
    const metadata = await input.metadata();
    if (!['jpeg','png','webp','avif','heif'].includes(metadata.format) || (metadata.pages || 1) > 1) throw new Error('Invalid image');
    const filename = `${randomUUID()}.webp`;
    const max = req.query.kind === 'icon' ? 128 : req.query.kind === 'avatar' ? 480 : 1920;
    await input.rotate().resize(max,max,{fit:'inside',withoutEnlargement:true}).webp({quality:84}).toFile(path.join(dataDir,'uploads',filename));
    res.json({ url:`/uploads/${filename}` });
  } catch { res.status(400).json({ error:'Não foi possível validar a imagem. Use JPG, PNG, WebP ou AVIF sem animação, até 40 megapixels.' }); }
});
app.use('/uploads', express.static(path.join(dataDir,'uploads'), { maxAge:'1y', immutable:true, dotfiles:'deny', index:false }));
app.use('/api', (_req,res) => res.status(404).json({error:'Rota não encontrada.'}));
const privatePages = ['/login', '/signin', '/logout', '/signup', '/perfil', '/perfil/preview'];
app.get('/profile', (_req,res)=>res.set('Cache-Control','no-store').redirect(302,'/perfil'));
function metadata(html, req) {
  const route=req.path.toLowerCase().replace(/\/+$/, '');
  if(privatePages.includes(route)){
    const title=({'/logout':'Sair da conta','/signup':'Criar conta','/admin':'Administração','/perfil':'Meu perfil','/perfil/preview':'Prévia do perfil'}[route]||'Entrar')+' | dwya';
    return privateDocument(html,title);
  }
  if(req.path==='/')return html;
  return html;
}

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
const adminProcessBudget=rateLimit(requestRateLimitOptions({scope:'process',limit:REQUEST_RATE_POLICY.admin.processLimit,isVercel:false,privateResponse:true}));
const adminClientBudget=rateLimit(requestRateLimitOptions({scope:'client',limit:REQUEST_RATE_POLICY.admin.clientLimit,isVercel:false,privateResponse:true}));
const pageProcessBudget=rateLimit(requestRateLimitOptions({scope:'process',limit:REQUEST_RATE_POLICY.publicPage.processLimit,isVercel:false}));
const pageClientBudget=rateLimit(requestRateLimitOptions({scope:'client',limit:REQUEST_RATE_POLICY.publicPage.clientLimit,isVercel:false}));
app.get(['/admin','/admin/*rest'],adminProcessBudget,adminClientBudget,missingPage);
app.get(SITE_ADMIN_PATH,adminProcessBudget,adminClientBudget,async(req,res)=>{
 if(cloudModule)return cloudModule.serveSiteAdminDocument(req,res,()=>readShell(req));
 if(!session(req))return missingPage(req,res);
 // SQLite mode only issues sessions to the configured, single site owner.
 privatePageHeaders(res);
 return res.type('html').send(adminDocument(await readShell(req)));
});
app.get(['/',...privatePages],async(req,res)=>{
 if(req.path!=='/')privatePageHeaders(res);
 return res.type('html').send(metadata(await readShell(req),req));
});
app.get('/:username',pageProcessBudget,pageClientBudget,async(req,res)=>{
 const username=req.params.username.toLowerCase();
 const profile=cloudModule
  ? (await cloudModule.loadPublicProfile(username))?.published
  : readProfile().profile;
 if(!profile || (!cloudModule && profile.username.toLowerCase()!==username))return missingPage(req,res);
 return res.type('html').send(profileDocument(await readShell(req),profile,username,appOrigin||'https://www.dwya.lat'));
});
app.get('/{*rest}',pageProcessBudget,pageClientBudget,missingPage);
app.use((_req,res)=>res.status(404).type('text').send('Página não encontrada.'));
app.use((err,_req,res,_next)=>{ if(!err.status||err.status>=500)console.error('security_event:api_failure'); res.status(err instanceof multer.MulterError ? 400 : Number.isInteger(err.status)&&err.status>=400&&err.status<500?err.status:500).json({error: err instanceof multer.MulterError ? 'Arquivo inválido ou maior que 8 MB.' : 'Não foi possível concluir a solicitação.'}); });
const port = Number(process.env.PORT || 3000);
app.listen(port,process.env.HOST || '127.0.0.1',()=>console.log(`Primordial em http://localhost:${port}`));
