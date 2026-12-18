import express from 'express';
import helmet from 'helmet';
import { rateLimit } from 'express-rate-limit';
import multer from 'multer';
import sharp from 'sharp';
import { randomBytes, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { db, dataDir, readProfile } from './db.js';
import { configuredOrigin, digest, hashPassword, loginCredentials, matchesCsrfToken, sessionCookieAttributes, verifyPassword } from './auth.js';
import { profileSchema } from './schema.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const production = process.argv.includes('--production') || process.env.NODE_ENV === 'production';
const appOrigin = configuredOrigin(process.env.APP_ORIGIN, production);
if ((production || process.env.APP_ORIGIN) && !appOrigin) throw new Error('Configure APP_ORIGIN com seu domínio HTTPS para produção.');
const app = express();
app.disable('x-powered-by');
if (process.env.TRUST_PROXY) app.set('trust proxy', Number(process.env.TRUST_PROXY));
app.use(helmet({ contentSecurityPolicy: production ? { directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'"], imgSrc: ["'self'", 'blob:', 'data:'], fontSrc: ["'self'"], connectSrc: ["'self'"], objectSrc: ["'none'"], baseUri: ["'self'"], frameAncestors: ["'none'"] } } : false, strictTransportSecurity: production ? undefined : false, crossOriginEmbedderPolicy: false }));
app.use('/api', (_req,res,next) => { res.set('Cache-Control','no-store'); next(); });
app.use(express.json({ limit: '120kb' }));
const cookieName = production ? '__Host-profile' : 'profile_session';
const cookieAttributes = sessionCookieAttributes(production);
const cookieOptions = { ...cookieAttributes, maxAge: 12 * 3600000 };
const dummyHash = await hashPassword(randomBytes(32).toString('hex'));
function session(req) { const cookies = Object.fromEntries((req.headers.cookie || '').split(';').map(c => c.trim().split('='))); const token = cookies[cookieName]; if (!token) return null; return db.prepare('SELECT * FROM sessions WHERE token=? AND expires>?').get(digest(token), Date.now()); }
function auth(req,res,next) { req.session = session(req); if (!req.session) return res.status(401).json({ error: 'Entre com sua conta para continuar.' }); next(); }
function sameOrigin(req,res,next) { const expected = appOrigin || `${req.protocol}://${req.get('host')}`; if (req.get('origin') !== expected) return res.status(403).json({ error: 'Origem da solicitação não permitida.' }); next(); }
function csrf(req,res,next) { if (!matchesCsrfToken(req.session.csrf, req.get('x-csrf-token'))) return res.status(403).json({ error: 'Sessão de segurança inválida. Entre novamente.' }); next(); }
if(process.env.SUPABASE_URL){const {default:cloud}=await import('./cloud.js');app.use('/api',(req,res,next)=>{req.url='/api'+req.url;return cloud(req,res,next);});app.get('/media/:owner/:file',(req,res)=>res.redirect(302,process.env.SUPABASE_URL+'/storage/v1/object/public/profile-images/'+encodeURIComponent(req.params.owner)+'/'+encodeURIComponent(req.params.file)));}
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
  const parsed = profileSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map(i => `${i.path.join('.')}: ${i.message}`).join(' • ') });
  db.prepare('UPDATE profiles SET draft=? WHERE id=1').run(JSON.stringify(parsed.data));
  res.json({ ok: true });
});
app.post('/api/profile-settings/publish', auth, sameOrigin, csrf, (_req,res) => { const time = new Date().toISOString(); db.prepare('UPDATE profiles SET published=draft,updated_at=? WHERE id=1').run(time); res.json({ ok:true, updatedAt:time }); });
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 8*1024*1024, files:1, fields:0 }, fileFilter: (_req,file,cb) => cb(null,['image/jpeg','image/png','image/webp','image/avif'].includes(file.mimetype)) });
app.post('/api/profile-settings/upload', auth, sameOrigin, csrf, upload.single('image'), async(req,res) => {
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
const privatePages = ['/login', '/signin', '/logout', '/signup', '/admin', '/perfil', '/perfil/preview'];
app.get('/profile', (_req,res)=>res.set('Cache-Control','no-store').redirect(302,'/perfil'));
app.get('/admin/preview', (_req,res)=>res.set('Cache-Control','no-store').redirect(302,'/perfil/preview'));
const escape = s => String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function metadata(html, req) {
  const route=req.path.toLowerCase().replace(/\/+$/, '');
  if(privatePages.includes(route)){
    const title=({'/logout':'Sair da conta','/signup':'Criar conta','/admin':'Administração','/perfil':'Meu perfil','/perfil/preview':'Prévia do perfil'}[route]||'Entrar')+' | dwya';
    return html.replace('<!--site-meta-->','<meta name="robots" content="noindex,nofollow">').replace(/<title>.*?<\/title>/,`<title>${title}</title>`);
  }
  if(req.path==='/')return html.replace('<!--site-meta-->','<meta name="description" content="dwya">').replace(/<title>.*?<\/title>/,'<title>dwya</title>');
  const {profile} = readProfile(); const seo = profile.seo;
  const tabTitle = route === '/'+encodeURIComponent(profile.username.toLowerCase()) ? profile.name : seo.title;
  const origin = process.env.APP_ORIGIN;
  const profileUrl=origin?origin+'/'+encodeURIComponent(profile.username):'';
  const meta = `<meta name="description" content="${escape(seo.description)}"><meta property="og:title" content="${escape(seo.title)}"><meta property="og:description" content="${escape(seo.description)}"><meta property="og:type" content="profile"><meta name="twitter:card" content="summary_large_image">${origin ? `<link rel="canonical" href="${escape(profileUrl)}"><meta property="og:url" content="${escape(profileUrl)}">` : ''}${origin && seo.image ? `<meta property="og:image" content="${escape(origin + seo.image)}">` : ''}${req.path.startsWith('/admin') ? '<meta name="robots" content="noindex,nofollow">' : ''}`;
  return html.replace('<!--site-meta-->',meta).replace(/<title>.*?<\/title>/,()=>`<title>${escape(tabTitle)}</title>`);
}
app.use((req,res,next)=>{
  if(privatePages.includes(req.path.toLowerCase().replace(/\/+$/, '')))res.set({'X-Robots-Tag':'noindex, nofollow','Cache-Control':'no-store'});
  next();
});
if (production) {
  app.use(express.static(path.join(root,'dist'),{index:false,maxAge:'1h'}));
  app.get(['/', ...privatePages, '/:username'],async(req,res)=>res.type('html').send(metadata(await readFile(path.join(root,'dist/index.html'),'utf8'),req)));
} else {
  const {createServer} = await import('vite'); const vite = await createServer({server:{middlewareMode:true,hmr:{port:Number(process.env.PORT||3000)+21678}},appType:'custom'});
  app.use(vite.middlewares);
  app.get(['/', ...privatePages, '/:username'],async(req,res)=> { const html = await vite.transformIndexHtml(req.originalUrl,await readFile(path.join(root,'index.html'),'utf8')); res.type('html').send(metadata(html,req)); });
}
app.use((_req,res)=>res.status(404).type('text').send('Página não encontrada.'));
app.use((err,_req,res,_next)=>{ console.error(err.message); res.status(err instanceof multer.MulterError ? 400 : err.status || 500).json({error: err instanceof multer.MulterError ? 'Arquivo inválido ou maior que 8 MB.' : 'Não foi possível concluir a solicitação.'}); });
const port = Number(process.env.PORT || 3000);
app.listen(port,'0.0.0.0',()=>console.log(`Primordial em http://localhost:${port}`));
