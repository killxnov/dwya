import express from 'express';
import { rateLimit } from 'express-rate-limit';
import { existingUsernameSchema } from './schema.js';
import { CANONICAL_SITE_ORIGIN } from './page-shell.js';
import { REQUEST_RATE_POLICY,requestRateLimitOptions } from './request-rate-limits.js';

function xmlDocument(username){
 const entries=[CANONICAL_SITE_ORIGIN+'/'];
 if(username)entries.push(CANONICAL_SITE_ORIGIN+'/'+encodeURIComponent(username));
 return '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'+entries.map(url=>'  <url><loc>'+url+'</loc></url>').join('\n')+'\n</urlset>\n';
}

// One configured profile only; never accept a username, host, or audience from
// the request. The authoritative public projection must be consulted each time.
export function createSitemapHandler(loadPublicProfile,{username=process.env.DEFAULT_PROFILE_USERNAME||'dan',isVercel=Boolean(process.env.VERCEL),clientLimit=REQUEST_RATE_POLICY.publicPage.clientLimit,processLimit=REQUEST_RATE_POLICY.publicPage.processLimit}={}){
 const app=express();app.disable('x-powered-by');
 app.use((_req,res,next)=>{res.set('Cache-Control','private, no-store');next();});
 app.use(rateLimit(requestRateLimitOptions({scope:'process',limit:processLimit,isVercel})));
 app.use(rateLimit(requestRateLimitOptions({scope:'client',limit:clientLimit,isVercel})));
 app.use(async(req,res)=>{
  if(req.method!=='GET'&&req.method!=='HEAD')return res.set('Allow','GET, HEAD').sendStatus(405);
  try{
   const parsed=existingUsernameSchema.safeParse(username);
   if(!parsed.success)return res.type('application/xml').send(xmlDocument(null));
   const expected=parsed.data.toLowerCase();
   const row=await loadPublicProfile(expected);
   const actual=row?.published?.username;
   // A mismatch cannot leak another account's URL.
   const visible=typeof actual==='string'&&actual.toLowerCase()===expected;
   return res.type('application/xml').send(xmlDocument(visible?expected:null));
  }catch{
   // Provider/migration unavailable: never return a previously cached profile.
   return res.status(503).type('text/plain').send('Sitemap temporariamente indisponivel.');
  }
 });
 app.use((_err,_req,res,_next)=>res.status(503).type('text/plain').send('Sitemap temporariamente indisponivel.'));
 return app;
}
