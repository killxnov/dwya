import {readFile} from 'node:fs/promises';
import path from 'node:path';
import {createClient} from '@supabase/supabase-js';
const escape=value=>String(value||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
export default async function handler(req,res){
 try{
  const username=String(req.query.username||'').toLowerCase();
  const supabase=createClient(process.env.SUPABASE_URL,process.env.SUPABASE_PUBLISHABLE_KEY,{auth:{persistSession:false}});
  const {data,error}=await supabase.from('profiles').select('published').eq('username',username).maybeSingle();
  if(error)throw error;
  const html=await readFile(path.join(process.cwd(),'dist/index.html'),'utf8');
  const seo=data?.published.seo||{title:'Perfil não encontrado — dwya',description:''};
  const tabTitle=data?.published?.name || seo.title;
  const origin=process.env.APP_ORIGIN||'https://dwya.lat';
  const url=origin+'/'+encodeURIComponent(username);
  const tags=`<meta name="description" content="${escape(seo.description)}"><meta property="og:title" content="${escape(seo.title)}"><meta property="og:description" content="${escape(seo.description)}"><meta property="og:type" content="profile"><meta property="og:url" content="${escape(url)}"><link rel="canonical" href="${escape(url)}"><meta name="twitter:card" content="summary_large_image">${seo.image?`<meta property="og:image" content="${escape(origin+seo.image)}">`:''}${!data?'<meta name="robots" content="noindex">':''}`;
  res.setHeader('Content-Type','text/html; charset=utf-8');res.setHeader('Cache-Control','no-store');res.statusCode=data?200:404;res.end(html.replace('<!--site-meta-->',tags).replace(/<title>.*?<\/title>/,()=>`<title>${escape(tabTitle)}</title>`));
 }catch{res.statusCode=503;res.end('Não foi possível carregar este perfil. Tente novamente.');}
}
