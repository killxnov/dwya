import React, { Suspense, lazy, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import CornerNav from './CornerNav';
import NotFound from './NotFound';
import { api } from './api';
import { readProfile } from './profile-safety.js';
import { readPublicMediaVariants } from './profile-media.js';
import { usePrivateSession } from './usePrivateSession.js';
import PrivateSessionNotice from './PrivateSessionNotice';
import './styles.css';
import './home-glow.css';
import './profile-controls.css';

const HomeGlow=lazy(()=>import('./HomeGlow'));
const Profile=lazy(()=>import('./Profile'));

const ProfileSettings=lazy(()=>import('./Admin'));
const ProfileMfaGate=lazy(()=>import('./ProfileMfaGate'));
const SiteAdmin=lazy(()=>import('./SiteAdmin'));
const Login=lazy(()=>import('./Login'));
const Signup=lazy(()=>import('./Signup'));
const Recovery=lazy(()=>import('./Recovery'));
const Legal=lazy(()=>import('./Legal'));

function Home(){
 const [signedIn,setSignedIn]=useState(false);
 const [showGlow,setShowGlow]=useState(false);
 useEffect(()=>{
  let idle;
  const frame=requestAnimationFrame(()=>{
   if('requestIdleCallback' in window)idle=window.requestIdleCallback(()=>setShowGlow(true),{timeout:800});
   else idle=window.setTimeout(()=>setShowGlow(true),0);
  });
  return ()=>{cancelAnimationFrame(frame);if('cancelIdleCallback' in window)window.cancelIdleCallback(idle);else clearTimeout(idle);};
 },[]);
 useEffect(()=>{
  let controller;
  function checkSession(){
   controller?.abort();
   const current=new AbortController();
   controller=current;
   fetch('/api/me',{cache:'no-store',signal:current.signal})
    .then(response=>{if(!current.signal.aborted)setSignedIn(response.ok);})
    .catch(()=>{if(!current.signal.aborted)setSignedIn(false);});
  }
  const restore=event=>{if(event.persisted)checkSession();};
  checkSession();
  window.addEventListener('pageshow',restore);
  return ()=>{controller.abort();window.removeEventListener('pageshow',restore);};
 },[]);
 return <main className="dwya-home">
  <Suspense fallback={<div className="home-glow" aria-hidden="true"/>}>{showGlow?<HomeGlow/>:<div className="home-glow" aria-hidden="true"/>}</Suspense>
  <CornerNav align="end" href={signedIn?'/perfil':'/login'}>{signedIn?'Perfil':'Login'}</CornerNav>
  <h1>dwya</h1><nav className="home-legal-links" aria-label="Documentos legais"><a href="/privacidade">Privacidade</a><a href="/termos">Termos</a></nav>
 </main>;
}

function App({initialProfile=null,initialMediaVariants=null,initialError=null,publicBootstrap=false,ProfileComponent=Profile}){
 const [profile,setProfile]=useState(initialProfile),[error,setError]=useState(initialError),[mediaVariants,setMediaVariants]=useState(initialMediaVariants);
 const [previewRetry,setPreviewRetry]=useState(0);
 const route=location.pathname.replace(/\/+$/, '').toLowerCase() || '/';
 const notFound=document.getElementById('root').dataset.dwyaPage==='not-found'||route==='/admin'||route.startsWith('/admin/');
 const preview=route==='/perfil/preview';
 const legalKind=route==='/privacidade'?'privacy':route==='/termos'?'terms':null;
  const privatePreview=usePrivateSession({enabled:preview,onInvalid:()=>{setProfile(null);setError(null);}});
  const page=route==='/perfil'||route==='/profile'||route==='/logout'?ProfileSettings:route==='/gerenciar-site'?SiteAdmin:route==='/login'||route==='/signin'?Login:route==='/signup'?Signup:route==='/recuperar-senha'?Recovery:legalKind?Legal:null;
 useEffect(()=>{
  if(publicBootstrap||notFound||page||route==='/'||(preview&&!privatePreview.ready))return;
  let active=true;
  let username;
  try{username=decodeURIComponent(route.slice(1));}
  catch{setError({status:404});return;}
  (preview?privatePreview.read('/api/profile-settings'):api(`/api/profiles/${encodeURIComponent(username)}`))
   .then(d=>{if(!active)return;const parsed=readProfile(d.profile,{allowPrivate:preview});if(!parsed||(!preview&&parsed.username!==username.toLowerCase()))throw new Error('Perfil indisponível ou inválido.');setMediaVariants(preview?null:readPublicMediaVariants(parsed,d.mediaVariants));setProfile(parsed);setError(null);})
   .catch(e=>{if(active){if(preview)setProfile(null);setError(e);}});
  return ()=>{active=false;};
 },[publicBootstrap,notFound,page,preview,route,privatePreview.ready,previewRetry]);
 if(notFound||(!preview&&error?.status===404))return <NotFound/>;
 if(route==='/')return <Home/>;
 if(page){const PrivatePage=page;return <Suspense fallback={<div className="loading-screen"><span className="loader"/>Abrindo seu espaço…</div>}><PrivatePage initialLogout={route==='/logout'} kind={legalKind}/></Suspense>;}
 if(preview&&error?.status===403&&error.code==='MFA_REQUIRED')return <Suspense fallback={<div className="loading-screen">Verificando sessão.</div>}><ProfileMfaGate session={privatePreview} onVerified={async csrf=>{if(await privatePreview.acceptNewSession(csrf))setPreviewRetry(value=>value+1);}}><a className="secondary-button" href="/perfil">Voltar às configurações</a></ProfileMfaGate></Suspense>;
 if(error)return <div className="loading-screen"><h1>Não foi possível abrir o perfil</h1><p>{error.message}</p><button className="primary-button" onClick={()=>location.reload()}>Tentar novamente</button>{preview&&<a href="/perfil">Voltar às configurações</a>}</div>;
 if(!profile)return <>{preview&&<PrivateSessionNotice session={privatePreview}/>}<div className="loading-screen"><span className="loader"/>Preparando boas conexões…</div></>;
 return <><PrivateSessionNotice session={privatePreview}/><div data-private-content={preview||undefined} inert={preview&&privatePreview.blocked}>{preview&&<div className="preview-banner">Prévia do rascunho · Ainda não publicado <a href="/perfil">Voltar às configurações</a></div>}<Suspense fallback={<div className="loading-screen">Preparando boas conexões.</div>}><ProfileComponent profile={profile} preview={preview} mediaVariants={preview?null:mediaVariants}/></Suspense></div></>;
}
const root=document.getElementById('root');
function renderApp(props={}){
 createRoot(root).render(<React.StrictMode><App {...props}/></React.StrictMode>);
}
// Preserve the public, server-rendered fallback until the authoritative API
// response and render module arrive. Never infer authorization from markup.
if(root.hasAttribute('data-dwya-ssr-profile')){
 const route=location.pathname.replace(/\/+$/, '').toLowerCase();
 async function bootstrapPublic(){
  try{
   const username=decodeURIComponent(route.slice(1));
   const [data,module]=await Promise.all([api('/api/profiles/'+encodeURIComponent(username)),import('./Profile')]);
   const profile=readProfile(data.profile,{allowPrivate:false});
   if(!profile||profile.username!==username.toLowerCase())throw new Error('Perfil indisponível ou inválido.');
   renderApp({initialProfile:profile,initialMediaVariants:readPublicMediaVariants(profile,data.mediaVariants),publicBootstrap:true,ProfileComponent:module.default});
  }catch(initialError){
   renderApp({initialError,publicBootstrap:true});
  }
 }
 bootstrapPublic();
}else renderApp();
