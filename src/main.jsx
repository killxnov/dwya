import React, { Suspense, lazy, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { ArrowRight } from 'lucide-react';
import Profile from './Profile';
import { api } from './api';
import './styles.css';

const ProfileSettings=lazy(()=>import('./Admin'));
const SiteAdmin=lazy(()=>import('./SiteAdmin'));
const Login=lazy(()=>import('./Login'));
const Logout=lazy(()=>import('./Logout'));
const Signup=lazy(()=>import('./Signup'));

function Home(){
 const [signedIn,setSignedIn]=useState(false);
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
  <a className="dwya-home-account" href={signedIn?'/perfil':'/login'}>{signedIn?'Perfil':'Login'}<ArrowRight size={15} aria-hidden="true" /></a>
  <h1>dwya</h1>
 </main>;
}

function App(){
 const [profile,setProfile]=useState(null),[error,setError]=useState('');
 const route=location.pathname.replace(/\/+$/, '') || '/';
 const preview=route==='/perfil/preview';
 const page=route==='/perfil'||route==='/profile'?ProfileSettings:route==='/admin'?SiteAdmin:route==='/login'||route==='/signin'?Login:route==='/logout'?Logout:route==='/signup'?Signup:null;
 useEffect(()=>{
  if(page||route==='/')return;
  let active=true;
  let username;
  try{username=decodeURIComponent(route.slice(1));}
  catch{setError('Endereço de perfil inválido.');return;}
  api(preview?'/api/profile-settings':`/api/profiles/${encodeURIComponent(username)}`)
   .then(d=>{if(active)setProfile(d.profile);})
   .catch(e=>{if(active)setError(e.message);});
  return ()=>{active=false;};
 },[page,preview,route]);
 if(route==='/')return <Home/>;
 if(page){const PrivatePage=page;return <Suspense fallback={<div className="loading-screen"><span className="loader"/>Abrindo seu espaço…</div>}><PrivatePage/></Suspense>;}
 if(error)return <div className="loading-screen"><h1>Não foi possível abrir o perfil</h1><p>{error}</p><button className="primary-button" onClick={()=>location.reload()}>Tentar novamente</button>{preview&&<a href="/perfil">Voltar às configurações</a>}</div>;
 if(!profile)return <div className="loading-screen"><span className="loader"/>Preparando boas conexões…</div>;
 return <>{preview&&<div className="preview-banner">Prévia do rascunho · Ainda não publicado <a href="/perfil">Voltar às configurações</a></div>}<Profile profile={profile} preview={preview}/></>;
}
createRoot(document.getElementById('root')).render(<React.StrictMode><App/></React.StrictMode>);
