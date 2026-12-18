import React, { Suspense, lazy, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import Profile from './Profile';
import { api } from './api';
import './styles.css';
const Admin=lazy(()=>import('./Admin'));
const Logout=lazy(()=>import('./Logout'));
const Signup=lazy(()=>import('./Signup'));
function App(){
 const [profile,setProfile]=useState(null),[error,setError]=useState('');
 const route=location.pathname.replace(/\/+$/, '') || '/';
 const home=route==='/', login=route==='/login'||route==='/signin', admin=route==='/admin'||login;
 const preview=route==='/admin/preview', logout=route==='/logout', signup=route==='/signup';
 const username=decodeURIComponent(route.slice(1));
 useEffect(()=>{if(!admin&&!home&&!logout&&!signup)api(preview?'/api/admin/profile':`/api/profiles/${encodeURIComponent(username)}`).then(d=>setProfile(d.profile)).catch(e=>setError(e.message));},[admin,preview,home,logout,signup,username]);
 if(home)return <main className="dwya-home"><h1>dwya</h1></main>;
 if(admin||logout||signup)return <Suspense fallback={<div className="loading-screen"><span className="loader"/>Abrindo seu espaço…</div>}>{signup?<Signup/>:logout?<Logout/>:<Admin standaloneLogin={login}/>}</Suspense>;
 if(error)return <div className="loading-screen"><h1>Não foi possível abrir o perfil</h1><p>{error}</p><button className="primary-button" onClick={()=>location.reload()}>Tentar novamente</button>{preview&&<a href="/admin">Entrar no painel</a>}</div>;
 if(!profile)return <div className="loading-screen"><span className="loader"/>Preparando boas conexões…</div>;
 return <>{preview&&<div className="preview-banner">Prévia do rascunho · Ainda não publicado <a href="/admin">Voltar ao painel</a></div>}<Profile profile={profile} preview={preview}/></>;
}
createRoot(document.getElementById('root')).render(<React.StrictMode><App/></React.StrictMode>);
